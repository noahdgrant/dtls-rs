//! DTLS 1.3 (RFC 9147 and 8446) with certificates, and without early data or key updates.

use openssl::symm::Cipher;

use super::*;

pub const AES_128_GCM_SHA256: u16 = 0x1301;
pub const ACK: u8 = 26;

/// The random of a ServerHello that is a HelloRetryRequest (RFC 8446, section 4.1.3).
pub const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The epochs of the handshake and of the data.
pub const HANDSHAKE_EPOCH: u16 = 2;
pub const DATA_EPOCH: u16 = 3;

/// The unified header with 16 bits of sequence number and a length (RFC 9147, section 4).
const UNIFIED_HEADER: usize = 5;

/// What protects the records of one direction, in one epoch.
#[derive(Clone)]
pub struct Protection {
    epoch: u16,
    secret: Vec<u8>,
    key: Vec<u8>,
    iv: Vec<u8>,
    /// The key for the sequence number.
    sn: Vec<u8>,
}

impl Protection {
    fn new(epoch: u16, secret: Vec<u8>) -> Self {
        Protection {
            epoch,
            key: expand(&secret, b"key", &[], 16),
            iv: expand(&secret, b"iv", &[], 12),
            sn: expand(&secret, b"sn", &[], 16),
            secret,
        }
    }

    pub fn seal(&self, content_type: u8, seq: u64, content: &[u8]) -> Vec<u8> {
        let inner = [content, &[content_type]].concat();
        let mut record = vec![0x2c | (self.epoch & 3) as u8];
        record.extend((seq as u16).to_be_bytes());
        record.extend(((inner.len() + TAG) as u16).to_be_bytes());
        let nonce = nonce(&self.iv, seq);
        let sealed = seal(Cipher::aes_128_gcm(), &self.key, &nonce, &record, &inner);
        record.extend(sealed);
        self.mask(&mut record);
        record
    }

    /// The sequence number, the content type and the content.
    pub fn open(&self, record: &[u8]) -> Option<(u64, u8, Vec<u8>)> {
        let mut record = record.to_vec();
        self.mask(&mut record);
        // No session here has more records than fit in 16 bits.
        let seq = u64::from(u16::from_be_bytes([record[1], record[2]]));
        let (header, sealed) = record.split_at(UNIFIED_HEADER);
        let nonce = nonce(&self.iv, seq);
        let mut content = open(Cipher::aes_128_gcm(), &self.key, &nonce, header, sealed)?;
        while content.last() == Some(&0) {
            content.pop();
        }
        let content_type = content.pop()?;
        Some((seq, content_type, content))
    }

    /// Hide or show the sequence number (RFC 9147, section 4.2.3).
    fn mask(&self, record: &mut [u8]) {
        let sample = &record[UNIFIED_HEADER..][..16];
        let mask = symm::encrypt(Cipher::aes_128_ecb(), &self.sn, None, sample).expect("mask");
        record[1] ^= mask[0];
        record[2] ^= mask[1];
    }
}

pub fn records(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for mut packet in packets.iter().map(Vec::as_slice) {
        while !packet.is_empty() {
            let (header, at) = match is_protected(packet) {
                true => (UNIFIED_HEADER, 3),
                false => (RECORD_HEADER, 11),
            };
            let len = usize::from(u16::from_be_bytes([packet[at], packet[at + 1]]));
            records.push(take(&mut packet, header + len).to_vec());
        }
    }
    records
}

fn is_protected(record: &[u8]) -> bool {
    record[0] & 0xe0 == 0x20
}

/// The peer, with what it knows of the session.
pub struct Session {
    pub peer: Peer,
    pub subject: Subject,
    is_client: bool,
    /// What it signs, and Finished, go by the hash of this.
    transcript: Vec<u8>,
    message_seq: u16,
    /// The next one in each epoch.
    pub seq: [u64; 4],
    /// All records of dtls-rs.
    pub received: Vec<Vec<u8>>,
    /// What protects what we send, and what dtls-rs sends, in the epochs so far.
    ours: Vec<Protection>,
    theirs: Vec<Protection>,
}

/// An honest peer with a certificate.
pub fn peer() -> Peer {
    Peer::new(AES_128_GCM_SHA256)
}

impl Session {
    fn new(peer: Peer, subject: Subject, is_client: bool) -> Self {
        Session {
            peer,
            subject,
            is_client,
            transcript: Vec::new(),
            message_seq: 0,
            seq: [0; 4],
            received: Vec::new(),
            ours: Vec::new(),
            theirs: Vec::new(),
        }
    }

    /// The handshake of a client with the server that is tested, as far as it gets.
    pub fn connect(peer: Peer, server: Subject) -> Self {
        let mut session = Session::new(peer, server, true);
        // It stops where dtls-rs no longer answers, as after a message that it refuses.
        session.run_client();
        session
    }

    /// The handshake of a server with the client that is tested, as far as it gets.
    pub fn accept(peer: Peer, client: Subject) -> Self {
        let mut session = Session::new(peer, client, false);
        session.run_server();
        session
    }

    fn run_client(&mut self) -> Option<()> {
        let ours = KeyExchange::new();
        self.send_client_hello(&ours, None);

        // The keys for the rest of its flight come from the first message.
        let mut records = records(&self.subject.take());
        let mut hello = self.read_server_hello(&mut records)?;
        if hello.random == RETRY {
            let mut cookie = hello
                .extension(COOKIE)
                .map(|mut cookie| take_with_len::<2>(&mut cookie).to_vec());
            if let Some(cookie) = &mut cookie {
                (self.peer.alter)(Part::Cookie, cookie);
            }
            self.send_client_hello(&ours, cookie.as_deref());
            records = self::records(&self.subject.take());
            hello = self.read_server_hello(&mut records)?;
        }
        let share = hello.extension(KEY_SHARE)?;
        let handshake_secret = self.derive_handshake_keys(&ours.agree(&share[4..]));

        let mut is_asked = false;
        let mut certificate = Vec::new();
        for record in &records {
            // The hash before a message is what that message goes by.
            for (kind, message) in self.open_messages(record) {
                let body = &message[MESSAGE_HEADER..];
                match kind {
                    CERTIFICATE_REQUEST => is_asked = true,
                    CERTIFICATE => {
                        let mut list = take_with_len::<3>(&mut &body[1..]);
                        certificate = take_with_len::<3>(&mut list).to_vec();
                    }
                    CERTIFICATE_VERIFY => {
                        let signed = self.signed(b"TLS 1.3, server CertificateVerify");
                        assert!(is_signed(&certificate, &signed, body));
                    }
                    FINISHED => assert_eq!(body, self.verify_data(&self.theirs[0])),
                    _ => {}
                }
                self.count(&message);
            }
        }
        let data_keys = self.data_keys(&handshake_secret);

        if is_asked {
            self.send_certificate(b"TLS 1.3, client CertificateVerify");
        }
        self.send(FINISHED, self.verify_data(&self.ours[0]));
        self.set_data_keys(data_keys);
        self.read_all();
        Some(())
    }

    fn send_client_hello(&mut self, ours: &KeyExchange, cookie: Option<&[u8]>) {
        let peer = &self.peer;
        let share = [&SECP256R1.to_be_bytes()[..], &with_len::<2>(&ours.public())].concat();
        let mut extensions = vec![
            (SUPPORTED_VERSIONS, with_len::<1>(&DTLS_1_3.to_be_bytes())),
            (SUPPORTED_GROUPS, with_len::<2>(&SECP256R1.to_be_bytes())),
            (
                SIGNATURE_ALGORITHMS,
                with_len::<2>(&ECDSA_SECP256R1_SHA256.to_be_bytes()),
            ),
            (KEY_SHARE, with_len::<2>(&share)),
        ];
        extensions.extend(cookie.map(|cookie| (COOKIE, with_len::<2>(cookie))));
        let mut hello = peer.version.to_be_bytes().to_vec();
        hello.extend(peer.random);
        hello.extend([0, 0]); // no session ID, no cookie of DTLS 1.2
        hello.extend(with_len::<2>(&peer.suite.to_be_bytes()));
        hello.extend([1, peer.compression]);
        hello.extend(peer.extensions(&extensions));
        self.send(CLIENT_HELLO, hello);
    }

    /// Take the ServerHello, or the HelloRetryRequest, from the front of a flight.
    fn read_server_hello(&mut self, records: &mut Vec<Vec<u8>>) -> Option<Hello> {
        if records.is_empty() {
            return None;
        }
        let (first_hello, len) = (hash(&self.transcript), self.transcript.len());
        let hello = self.read(&records.remove(0));
        let hello = Hello::parse(find(&hello, SERVER_HELLO)?, false);
        if hello.random == RETRY {
            // RFC 8446, section 4.4.1: the hash stands in for the first ClientHello.
            let retry = self.transcript.split_off(len);
            self.transcript = [&[254][..], &with_len::<3>(&first_hello), &retry].concat();
        }
        Some(hello)
    }

    fn run_server(&mut self) -> Option<()> {
        let flight = self.read_all();
        let hello = Hello::parse(find(&flight, CLIENT_HELLO)?, true);
        let ours = KeyExchange::new();
        let peer = &self.peer;
        let share = [&SECP256R1.to_be_bytes()[..], &with_len::<2>(&ours.public())].concat();
        let extensions = peer.extensions(&[
            (SUPPORTED_VERSIONS, DTLS_1_3.to_be_bytes().to_vec()),
            (KEY_SHARE, share),
        ]);
        let mut body = peer.version.to_be_bytes().to_vec();
        body.extend(peer.random);
        body.extend(with_len::<1>(&hello.session_id));
        body.extend(peer.suite.to_be_bytes());
        body.push(peer.compression);
        body.extend(extensions);
        self.send(SERVER_HELLO, body);

        let mut shares = hello.extension(KEY_SHARE)?;
        let share = take_with_len::<2>(&mut shares);
        assert_eq!(share[..2], SECP256R1.to_be_bytes(), "a client with P-256");
        let handshake_secret = self.derive_handshake_keys(&ours.agree(&share[4..]));
        self.send(ENCRYPTED_EXTENSIONS, vec![0, 0]);
        self.send_certificate(b"TLS 1.3, server CertificateVerify");
        self.send(FINISHED, self.verify_data(&self.ours[0]));
        let data_keys = self.data_keys(&handshake_secret);

        let verify_data = self.verify_data(&self.theirs[0]);
        let flight = self.read_all();
        self.set_data_keys(data_keys);
        assert_eq!(find(&flight, FINISHED)?, verify_data);
        Some(())
    }

    fn send_certificate(&mut self, context: &[u8]) {
        // No context, and one certificate without extensions.
        let certificate = with_len::<3>(&self.peer.identity.certificate);
        let list = with_len::<3>(&[&certificate[..], &[0, 0]].concat());
        self.send(CERTIFICATE, [&[0], &list[..]].concat());
        let signature = self.peer.sign(self.signed(context));
        self.send(CERTIFICATE_VERIFY, signature);
    }

    /// Send a handshake message, after the test changed it.
    fn send(&mut self, kind: u8, mut body: Vec<u8>) {
        if self.peer.without_messages.contains(&kind) {
            return;
        }
        for datagram in self.peer.forged_before(Part::Message(kind)) {
            self.subject.give(datagram);
        }
        (self.peer.alter)(Part::Message(kind), &mut body);
        let message = message(kind, self.message_seq, &body);
        self.message_seq += 1;
        self.count(&message);
        let epoch = match kind {
            CLIENT_HELLO | SERVER_HELLO => 0,
            _ => HANDSHAKE_EPOCH,
        };
        self.give(HANDSHAKE, epoch, &message);
    }

    /// The transcript has the header of TLS 1.3 (RFC 9147, section 5.2).
    fn count(&mut self, message: &[u8]) {
        self.transcript.extend(&message[..4]);
        self.transcript.extend(&message[MESSAGE_HEADER..]);
    }

    /// Give dtls-rs the next record of an epoch.
    pub fn give(&mut self, content_type: u8, epoch: u16, content: &[u8]) {
        let record = self.record(content_type, epoch, content);
        self.subject.give(&record);
    }

    /// The next record of an epoch. After a handshake that failed, there may be none of epoch 3.
    pub fn record(&mut self, content_type: u8, epoch: u16, content: &[u8]) -> Vec<u8> {
        let seq = self.seq[usize::from(epoch)];
        self.seq[usize::from(epoch)] += 1;
        match epoch {
            0 => record(content_type, 0, seq, content),
            _ => self.ours(epoch).seal(content_type, seq, content),
        }
    }

    pub fn ours(&self, epoch: u16) -> &Protection {
        let mut ours = self.ours.iter();
        ours.find(|keys| keys.epoch == epoch).expect("keys")
    }

    /// The epoch, the sequence number, the type and the content of each protected record of
    /// dtls-rs so far.
    pub fn opened(&mut self) -> Vec<(u16, u64, u8, Vec<u8>)> {
        self.received.extend(records(&self.subject.take()));
        let sealed = self.received.iter().filter(|record| is_protected(record));
        sealed.map(|record| self.open(record)).collect()
    }

    fn open(&self, record: &[u8]) -> (u16, u64, u8, Vec<u8>) {
        let mut theirs = self.theirs.iter();
        let keys = theirs.find(|keys| keys.epoch as u8 & 3 == record[0] & 3);
        let keys = keys.expect("keys");
        let (seq, content_type, content) = keys.open(record).expect("a record of dtls-rs");
        (keys.epoch, seq, content_type, content)
    }

    /// The handshake messages of all records that dtls-rs sent, which then count.
    fn read_all(&mut self) -> Vec<(u8, Vec<u8>)> {
        let records = records(&self.subject.take());
        records
            .iter()
            .flat_map(|record| self.read(record))
            .collect()
    }

    fn read(&mut self, record: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let messages = self.open_messages(record);
        for (_, message) in &messages {
            self.count(message);
        }
        let bodies = messages.into_iter();
        bodies
            .map(|(kind, message)| (kind, message[MESSAGE_HEADER..].to_vec()))
            .collect()
    }

    fn open_messages(&mut self, record: &[u8]) -> Vec<(u8, Vec<u8>)> {
        self.received.push(record.to_vec());
        let (content_type, content) = match is_protected(record) {
            true => {
                let (_, _, content_type, content) = self.open(record);
                (content_type, content)
            }
            false => (record[0], record[RECORD_HEADER..].to_vec()),
        };
        match content_type {
            HANDSHAKE => messages(&content),
            _ => Vec::new(),
        }
    }

    /// What the signature of CertificateVerify is of (RFC 8446, section 4.4.3).
    fn signed(&self, context: &[u8]) -> Vec<u8> {
        [&[0x20; 64], context, &[0], &hash(&self.transcript)].concat()
    }

    fn verify_data(&self, keys: &Protection) -> Vec<u8> {
        let key = expand(&keys.secret, b"finished", &[], 32);
        hmac(&key, &[&hash(&self.transcript)])
    }

    /// The keys of epoch 2 (RFC 8446, section 7.1). Gives the handshake secret.
    fn derive_handshake_keys(&mut self, shared: &[u8]) -> Vec<u8> {
        let early = hmac(&[0; 32], &[&[0; 32]]);
        let derived = expand(&early, b"derived", &hash(&[]), 32);
        let secret = hmac(&derived, &[shared]);
        let [ours, theirs] = self.traffic(HANDSHAKE_EPOCH, &secret, b"hs traffic");
        self.ours.push(ours);
        self.theirs.push(theirs);
        secret
    }

    /// The keys of epoch 3, once the transcript has the Finished of the server.
    fn data_keys(&self, handshake_secret: &[u8]) -> [Protection; 2] {
        let derived = expand(handshake_secret, b"derived", &hash(&[]), 32);
        let master = hmac(&derived, &[&[0; 32]]);
        self.traffic(DATA_EPOCH, &master, b"ap traffic")
    }

    fn set_data_keys(&mut self, [ours, theirs]: [Protection; 2]) {
        self.ours.push(ours);
        self.theirs.push(theirs);
    }

    /// What protects what we send, and what dtls-rs sends.
    fn traffic(&self, epoch: u16, secret: &[u8], label: &[u8]) -> [Protection; 2] {
        let transcript = hash(&self.transcript);
        let mut both = [b"c ", b"s "].map(|side| {
            let label = [&side[..], label].concat();
            Protection::new(epoch, expand(secret, &label, &transcript, 32))
        });
        if !self.is_client {
            both.reverse();
        }
        both
    }
}

fn find(flight: &[(u8, Vec<u8>)], kind: u8) -> Option<&[u8]> {
    let mut messages = flight.iter();
    Some(&messages.find(|(other, _)| *other == kind)?.1)
}

/// HKDF-Expand-Label (RFC 8446, section 7.1, and RFC 9147, section 5.9), for up to one hash.
fn expand(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let label = with_len::<1>(&[b"dtls13", label].concat());
    let info = [
        &(len as u16).to_be_bytes()[..],
        &label,
        &with_len::<1>(context),
        &[1],
    ];
    let mut out = hmac(secret, &info);
    out.truncate(len);
    out
}
