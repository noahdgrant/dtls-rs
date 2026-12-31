//! DTLS 1.3 (RFC 9147 and 8446) with certificates, and without early data.

use std::cell::Cell;

use openssl::cipher::Cipher;

use super::*;

pub const AES_128_GCM_SHA256: u16 = 0x1301;
pub const AES_256_GCM_SHA384: u16 = 0x1302;
pub const CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// Every one of them, with its hash.
pub const SUITES: [u16; 3] = [
    AES_128_GCM_SHA256,
    AES_256_GCM_SHA384,
    CHACHA20_POLY1305_SHA256,
];
pub const ACK: u8 = 26;

/// The random of a ServerHello that is a HelloRetryRequest (RFC 8446, section 4.1.3).
pub const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The epochs of the handshake and of the data.
pub const HANDSHAKE_EPOCH: u16 = 2;
pub const DATA_EPOCH: u16 = 3;

/// The unified header that we send: with 16 bits of sequence number and a length (RFC 9147,
/// section 4).
const UNIFIED_HEADER: usize = 5;
const HAS_16_BITS: u8 = 0x08;
const HAS_LENGTH: u8 = 0x04;

const TAG: usize = 16;

/// What a cipher suite is made of: the cipher, the one for sequence numbers, and the hash. The key
/// of both ciphers has the same length.
struct Suite {
    cipher: &'static CipherRef,
    mask: &'static CipherRef,
    hash: Hash,
}

impl Suite {
    fn of(suite: u16) -> Self {
        let (cipher, mask, hash) = match suite {
            AES_128_GCM_SHA256 => (Cipher::aes_128_gcm(), Cipher::aes_128_ecb(), Hash::Sha256),
            AES_256_GCM_SHA384 => (Cipher::aes_256_gcm(), Cipher::aes_256_ecb(), Hash::Sha384),
            CHACHA20_POLY1305_SHA256 => (
                Cipher::chacha20_poly1305(),
                Cipher::chacha20(),
                Hash::Sha256,
            ),
            _ => panic!("this peer does not have {suite:04x}"),
        };
        Suite { cipher, mask, hash }
    }
}

/// What protects the records of one direction, in one epoch.
#[derive(Clone)]
pub struct Protection {
    pub epoch: u16,
    suite: u16,
    secret: Vec<u8>,
    key: Vec<u8>,
    iv: Vec<u8>,
    /// The key for the sequence number.
    sn: Vec<u8>,
    /// The number of the next record that is opened, for one that only shows a part of its own.
    next: Cell<u64>,
}

impl Protection {
    fn new(suite: u16, epoch: u16, secret: Vec<u8>) -> Self {
        let Suite { cipher, hash, .. } = Suite::of(suite);
        let expand = |label, len| expand(hash, &secret, label, &[], len);
        Protection {
            epoch,
            suite,
            key: expand(b"key", cipher.key_length()),
            iv: expand(b"iv", 12),
            sn: expand(b"sn", cipher.key_length()),
            next: Cell::new(0),
            secret,
        }
    }

    /// That of the epoch after a KeyUpdate (RFC 8446, section 7.2).
    fn updated(&self) -> Self {
        let hash = Suite::of(self.suite).hash;
        let secret = expand(hash, &self.secret, b"traffic upd", &[], hash.len());
        Protection::new(self.suite, self.epoch + 1, secret)
    }

    pub fn seal(&self, content_type: u8, seq: u64, content: &[u8]) -> Vec<u8> {
        self.seal_inner(seq, &[content, &[content_type]].concat())
    }

    /// Seal content that has its type behind it, and then any number of zeros.
    pub fn seal_inner(&self, seq: u64, inner: &[u8]) -> Vec<u8> {
        let mut record = vec![0x20 | HAS_16_BITS | HAS_LENGTH | (self.epoch & 3) as u8];
        record.extend((seq as u16).to_be_bytes());
        record.extend(((inner.len() + TAG) as u16).to_be_bytes());
        let nonce = nonce(&self.iv, seq);
        let sealed = seal(
            Suite::of(self.suite).cipher,
            TAG,
            [&self.key, &nonce, &record],
            inner,
        );
        record.extend(sealed);
        self.mask(&mut record);
        record
    }

    /// The sequence number, the content type and the content.
    pub fn open(&self, record: &[u8]) -> Option<(u64, u8, Vec<u8>)> {
        let mut record = record.to_vec();
        self.mask(&mut record);
        let (bits, shown) = match record[0] & HAS_16_BITS {
            0 => (8, u64::from(record[1])),
            _ => (16, u64::from(u16::from_be_bytes([record[1], record[2]]))),
        };
        // The nearest one (RFC 9147, section 4.2.2). Those before this are never as far back.
        let (next, span) = (self.next.get(), 1 << bits);
        let mut seq = next / span * span + shown;
        if seq > next + span / 2 && seq >= span {
            seq -= span;
        } else if seq + span / 2 < next {
            seq += span;
        }
        let (header, sealed) = record.split_at(header_len(&record));
        let nonce = nonce(&self.iv, seq);
        let cipher = Suite::of(self.suite).cipher;
        let mut content = open(cipher, TAG, [&self.key, &nonce, header], sealed)?;
        self.next.set(next.max(seq + 1));
        while content.last() == Some(&0) {
            content.pop();
        }
        let content_type = content.pop()?;
        Some((seq, content_type, content))
    }

    /// Hide or show the sequence number (RFC 9147, section 4.2.3).
    fn mask(&self, record: &mut [u8]) {
        let sample = &record[header_len(record)..][..16];
        let cipher = Suite::of(self.suite).mask;
        let mut mask = Vec::new();
        let mut encrypt = || {
            let mut context = CipherCtx::new()?;
            // The sample is what AES encrypts, and the counter and the nonce of ChaCha20.
            let (iv, input) = match cipher.iv_length() {
                0 => (None, sample),
                _ => (Some(sample), &[0; 16][..]),
            };
            context.encrypt_init(Some(cipher), Some(&self.sn), iv)?;
            context.cipher_update_vec(input, &mut mask)
        };
        encrypt().expect("mask");
        record[1] ^= mask[0];
        if record[0] & HAS_16_BITS != 0 {
            record[2] ^= mask[1];
        }
    }
}

/// Length of a unified header.
fn header_len(record: &[u8]) -> usize {
    let seq = 1 + usize::from(record[0] & HAS_16_BITS != 0);
    let len = 2 * usize::from(record[0] & HAS_LENGTH != 0);
    1 + seq + len
}

pub fn records(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for mut packet in packets.iter().map(Vec::as_slice) {
        while !packet.is_empty() {
            let header = match is_protected(packet) {
                true => header_len(packet),
                false => RECORD_HEADER,
            };
            let len = match is_protected(packet) && packet[0] & HAS_LENGTH == 0 {
                // Without a length it is the rest of the datagram.
                true => packet.len() - header,
                false => usize::from(u16::from_be_bytes([packet[header - 2], packet[header - 1]])),
            };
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
    pub transcript: Vec<u8>,
    /// The number of our next message.
    pub message_seq: u16,
    messages: Messages,
    /// Records of dtls-rs that were not read yet.
    arrived: Vec<Vec<u8>>,
    /// The next one in each epoch.
    pub seq: [u64; 8],
    /// The epoch, the sequence number, the type and the content of each protected record that was
    /// read.
    opened: Vec<(u16, u64, u8, Vec<u8>)>,
    /// The epoch and the content of each alert of dtls-rs that was read, also of those in plaintext.
    pub alerts: Vec<(u16, Vec<u8>)>,
    /// What protects what we send, and what dtls-rs sends, in the epochs so far.
    ours: Vec<Protection>,
    theirs: Vec<Protection>,
}

/// An honest peer with a certificate.
pub fn peer(suite: u16) -> Peer {
    Peer::new(suite)
}

impl Session {
    fn new(peer: Peer, subject: Subject, is_client: bool) -> Self {
        Session {
            peer,
            subject,
            is_client,
            transcript: Vec::new(),
            message_seq: 0,
            messages: Messages::default(),
            arrived: Vec::new(),
            seq: [0; 8],
            opened: Vec::new(),
            alerts: Vec::new(),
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
        let mut hello = self.read_server_hello()?;
        if hello.random == RETRY {
            let mut cookie = hello
                .extension(COOKIE)
                .map(|mut cookie| take_with_len::<2>(&mut cookie).to_vec());
            if let Some(cookie) = &mut cookie {
                (self.peer.alter)(Part::Cookie, cookie);
                for datagram in self.peer.forged_before(Part::Cookie) {
                    self.subject.give(datagram);
                }
            }
            self.send_client_hello(&ours, cookie.as_deref());
            hello = self.read_server_hello()?;
            if hello.random == RETRY {
                return None;
            }
        }
        let share = hello.extension(KEY_SHARE)?;
        let handshake_secret = self.derive_handshake_keys(&ours.agree(&share[4..]));

        let is_asked = self.read_flight(b"TLS 1.3, server CertificateVerify")?;
        let data_keys = self.data_keys(&handshake_secret);

        if is_asked {
            self.send_certificate(b"TLS 1.3, client CertificateVerify");
        }
        self.send(FINISHED, self.verify_data(&self.ours[0]));
        self.set_data_keys(data_keys);
        Some(())
    }

    /// The messages up to Finished, which have to be right, and whether they ask for a certificate.
    fn read_flight(&mut self, context: &[u8]) -> Option<bool> {
        let mut is_asked = false;
        let mut certificate = Vec::new();
        loop {
            // The hash before a message is what that message goes by.
            let (kind, body) = self.next()?;
            match kind {
                CERTIFICATE_REQUEST => is_asked = true,
                CERTIFICATE => {
                    // Behind the context
                    let mut list = take_with_len::<3>(&mut &body[1 + usize::from(body[0])..]);
                    if !list.is_empty() {
                        certificate = take_with_len::<3>(&mut list).to_vec();
                    }
                }
                CERTIFICATE_VERIFY => {
                    assert!(is_signed(&certificate, &self.signed(context), &body));
                }
                FINISHED => assert_eq!(body, self.verify_data(&self.theirs[0])),
                _ => {}
            }
            self.count(kind, &body);
            if kind == FINISHED {
                return Some(is_asked);
            }
        }
    }

    fn send_client_hello(&mut self, ours: &KeyExchange, cookie: Option<&[u8]>) {
        let peer = &self.peer;
        let schemes = [ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384];
        let share = [&SECP256R1.to_be_bytes()[..], &with_len::<2>(&ours.public())].concat();
        let mut extensions = vec![
            (SUPPORTED_VERSIONS, with_len::<1>(&DTLS_1_3.to_be_bytes())),
            (SUPPORTED_GROUPS, with_len::<2>(&SECP256R1.to_be_bytes())),
            (SIGNATURE_ALGORITHMS, list(&schemes)),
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

    /// The ServerHello, or the HelloRetryRequest.
    fn read_server_hello(&mut self) -> Option<Hello> {
        let (kind, body) = self.next()?;
        assert_eq!(kind, SERVER_HELLO);
        let hello = Hello::parse(&body, false);
        if hello.random == RETRY {
            self.replace_first_hello();
        }
        self.count(kind, &body);
        Some(hello)
    }

    /// RFC 8446, section 4.4.1: the hash stands in for the first ClientHello.
    fn replace_first_hello(&mut self) {
        let first_hello = self.hash().of(&self.transcript);
        self.transcript = [&[254][..], &with_len::<3>(&first_hello)].concat();
    }

    fn run_server(&mut self) -> Option<()> {
        let version = (SUPPORTED_VERSIONS, DTLS_1_3.to_be_bytes().to_vec());
        let mut hello = self.read_client_hello()?;
        if self.peer.retries {
            self.replace_first_hello();
            let cookie = (COOKIE, with_len::<2>(b"cookie"));
            self.send_server_hello(&hello, RETRY, &[version.clone(), cookie]);
            hello = self.read_client_hello()?;
        }
        let ours = KeyExchange::new();
        let share = [&SECP256R1.to_be_bytes()[..], &with_len::<2>(&ours.public())].concat();
        self.send_server_hello(&hello, self.peer.random, &[version, (KEY_SHARE, share)]);

        let mut shares = hello.extension(KEY_SHARE)?;
        let share = take_with_len::<2>(&mut shares);
        assert_eq!(share[..2], SECP256R1.to_be_bytes(), "a client with P-256");
        let handshake_secret = self.derive_handshake_keys(&ours.agree(&share[4..]));
        self.send(ENCRYPTED_EXTENSIONS, vec![0, 0]);
        if !self.peer.requested.is_empty() {
            let schemes = with_len::<2>(&list(&self.peer.requested));
            let extension = [&SIGNATURE_ALGORITHMS.to_be_bytes()[..], &schemes].concat();
            let request = [&[0][..], &with_len::<2>(&extension)].concat(); // no context
            self.send(CERTIFICATE_REQUEST, request);
        }
        self.send_certificate(b"TLS 1.3, server CertificateVerify");
        if let Some(data) = self.peer.data_before_finished.take() {
            // The keys are of a transcript with Finished.
            let before = self.transcript.clone();
            self.count(FINISHED, &self.verify_data(&self.ours[0]));
            let [ours, _] = self.data_keys(&handshake_secret);
            self.transcript = before;
            let seq = self.seq[usize::from(DATA_EPOCH)];
            self.seq[usize::from(DATA_EPOCH)] += 1;
            self.subject.give(&ours.seal(APPLICATION_DATA, seq, &data));
            assert!(self.subject.data.is_empty(), "before Finished");
        }
        self.send(FINISHED, self.verify_data(&self.ours[0]));
        let data_keys = self.data_keys(&handshake_secret);

        self.set_data_keys(data_keys);
        self.read_flight(b"TLS 1.3, client CertificateVerify")?;
        if !self.peer.without_ack {
            self.acknowledge_flight();
        }
        Some(())
    }

    /// Send the ACK for the last flight of the client (RFC 9147, section 7.1).
    pub fn acknowledge_flight(&mut self) {
        let flight = self.opened.iter();
        let flight =
            flight.filter(|(epoch, _, kind, _)| (*epoch, *kind) == (HANDSHAKE_EPOCH, HANDSHAKE));
        let numbers: Vec<(u64, u64)> = flight
            .map(|(epoch, seq, ..)| (u64::from(*epoch), *seq))
            .collect();
        self.give(ACK, DATA_EPOCH, &ack(&numbers));
    }

    fn read_client_hello(&mut self) -> Option<Hello> {
        let (kind, body) = self.next()?;
        assert_eq!(kind, CLIENT_HELLO);
        self.count(kind, &body);
        Some(Hello::parse(&body, true))
    }

    fn send_server_hello(&mut self, hello: &Hello, random: [u8; 32], ours: &[(u16, Vec<u8>)]) {
        let peer = &self.peer;
        let mut body = peer.version.to_be_bytes().to_vec();
        body.extend(random);
        body.extend(with_len::<1>(&hello.session_id));
        body.extend(peer.suite.to_be_bytes());
        body.push(peer.compression);
        body.extend(peer.extensions(ours));
        self.send(SERVER_HELLO, body);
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
        self.count(kind, &body);
        self.message_seq += u16::from(self.peer.gap_before == Some(kind));
        let message = message(kind, self.message_seq, &body);
        self.message_seq += 1;
        let epoch = match kind {
            CLIENT_HELLO | SERVER_HELLO => 0,
            _ => HANDSHAKE_EPOCH,
        };
        for part in self.peer.cut(&message) {
            self.give(HANDSHAKE, epoch, &part);
        }
    }

    /// Send the Finished of a client that was left out so far.
    pub fn finish(&mut self) {
        self.peer.without_messages.clear();
        self.send(FINISHED, self.verify_data(&self.ours[0]));
    }

    pub fn finished_of_client(&self) -> Vec<u8> {
        self.verify_data(&self.ours[0])
    }

    /// Go on with the next keys, after a KeyUpdate that the test has sent.
    pub fn has_updated_keys(&mut self) {
        let updated = self.ours.last().expect("keys").updated();
        self.message_seq += 1;
        self.ours.push(updated);
    }

    /// Read what dtls-rs protects with its next keys too, once it has the ACK of its KeyUpdate.
    pub fn has_acknowledged_keys(&mut self) {
        let updated = self.theirs.last().expect("keys").updated();
        self.theirs.push(updated);
    }

    /// Change our keys (RFC 9147, section 8), without asking dtls-rs to change its own.
    pub fn update_keys(&mut self) {
        let keys = self.ours.last().expect("keys");
        let (epoch, updated) = (keys.epoch, keys.updated());
        let message = message(KEY_UPDATE, self.message_seq, &[0]);
        self.message_seq += 1;
        self.give(HANDSHAKE, epoch, &message);
        self.ours.push(updated);
    }

    /// The transcript has the header of TLS 1.3 (RFC 9147, section 5.2).
    fn count(&mut self, kind: u8, body: &[u8]) {
        self.transcript.push(kind);
        self.transcript.extend(with_len::<3>(body));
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
    pub fn opened(&mut self) -> &[(u16, u64, u8, Vec<u8>)] {
        while let Some((kind, body)) = self.next() {
            self.count(kind, &body);
        }
        &self.opened
    }

    /// The next handshake message of dtls-rs, or nothing if it sent no more.
    fn next(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            if let Some(next) = self.messages.next() {
                return Some(next);
            }
            self.arrived.extend(records(&self.subject.take()));
            // One of keys that are still to come waits for them.
            let mut arrived = self.arrived.iter();
            let at = arrived.position(|one| !is_protected(one) || self.theirs(one).is_some())?;
            let record = self.arrived.remove(at);
            let (epoch, content_type, content) = match self.theirs(&record) {
                Some(keys) if is_protected(&record) => {
                    let (seq, kind, content) = keys.open(&record).expect("a record of dtls-rs");
                    let epoch = keys.epoch;
                    self.opened.push((epoch, seq, kind, content.clone()));
                    (epoch, kind, content)
                }
                _ => (0, record[0], record[RECORD_HEADER..].to_vec()),
            };
            if content_type == ALERT {
                self.alerts.push((epoch, content.clone()));
            }
            if content_type == HANDSHAKE {
                self.messages.add(&content);
            }
        }
    }

    /// What protects a record of dtls-rs.
    fn theirs(&self, record: &[u8]) -> Option<&Protection> {
        // The newest of those with the same bits (RFC 9147, section 4.2.2)
        let mut theirs = self.theirs.iter().rev();
        theirs.find(|keys| keys.epoch as u8 & 3 == record[0] & 3)
    }

    /// What the signature of CertificateVerify is of (RFC 8446, section 4.4.3).
    fn signed(&self, context: &[u8]) -> Vec<u8> {
        let hash = self.hash().of(&self.transcript);
        [&[0x20; 64], context, &[0], &hash].concat()
    }

    fn hash(&self) -> Hash {
        Suite::of(self.peer.suite).hash
    }

    fn verify_data(&self, keys: &Protection) -> Vec<u8> {
        let hash = self.hash();
        let key = expand(hash, &keys.secret, b"finished", &[], hash.len());
        hash.mac(&key, &[&hash.of(&self.transcript)])
    }

    /// The keys of epoch 2 (RFC 8446, section 7.1). Gives the handshake secret.
    fn derive_handshake_keys(&mut self, shared: &[u8]) -> Vec<u8> {
        let hash = self.hash();
        let zeros = vec![0; hash.len()];
        let early = hash.mac(&zeros, &[&zeros]);
        let secret = hash.mac(&self.derived(&early), &[shared]);
        let [ours, theirs] = self.traffic(HANDSHAKE_EPOCH, &secret, b"hs traffic");
        self.ours.push(ours);
        self.theirs.push(theirs);
        secret
    }

    /// The keys of epoch 3, once the transcript has the Finished of the server.
    fn data_keys(&self, handshake_secret: &[u8]) -> [Protection; 2] {
        let hash = self.hash();
        let master = hash.mac(&self.derived(handshake_secret), &[&vec![0; hash.len()]]);
        self.traffic(DATA_EPOCH, &master, b"ap traffic")
    }

    fn derived(&self, secret: &[u8]) -> Vec<u8> {
        let hash = self.hash();
        expand(hash, secret, b"derived", &hash.of(&[]), hash.len())
    }

    fn set_data_keys(&mut self, [ours, theirs]: [Protection; 2]) {
        self.ours.push(ours);
        self.theirs.push(theirs);
    }

    /// What protects what we send, and what dtls-rs sends.
    fn traffic(&self, epoch: u16, secret: &[u8], label: &[u8]) -> [Protection; 2] {
        let (suite, hash) = (self.peer.suite, self.hash());
        let transcript = hash.of(&self.transcript);
        let mut both = [b"c ", b"s "].map(|side| {
            let label = [&side[..], label].concat();
            let secret = expand(hash, secret, &label, &transcript, hash.len());
            Protection::new(suite, epoch, secret)
        });
        if !self.is_client {
            both.reverse();
        }
        both
    }
}

/// HKDF-Expand-Label (RFC 8446, section 7.1, and RFC 9147, section 5.9), for up to one hash.
fn expand(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let label = with_len::<1>(&[b"dtls13", label].concat());
    let info = [
        &(len as u16).to_be_bytes()[..],
        &label,
        &with_len::<1>(context),
        &[1],
    ];
    let mut out = hash.mac(secret, &info);
    out.truncate(len);
    out
}

/// The content of an ACK for these records, each with its epoch and its number.
pub fn ack(records: &[(u64, u64)]) -> Vec<u8> {
    let numbers = records.iter().flat_map(|(epoch, seq)| [*epoch, *seq]);
    let numbers: Vec<u8> = numbers.flat_map(u64::to_be_bytes).collect();
    with_len::<2>(&numbers)
}
