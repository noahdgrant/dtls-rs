//! DTLS 1.2 (RFC 5246 and 6347) with extended master secret (RFC 7627).

use openssl::cipher::Cipher;

use super::*;

pub const PSK_AES128_CCM_8: u16 = 0xc0a8;
pub const ECDHE_ECDSA_AES128_GCM_SHA256: u16 = 0xc02b;
pub const ECDHE_ECDSA_AES256_GCM_SHA384: u16 = 0xc02c;
pub const ECDHE_ECDSA_CHACHA20_POLY1305_SHA256: u16 = 0xcca9;
pub const ECDHE_PSK_CHACHA20_POLY1305_SHA256: u16 = 0xccac;

/// The label of Finished, for each side.
const CLIENT_FINISHED: &[u8] = b"client finished";
const SERVER_FINISHED: &[u8] = b"server finished";

const VERIFY_DATA: usize = 12;

/// What a cipher suite is made of. Those with an explicit nonce have 4 other bytes in it.
#[derive(Clone, Copy)]
struct Suite {
    cipher: &'static CipherRef,
    key_len: usize,
    explicit_nonce: usize,
    tag_len: usize,
    hash: Hash,
    has_ecdhe: bool,
}

impl Suite {
    fn of(suite: u16) -> Self {
        let gcm = Suite {
            cipher: Cipher::aes_128_gcm(),
            key_len: 16,
            explicit_nonce: 8,
            tag_len: 16,
            hash: Hash::Sha256,
            has_ecdhe: true,
        };
        match suite {
            PSK_AES128_CCM_8 => Suite {
                cipher: Cipher::aes_128_ccm(),
                tag_len: 8,
                has_ecdhe: false,
                ..gcm
            },
            ECDHE_ECDSA_AES128_GCM_SHA256 => gcm,
            ECDHE_ECDSA_AES256_GCM_SHA384 => Suite {
                cipher: Cipher::aes_256_gcm(),
                key_len: 32,
                hash: Hash::Sha384,
                ..gcm
            },
            ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 | ECDHE_PSK_CHACHA20_POLY1305_SHA256 => Suite {
                cipher: Cipher::chacha20_poly1305(),
                key_len: 32,
                explicit_nonce: 0,
                ..gcm
            },
            _ => panic!("this peer does not have {suite:04x}"),
        }
    }
}

/// What protects the records of one direction, in epoch 1.
#[derive(Clone)]
pub struct Protection {
    suite: Suite,
    key: Vec<u8>,
    iv: Vec<u8>,
}

impl Protection {
    pub fn seal(&self, content_type: u8, seq: u64, content: &[u8]) -> Vec<u8> {
        self.seal_in(1, content_type, seq, content)
    }

    /// Seal with these keys, but for another epoch than theirs.
    pub fn seal_in(&self, epoch: u16, content_type: u8, seq: u64, content: &[u8]) -> Vec<u8> {
        let header = header(epoch, content_type, seq, content.len());
        let mut fragment = Vec::new();
        let nonce = match self.suite.explicit_nonce {
            0 => nonce(&self.iv, u64::from(epoch) << 48 | seq),
            _ => {
                fragment.extend(seq.to_be_bytes());
                [&self.iv[..], &fragment].concat()
            }
        };
        let Suite {
            cipher, tag_len, ..
        } = self.suite;
        let with = [&self.key[..], &nonce, &header];
        fragment.extend(seal(cipher, tag_len, with, content));
        record(content_type, epoch, seq, &fragment)
    }

    pub fn open(&self, record: &[u8]) -> Option<Vec<u8>> {
        let Suite {
            cipher,
            tag_len,
            explicit_nonce,
            ..
        } = self.suite;
        let seq = seq(record);
        let (explicit, sealed) = record[RECORD_HEADER..].split_at_checked(explicit_nonce)?;
        let header = header(1, record[0], seq, sealed.len().checked_sub(tag_len)?);
        let nonce = match explicit_nonce {
            0 => nonce(&self.iv, 1 << 48 | seq),
            _ => [&self.iv[..], explicit].concat(),
        };
        open(cipher, tag_len, [&self.key, &nonce, &header], sealed)
    }
}

/// What is authenticated beside the content: the epoch and the sequence number come first.
fn header(epoch: u16, content_type: u8, seq: u64, len: usize) -> Vec<u8> {
    let header = record(content_type, epoch, seq, &vec![0; len]);
    [&header[3..11], &header[..3], &header[11..13]].concat()
}

pub fn seq(record: &[u8]) -> u64 {
    let bytes = record[5..11].iter();
    bytes.fold(0, |seq, byte| seq << 8 | u64::from(*byte))
}

pub fn records(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for mut packet in packets.iter().map(Vec::as_slice) {
        while !packet.is_empty() {
            let len = usize::from(u16::from_be_bytes([packet[11], packet[12]]));
            records.push(take(&mut packet, RECORD_HEADER + len).to_vec());
        }
    }
    records
}

/// The peer, with what it knows of the session.
pub struct Session {
    pub peer: Peer,
    pub subject: Subject,
    is_client: bool,
    /// The handshake messages of both sides.
    pub transcript: Vec<u8>,
    message_seq: u16,
    messages: Messages,
    /// Records of dtls-rs that were not read yet.
    arrived: Vec<Vec<u8>>,
    /// The next one in each epoch.
    pub seq: [u64; 2],
    /// The records of dtls-rs that were read.
    pub received: Vec<Vec<u8>>,
    /// The record that was held back.
    pub held: Vec<u8>,
    /// What protects what we send, and what dtls-rs sends.
    keys: Option<[Protection; 2]>,
    /// What the two can go on with in another handshake: the ID that the server gave, and the master secret.
    pub kept: (Vec<u8>, Vec<u8>),
    /// The NewSessionTicket of dtls-rs.
    pub new_ticket: Option<Vec<u8>>,
    /// The CertificateURL of dtls-rs.
    pub certificate_url: Option<Vec<u8>>,
    /// Whether they went on with the session of the peer.
    pub is_resumed: bool,
}

/// The fingerprint of a Certificate message with this body (RFC 7924, section 5).
pub fn fingerprint(body: &[u8]) -> Vec<u8> {
    let message = [&[CERTIFICATE], &with_len::<3>(body)[..]].concat();
    openssl::sha::sha256(&message).to_vec()
}

/// A Certificate message with one certificate.
fn one_certificate(der: &[u8]) -> Vec<u8> {
    with_len::<3>(&with_len::<3>(der))
}

/// The objects of a client in `cached_info`, each with its type.
pub fn cached_info(objects: &[(u8, &[u8])]) -> Vec<u8> {
    let objects = objects.iter();
    let objects = objects.map(|(kind, hash)| [&[*kind], &with_len::<1>(hash)[..]].concat());
    with_len::<2>(&objects.collect::<Vec<_>>().concat())
}

/// An honest peer. Its cipher suite says whether it has a certificate or a pre-shared key.
pub fn peer(suite: u16, psk: Option<(&[u8], &[u8])>) -> Peer {
    let mut peer = Peer::new(suite);
    peer.psk = psk.map(|(identity, key)| (identity.to_vec(), key.to_vec()));
    peer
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
            seq: [0; 2],
            received: Vec::new(),
            held: Vec::new(),
            keys: None,
            kept: Default::default(),
            new_ticket: None,
            certificate_url: None,
            is_resumed: false,
        }
    }

    /// The handshake of a client with the server that is tested, as far as it gets. It gives a
    /// cookie back once.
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
        self.send_client_hello(&[]);
        let suite = Suite::of(self.peer.suite);
        let mut has_cookie = false;
        let mut their_random = Vec::new();
        let mut certificate = Vec::new();
        let mut their_share = Vec::new();
        let mut is_asked = false;
        let mut is_cached = false;
        loop {
            let (kind, body) = self.next()?;
            let mut rest = &body[..];
            match kind {
                HELLO_VERIFY_REQUEST if !has_cookie => {
                    has_cookie = true;
                    take(&mut rest, 2); // the version
                    let mut cookie = take_with_len::<1>(&mut rest).to_vec();
                    (self.peer.alter)(Part::Cookie, &mut cookie);
                    // RFC 6347, section 4.2.1: neither this nor the first ClientHello counts.
                    self.transcript.clear();
                    self.send_client_hello(&cookie);
                }
                HELLO_VERIFY_REQUEST => return None,
                SERVER_HELLO => {
                    let hello = Hello::parse(rest, false);
                    is_cached = hello.extension(CACHED_INFO).is_some();
                    their_random = hello.random;
                    self.kept.0 = hello.session_id;
                    let session = self.peer.session.take();
                    if let Some(session) = session.filter(|(id, _)| *id == self.kept.0) {
                        return self.go_on_with(session, &their_random);
                    }
                }
                CERTIFICATE if is_cached => {
                    certificate = self
                        .peer
                        .known
                        .clone()
                        .expect("a certificate that it knows");
                    let hash = fingerprint(&one_certificate(&certificate));
                    assert_eq!(body, with_len::<1>(&hash));
                }
                CERTIFICATE => {
                    let mut list = take_with_len::<3>(&mut rest);
                    certificate = take_with_len::<3>(&mut list).to_vec();
                }
                SERVER_KEY_EXCHANGE => {
                    if self.peer.psk.is_some() {
                        take_with_len::<2>(&mut rest); // the hint
                    }
                    if suite.has_ecdhe {
                        let len = 4 + usize::from(rest[3]);
                        let params = take(&mut rest, len);
                        if self.peer.psk.is_none() {
                            let signed = [&self.peer.random, &their_random[..], params].concat();
                            assert!(is_signed(&certificate, &signed, rest));
                        }
                        their_share = params[4..].to_vec();
                    }
                }
                CERTIFICATE_REQUEST => is_asked = true,
                SERVER_HELLO_DONE => break,
                _ => panic!("message {kind} from a server"),
            }
        }

        if is_asked {
            self.send(
                CERTIFICATE,
                one_certificate(&self.peer.identity.certificate),
            );
        }
        let mut body = match &self.peer.psk {
            Some((identity, _)) => with_len::<2>(identity),
            None => Vec::new(),
        };
        let mut secret = Vec::new();
        if suite.has_ecdhe {
            let ours = KeyExchange::new();
            secret = ours.agree(&their_share);
            body.extend(with_len::<1>(&ours.public()));
        }
        self.send(CLIENT_KEY_EXCHANGE, body);
        let master = self.master_secret(&secret);
        if is_asked {
            let signature = self.peer.sign(self.transcript.clone());
            self.send(CERTIFICATE_VERIFY, signature);
        }
        self.derive_keys(&master, &their_random);
        self.kept.1.clone_from(&master);
        self.finish(&master);
        self.read_finished(&master)
    }

    fn send_client_hello(&mut self, cookie: &[u8]) {
        let peer = &self.peer;
        // The second one is for the key of the server.
        let groups = [SECP256R1, SECP384R1].map(u16::to_be_bytes).concat();
        let mut usual = vec![
            (EXTENDED_MASTER_SECRET, vec![]),
            (RENEGOTIATION_INFO, vec![0]),
            (SUPPORTED_GROUPS, with_len::<2>(&groups)),
            (SIGNATURE_ALGORITHMS, list(&peer.listed)),
        ];
        if !peer.ticket.is_empty() {
            usual.push((SESSION_TICKET, peer.ticket.clone()));
        }
        if let Some(known) = &peer.known {
            let hash = fingerprint(&one_certificate(known));
            usual.push((CACHED_INFO, cached_info(&[(1, &hash)])));
        }
        let extensions = peer.extensions(&usual);
        let mut hello = peer.version.to_be_bytes().to_vec();
        hello.extend(peer.random);
        let session = peer.session.as_ref();
        hello.extend(with_len::<1>(session.map_or(&[], |(id, _)| id)));
        hello.extend(with_len::<1>(cookie));
        hello.extend(with_len::<2>(&peer.suite.to_be_bytes()));
        hello.extend([1, peer.compression]);
        hello.extend(extensions);
        self.send(CLIENT_HELLO, hello);
    }

    fn run_server(&mut self) -> Option<()> {
        let (kind, body) = self.next()?;
        assert_eq!(kind, CLIENT_HELLO);
        let hello = Hello::parse(&body, true);
        let suite = Suite::of(self.peer.suite);
        let session = self.peer.session.take();
        let ticket = hello.extension(SESSION_TICKET).unwrap_or_default();
        let session = match self.peer.ticket.is_empty() {
            true => session.filter(|(id, _)| *id == hello.session_id),
            // RFC 5077, section 3.4: the answer has the ID of the client.
            false => session
                .filter(|_| ticket == self.peer.ticket)
                .map(|(_, master)| (hello.session_id.clone(), master)),
        };
        self.kept.0 = match &session {
            Some((id, _)) => id.clone(),
            None => self.peer.new_id.clone(),
        };
        let peer = &self.peer;
        let mut usual = vec![
            (EXTENDED_MASTER_SECRET, vec![]),
            (RENEGOTIATION_INFO, vec![0]),
        ];
        if hello.extension(EC_POINT_FORMATS).is_some() && session.is_none() {
            usual.push((EC_POINT_FORMATS, with_len::<1>(&[0])));
        }
        let asks_for_url = hello.extension(CLIENT_CERTIFICATE_URL) == Some(&[]);
        if peer.fetched.is_some() && asks_for_url {
            usual.push((CLIENT_CERTIFICATE_URL, vec![]));
        }
        if peer.new_ticket.is_some() {
            usual.push((SESSION_TICKET, vec![]));
        }
        let mut certificate = one_certificate(&peer.identity.certificate);
        let hash = fingerprint(&certificate);
        let known = hello.extension(CACHED_INFO).unwrap_or_default();
        let is_known = known.windows(hash.len()).any(|known| known == hash);
        if peer.sends_fingerprint && is_known && peer.psk.is_none() && session.is_none() {
            usual.push((CACHED_INFO, with_len::<2>(&[1])));
            certificate = with_len::<1>(&hash);
        }
        let extensions = peer.extensions(&usual);
        let mut body = peer.version.to_be_bytes().to_vec();
        body.extend(peer.random);
        body.extend(with_len::<1>(&self.kept.0));
        body.extend(peer.suite.to_be_bytes());
        body.push(peer.compression);
        body.extend(extensions);
        self.send(SERVER_HELLO, body);
        if let Some(session) = session {
            return self.go_on_with(session, &hello.random);
        }

        let ours = KeyExchange::new();
        let mut params = vec![3]; // a named curve
        params.extend(SECP256R1.to_be_bytes());
        params.extend(with_len::<1>(&ours.public()));
        if self.peer.psk.is_none() {
            self.send(CERTIFICATE, certificate);
            let signed = [&hello.random, &self.peer.random[..], &params].concat();
            params.extend(self.peer.sign(signed));
            self.send(SERVER_KEY_EXCHANGE, params);
        } else if suite.has_ecdhe {
            // Without a hint. If there is no ECDHE either, this message is left out.
            self.send(SERVER_KEY_EXCHANGE, [&[0, 0], &params[..]].concat());
        }
        if !self.peer.requested.is_empty() {
            // Of the type ecdsa_sign, and from any issuer.
            let requested = [&[1, 64], &list(&self.peer.requested)[..], &[0, 0]];
            self.send(CERTIFICATE_REQUEST, requested.concat());
        }
        self.send(SERVER_HELLO_DONE, Vec::new());

        let mut certificate = None;
        let key_exchange = loop {
            let (kind, body) = self.next()?;
            match kind {
                CERTIFICATE => {
                    // It is empty if the client has none that fits.
                    let mut list = take_with_len::<3>(&mut &body[..]);
                    if list.starts_with(&[0x30]) {
                        // A raw public key is not in a list (RFC 7250, section 3).
                        certificate = Some(list.to_vec());
                    } else if !list.is_empty() {
                        certificate = Some(take_with_len::<3>(&mut list).to_vec());
                    }
                }
                CERTIFICATE_URL => {
                    certificate = self.peer.fetched.clone();
                    self.certificate_url = Some(body);
                }
                CLIENT_KEY_EXCHANGE => break body,
                _ => panic!("message {kind} from a client"),
            }
        };
        let mut key_exchange = &key_exchange[..];
        if let Some((identity, _)) = &self.peer.psk {
            assert_eq!(take_with_len::<2>(&mut key_exchange), identity);
        }
        let mut secret = Vec::new();
        if suite.has_ecdhe {
            secret = ours.agree(take_with_len::<1>(&mut key_exchange));
        }
        let master = self.master_secret(&secret);
        self.derive_keys(&master, &hello.random);
        self.kept.1.clone_from(&master);
        if let Some(certificate) = certificate {
            let signed = self.transcript.clone();
            let (kind, signature) = self.next()?;
            if kind != CERTIFICATE_VERIFY {
                return None;
            }
            assert!(is_signed(&certificate, &signed, &signature));
            let scheme = u16::from_be_bytes([signature[0], signature[1]]);
            assert!(self.peer.requested.contains(&scheme));
        }
        self.read_finished(&master)?;
        self.send_ticket();
        self.finish(&master);
        Some(())
    }

    /// Before ChangeCipherSpec (RFC 5077, section 3.3).
    fn send_ticket(&mut self) {
        if let Some(ticket) = self.peer.new_ticket.clone() {
            self.send(NEW_SESSION_TICKET, ticket);
        }
    }

    /// The abbreviated handshake, where the server has its Finished first (RFC 5246, section 7.3).
    fn go_on_with(&mut self, session: (Vec<u8>, Vec<u8>), their_random: &[u8]) -> Option<()> {
        let (_, master) = &session;
        self.derive_keys(master, their_random);
        self.is_resumed = true;
        if self.is_client {
            self.read_finished(master)?;
            self.finish(master);
        } else {
            self.send_ticket();
            self.finish(master);
            self.read_finished(master)?;
        }
        self.kept = session;
        Some(())
    }

    fn read_finished(&mut self, master: &[u8]) -> Option<()> {
        let label = match self.is_client {
            true => SERVER_FINISHED,
            false => CLIENT_FINISHED,
        };
        let mut verify_data = self.verify_data(master, label);
        let mut message = self.next()?;
        if self.is_client && message.0 == NEW_SESSION_TICKET {
            self.new_ticket = Some(message.1);
            verify_data = self.verify_data(master, label);
            message = self.next()?;
        }
        assert_eq!(message, (FINISHED, verify_data));
        Some(())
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
        self.message_seq += u16::from(self.peer.gap_before == Some(kind));
        let message = message(kind, self.message_seq, &body);
        self.message_seq += 1;
        self.transcript.extend(&message);
        let epoch = u16::from(kind == FINISHED);
        if let (FINISHED, Some(close)) = (kind, self.peer.close) {
            let mut contents = [(HANDSHAKE, &message[..]), (ALERT, &[1, 0])];
            if close == Close::BeforeFinished {
                contents.reverse();
            }
            let datagram = contents.map(|(kind, content)| self.record(kind, epoch, content));
            self.subject.give(&datagram.concat());
            return;
        }
        if self.peer.held_back == Some(kind) {
            self.held = self.record(HANDSHAKE, epoch, &message);
            return;
        }
        for part in self.peer.cut(&message) {
            self.give(HANDSHAKE, epoch, &part);
        }
    }

    /// Our Finished, as when it goes again. dtls-rs has it, and only looks at its number.
    pub fn finished_again(&self) -> Vec<u8> {
        message(FINISHED, self.message_seq - 1, &[0; VERIFY_DATA])
    }

    /// Give dtls-rs the next record of an epoch.
    pub fn give(&mut self, content_type: u8, epoch: u16, content: &[u8]) {
        let record = self.record(content_type, epoch, content);
        self.subject.give(&record);
    }

    /// The next record of an epoch. After a handshake that failed, there is none of epoch 1.
    pub fn record(&mut self, content_type: u8, epoch: u16, content: &[u8]) -> Vec<u8> {
        let seq = self.seq[usize::from(epoch)];
        self.seq[usize::from(epoch)] += 1;
        match epoch {
            0 => record(content_type, 0, seq, content),
            _ => self.ours().seal(content_type, seq, content),
        }
    }

    pub fn ours(&self) -> &Protection {
        &self.keys.as_ref().expect("keys")[0]
    }

    /// The content of each record of dtls-rs in epoch 1, so far.
    pub fn opened(&mut self) -> Vec<Vec<u8>> {
        self.received.append(&mut self.arrived);
        self.received.extend(records(&self.subject.take()));
        let theirs = &self.keys.as_ref().expect("keys")[1];
        let sealed = self.received.iter().filter(|record| record[4] == 1);
        sealed
            .map(|record| theirs.open(record).expect("a record of dtls-rs"))
            .collect()
    }

    /// The alerts of dtls-rs so far, each with the epoch that it came in.
    pub fn alerts(&mut self) -> Vec<(u16, Vec<u8>)> {
        self.received.append(&mut self.arrived);
        self.received.extend(records(&self.subject.take()));
        let alerts = self.received.iter().filter(|record| record[0] == ALERT);
        let content = |record: &Vec<u8>| match (record[4], &self.keys) {
            (0, _) => (0, record[RECORD_HEADER..].to_vec()),
            (_, Some([_, theirs])) => (1, theirs.open(record).expect("a record of dtls-rs")),
            (_, None) => panic!("an alert under keys that the peer does not have"),
        };
        alerts.map(content).collect()
    }

    /// The extension of this type in the hello of dtls-rs, which is its last message of this type so far.
    pub fn extension_of_hello(&self, extension: u16) -> Option<Vec<u8>> {
        let (kind, is_client) = match self.is_client {
            true => (SERVER_HELLO, false),
            false => (CLIENT_HELLO, true),
        };
        let mut messages = Messages::default();
        for record in self
            .received
            .iter()
            .filter(|r| r[0] == HANDSHAKE && r[4] == 0)
        {
            messages.add(&record[RECORD_HEADER..]);
        }
        let hello = std::iter::from_fn(|| messages.next()).filter(|(other, _)| *other == kind);
        let (_, hello) = hello.last().expect("a hello of dtls-rs");
        Hello::parse(&hello, is_client)
            .extension(extension)
            .map(<[u8]>::to_vec)
    }

    /// The next handshake message of dtls-rs, which then counts, or nothing if it sent no more.
    fn next(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            let seq = self.messages.next;
            if let Some((kind, body)) = self.messages.next() {
                self.transcript.extend(message(kind, seq, &body));
                return Some((kind, body));
            }
            self.arrived.extend(records(&self.subject.take()));
            let mut arrived = self.arrived.iter();
            let at = arrived.position(|record| record[4] == 0 || self.keys.is_some())?;
            let record = self.arrived.remove(at);
            if record[0] == HANDSHAKE {
                match &self.keys {
                    // A peer with another secret cannot read it, and gets no further.
                    Some([_, theirs]) if record[4] == 1 => {
                        self.messages.add(&theirs.open(&record).unwrap_or_default());
                    }
                    _ => self.messages.add(&record[RECORD_HEADER..]),
                }
            }
            self.received.push(record);
        }
    }

    fn master_secret(&self, shared: &[u8]) -> Vec<u8> {
        let hash = self.hash();
        let secret = match &self.peer.psk {
            // RFC 4279, section 2: without ECDHE it is as many zeros as the key has bytes.
            Some((_, key)) if shared.is_empty() => {
                [with_len::<2>(&vec![0; key.len()]), with_len::<2>(key)].concat()
            }
            // RFC 5489, section 2.
            Some((_, key)) => [with_len::<2>(shared), with_len::<2>(key)].concat(),
            None => shared.to_vec(),
        };
        let session_hash = hash.of(&self.transcript);
        prf(hash, &secret, b"extended master secret", &session_hash, 48)
    }

    fn hash(&self) -> Hash {
        Suite::of(self.peer.suite).hash
    }

    fn derive_keys(&mut self, master: &[u8], their_random: &[u8]) {
        let suite = Suite::of(self.peer.suite);
        let (key_len, iv_len) = (suite.key_len, 12 - suite.explicit_nonce);
        let randoms = match self.is_client {
            true => [their_random, &self.peer.random].concat(),
            false => [&self.peer.random, their_random].concat(),
        };
        let len = 2 * (key_len + iv_len);
        let block = prf(suite.hash, master, b"key expansion", &randoms, len);
        let mut block = &block[..];
        let keys = [take(&mut block, key_len), take(&mut block, key_len)];
        let ivs = [take(&mut block, iv_len), take(&mut block, iv_len)];
        let mut both = [0, 1].map(|i| Protection {
            suite,
            key: keys[i].to_vec(),
            iv: ivs[i].to_vec(),
        });
        if !self.is_client {
            both.reverse();
        }
        self.keys = Some(both);
    }

    fn verify_data(&self, master: &[u8], label: &[u8]) -> Vec<u8> {
        let hash = self.hash();
        prf(hash, master, label, &hash.of(&self.transcript), VERIFY_DATA)
    }

    fn finish(&mut self, master: &[u8]) {
        let label = match self.is_client {
            true => CLIENT_FINISHED,
            false => SERVER_FINISHED,
        };
        let mut change = vec![1];
        for datagram in self.peer.forged_before(Part::ChangeCipherSpec) {
            self.subject.give(datagram);
        }
        (self.peer.alter)(Part::ChangeCipherSpec, &mut change);
        self.give(CHANGE_CIPHER_SPEC, 0, &change);
        self.send(FINISHED, self.verify_data(master, label));
    }
}

/// The PRF of TLS 1.2 (RFC 5246, section 5).
fn prf(hash: Hash, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut a = hash.mac(secret, &[label, seed]);
    while out.len() < len {
        out.extend(hash.mac(secret, &[&a, label, seed]));
        a = hash.mac(secret, &[&a]);
    }
    out.truncate(len);
    out
}
