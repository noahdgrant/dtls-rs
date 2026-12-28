//! DTLS 1.2 (RFC 5246 and 6347) with extended master secret (RFC 7627).

use openssl::symm::Cipher;

use super::*;

pub const ECDHE_ECDSA_AES128_GCM_SHA256: u16 = 0xc02b;
pub const ECDHE_PSK_CHACHA20_POLY1305_SHA256: u16 = 0xccac;

const EXPLICIT_NONCE: usize = 8;
const VERIFY_DATA: usize = 12;

/// What protects the records of one direction, in epoch 1.
#[derive(Clone)]
pub struct Protection {
    suite: u16,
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
        let nonce = match self.explicit_nonce() {
            0 => nonce(&self.iv, u64::from(epoch) << 48 | seq),
            _ => {
                fragment.extend(seq.to_be_bytes());
                [&self.iv[..], &fragment].concat()
            }
        };
        fragment.extend(seal(self.cipher(), &self.key, &nonce, &header, content));
        record(content_type, epoch, seq, &fragment)
    }

    pub fn open(&self, record: &[u8]) -> Option<Vec<u8>> {
        let seq = seq(record);
        let (explicit, sealed) = record[RECORD_HEADER..].split_at_checked(self.explicit_nonce())?;
        let header = header(1, record[0], seq, sealed.len().checked_sub(TAG)?);
        let nonce = match self.explicit_nonce() {
            0 => nonce(&self.iv, 1 << 48 | seq),
            _ => [&self.iv[..], explicit].concat(),
        };
        open(self.cipher(), &self.key, &nonce, &header, sealed)
    }

    fn cipher(&self) -> Cipher {
        match self.explicit_nonce() {
            0 => Cipher::chacha20_poly1305(),
            _ => Cipher::aes_128_gcm(),
        }
    }

    fn explicit_nonce(&self) -> usize {
        match self.suite {
            ECDHE_PSK_CHACHA20_POLY1305_SHA256 => 0,
            _ => EXPLICIT_NONCE,
        }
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
    transcript: Vec<u8>,
    message_seq: u16,
    /// The next one in each epoch.
    pub seq: [u64; 2],
    /// All records of dtls-rs.
    pub received: Vec<Vec<u8>>,
    /// What protects what we send, and what dtls-rs sends.
    keys: Option<[Protection; 2]>,
}

/// An honest peer with a certificate, or with a pre-shared key.
pub fn peer(psk: Option<(&[u8], &[u8])>) -> Peer {
    let suite = match psk {
        Some(_) => ECDHE_PSK_CHACHA20_POLY1305_SHA256,
        None => ECDHE_ECDSA_AES128_GCM_SHA256,
    };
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
            seq: [0; 2],
            received: Vec::new(),
            keys: None,
        }
    }

    /// The handshake of a client with the server that is tested, as far as it gets. The server does
    /// not ask for a cookie.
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
        let peer = &self.peer;
        let extensions = peer.extensions(&[
            (EXTENDED_MASTER_SECRET, vec![]),
            (SUPPORTED_GROUPS, with_len::<2>(&SECP256R1.to_be_bytes())),
            (
                SIGNATURE_ALGORITHMS,
                with_len::<2>(&ECDSA_SECP256R1_SHA256.to_be_bytes()),
            ),
        ]);
        let mut hello = peer.version.to_be_bytes().to_vec();
        hello.extend(peer.random);
        hello.extend([0, 0]); // no session ID, no cookie
        hello.extend(with_len::<2>(&peer.suite.to_be_bytes()));
        hello.extend([1, peer.compression]);
        hello.extend(extensions);
        self.send(CLIENT_HELLO, hello);

        let flight = self.receive();
        find(&flight, SERVER_HELLO_DONE)?;
        let hello = Hello::parse(find(&flight, SERVER_HELLO)?, false);
        let mut key_exchange = find(&flight, SERVER_KEY_EXCHANGE)?;
        if self.peer.psk.is_some() {
            take_with_len::<2>(&mut key_exchange); // the hint
        }
        let (params, signature) = key_exchange.split_at(4 + usize::from(key_exchange[3]));
        if self.peer.psk.is_none() {
            let mut certificates = find(&flight, CERTIFICATE)?;
            let certificate = take_with_len::<3>(&mut take_with_len::<3>(&mut certificates));
            let signed = [&self.peer.random, &hello.random[..], params].concat();
            assert!(is_signed(certificate, &signed, signature));
        }

        let is_asked = find(&flight, CERTIFICATE_REQUEST).is_some();
        if is_asked {
            let certificate = with_len::<3>(&self.peer.identity.certificate);
            self.send(CERTIFICATE, with_len::<3>(&certificate));
        }
        let ours = KeyExchange::new();
        let secret = ours.agree(&params[4..]);
        let mut body = match &self.peer.psk {
            Some((identity, _)) => with_len::<2>(identity),
            None => Vec::new(),
        };
        body.extend(with_len::<1>(&ours.public()));
        self.send(CLIENT_KEY_EXCHANGE, body);
        let master = self.master_secret(&secret);
        if is_asked {
            let signature = self.peer.sign(self.transcript.clone());
            self.send(CERTIFICATE_VERIFY, signature);
        }
        self.derive_keys(&master, &hello.random);
        self.finish(&master);

        let verify_data = self.verify_data(&master, b"server finished");
        let flight = self.receive();
        assert_eq!(find(&flight, FINISHED)?, verify_data);
        Some(())
    }

    fn run_server(&mut self) -> Option<()> {
        let flight = self.receive();
        let hello = Hello::parse(find(&flight, CLIENT_HELLO)?, true);
        let peer = &self.peer;
        let extensions = peer.extensions(&[
            (EXTENDED_MASTER_SECRET, vec![]),
            (EC_POINT_FORMATS, with_len::<1>(&[0])),
        ]);
        let mut body = peer.version.to_be_bytes().to_vec();
        body.extend(peer.random);
        body.push(0); // no session ID
        body.extend(peer.suite.to_be_bytes());
        body.push(peer.compression);
        body.extend(extensions);
        self.send(SERVER_HELLO, body);

        let ours = KeyExchange::new();
        let mut params = vec![3]; // a named curve
        params.extend(SECP256R1.to_be_bytes());
        params.extend(with_len::<1>(&ours.public()));
        if self.peer.psk.is_some() {
            // Without a hint.
            self.send(SERVER_KEY_EXCHANGE, [&[0, 0], &params[..]].concat());
        } else {
            let certificate = with_len::<3>(&self.peer.identity.certificate);
            self.send(CERTIFICATE, with_len::<3>(&certificate));
            let signed = [&hello.random, &self.peer.random[..], &params].concat();
            params.extend(self.peer.sign(signed));
            self.send(SERVER_KEY_EXCHANGE, params);
        }
        self.send(SERVER_HELLO_DONE, Vec::new());

        // Its Finished needs the keys of the message before.
        let packets = self.subject.take();
        let mut key_exchange = None;
        for record in records(&packets) {
            if record[3..5] == [0, 0] && record[0] == HANDSHAKE {
                for (kind, message) in messages(&record[RECORD_HEADER..]) {
                    self.transcript.extend(&message);
                    if kind == CLIENT_KEY_EXCHANGE {
                        key_exchange = Some(message[MESSAGE_HEADER..].to_vec());
                    }
                }
            }
        }
        let key_exchange = key_exchange?;
        let mut key_exchange = &key_exchange[..];
        if let Some((identity, _)) = &self.peer.psk {
            assert_eq!(take_with_len::<2>(&mut key_exchange), identity);
        }
        let secret = ours.agree(take_with_len::<1>(&mut key_exchange));
        let master = self.master_secret(&secret);
        self.derive_keys(&master, &hello.random);

        let verify_data = self.verify_data(&master, b"client finished");
        self.subject.packets = packets;
        let flight = self.receive_protected();
        assert_eq!(find(&flight, FINISHED)?, verify_data);
        self.finish(&master);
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
        let message = message(kind, self.message_seq, &body);
        self.message_seq += 1;
        self.transcript.extend(&message);
        let epoch = u16::from(kind == FINISHED);
        self.give(HANDSHAKE, epoch, &message);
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
        self.received.extend(records(&self.subject.take()));
        let theirs = &self.keys.as_ref().expect("keys")[1];
        let sealed = self.received.iter().filter(|record| record[4] == 1);
        sealed
            .map(|record| theirs.open(record).expect("a record of dtls-rs"))
            .collect()
    }

    /// The handshake messages that dtls-rs sent, which it did not send before.
    fn receive(&mut self) -> Vec<(u8, Vec<u8>)> {
        self.read(false)
    }

    /// The same, without those in plaintext, which are in the transcript already.
    fn receive_protected(&mut self) -> Vec<(u8, Vec<u8>)> {
        self.read(true)
    }

    fn read(&mut self, only_protected: bool) -> Vec<(u8, Vec<u8>)> {
        let mut flight = Vec::new();
        for record in records(&self.subject.take()) {
            let is_protected = record[3..5] != [0, 0];
            if record[0] == HANDSHAKE && (is_protected || !only_protected) {
                let content = match &self.keys {
                    Some([_, theirs]) if is_protected => theirs.open(&record).expect("its record"),
                    _ => record[RECORD_HEADER..].to_vec(),
                };
                for (kind, message) in messages(&content) {
                    self.transcript.extend(&message);
                    flight.push((kind, message[MESSAGE_HEADER..].to_vec()));
                }
            }
            self.received.push(record);
        }
        flight
    }

    fn master_secret(&self, shared: &[u8]) -> Vec<u8> {
        let secret = match &self.peer.psk {
            // RFC 5489, section 2.
            Some((_, key)) => [with_len::<2>(shared), with_len::<2>(key)].concat(),
            None => shared.to_vec(),
        };
        let session_hash = hash(&self.transcript);
        prf(&secret, b"extended master secret", &session_hash, 48)
    }

    fn derive_keys(&mut self, master: &[u8], their_random: &[u8]) {
        let suite = self.peer.suite;
        let (key_len, iv_len) = match suite {
            ECDHE_PSK_CHACHA20_POLY1305_SHA256 => (32, 12),
            _ => (16, 4),
        };
        let randoms = match self.is_client {
            true => [their_random, &self.peer.random].concat(),
            false => [&self.peer.random, their_random].concat(),
        };
        let block = prf(master, b"key expansion", &randoms, 2 * (key_len + iv_len));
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
        prf(master, label, &hash(&self.transcript), VERIFY_DATA)
    }

    fn finish(&mut self, master: &[u8]) {
        let label: &[u8] = match self.is_client {
            true => b"client finished",
            false => b"server finished",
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

fn find(flight: &[(u8, Vec<u8>)], kind: u8) -> Option<&[u8]> {
    let mut messages = flight.iter();
    Some(&messages.find(|(other, _)| *other == kind)?.1)
}

/// The PRF of TLS 1.2 (RFC 5246, section 5).
fn prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut a = hmac(secret, &[label, seed]);
    while out.len() < len {
        out.extend(hmac(secret, &[&a, label, seed]));
        a = hmac(secret, &[&a]);
    }
    out.truncate(len);
    out
}
