//! Clients and servers of DTLS 1.2 and 1.3 that share no code with dtls-rs, and do as a test says.
//!
//! A test changes a message with [`Peer::alter`] before the peer sends it and counts it in its
//! transcript. So the message is wrong, and all that follows is as if it was right. That tells
//! whether dtls-rs looks at it: an honest peer never sends it, and one that is changed on its way
//! is refused for its Finished.
//!
//! They only know datagrams and the public API, and only do what the tests need: one cipher suite
//! for each kind of credentials, P-256, and no fragments, retransmissions or timers.

#![allow(dead_code)]

pub mod dtls12;
pub mod dtls13;

use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::{Dtls, DtlsCertificate, Error, Output};
use hmac::{Hmac, KeyInit, Mac};
use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::{Signer, Verifier};
use openssl::symm::{self, Cipher};
use openssl::x509::X509;
use sha2::{Digest, Sha256};

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const ENCRYPTED_EXTENSIONS: u8 = 8;
pub const CERTIFICATE: u8 = 11;
pub const SERVER_KEY_EXCHANGE: u8 = 12;
pub const CERTIFICATE_REQUEST: u8 = 13;
pub const SERVER_HELLO_DONE: u8 = 14;
pub const CERTIFICATE_VERIFY: u8 = 15;
pub const CLIENT_KEY_EXCHANGE: u8 = 16;
pub const FINISHED: u8 = 20;

pub const DTLS_1_2: u16 = 0xfefd;
pub const DTLS_1_3: u16 = 0xfefc;

pub const SUPPORTED_GROUPS: u16 = 10;
pub const EC_POINT_FORMATS: u16 = 11;
pub const SIGNATURE_ALGORITHMS: u16 = 13;
pub const USE_SRTP: u16 = 14;
pub const EXTENDED_MASTER_SECRET: u16 = 23;
pub const SUPPORTED_VERSIONS: u16 = 43;
pub const COOKIE: u16 = 44;
pub const KEY_SHARE: u16 = 51;

pub const SECP256R1: u16 = 23;
pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;

/// Length of a record header without a connection ID, and of the header of a handshake message.
pub const RECORD_HEADER: usize = 13;
pub const MESSAGE_HEADER: usize = 12;

/// The session of dtls-rs that is tested, and all that came out of it.
pub struct Subject {
    pub dtls: Dtls,
    now: Instant,
    pub connected: bool,
    pub data: Vec<Vec<u8>>,
    pub close_notify: bool,
    /// The first one. An application may go on after it, and so does this.
    pub error: Option<Error>,
    packets: Vec<Vec<u8>>,
}

impl Subject {
    pub fn new(mut dtls: Dtls, is_client: bool, now: Instant) -> Self {
        dtls.set_active(is_client);
        let mut subject = Subject {
            dtls,
            now,
            connected: false,
            data: Vec::new(),
            close_notify: false,
            error: None,
            packets: Vec::new(),
        };
        subject.poll();
        subject
    }

    pub fn give(&mut self, datagram: &[u8]) {
        let result = self.dtls.handle_packet(datagram);
        self.note(result);
        self.poll();
    }

    /// The datagrams that it sent since this was called last.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.packets)
    }

    pub fn send(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.dtls.send_application_data(data).expect("send data");
        self.poll();
        self.take()
    }

    fn poll(&mut self) {
        let result = self.dtls.handle_timeout(self.now);
        self.note(result);
        let mut buffer = vec![0; 1 << 16];
        loop {
            match self.dtls.poll_output(&mut buffer) {
                Output::Packet(packet) => self.packets.push(packet.to_vec()),
                Output::Connected => self.connected = true,
                Output::ApplicationData(data) => self.data.push(data.to_vec()),
                Output::CloseNotify => self.close_notify = true,
                Output::BufferTooSmall { needed } => panic!("an output of {needed} bytes"),
                Output::Timeout(_) => return,
                _ => {}
            }
        }
    }

    fn note(&mut self, result: Result<(), Error>) {
        if let Err(error) = result {
            self.error.get_or_insert(error);
        }
    }
}

/// What [`Peer::alter`] can change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The body of the handshake message of this type.
    Message(u8),
    /// What says that all after it is protected. Only DTLS 1.2 has it.
    ChangeCipherSpec,
    /// What the peer signs.
    Signed,
    /// The cookie that a client of DTLS 1.3 gives back.
    Cookie,
}

type Alter = Box<dyn FnMut(Part, &mut Vec<u8>)>;

/// What a peer is like, whatever its role and version. Honest, unless a test changes something.
pub struct Peer {
    pub identity: Identity,
    /// The identity and the key, for DTLS 1.2.
    pub psk: Option<(Vec<u8>, Vec<u8>)>,
    /// What it says in its hello.
    pub version: u16,
    pub compression: u8,
    pub suite: u16,
    pub random: [u8; 32],
    /// Extensions of its hello that are left out, and those that are added.
    pub without_extensions: Vec<u16>,
    pub more_extensions: Vec<(u16, Vec<u8>)>,
    /// Messages that it does not send, nor counts in the transcript.
    pub without_messages: Vec<u8>,
    /// Datagrams that somebody else sends, each just before this part.
    pub forged: Vec<(Part, Vec<u8>)>,
    pub alter: Alter,
}

impl Peer {
    fn new(suite: u16) -> Self {
        Peer {
            identity: Identity::new(),
            psk: None,
            version: DTLS_1_2,
            compression: 0,
            suite,
            random: std::array::from_fn(|i| i as u8),
            without_extensions: Vec::new(),
            more_extensions: Vec::new(),
            without_messages: Vec::new(),
            forged: Vec::new(),
            alter: Box::new(|_, _| {}),
        }
    }

    /// Change one part, each time it is sent.
    pub fn alter(mut self, part: Part, mut change: impl FnMut(&mut Vec<u8>) + 'static) -> Self {
        self.alter = Box::new(move |at, bytes| {
            if at == part {
                change(bytes);
            }
        });
        self
    }

    fn forged_before(&self, part: Part) -> impl Iterator<Item = &Vec<u8>> {
        let forged = self.forged.iter();
        forged
            .filter(move |(before, _)| *before == part)
            .map(|(_, datagram)| datagram)
    }

    fn extensions(&self, extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, data) in extensions.iter().chain(&self.more_extensions) {
            if !self.without_extensions.contains(kind) {
                out.extend(kind.to_be_bytes());
                out.extend(with_len::<2>(data));
            }
        }
        with_len::<2>(&out)
    }

    /// A signature of the content, in the form of both versions: the algorithm, and the length.
    fn sign(&mut self, mut content: Vec<u8>) -> Vec<u8> {
        (self.alter)(Part::Signed, &mut content);
        let mut out = ECDSA_SECP256R1_SHA256.to_be_bytes().to_vec();
        out.extend(with_len::<2>(&self.identity.sign(&content)));
        out
    }
}

/// Damage the last byte. In a signature that leaves its encoding as it was.
#[allow(clippy::ptr_arg)] // so that it fits Peer::alter
pub fn damage(bytes: &mut Vec<u8>) {
    *bytes.last_mut().expect("something to damage") ^= 1;
}

/// A certificate and a private key, which are not of each other if a test wants that.
pub struct Identity {
    pub certificate: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl Identity {
    pub fn new() -> Self {
        let made = generate_self_signed_certificate().expect("make a certificate");
        Identity {
            certificate: made.certificate,
            private_key: made.private_key,
        }
    }

    pub fn for_dtls(self) -> DtlsCertificate {
        DtlsCertificate {
            certificate: self.certificate,
            private_key: self.private_key,
        }
    }

    fn sign(&self, content: &[u8]) -> Vec<u8> {
        let key = PKey::private_key_from_pkcs8(&self.private_key).expect("a private key");
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("signer");
        signer.sign_oneshot_to_vec(content).expect("sign")
    }
}

/// Whether a signature, with its algorithm and length in front, is that of a certificate.
fn is_signed(certificate: &[u8], content: &[u8], signature: &[u8]) -> bool {
    assert_eq!(signature[..2], ECDSA_SECP256R1_SHA256.to_be_bytes());
    let certificate = X509::from_der(certificate).expect("a certificate");
    let key = certificate.public_key().expect("its key");
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("verifier");
    verifier
        .verify_oneshot(&signature[4..], content)
        .expect("a signature")
}

/// Our part of a key exchange with P-256.
struct KeyExchange(EcKey<Private>);

impl KeyExchange {
    fn new() -> Self {
        KeyExchange(EcKey::generate(&Self::group()).expect("make a key"))
    }

    fn group() -> EcGroup {
        EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256")
    }

    fn public(&self) -> Vec<u8> {
        let mut context = BigNumContext::new().expect("context");
        let form = PointConversionForm::UNCOMPRESSED;
        let key = self.0.public_key();
        key.to_bytes(&Self::group(), form, &mut context)
            .expect("public key")
    }

    fn agree(&self, theirs: &[u8]) -> Vec<u8> {
        let mut context = BigNumContext::new().expect("context");
        let point = EcPoint::from_bytes(&Self::group(), theirs, &mut context).expect("a point");
        let theirs = EcKey::from_public_key(&Self::group(), &point).expect("a public key");
        let theirs = PKey::from_ec_key(theirs).expect("a public key");
        let ours = PKey::from_ec_key(self.0.clone()).expect("a private key");
        let mut deriver = Deriver::new(&ours).expect("deriver");
        deriver.set_peer(&theirs).expect("set the peer");
        deriver.derive_to_vec().expect("shared secret")
    }
}

const TAG: usize = 16;

fn seal(cipher: Cipher, key: &[u8], nonce: &[u8], header: &[u8], content: &[u8]) -> Vec<u8> {
    let mut tag = [0; TAG];
    let mut out = symm::encrypt_aead(cipher, key, Some(nonce), header, content, &mut tag)
        .expect("encryption");
    out.extend(tag);
    out
}

fn open(cipher: Cipher, key: &[u8], nonce: &[u8], header: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (ciphertext, tag) = sealed.split_at(sealed.len().checked_sub(TAG)?);
    symm::decrypt_aead(cipher, key, Some(nonce), header, ciphertext, tag).ok()
}

fn hash(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}

/// A nonce of the sequence number (RFC 7905, section 2, and RFC 8446, section 5.3).
fn nonce(iv: &[u8], seq: u64) -> Vec<u8> {
    let mut nonce = iv.to_vec();
    for (byte, seq) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *byte ^= seq;
    }
    nonce
}

/// Data with its length in front, which has `N` bytes.
pub fn with_len<const N: usize>(data: &[u8]) -> Vec<u8> {
    let mut out = data.len().to_be_bytes()[size_of::<usize>() - N..].to_vec();
    out.extend(data);
    out
}

/// Take data with its length in front, which has `N` bytes.
fn take_with_len<'a, const N: usize>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = take(input, N).iter();
    let len = len.fold(0, |len, byte| len << 8 | usize::from(*byte));
    take(input, len)
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (taken, rest) = input.split_at(len);
    *input = rest;
    taken
}

/// What is the same in both hellos of both versions.
struct Hello {
    random: Vec<u8>,
    session_id: Vec<u8>,
    /// Only the first one of a client.
    suite: u16,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    fn parse(mut body: &[u8], is_client: bool) -> Self {
        take(&mut body, 2);
        let random = take(&mut body, 32).to_vec();
        let session_id = take_with_len::<1>(&mut body).to_vec();
        let suite = if is_client {
            take_with_len::<1>(&mut body);
            let suites = take_with_len::<2>(&mut body);
            take_with_len::<1>(&mut body);
            [suites[0], suites[1]]
        } else {
            let suite = take(&mut body, 2);
            take(&mut body, 1);
            [suite[0], suite[1]]
        };
        let mut rest = take_with_len::<2>(&mut body);
        let mut extensions = Vec::new();
        while !rest.is_empty() {
            let kind = take(&mut rest, 2);
            let kind = u16::from_be_bytes([kind[0], kind[1]]);
            extensions.push((kind, take_with_len::<2>(&mut rest).to_vec()));
        }
        Hello {
            random,
            session_id,
            suite: u16::from_be_bytes(suite),
            extensions,
        }
    }

    fn extension(&self, kind: u16) -> Option<&[u8]> {
        let mut extensions = self.extensions.iter();
        Some(&extensions.find(|(other, _)| *other == kind)?.1)
    }
}

/// A plaintext record, which is the same in both versions.
pub fn record(content_type: u8, epoch: u16, seq: u64, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type];
    out.extend(DTLS_1_2.to_be_bytes());
    out.extend(epoch.to_be_bytes());
    out.extend(&seq.to_be_bytes()[2..]);
    out.extend(with_len::<2>(fragment));
    out
}

/// A handshake message in one fragment.
pub fn message(kind: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let len = &(body.len() as u32).to_be_bytes()[1..];
    let seq = &message_seq.to_be_bytes();
    [&[kind], len, seq, &[0; 3], len, body].concat()
}

/// The messages in the content of a record: the type, and all of the message with its header.
fn messages(mut content: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut messages = Vec::new();
    while !content.is_empty() {
        let header = &content[..MESSAGE_HEADER];
        assert_eq!(header[1..4], header[9..12], "this peer takes no fragments");
        let len = usize::from(header[2]) << 8 | usize::from(header[3]);
        let message = take(&mut content, MESSAGE_HEADER + len);
        messages.push((message[0], message.to_vec()));
    }
    messages
}
