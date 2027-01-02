//! Clients and servers of DTLS 1.2 and 1.3 that share no code with dtls-rs, and do as a test says.
//!
//! A test changes a message with [`Peer::alter`] before the peer sends it and counts it in its
//! transcript. So the message is wrong, and all that follows is as if it was right. That tells
//! whether dtls-rs looks at it: an honest peer never sends it, and one that is changed on its way
//! is refused for its Finished.
//!
//! They only know datagrams and the public API. They take a flight in whatever records, fragments
//! and order it comes, but send each message in a datagram of its own, once, and without timers.
//! The key exchange is always with P-256.

#![allow(dead_code)]

pub mod dtls12;
pub mod dtls13;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use dtls::{Dtls, Error, Output, SecurityError, SrtpProfile};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNumContext;
use openssl::cipher::CipherRef;
use openssl::cipher_ctx::CipherCtx;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::sign::{Signer, Verifier};
use openssl::x509::{X509, X509NameBuilder};

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const HELLO_VERIFY_REQUEST: u8 = 3;
pub const NEW_SESSION_TICKET: u8 = 4;
pub const ENCRYPTED_EXTENSIONS: u8 = 8;
/// The extension of RFC 6066, section 3
pub const SERVER_NAME: u16 = 0;
pub const MAX_FRAGMENT_LENGTH: u16 = 1;
/// The extension of RFC 6066, section 5
pub const CLIENT_CERTIFICATE_URL: u16 = 2;
pub const APPLICATION_LAYER_PROTOCOL_NEGOTIATION: u16 = 16;
pub const CERTIFICATE: u8 = 11;
pub const SERVER_KEY_EXCHANGE: u8 = 12;
pub const CERTIFICATE_REQUEST: u8 = 13;
pub const SERVER_HELLO_DONE: u8 = 14;
pub const CERTIFICATE_VERIFY: u8 = 15;
pub const CLIENT_KEY_EXCHANGE: u8 = 16;
pub const FINISHED: u8 = 20;
pub const CERTIFICATE_URL: u8 = 21;
pub const KEY_UPDATE: u8 = 24;

pub const DTLS_1_2: u16 = 0xfefd;
pub const DTLS_1_3: u16 = 0xfefc;

pub const SUPPORTED_GROUPS: u16 = 10;
pub const EC_POINT_FORMATS: u16 = 11;
pub const CACHED_INFO: u16 = 25;
pub const SESSION_TICKET: u16 = 35;
pub const SIGNATURE_ALGORITHMS: u16 = 13;
pub const USE_SRTP: u16 = 14;
pub const EXTENDED_MASTER_SECRET: u16 = 23;
pub const SUPPORTED_VERSIONS: u16 = 43;
pub const COOKIE: u16 = 44;
pub const KEY_SHARE: u16 = 51;
pub const SIGNATURE_ALGORITHMS_CERT: u16 = 50;
pub const RENEGOTIATION_INFO: u16 = 0xff01;

pub const SECP256R1: u16 = 23;
pub const SECP384R1: u16 = 24;
pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;

/// Length of a record header without a connection ID, and of the header of a handshake message.
pub const RECORD_HEADER: usize = 13;
pub const MESSAGE_HEADER: usize = 12;

/// What the application gets of what the peer showed.
#[derive(Debug, PartialEq, Eq)]
pub enum Shown {
    Intermediate(Vec<u8>),
    Certificate(Vec<u8>),
    RawPublicKey(Vec<u8>),
}

/// The session of dtls-rs that is tested, and all that came out of it.
pub struct Subject {
    pub dtls: Dtls,
    now: dtls::Instant,
    pub connected: bool,
    pub data: Vec<Vec<u8>>,
    /// In the order in which it came.
    pub shown: Vec<Shown>,
    pub close_notify: bool,
    /// The first one. An application may go on after it, and so does this.
    pub error: Option<Error>,
    /// How many there were.
    pub errors: usize,
    /// Why it refused a ClientHello and waited for another.
    pub refused: Vec<SecurityError>,
    /// How often it said that a new handshake is due.
    pub new_handshakes_due: usize,
    /// The keys for SRTP, and the profile that they are for.
    pub srtp: Option<(Vec<u8>, SrtpProfile)>,
    packets: Vec<Vec<u8>>,
    /// When it wants to be called next.
    timeout: dtls::Instant,
}

impl Subject {
    pub fn new(mut dtls: Dtls, is_client: bool, now: Instant) -> Self {
        dtls.set_active(is_client);
        let mut subject = Subject {
            dtls,
            now: now.into(),
            connected: false,
            data: Vec::new(),
            shown: Vec::new(),
            close_notify: false,
            error: None,
            errors: 0,
            refused: Vec::new(),
            new_handshakes_due: 0,
            srtp: None,
            packets: Vec::new(),
            timeout: now.into(),
        };
        subject.poll();
        subject
    }

    pub fn give(&mut self, datagram: &[u8]) {
        let result = self.dtls.handle_packet(datagram);
        self.note(result);
        self.poll();
    }

    /// It refused one ClientHello for this, and waits for another. That tells nothing of a session.
    #[track_caller]
    pub fn assert_waits_after(&self, error: &SecurityError, why: &str) {
        assert_eq!(self.error, None, "{why}");
        assert_eq!(self.refused, std::slice::from_ref(error), "{why}");
        assert!(!self.connected, "{why}");
        assert!(!self.dtls.is_closed(), "{why}");
    }

    /// The datagrams that it sent since this was called last.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.packets)
    }

    /// Whether there is something to take.
    pub fn has_sent(&self) -> bool {
        !self.packets.is_empty()
    }

    pub fn send(&mut self, data: &[u8]) {
        self.dtls.send_application_data(data).expect("send data");
        self.poll();
    }

    /// How long it wants to be left alone.
    pub fn rests_for(&self) -> Duration {
        self.timeout.saturating_duration_since(self.now)
    }

    /// Let this much time pass.
    pub fn pass(&mut self, time: Duration) {
        self.now += time;
        self.poll();
    }

    /// Let the time pass that it waits for.
    pub fn wait(&mut self) {
        self.now = self.timeout;
        self.poll();
    }

    pub fn poll(&mut self) {
        let result = self.dtls.handle_timeout(self.now);
        self.note(result);
        self.take_output();
    }

    /// Take what it has to say, and let it do nothing else.
    pub fn take_output(&mut self) {
        let mut buffer = vec![0; 1 << 16];
        let refused = self.refused.len();
        loop {
            match self.dtls.poll_output(&mut buffer) {
                Output::Packet(packet) => {
                    // The alert comes before the event.
                    assert_eq!(self.refused.len(), refused);
                    self.packets.push(packet.to_vec());
                }
                Output::Connected => self.connected = true,
                Output::ApplicationData(data) => self.data.push(data.to_vec()),
                Output::Intermediate(der) => self.show(Shown::Intermediate(der.to_vec())),
                Output::PeerCert(der) => self.show(Shown::Certificate(der.to_vec())),
                Output::PeerRawPublicKey(der) => self.show(Shown::RawPublicKey(der.to_vec())),
                Output::KeyingMaterial(keys, profile) => {
                    self.srtp = Some((keys.to_vec(), profile));
                }
                Output::CloseNotify => self.close_notify = true,
                Output::HelloRefused(error) => self.refused.push(error),
                Output::NewHandshakeDue => {
                    assert!(self.connected, "due before the first one is over");
                    assert_eq!(self.new_handshakes_due, 0, "it comes once");
                    self.new_handshakes_due += 1;
                }
                Output::BufferTooSmall { needed } => panic!("an output of {needed} bytes"),
                Output::Timeout(when) => {
                    self.timeout = when;
                    return;
                }
                _ => {}
            }
        }
    }

    fn show(&mut self, shown: Shown) {
        assert!(!self.connected, "shown after the handshake");
        self.shown.push(shown);
    }

    fn note(&mut self, result: Result<(), Error>) {
        if let Err(error) = result {
            self.errors += 1;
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
    /// The cookie that a client gives back.
    Cookie,
}

/// Where the alert `close_notify` is, in the same datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    BeforeFinished,
    AfterFinished,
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
    /// The usual extensions of its hello that are left out, and those that are added.
    pub without_extensions: Vec<u16>,
    pub more_extensions: Vec<(u16, Vec<u8>)>,
    /// Whether a server of DTLS 1.3 sends a HelloRetryRequest first, with a cookie.
    pub retries: bool,
    /// What a client of DTLS 1.2 takes, in its ClientHello.
    pub listed: Vec<u16>,
    /// The algorithm of its signatures in DTLS 1.2, if not the one that goes with the curve of its key.
    pub signs_with: Option<u16>,
    /// What a server takes in a CertificateRequest. It sends none if this is empty.
    pub requested: Vec<u16>,
    /// Messages that it does not send, nor counts in the transcript.
    pub without_messages: Vec<u8>,
    /// The message that comes with a number too high, as if there was another before it.
    pub gap_before: Option<u8>,
    /// The message whose record goes nowhere but into the session, for the test to send.
    pub held_back: Option<u8>,
    /// Whether each message comes in three parts. The last one comes before the one in the middle.
    pub in_parts: bool,
    /// The most bytes of a message that go in one record, in order.
    pub most_in_part: Option<usize>,
    /// Whether a byte that is no message follows each message in its record.
    pub is_followed: bool,
    /// Whether a server of DTLS 1.3 leaves out its ACK for the Finished of the client.
    pub without_ack: bool,
    /// Data that a server of DTLS 1.3 sends just before its Finished.
    pub data_before_finished: Option<Vec<u8>>,
    /// Datagrams that somebody else sends, each just before this part.
    pub forged: Vec<(Part, Vec<u8>)>,
    /// Whether it closes the session with its Finished, in DTLS 1.2.
    pub close: Option<Close>,
    /// The session of DTLS 1.2 that it goes on with, by its ID and its master secret: a client asks for it, and a
    /// server takes it from a client that asks for it.
    pub session: Option<(Vec<u8>, Vec<u8>)>,
    /// What a server of DTLS 1.2 calls a new session.
    pub new_id: Vec<u8>,
    /// The ticket of `session`. A server takes it from a client whatever the ID is, and a client has it in its hello.
    pub ticket: Vec<u8>,
    /// The NewSessionTicket of a server of DTLS 1.2, which then has the extension too.
    pub new_ticket: Option<Vec<u8>>,
    /// The certificate of the server that a client of DTLS 1.2 knows already, so that it sends its fingerprint (RFC
    /// 7924).
    pub known: Option<Vec<u8>>,
    /// Whether a server of DTLS 1.2 sends only the fingerprint of its certificate to a client that knows it.
    pub sends_fingerprint: bool,
    /// The certificate that a server of DTLS 1.2 gets from the URL of a client. It takes one if this is there (RFC
    /// 6066, section 5).
    pub fetched: Option<Vec<u8>>,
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
            retries: false,
            listed: vec![ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384],
            signs_with: None,
            requested: Vec::new(),
            without_messages: Vec::new(),
            gap_before: None,
            held_back: None,
            in_parts: false,
            most_in_part: None,
            is_followed: false,
            without_ack: false,
            data_before_finished: None,
            forged: Vec::new(),
            close: None,
            session: None,
            new_id: Vec::new(),
            ticket: Vec::new(),
            new_ticket: None,
            known: None,
            sends_fingerprint: false,
            fetched: None,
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

    /// The content of the records that a handshake message comes in.
    fn cut(&self, message: &[u8]) -> Vec<Vec<u8>> {
        let (header, body) = message.split_at(MESSAGE_HEADER);
        let len = body.len();
        let part = |from: usize, to: usize| {
            let place = [from, to - from].map(|n| (n as u32).to_be_bytes());
            let place = place.each_ref().map(|bytes| &bytes[1..]).concat();
            [&header[..6], &place, &body[from..to]].concat()
        };
        if let Some(most) = self.most_in_part.filter(|most| *most < len) {
            let starts = (0..len).step_by(most);
            return starts
                .map(|from| part(from, len.min(from + most)))
                .collect();
        }
        if !self.in_parts || len < 3 {
            let after: &[u8] = if self.is_followed { &[0] } else { &[] };
            return vec![[message, after].concat()];
        }
        let (a, b) = (len / 3, 2 * len / 3);
        vec![part(0, a), part(b, len), part(a, b)]
    }

    fn forged_before(&self, part: Part) -> impl Iterator<Item = &Vec<u8>> {
        let forged = self.forged.iter();
        forged
            .filter(move |(before, _)| *before == part)
            .map(|(_, datagram)| datagram)
    }

    fn extensions(&self, extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let is_there = |(kind, _): &&(u16, Vec<u8>)| !self.without_extensions.contains(kind);
        let usual = extensions.iter().filter(is_there);
        for (kind, data) in usual.chain(&self.more_extensions) {
            out.extend(kind.to_be_bytes());
            out.extend(with_len::<2>(data));
        }
        with_len::<2>(&out)
    }

    /// A signature of the content, in the form of both versions: the algorithm, and the length.
    fn sign(&mut self, mut content: Vec<u8>) -> Vec<u8> {
        (self.alter)(Part::Signed, &mut content);
        let scheme = self.signs_with.unwrap_or_else(|| self.identity.scheme());
        let mut out = scheme.to_be_bytes().to_vec();
        out.extend(with_len::<2>(&self.identity.sign_with(scheme, &content)));
        out
    }
}

/// A list of 16-bit numbers, with its length in front.
fn list(numbers: &[u16]) -> Vec<u8> {
    let bytes: Vec<u8> = numbers.iter().flat_map(|one| one.to_be_bytes()).collect();
    with_len::<2>(&bytes)
}

/// Damage a byte: the first, one in the middle, or the last. A check may only look at a part.
pub const DAMAGE: [fn(&mut Vec<u8>); 3] = [
    |bytes| bytes[0] ^= 1,
    |bytes| {
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
    },
    damage,
];

/// Damage the last byte. In a signature that leaves its encoding as it was.
#[allow(clippy::ptr_arg)] // so that it fits Peer::alter
pub fn damage(bytes: &mut Vec<u8>) {
    *bytes.last_mut().expect("something to damage") ^= 1;
}

/// A certificate and a private key, which are not of each other if a test wants that.
pub struct Identity {
    pub certificate: Vec<u8>,
    pub private_key: Vec<u8>,
    public_key: Vec<u8>,
}

impl Identity {
    /// With P-256.
    pub fn new() -> Self {
        Identity::with_curve(Nid::X9_62_PRIME256V1)
    }

    /// With P-384, which signs with SHA-384.
    pub fn with_p384() -> Self {
        Identity::with_curve(Nid::SECP384R1)
    }

    pub fn with_curve(curve: Nid) -> Self {
        Identity::with_format(curve, false)
    }

    /// Its public key can be a compressed point.
    pub fn with_format(curve: Nid, is_compressed: bool) -> Self {
        let group = EcGroup::from_curve_name(curve).expect("a curve");
        let key = EcKey::generate(&group).expect("make a key");
        let mut public_key = key.public_key_to_der().expect("DER");
        if is_compressed {
            let mut context = BigNumContext::new().expect("context");
            let form = PointConversionForm::COMPRESSED;
            let point = key.public_key().to_bytes(&group, form, &mut context);
            public_key = with_point(&public_key, &point.expect("a point"));
        }
        let key = PKey::from_ec_key(key).expect("a private key");
        let shown = PKey::public_key_from_der(&public_key).expect("a public key");
        let certificate = certificate(&key, &shown).expect("make a certificate");
        Identity {
            certificate: certificate.to_der().expect("DER"),
            private_key: key.private_key_to_pkcs8().expect("PKCS #8"),
            public_key,
        }
    }

    fn key(&self) -> PKey<Private> {
        PKey::private_key_from_pkcs8(&self.private_key).expect("a private key")
    }

    /// Its raw public key: a SubjectPublicKeyInfo in DER.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    pub fn scheme(&self) -> u16 {
        match self.key().bits() {
            256 => ECDSA_SECP256R1_SHA256,
            _ => ECDSA_SECP384R1_SHA384,
        }
    }

    fn sign_with(&self, scheme: u16, content: &[u8]) -> Vec<u8> {
        let key = self.key();
        // Also with one that dtls-rs does not take.
        let digest = match scheme {
            0x0203 => MessageDigest::sha1(),
            0x0603 => MessageDigest::sha512(),
            0x0401 => MessageDigest::sha256(),
            _ => digest_of(scheme),
        };
        let mut signer = Signer::new(digest, &key).expect("signer");
        signer.sign_oneshot_to_vec(content).expect("sign")
    }
}

/// A SubjectPublicKeyInfo with this in the place of its point, which is what comes last. All of it stays below the
/// 128 bytes from which on a length takes more than one.
fn with_point(public_key: &[u8], point: &[u8]) -> Vec<u8> {
    let algorithm = &public_key[2..][..2 + usize::from(public_key[3])];
    // The number of bits that do not count comes before the point.
    let bits = [&[3, 1 + point.len() as u8, 0], point].concat();
    [
        &[0x30, (algorithm.len() + bits.len()) as u8],
        algorithm,
        &bits,
    ]
    .concat()
}

/// One that the key signs itself.
fn certificate(
    key: &PKey<Private>,
    shown: &PKey<Public>,
) -> Result<X509, openssl::error::ErrorStack> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, "peer")?;
    let name = name.build();
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    let (from, until) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(1)?);
    builder.set_not_before(&from)?;
    builder.set_not_after(&until)?;
    builder.set_pubkey(shown)?;
    builder.sign(key, MessageDigest::sha256())?;
    Ok(builder.build())
}

fn digest_of(scheme: u16) -> MessageDigest {
    match scheme {
        ECDSA_SECP256R1_SHA256 => MessageDigest::sha256(),
        ECDSA_SECP384R1_SHA384 => MessageDigest::sha384(),
        _ => panic!("no signature of ours: {scheme:04x}"),
    }
}

/// Whether a signature, with its algorithm and length in front, is that of a certificate or raw public key.
fn is_signed(certificate: &[u8], content: &[u8], signature: &[u8]) -> bool {
    let digest = digest_of(u16::from_be_bytes([signature[0], signature[1]]));
    let key = match X509::from_der(certificate) {
        Ok(certificate) => certificate.public_key(),
        Err(_) => PKey::public_key_from_der(certificate),
    };
    let key = key.expect("its key");
    let mut verifier = Verifier::new(digest, &key).expect("verifier");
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

/// Encrypt, with a tag of some length behind it.
fn seal(
    cipher: &CipherRef,
    tag_len: usize,
    [key, nonce, header]: [&[u8]; 3],
    content: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tag = vec![0; tag_len];
    let mut seal = || {
        let mut context = CipherCtx::new()?;
        context.encrypt_init(Some(cipher), None, None)?;
        context.set_iv_length(nonce.len())?;
        if cipher.nid() == Nid::AES_128_CCM {
            context.set_tag_length(tag_len)?;
        }
        context.encrypt_init(None, Some(key), Some(nonce))?;
        if cipher.nid() == Nid::AES_128_CCM {
            context.set_data_len(content.len())?;
        }
        context.cipher_update(header, None)?;
        context.cipher_update_vec(content, &mut out)?;
        context.cipher_final_vec(&mut out)?;
        context.tag(&mut tag)
    };
    seal().expect("encryption");
    out.extend(tag);
    out
}

/// Decrypt, if the tag is right.
fn open(
    cipher: &CipherRef,
    tag_len: usize,
    [key, nonce, header]: [&[u8]; 3],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    let (ciphertext, tag) = sealed.split_at(sealed.len().checked_sub(tag_len)?);
    let mut out = Vec::new();
    let mut open = || {
        let mut context = CipherCtx::new()?;
        context.decrypt_init(Some(cipher), None, None)?;
        context.set_iv_length(nonce.len())?;
        context.set_tag(tag)?;
        context.decrypt_init(None, Some(key), Some(nonce))?;
        if cipher.nid() == Nid::AES_128_CCM {
            context.set_data_len(ciphertext.len())?;
        }
        context.cipher_update(header, None)?;
        context.cipher_update_vec(ciphertext, &mut out)?;
        match cipher.nid() {
            // The tag was checked with the data.
            Nid::AES_128_CCM => Ok(0),
            _ => context.cipher_final_vec(&mut out),
        }
    };
    open().ok()?;
    Some(out)
}

/// The hash of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    fn digest(self) -> MessageDigest {
        match self {
            Hash::Sha256 => MessageDigest::sha256(),
            Hash::Sha384 => MessageDigest::sha384(),
        }
    }

    fn len(self) -> usize {
        self.digest().size()
    }

    fn of(self, data: &[u8]) -> Vec<u8> {
        openssl::hash::hash(self.digest(), data)
            .expect("a hash")
            .to_vec()
    }

    fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let key = PKey::hmac(key).expect("any key length");
        let mut signer = Signer::new(self.digest(), &key).expect("HMAC");
        signer.sign_oneshot_to_vec(&parts.concat()).expect("HMAC")
    }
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
pub fn take_with_len<'a, const N: usize>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = take_number::<N>(input);
    take(input, len)
}

fn take_number<const N: usize>(input: &mut &[u8]) -> usize {
    let bytes = take(input, N).iter();
    bytes.fold(0, |number, byte| number << 8 | usize::from(*byte))
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (taken, rest) = input.split_at(len);
    *input = rest;
    taken
}

/// What is the same in both hellos of both versions.
pub struct Hello {
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    /// Only the first one of a client.
    pub suite: u16,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    pub fn parse(mut body: &[u8], is_client: bool) -> Self {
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
        Hello {
            random,
            session_id,
            suite: u16::from_be_bytes(suite),
            extensions: Self::parse_extensions(body),
        }
    }

    /// Those of any message, with their length in front.
    pub fn parse_extensions(mut body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut rest = take_with_len::<2>(&mut body);
        let mut extensions = Vec::new();
        while !rest.is_empty() {
            let kind = take(&mut rest, 2);
            let kind = u16::from_be_bytes([kind[0], kind[1]]);
            extensions.push((kind, take_with_len::<2>(&mut rest).to_vec()));
        }
        extensions
    }

    pub fn extension(&self, kind: u16) -> Option<&[u8]> {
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

/// Puts the handshake messages of dtls-rs together, from fragments in any order.
#[derive(Default)]
struct Messages {
    next: u16,
    /// The type of each, and the bytes of its body so far.
    waiting: BTreeMap<u16, (u8, Vec<Option<u8>>)>,
}

impl Messages {
    fn add(&mut self, mut content: &[u8]) {
        while !content.is_empty() {
            let kind = take(&mut content, 1)[0];
            let len = take_number::<3>(&mut content);
            let seq = take_number::<2>(&mut content) as u16;
            let offset = take_number::<3>(&mut content);
            let fragment = take_with_len::<3>(&mut content);
            if seq >= self.next {
                let message = self.waiting.entry(seq);
                let (_, body) = message.or_insert_with(|| (kind, vec![None; len]));
                for (at, byte) in fragment.iter().enumerate() {
                    body[offset + at] = Some(*byte);
                }
            }
        }
    }

    /// The type and the body of the next one, once it is complete.
    fn next(&mut self) -> Option<(u8, Vec<u8>)> {
        let (kind, body) = self.waiting.get(&self.next)?;
        let next = (*kind, body.iter().copied().collect::<Option<_>>()?);
        self.waiting.remove(&self.next);
        self.next += 1;
        Some(next)
    }
}
