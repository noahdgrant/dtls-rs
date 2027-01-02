//! How much memory a peer makes an endpoint keep before anything it sent can
//! be authenticated. Anyone who can forge the peer's address can send these.

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod held;

use std::sync::Arc;
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigBuilder, Credentials, Dtls, Error, Output};
use dtls::{PeerRejected, PeerVerifier, PskResolver};
use held::{HELD, PEAK};

const HANDSHAKE: u8 = 22;
const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const CERTIFICATE: u8 = 11;
const CLIENT_HELLO: u8 = 1;
const SERVER_KEY_EXCHANGE: u8 = 12;
const CERTIFICATE_VERIFY: u8 = 15;

/// What small devices would configure: some datagrams of 1280 bytes.
const SMALL_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Endpoint {
    PskClient12,
    PskServer12,
    PskServer12WithoutCookie,
    CertificateClient12,
    CredentialsClient12,
    CredentialsServer12WithoutCookie,
    Client13,
    Server13,
    AutoServer,
    AutoClient,
}

const ENDPOINTS: [Endpoint; 10] = [
    Endpoint::PskClient12,
    Endpoint::PskServer12,
    Endpoint::PskServer12WithoutCookie,
    Endpoint::CertificateClient12,
    Endpoint::CredentialsClient12,
    Endpoint::CredentialsServer12WithoutCookie,
    Endpoint::Client13,
    Endpoint::Server13,
    Endpoint::AutoServer,
    Endpoint::AutoClient,
];

impl Endpoint {
    fn is_psk(self) -> bool {
        matches!(
            self,
            Endpoint::PskClient12 | Endpoint::PskServer12 | Endpoint::PskServer12WithoutCookie
        )
    }

    /// The same messages, with a type that it keeps. A server that waits for a cookie only keeps parts of a
    /// hello (RFC 6347, section 4.2.1, and RFC 9147, section 5.1).
    fn wants(self, mut packet: Vec<u8>) -> Vec<u8> {
        let mut at = 0;
        let awaits_cookie = matches!(
            self,
            Endpoint::PskServer12 | Endpoint::Server13 | Endpoint::AutoServer
        );
        while awaits_cookie && at < packet.len() {
            packet[at + 13] = CLIENT_HELLO;
            at += 13 + usize::from(u16::from_be_bytes([packet[at + 11], packet[at + 12]]));
        }
        packet
    }

    /// A record that comes before its keys.
    fn early_record(self, seq: u32, ciphertext: &[u8]) -> Vec<u8> {
        match self {
            Endpoint::Client13
            | Endpoint::Server13
            | Endpoint::AutoServer
            | Endpoint::AutoClient => {
                let number = (seq as u16).to_be_bytes();
                let len = (ciphertext.len() as u16).to_be_bytes();
                [&[0x2e][..], &number, &len, ciphertext].concat()
            }
            _ => record(HANDSHAKE, 1, seq, ciphertext),
        }
    }

    /// Only the RustCrypto provider has the suite that those with a pre-shared key use here.
    fn is_available(self) -> bool {
        cfg!(feature = "rust-crypto") || !self.is_psk()
    }
}

fn endpoints() -> impl Iterator<Item = Endpoint> {
    ENDPOINTS.into_iter().filter(|e| e.is_available())
}

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

/// Keys and certificates are no secret, so a forger can show ones that are trusted.
struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_raw_public_key(&self, _public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }

    fn verify_certificate(&self, _chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// An endpoint that waits for its peer, with nothing left to send.
fn waiting(endpoint: Endpoint, config: ConfigBuilder) -> Dtls {
    let now = Instant::now();
    let psk_suite = [Dtls12CipherSuite::PSK_AES128_CCM_8];
    // With one that has a use for a group, so that the groups are in its hello
    let suites_of_client = [
        psk_suite[0],
        Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256,
    ];
    #[cfg(feature = "rust-crypto")]
    let config = match endpoint.is_psk() {
        true => config.with_crypto_provider(dtls::crypto::rust_crypto::default_provider()),
        false => config,
    };
    let config = match endpoint {
        Endpoint::PskClient12 => config
            .dtls12_cipher_suites(&suites_of_client)
            .with_psk_client(b"device".to_vec(), Arc::new(FixedPsk)),
        Endpoint::PskServer12 | Endpoint::PskServer12WithoutCookie => config
            .dtls12_cipher_suites(&psk_suite)
            .use_server_cookie(matches!(endpoint, Endpoint::PskServer12))
            .with_psk_server(None, Arc::new(FixedPsk)),
        Endpoint::CredentialsServer12WithoutCookie => config.use_server_cookie(false),
        _ => config,
    };
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let mut dtls = match endpoint {
        Endpoint::PskClient12 | Endpoint::PskServer12 | Endpoint::PskServer12WithoutCookie => {
            Dtls::new_12_psk(config, now)
        }
        Endpoint::CertificateClient12 => {
            Dtls::new_12(config, certificate, now).expect("a certificate")
        }
        Endpoint::CredentialsClient12 | Endpoint::CredentialsServer12WithoutCookie => {
            let keys = config.crypto_provider().key_provider;
            let private_key = keys.load_private_key(&certificate.private_key);
            let public_key = private_key.expect("private key").public_key();
            let credentials = Credentials::new(Arc::new(TrustAll))
                .with_raw_public_key(
                    public_key.expect("public key"),
                    certificate.private_key.clone(),
                )
                .with_certificate(certificate);
            Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
        }
        Endpoint::Client13 | Endpoint::Server13 => {
            Dtls::new_13(config, certificate, now).expect("a certificate")
        }
        Endpoint::AutoServer | Endpoint::AutoClient => {
            Dtls::new_auto(config, certificate, now).expect("a certificate")
        }
    };
    dtls.set_active(matches!(
        endpoint,
        Endpoint::PskClient12
            | Endpoint::CertificateClient12
            | Endpoint::CredentialsClient12
            | Endpoint::Client13
            | Endpoint::AutoClient
    ));
    dtls.handle_timeout(now).expect("start");
    drain(&mut dtls);
    dtls
}

fn drain(dtls: &mut Dtls) {
    let mut buffer = [0; 2048];
    while !matches!(dtls.poll_output(&mut buffer), Output::Timeout(_)) {}
}

fn record(content_type: u8, epoch: u8, seq: u32, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type, 0xfe, 0xfd, 0, epoch, 0, 0];
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

/// A piece of a message that claims to be `length` long.
fn message(kind: u8, length: u32, seq: u16, offset: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes()[1..]);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// A datagram of `records`, each with `messages` pieces of `body` bytes.
///
/// They belong to the message after the one an endpoint waits for, so none
/// can be used yet. Each datagram sorts before the last, so that a full queue
/// gives up an entry for it.
fn pieces(index: u32, records: u32, messages: u32, body: usize) -> Vec<u8> {
    let body = vec![7; body];
    let first = 0x00f0_0000 - index * records * messages * body.len().max(1) as u32;
    let mut out = Vec::new();
    for r in 0..records {
        let mut fragment = Vec::new();
        for m in 0..messages {
            let offset = first + (r * messages + m) * body.len() as u32;
            fragment.extend(message(CERTIFICATE, 0x00ff_ffff, 1, offset, &body));
        }
        out.extend(record(HANDSHAKE, 0, index * records + r, &fragment));
    }
    out
}

type Shape = (&'static str, fn(u32) -> Vec<u8>);

/// What an endpoint keeps of a message, also of a later one and with [`SMALL_LIMIT`].
const LENGTH_THAT_FITS: u32 = 1500;

/// A piece of a message that an endpoint can keep, from the awaited one on.
fn piece_that_fits(seq: u32, offset: u32, body: &[u8]) -> Vec<u8> {
    message(CERTIFICATE, LENGTH_THAT_FITS, seq as u16, offset, body)
}

/// With messages that an endpoint keeps, whatever comes of them.
const SHAPES_THAT_FIT: [Shape; 3] = [
    ("the last byte of a message that fits", |i| {
        let piece = piece_that_fits(i % 9, LENGTH_THAT_FITS - 1, &[7]);
        record(HANDSHAKE, 0, i, &piece)
    }),
    ("pieces of all messages that fit", |i| {
        (0..9)
            .flat_map(|seq| {
                let piece = piece_that_fits(seq, i * 37 % 1400, &[7; 100]);
                record(HANDSHAKE, 0, i * 9 + seq, &piece)
            })
            .collect()
    }),
    ("pieces that fit and contradict", |i| {
        (0..9)
            .flat_map(|at| {
                let piece = piece_that_fits(at % 3, i * 41 % 1400, &[(i * 9 + at) as u8; 50]);
                record(HANDSHAKE, 0, i * 9 + at, &piece)
            })
            .collect()
    }),
];

const SHAPES: [Shape; 15] = [
    ("one byte of a message of 16 MiB", |i| pieces(i, 1, 1, 1)),
    ("8 records with a byte each", |i| pieces(i, 8, 1, 1)),
    ("8 records with 8 messages each", |i| pieces(i, 8, 8, 1)),
    ("16 records with 8 messages each", |i| pieces(i, 16, 8, 1)),
    ("8 messages of no bytes", |i| pieces(i, 1, 8, 0)),
    ("one large record", |i| pieces(i, 1, 1, 1200)),
    ("records of all sizes", |i| {
        pieces(i, 1 + i % 8, 1 + i % 3, (i as usize * 37) % 50)
    }),
    // A buffer that was large once stays so when it is used again.
    ("one large record, at each place", |i| {
        let mut out = Vec::new();
        for place in 0..8 {
            let size = if place == i % 8 { 1100 } else { 1 };
            let offset = 0x00f0_0000 - i * 16 + place;
            let fragment = message(CERTIFICATE, 0x00ff_ffff, 1, offset, &vec![0; size]);
            out.extend(record(HANDSHAKE, 0, i * 8 + place, &fragment));
        }
        out
    }),
    ("messages no flight reaches", |i| {
        record(
            HANDSHAKE,
            0,
            i,
            &message(CERTIFICATE, 2000, 500, 0, &[0; 1000]),
        )
    }),
    ("records without a message", |i| {
        [i * 2, i * 2 + 1]
            .map(|seq| record(HANDSHAKE, 0, seq, &[0]))
            .concat()
    }),
    ("empty records", |i| record(HANDSHAKE, 0, i, &[])),
    ("ChangeCipherSpec", |i| {
        (0..8)
            .flat_map(|r| record(CHANGE_CIPHER_SPEC, 0, i * 8 + r, &[1]))
            .collect()
    }),
    ("ciphertext after a piece", |i| {
        let mut out = pieces(i, 1, 1, 1);
        for seq in 0..7 {
            out.extend(record(HANDSHAKE, 1, i * 7 + seq, &[0; 150]));
        }
        out
    }),
    ("ciphertext of DTLS 1.3 after a piece", |i| {
        let mut out = pieces(i, 1, 1, 1);
        for seq in 0..15 {
            out.extend_from_slice(&[0x2e, 0, seq, 0, 60]);
            out.extend_from_slice(&[0; 60]);
        }
        out
    }),
    ("alerts and garbage", |i| {
        let mut out = record(ALERT, 0, i, &[1, 90]);
        out.extend_from_slice(&[0xff; 500]);
        out
    }),
];

/// What an endpoint held more than at first: the most between datagrams, and
/// the most at any time. The datagrams themselves do not count.
#[derive(Clone, Copy, Debug)]
struct Held {
    kept: usize,
    peak: usize,
}

impl Held {
    /// In quarters of the limit, without what does not grow with it.
    fn assert_within(self, quarters: (usize, usize), limit: usize, what: &str) {
        self.assert_within_and(1024, quarters, limit, what);
    }

    /// `rest` is for the queues themselves, and what is known of a few records.
    fn assert_within_and(self, rest: usize, quarters: (usize, usize), limit: usize, what: &str) {
        if std::env::var_os("SHOW_HELD").is_some() {
            println!("{what}: {self:?} with a limit of {limit}");
        }
        assert!(
            self.kept <= quarters.0 * limit / 4 + rest
                && self.peak <= quarters.1 * limit / 4 + rest,
            "{self:?} with a limit of {limit}: {what}"
        );
    }
}

fn most_held(dtls: &mut Dtls, datagrams: impl Iterator<Item = Vec<u8>>) -> Held {
    most_held_and_error(dtls, datagrams).0
}

/// Also the first error of the endpoint, if there was one.
fn most_held_and_error(
    dtls: &mut Dtls,
    datagrams: impl Iterator<Item = Vec<u8>>,
) -> (Held, Option<Error>) {
    let first = HELD.get();
    let mut error = None;
    let mut most = Held { kept: 0, peak: 0 };
    for datagram in datagrams {
        let size = datagram.capacity() as isize;
        PEAK.set(HELD.get());
        // The endpoint may give up at some time.
        let result = dtls.handle_packet(&datagram);
        error = error.or(result.err());
        drain(dtls);
        most.peak = most.peak.max((PEAK.get() - first - size).max(0) as usize);
        drop(datagram);
        most.kept = most.kept.max((HELD.get() - first).max(0) as usize);
    }
    (most, error)
}

/// The queue has the limit, and so have the buffers that wait to be used
/// again. All that the auto client keeps has one limit.
fn quarters(endpoint: Endpoint) -> (usize, usize) {
    match endpoint {
        Endpoint::AutoClient => (4, 8),
        _ => (8, 12),
    }
}

#[test]
fn forged_datagrams_hold_no_more_than_the_limit() {
    for endpoint in endpoints() {
        for (shape, datagram) in SHAPES {
            let config = Config::builder().max_queue_rx_bytes(SMALL_LIMIT);
            let mut dtls = waiting(endpoint, config);
            let most = most_held(&mut dtls, (0..300).map(datagram));
            let what = format!("{endpoint:?}, {shape}");
            most.assert_within(quarters(endpoint), SMALL_LIMIT, &what);
        }
    }
}

#[test]
fn forged_messages_that_fit_hold_no_more_than_the_limit() {
    for endpoint in endpoints() {
        let mut all = waiting(endpoint, Config::builder().max_queue_rx_bytes(SMALL_LIMIT));
        for (shape, datagram) in SHAPES_THAT_FIT {
            let mut dtls = waiting(endpoint, Config::builder().max_queue_rx_bytes(SMALL_LIMIT));
            let what = format!("{endpoint:?}, {shape}");
            let datagrams = || (0..300).map(datagram).map(|packet| endpoint.wants(packet));
            let most = most_held(&mut dtls, datagrams());
            most.assert_within(quarters(endpoint), SMALL_LIMIT, &what);
            // It has kept something.
            assert!(most.kept > SMALL_LIMIT / 4, "{what}: {most:?}");
            let most = most_held(&mut all, datagrams());
            most.assert_within(quarters(endpoint), SMALL_LIMIT, &what);
        }
    }
}

#[test]
fn forged_datagrams_of_all_shapes_together_hold_no_more_than_the_limit() {
    for endpoint in endpoints() {
        let config = Config::builder().max_queue_rx_bytes(SMALL_LIMIT);
        let mut dtls = waiting(endpoint, config);
        let datagrams = (0..3000).map(|i| SHAPES[(i * 7 % 15) as usize].1(i));
        let most = most_held(&mut dtls, datagrams);
        let what = format!("{endpoint:?}, all shapes");
        most.assert_within(quarters(endpoint), SMALL_LIMIT, &what);
    }
}

#[test]
fn the_default_limit_holds_for_the_largest_datagrams() {
    let limit = Config::default().max_queue_rx_bytes();
    for endpoint in endpoints() {
        let mut dtls = waiting(endpoint, Config::builder());
        let most = most_held(&mut dtls, (0..100).map(|i| pieces(i, 4, 1, 16_000)));
        let what = format!("{endpoint:?}, largest datagrams");
        most.assert_within(quarters(endpoint), limit, &what);
    }
}

#[test]
fn one_forged_datagram_holds_little_more_than_its_size() {
    // What the queue knows of a record and a message, on a 64-bit machine.
    const RECORD: usize = 160;
    const MESSAGE: usize = 32;
    for endpoint in endpoints() {
        for (records, messages, body) in [(1, 1, 1), (8, 1, 1), (8, 8, 1), (4, 2, 200)] {
            let mut dtls = waiting(endpoint, Config::builder());
            let datagram = pieces(0, records, messages, body);
            let copies = match endpoint {
                // The records too, for the version that is found out.
                Endpoint::AutoClient => 2,
                _ => 1,
            };
            let records = records as usize;
            let known = records * (RECORD + messages as usize * MESSAGE);
            let queues = 256;
            let bound = copies * datagram.len() + known + queues;
            let most = most_held(&mut dtls, [datagram].into_iter());
            assert!(
                most.kept <= bound,
                "{endpoint:?} holds {most:?}, not {bound}"
            );
        }
    }
}

/// What waits for its keys has the room that the messages leave.
#[test]
fn ciphertext_that_waits_holds_no_more_than_the_limit() {
    for endpoint in endpoints() {
        let config = Config::builder().max_queue_rx_bytes(SMALL_LIMIT);
        let mut dtls = waiting(endpoint, config);
        // Up to a part of the limit it is kept, whatever has come before.
        let sizes = [15_000, SMALL_LIMIT + 1, SMALL_LIMIT / 2, SMALL_LIMIT / 4];
        let datagrams = (0..200).map(|i| {
            let ciphertext = vec![7; sizes[i as usize % sizes.len()]];
            let piece = (SHAPES_THAT_FIT[0].1)(i / 4);
            [piece, endpoint.early_record(i, &ciphertext)].concat()
        });
        let most = most_held(&mut dtls, datagrams);
        // The buffers to be used again have the same limit.
        let bound = 2 * SMALL_LIMIT + 1024;
        assert!(most.kept <= bound, "{endpoint:?}: {most:?}, not {bound}");
        assert!(most.kept > SMALL_LIMIT / 4, "{endpoint:?}: {most:?}");
    }
}

/// The buffer of a message ends where the last byte is that has come.
#[test]
fn one_forged_datagram_holds_no_more_than_the_message_it_names() {
    for endpoint in endpoints() {
        for offset in [0, 700, LENGTH_THAT_FITS - 1] {
            let mut dtls = waiting(endpoint, Config::builder());
            let datagram = record(HANDSHAKE, 0, 0, &piece_that_fits(1, offset, &[7]));
            let bytes = offset as usize + 1;
            // The map, what is known of the message, and what a queue of datagrams knows.
            let bound = bytes + bytes.div_ceil(8) + 512;
            let most = most_held(&mut dtls, [datagram].into_iter());
            assert!(
                most.kept <= bound,
                "{endpoint:?} holds {most:?}, not {bound}"
            );
        }
    }
}

/// The most of a message that a record has here. It can have 2^14 bytes (RFC 5246, section 6.2.1).
const LARGE_PIECE: usize = 16_000;

/// A whole message, in as few records as it can be, each in a datagram of its own.
fn whole(kind: u8, seq: u16, body: &[u8]) -> Vec<Vec<u8>> {
    let piece = |(at, piece): (usize, &[u8])| {
        let offset = (at * LARGE_PIECE) as u32;
        let piece = message(kind, body.len() as u32, seq, offset, piece);
        record(HANDSHAKE, 0, 1_000_000 + u32::from(seq), &piece)
    };
    if body.is_empty() {
        return vec![piece((0, body))];
    }
    body.chunks(LARGE_PIECE).enumerate().map(piece).collect()
}

/// A vector with its length before it, in `size` bytes.
fn vector(size: usize, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u32).to_be_bytes();
    [&length[4 - size..], body].concat()
}

/// A public key of P-256: the base point of the curve.
fn public_key() -> Vec<u8> {
    let hex = b"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    let digit = |byte: u8| (byte as char).to_digit(16).expect("a digit") as u8;
    hex.chunks(2)
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect()
}

/// An extension that nobody knows.
const UNKNOWN: [u8; 2] = [0xff, 0x77];
/// supported_groups, which a client takes back in DTLS 1.2: it has offered it, and nothing there says to refuse it
/// (RFC 5246, section 7.4.1.4, and RFC 8422, section 5.1.1). It does nothing with it.
const ASKED_FOR: [u8; 2] = [0, 10];

/// The end of a hello: extended master secret, renegotiation_info, and a large one of this type.
fn extensions(known: &[u8], large: [u8; 2], size: usize) -> Vec<u8> {
    let content = vector(2, &vec![0; size]);
    vector(
        2,
        &[known, &[0, 23, 0, 0, 0xff, 1, 0, 1, 0], &large, &content].concat(),
    )
}

fn client_hello(suite: [u8; 2], known: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0xfe, 0xfd];
    out.extend([1; 32]);
    out.extend([0, 0]);
    out.extend(vector(2, &suite));
    out.extend([1, 0]);
    out.extend(extensions(known, UNKNOWN, size));
    out
}

fn server_hello(suite: [u8; 2], known: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0xfe, 0xfd];
    out.extend([2; 32]);
    out.push(0);
    out.extend(suite);
    out.push(0);
    out.extend(extensions(known, ASKED_FOR, size));
    out
}

/// What the peer shows of itself.
#[derive(Clone, Copy, Debug)]
enum Shown {
    Nothing,
    RawKey,
    /// With this many certificates.
    Chain(usize),
}

impl Shown {
    /// A Certificate message of about `size` bytes.
    fn message(self, size: usize) -> Vec<u8> {
        match self {
            Shown::Nothing => Vec::new(),
            Shown::RawKey => vector(3, &vec![0x30; size]),
            Shown::Chain(count) => {
                let certificate = vector(3, &vec![0x30; size / count - 3]);
                vector(3, &certificate.repeat(count))
            }
        }
    }

    /// The extension of RFC 7250 with this number, with `data` if it is needed.
    fn extension(self, number: u8, data: &[u8]) -> Vec<u8> {
        match self {
            Shown::RawKey => [&[0, number], &vector(2, data)[..]].concat(),
            _ => Vec::new(),
        }
    }
}

/// A peer that nobody has authenticated can also send whole messages. They are
/// put together, and kept for the hash of the handshake.
///
/// Here each nearly fills the limit. Before and after each, pieces of later
/// messages fill what is left in the queue, and the buffers to be used again.
fn forged_flight(endpoint: Endpoint, shown: Shown, limit: usize) -> Held {
    // What comes in pieces needs a map of its bytes.
    let map = if limit > LARGE_PIECE { limit / 8 } else { 0 };
    let room = limit - 400 - map;
    let psk_suite = [0xc0, 0xa8];
    let ecdsa_suite = [0xc0, 0x2b];
    let certificate = shown.message(room - 20);
    // The proof of the private key, which is wrong, and as large as it can be.
    let proof = [&[4, 3], &vector(2, &vec![0; room - 200])[..]].concat();
    let server_key_exchange = [&[3, 0, 23], &vector(1, &public_key())[..], &proof].concat();
    let messages = match endpoint {
        Endpoint::PskClient12 => vec![
            (2, server_hello(psk_suite, &[], room - 60)),
            (12, vector(2, &vec![b'h'; room - 20])),
            (14, Vec::new()),
        ],
        Endpoint::PskServer12WithoutCookie => {
            vec![
                (1, client_hello(psk_suite, &[], room - 60)),
                (16, vector(2, &vec![b'i'; room - 20])),
            ]
        }
        Endpoint::CertificateClient12 | Endpoint::CredentialsClient12 => {
            let known = shown.extension(20, &[2]);
            vec![
                (2, server_hello(ecdsa_suite, &known, room - 60)),
                (CERTIFICATE, certificate),
                (SERVER_KEY_EXCHANGE, server_key_exchange),
            ]
        }
        Endpoint::CredentialsServer12WithoutCookie => {
            let mut known = vec![0, 10, 0, 4, 0, 2, 0, 23]; // P-256
            known.extend([0, 13, 0, 4, 0, 2, 4, 3]); // ECDSA with SHA-256
            known.extend(shown.extension(19, &[1, 2])); // client_certificate_type
            known.extend(shown.extension(20, &[1, 2])); // server_certificate_type
            vec![
                (1, client_hello(ecdsa_suite, &known, room - 100)),
                (CERTIFICATE, certificate),
                (16, vector(1, &public_key())),
                (CERTIFICATE_VERIFY, proof),
            ]
        }
        _ => unreachable!("no flight for {endpoint:?}"),
    };

    let count = messages.len() as u16;
    let mut later = 0;
    let mut fill = || {
        let pieces = (0..12).map(|i| {
            let offset = 0x00f0_0000 - (later + i);
            let size = LARGE_PIECE.min(limit / 3);
            let piece = message(CERTIFICATE, 0x00ff_ffff, count, offset, &vec![0; size]);
            record(HANDSHAKE, 0, later + i, &piece)
        });
        let pieces: Vec<_> = pieces.collect();
        later += 12;
        pieces
    };
    let mut datagrams = fill();
    for (seq, (kind, body)) in messages.iter().enumerate() {
        datagrams.extend(whole(*kind, seq as u16, body));
        datagrams.extend(fill());
    }

    let config = Config::builder().max_queue_rx_bytes(limit);
    let mut dtls = waiting(endpoint, config);
    // Copies, so that what the endpoint holds is all that changes.
    let (most, error) = most_held_and_error(&mut dtls, datagrams.iter().cloned());
    let (state, has_wrong_proof) = match endpoint {
        Endpoint::PskClient12 | Endpoint::PskServer12WithoutCookie => {
            ("AwaitChangeCipherSpec", false)
        }
        _ => ("Closed", true),
    };
    assert!(format!("{dtls:?}").contains(state), "{dtls:?}");
    let is_wrong_proof = matches!(error, Some(Error::CryptoError(_)));
    assert_eq!(is_wrong_proof, has_wrong_proof, "{error:?}");
    most
}

#[test]
fn a_forged_flight_of_large_messages_is_bounded() {
    use Endpoint::{CertificateClient12, CredentialsClient12, CredentialsServer12WithoutCookie};

    for (endpoint, shown, quarters) in [
        (Endpoint::PskClient12, Shown::Nothing, (16, 20)),
        (Endpoint::PskServer12WithoutCookie, Shown::Nothing, (16, 20)),
        (CertificateClient12, Shown::Chain(1), (24, 32)),
        (CertificateClient12, Shown::Chain(32), (24, 32)),
        (CredentialsClient12, Shown::RawKey, (24, 32)),
        (CredentialsClient12, Shown::Chain(3), (24, 32)),
        (CredentialsClient12, Shown::Chain(32), (24, 32)),
        (CredentialsServer12WithoutCookie, Shown::RawKey, (24, 32)),
        (CredentialsServer12WithoutCookie, Shown::Chain(3), (24, 32)),
        (CredentialsServer12WithoutCookie, Shown::Chain(32), (24, 32)),
    ] {
        if !endpoint.is_available() {
            continue;
        }
        for limit in [2048, SMALL_LIMIT, 8192, 60_000] {
            let what = format!("{endpoint:?}, forged flight, {shown:?}");
            // A server with certificates also has its own, its key exchange, and what it knows of
            // each certificate of the client.
            let rest = match endpoint {
                Endpoint::CredentialsServer12WithoutCookie => 4 * 1024,
                _ => 1024,
            };
            let most = forged_flight(endpoint, shown, limit);
            most.assert_within_and(rest, quarters, limit, &what);
        }
    }
}

/// RFC 6347, section 4.2.1, and RFC 9147, section 5.1. The application takes nothing of what the server says.
#[test]
fn a_server_keeps_nothing_of_the_hellos_that_it_refuses() {
    // Of DTLS 1.0, with a random, no session ID, no cookie, a suite, no compression, and an extension that
    // nobody knows
    let mut hello = [&[0xfe, 0xff][..], &[7; 32], &[0, 0, 0, 2, 0xc0, 0xa8, 1, 0]].concat();
    hello.extend([4, 4, 0xfa, 0xfa, 4, 0]);
    hello.extend([0; 1024]);
    for endpoint in endpoints() {
        if !matches!(
            endpoint,
            Endpoint::PskServer12 | Endpoint::Server13 | Endpoint::AutoServer
        ) {
            continue;
        }
        // Room for four alerts in a datagram
        let mut server = waiting(endpoint, Config::builder().mtu(64));
        let mut give = |seqs: std::ops::Range<u32>| {
            for seq in seqs {
                let message = message(CLIENT_HELLO, hello.len() as u32, 0, 0, &hello);
                let result = server.handle_packet(&record(HANDSHAKE, 0, seq, &message));
                assert_eq!(result, Ok(()), "{endpoint:?}");
            }
            HELD.get()
        };
        // By then as many alerts wait as there may be.
        let before = give(0..50);
        assert_eq!(give(50..200), before, "{endpoint:?}");
        let mut refused = 0;
        let mut buffer = [0; 2048];
        loop {
            match server.poll_output(&mut buffer) {
                Output::HelloRefused(_) => refused += 1,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert_eq!(refused, 1, "{endpoint:?}");
    }
}
