//! Sessions with a peer that changes its messages at random before it counts them in its transcript
//! and protects them. So they are wrong, also those that are encrypted, and all that follows is as if
//! they were right. Whatever comes, dtls-rs must not panic, nor hold more and more memory.
//!
//! Each session has a seed, which a failure names. `MESSAGE_SEEDS=1000` tries more of them than
//! usual, and `MESSAGE_FIRST_SEED` has it start at another one than 0. A seed decides on all but the
//! keys, which are new each time.

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod held;
mod peer;

use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::NamedGroup;
use dtls::{
    CertificateType, Config, Credentials, Dtls, DtlsCertificate, PeerRejected, PeerVerifier,
    PskResolver,
};
use held::{HELD, PEAK};
use openssl::pkey::PKey;
use peer::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

const CLIENT_CERTIFICATE_TYPE: u16 = 19;
const SERVER_CERTIFICATE_TYPE: u16 = 20;
const RAW_PUBLIC_KEY: u8 = 2;

/// An alert that ends nothing (RFC 8446, section 6.1).
const USER_CANCELED: u8 = 90;

/// How many records come after a handshake.
const RECORDS_AFTER: usize = 300;

/// The most that a session may hold at any time: dtls-rs, the peer, and the buffer of 64 KiB for
/// what dtls-rs sends.
const MOST_HELD: isize = 128 * 1024;

/// What dtls-rs may keep of messages that are not complete, or whose turn is later.
const QUEUE_LIMIT: usize = 4096;

/// How much more dtls-rs may hold after those records than before them. It holds about half of this,
/// however many there are, and they have some 100 KiB.
const MOST_KEPT: isize = 24 * 1024;

/// What dtls-rs has to prove who it is, or that it finds out the version, which takes a certificate.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Certificate,
    /// Only the peer has one. That of dtls-rs is in a certificate.
    RawPublicKey,
    Psk,
    Auto,
}

/// Trusts everybody, so that a changed message gets as far as it can.
struct Anybody;

impl PskResolver for Anybody {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"a key".to_vec())
    }
}

impl PeerVerifier for Anybody {
    fn verify_raw_public_key(&self, _public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }

    fn verify_certificate(&self, _chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// Of dtls-rs. One for all, as it takes a while to make.
static OUR_CERTIFICATE: LazyLock<DtlsCertificate> =
    LazyLock::new(|| generate_self_signed_certificate().expect("certificate"));

/// dtls-rs, in one of the ways that it can be set up.
fn subject(kind: Kind, is_13: bool, is_client: bool, random: &mut StdRng) -> Subject {
    let now = Instant::now();
    let mut config = Config::builder()
        .use_server_cookie(random.random())
        .require_client_certificate(random.random())
        .max_queue_rx_bytes(QUEUE_LIMIT)
        .kx_groups(&[NamedGroup::Secp256r1]);
    if kind == Kind::Psk {
        config = match is_client {
            true => config.with_psk_client(b"device".to_vec(), Arc::new(Anybody)),
            false => config.with_psk_server(None, Arc::new(Anybody)),
        };
    }
    let config = Arc::new(config.build().expect("config"));
    let certificate = OUR_CERTIFICATE.clone();
    let dtls = match kind {
        Kind::Certificate if is_13 => {
            Dtls::new_13(config, certificate, now).expect("a certificate")
        }
        Kind::Certificate => Dtls::new_12(config, certificate, now).expect("a certificate"),
        Kind::RawPublicKey => {
            let credentials = Credentials::new(Arc::new(Anybody))
                .with_certificate(certificate)
                .accept(&[CertificateType::RawPublicKey]);
            Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
        }
        Kind::Psk => Dtls::new_12_psk(config, now),
        Kind::Auto => Dtls::new_auto(config, certificate, now).expect("a certificate"),
    };
    Subject::new(dtls, is_client, now)
}

/// Make a peer change some of what it sends, and count that.
fn change_some(peer: &mut Peer, raw_public_key: Option<Vec<u8>>, random: &mut StdRng) -> Counter {
    let changed = Counter::default();
    let count = changed.clone();
    let one_in = [3, 6, 12][random.random_range(0..3)];
    let mut random = StdRng::from_rng(random);
    peer.alter = Box::new(move |part, bytes| {
        if let (Part::Message(CERTIFICATE), Some(key)) = (part, &raw_public_key) {
            *bytes = with_len::<3>(key);
        }
        if random.random_ratio(1, one_in) {
            count.set(count.get() + 1);
            change(bytes, &mut random);
        }
    });
    changed
}

type Counter = Rc<Cell<usize>>;

/// Change bytes in one to three places.
fn change(bytes: &mut Vec<u8>, random: &mut StdRng) {
    let peak = PEAK.get();
    for _ in 0..random.random_range(1..=3) {
        let at = random.random_range(0..=bytes.len());
        match random.random_range(0..8) {
            0 | 1 if at < bytes.len() => {
                bytes[at] = [0, 1, 0x7f, 0x80, 0xff, random.random()][random.random_range(0..6)];
            }
            2 if at < bytes.len() => bytes[at] ^= 1 << random.random_range(0..8),
            3 => bytes.insert(at, random.random()),
            4 if at < bytes.len() => drop(bytes.remove(at)),
            5 => bytes.truncate(at),
            6 => bytes.extend(vec![random.random::<u8>(); random.random_range(1..600)]),
            _ => resize_a_vector(bytes, random),
        }
    }
    // What this took for itself does not count.
    PEAK.set(peak.max(HELD.get()));
}

/// Make a vector longer or shorter, with a length in front that is right. Those around it that end
/// where it does, or where the message ends, stay right too.
fn resize_a_vector(bytes: &mut Vec<u8>, random: &mut StdRng) {
    let number = |bytes: &[u8]| bytes.iter().fold(0, |n, byte| n << 8 | usize::from(*byte));
    let mut vectors: Vec<(Range<usize>, usize)> = Vec::new();
    for start in 0..bytes.len() {
        for prefix in (1..=3).map(|width| start..start + width) {
            let len = bytes.get(prefix.clone()).map_or(0, number);
            if len > 0 && prefix.end + len <= bytes.len() {
                vectors.push((prefix.clone(), prefix.end + len));
            }
        }
    }
    if vectors.is_empty() {
        return;
    }
    let (chosen, end) = vectors[random.random_range(0..vectors.len())].clone();
    let len = end - chosen.end;
    let new_len = match random.random_range(0..3) {
        0 => random.random_range(0..=len),
        1 => len * random.random_range(2..50),
        _ => len + random.random_range(1..600),
    };
    let new_len = new_len.min(2000).min((1 << (8 * chosen.len())) - 1);
    let content: Vec<u8> = bytes[chosen.end..end]
        .iter()
        .copied()
        .cycle()
        .take(new_len)
        .collect();
    let whole = bytes.len();
    let mut fixed_until = 0;
    for (prefix, its_end) in vectors {
        let is_around = prefix.end <= chosen.start && (its_end == end || its_end == whole);
        if prefix.start >= fixed_until && (is_around || prefix == chosen) {
            let new = its_end - prefix.end + new_len - len;
            bytes[prefix.clone()].copy_from_slice(&new.to_be_bytes()[8 - prefix.len()..]);
            fixed_until = prefix.end;
        }
    }
    bytes.splice(chosen.end..end, content);
}

/// The peer, made to change what it sends, and dtls-rs in the other role. Returns the session as far
/// as it got.
fn start<S>(
    (kind, is_13, is_client): (Kind, bool, bool),
    mut peer: Peer,
    [connect, accept]: [fn(Peer, Subject) -> S; 2],
    random: &mut StdRng,
) -> (S, Counter) {
    let subject = subject(kind, is_13, is_client, random);
    peer.in_parts = random.random();
    peer.retries = random.random();
    if random.random() {
        peer.requested = vec![ECDSA_SECP256R1_SHA256];
    }
    let raw_public_key = (kind == Kind::RawPublicKey).then(|| {
        // Offered by the peer as a client, and chosen by it as a server (RFC 7250, section 3).
        peer.more_extensions = vec![match is_client {
            true => (SERVER_CERTIFICATE_TYPE, vec![RAW_PUBLIC_KEY]),
            false => (CLIENT_CERTIFICATE_TYPE, vec![1, RAW_PUBLIC_KEY]),
        }];
        let key = PKey::private_key_from_pkcs8(&peer.identity.private_key).expect("a key");
        key.public_key_to_der().expect("a public key")
    });
    let changed = change_some(&mut peer, raw_public_key, random);
    let run = if is_client { accept } else { connect };
    (run(peer, subject), changed)
}

fn session_12(kind: Kind, is_client: bool, random: &mut StdRng) -> (Subject, usize) {
    use peer::dtls12::*;

    let suites: &[u16] = match kind {
        Kind::Psk => &[PSK_AES128_CCM_8, ECDHE_PSK_CHACHA20_POLY1305_SHA256],
        _ => &[
            ECDHE_ECDSA_AES128_GCM_SHA256,
            ECDHE_ECDSA_AES256_GCM_SHA384,
            ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
        ],
    };
    let config = Config::default();
    let ours = config.crypto_provider().cipher_suites;
    let has = |suite: &&u16| ours.iter().any(|ours| ours.suite().as_u16() == **suite);
    let suites: Vec<_> = suites.iter().filter(has).collect();
    let suite = *suites[random.random_range(0..suites.len())];
    let psk = (kind == Kind::Psk).then_some((&b"device"[..], &b"a key"[..]));

    let how = (kind, false, is_client);
    let run = [Session::connect, Session::accept];
    let (mut session, changed) = start(how, peer(suite, psk), run, random);
    let before = HELD.get();
    for _ in 0..RECORDS_AFTER {
        if !session.subject.connected {
            break;
        }
        let seq = random.random_range(0..10);
        let (content_type, content) = content_after(seq, random);
        session.give(content_type, 1, &content);
        go_on(&mut session.subject, random);
    }
    let kept = HELD.get() - before;
    assert!(kept <= MOST_KEPT, "it kept {kept} bytes");
    (session.subject, changed.get())
}

fn session_13(kind: Kind, is_client: bool, random: &mut StdRng) -> (Subject, usize) {
    use peer::dtls13::*;

    let suite = SUITES[random.random_range(0..SUITES.len())];
    let how = (kind, true, is_client);
    let run = [Session::connect, Session::accept];
    let (mut session, changed) = start(how, peer(suite), run, random);
    let mut epoch = DATA_EPOCH;
    let before = HELD.get();
    for _ in 0..RECORDS_AFTER {
        if !session.subject.connected {
            break;
        }
        let (content_type, content) = content_after(session.message_seq, random);
        session.give(content_type, epoch, &content);
        session.message_seq += u16::from(content_type == HANDSHAKE);
        if epoch < 7 && random.random_ratio(1, 32) {
            session.update_keys();
            epoch += 1;
        }
        go_on(&mut session.subject, random);
    }
    let kept = HELD.get() - before;
    assert!(kept <= MOST_KEPT, "it kept {kept} bytes");
    (session.subject, changed.get())
}

/// What a peer may send after the handshake, with some of it changed. In DTLS 1.2 some of it means
/// nothing. A handshake message that is refused has all after it wait, so few of them are changed.
fn content_after(message_seq: u16, random: &mut StdRng) -> (u8, Vec<u8>) {
    let numbers = (0..3u64).flat_map(|seq| [3, seq].map(u64::to_be_bytes));
    let numbers: Vec<u8> = numbers.flatten().collect();
    let (content_type, content, one_in) = match random.random_range(0..100) {
        0 => {
            let body = change_one_in(1, vec![0], random);
            (HANDSHAKE, message(KEY_UPDATE, message_seq, &body), 100)
        }
        1 => {
            let kind = random.random_range(0..25);
            (HANDSHAKE, message(kind, message_seq, &[0; 40]), 100)
        }
        2..50 => {
            // How long it is valid, and what is added to its age.
            let times = [0, 0, 1, 0, 1, 2, 3, 4];
            let (nonce, ticket) = (with_len::<1>(&[1; 8]), with_len::<2>(&[2; 500]));
            let body = [&times[..], &nonce, &ticket, &[0, 0]].concat();
            let body = change_one_in(50, body, random);
            (
                HANDSHAKE,
                message(NEW_SESSION_TICKET, message_seq, &body),
                100,
            )
        }
        50..70 => (peer::dtls13::ACK, with_len::<2>(&numbers), 2),
        70..80 => (ALERT, vec![1, USER_CANCELED], 10),
        _ => (APPLICATION_DATA, b"data".to_vec(), 2),
    };
    (content_type, change_one_in(one_in, content, random))
}

fn change_one_in(count: u32, mut bytes: Vec<u8>, random: &mut StdRng) -> Vec<u8> {
    if random.random_ratio(1, count) {
        change(&mut bytes, random);
    }
    bytes
}

/// What an application does between records: send something, or let the time pass. It goes on after
/// an error.
fn go_on(subject: &mut Subject, random: &mut StdRng) {
    if random.random() {
        let _ = subject.dtls.send_application_data(b"data");
    }
    if random.random_ratio(1, 4) {
        subject.wait();
    }
    subject.take();
    subject.data.clear();
}

thread_local! {
    /// Where this thread panicked last, and why.
    static PANIC: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

/// The panics of a peer are no news: it does not understand what comes of its changes.
fn is_of_peer(file: &str) -> bool {
    file.replace('\\', "/").starts_with("tests/peer/")
}

static NOTE_PANICS: LazyLock<()> = LazyLock::new(|| {
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let file = info.location().map_or("", |at| at.file()).to_string();
        if !is_of_peer(&file) {
            usual(info);
        }
        PANIC.set(Some((file, info.to_string())));
    }));
});

/// Some sessions with each kind of peer. Those of every seed are other ones.
fn try_all(name: &str, session: impl Fn(bool, &mut StdRng) -> (Subject, usize)) {
    LazyLock::force(&NOTE_PANICS);
    let number = |name| {
        let value = std::env::var(name).ok()?;
        Some(value.parse::<u64>().expect("a number of seeds"))
    };
    let count = number("MESSAGE_SEEDS").unwrap_or(20);
    let first = number("MESSAGE_FIRST_SEED").unwrap_or(0);

    let (mut changed, mut connected, mut refused, mut most_held) = (0, 0, 0, 0);
    for seed in first..first + count {
        for is_client in [true, false] {
            let which = format!("{name}, dtls-rs is the client: {is_client}, seed {seed}");
            let before = HELD.get();
            PEAK.set(before);
            let mut random = StdRng::seed_from_u64(seed);
            match catch_unwind(AssertUnwindSafe(|| session(is_client, &mut random))) {
                Ok((subject, changes)) => {
                    changed += changes;
                    connected += u64::from(subject.connected);
                    refused += u64::from(!subject.connected && subject.error.is_some());
                }
                Err(_) => {
                    let (file, why) = PANIC.take().expect("a panic was noted");
                    assert!(is_of_peer(&file), "{which}: {why}");
                }
            }
            let held = PEAK.get() - before;
            assert!(held <= MOST_HELD, "{which}: {held} bytes");
            most_held = most_held.max(held);
        }
    }
    println!(
        "{name}: {changed} changes, {connected} connected, {refused} refused, {most_held} bytes"
    );
    // Else it does not get far enough to test anything.
    assert!(changed > 0 && connected > 0 && refused > 0);
}

#[test]
fn certificates_in_dtls_12() {
    try_all("certificates in 1.2", |is_client, random| {
        session_12(Kind::Certificate, is_client, random)
    });
}

#[test]
fn raw_public_keys() {
    try_all("raw public keys", |is_client, random| {
        session_12(Kind::RawPublicKey, is_client, random)
    });
}

#[test]
fn pre_shared_keys() {
    try_all("pre-shared keys", |is_client, random| {
        session_12(Kind::Psk, is_client, random)
    });
}

#[test]
fn certificates_in_dtls_13() {
    try_all("certificates in 1.3", |is_client, random| {
        session_13(Kind::Certificate, is_client, random)
    });
}

#[test]
fn a_version_that_is_found_out() {
    try_all("either version", |is_client, random| {
        let session = match random.random() {
            true => session_13,
            false => session_12,
        };
        session(Kind::Auto, is_client, random)
    });
}
