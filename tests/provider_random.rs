#![cfg(all(feature = "rcgen", feature = "aws-lc-rs"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::aws_lc_rs::default_provider;
use dtls::crypto::{CryptoProvider, NamedGroup, SecureRandom};
use dtls::{Config, CryptoError, CryptoOperation, Dtls, Output};

/// Counts the bytes drawn from it, filling them from the aws-lc-rs source.
#[derive(Debug)]
struct Counting(AtomicUsize);

impl SecureRandom for Counting {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fetch_add(buf.len(), Ordering::Relaxed);
        default_provider().secure_random.fill(buf)
    }
}

/// Always fails.
#[derive(Debug)]
struct Failing;

impl SecureRandom for Failing {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::OperationFailed(CryptoOperation::FillRandom))
    }
}

#[derive(Clone, Copy, Debug)]
enum Version {
    Dtls12,
    Dtls13,
}

fn config(secure_random: &'static dyn SecureRandom) -> Arc<Config> {
    let provider = CryptoProvider {
        secure_random,
        ..default_provider()
    };
    Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .build()
            .expect("valid config"),
    )
}

fn endpoint(version: Version, secure_random: &'static dyn SecureRandom, active: bool) -> Dtls {
    let certificate = generate_self_signed_certificate().expect("certificate");
    let now = Instant::now();
    let mut dtls = match version {
        Version::Dtls12 => Dtls::new_12(config(secure_random), certificate, now),
        Version::Dtls13 => Dtls::new_13(config(secure_random), certificate, now),
    };
    dtls.set_active(active);
    dtls
}

#[test]
fn handshake_random_comes_from_the_provider() {
    static DTLS12_CLIENT: Counting = Counting(AtomicUsize::new(0));
    static DTLS12_SERVER: Counting = Counting(AtomicUsize::new(0));
    static DTLS13_CLIENT: Counting = Counting(AtomicUsize::new(0));
    static DTLS13_SERVER: Counting = Counting(AtomicUsize::new(0));
    let cases: [(Version, &'static Counting, bool); 4] = [
        (Version::Dtls12, &DTLS12_CLIENT, true),
        (Version::Dtls12, &DTLS12_SERVER, false),
        (Version::Dtls13, &DTLS13_CLIENT, true),
        (Version::Dtls13, &DTLS13_SERVER, false),
    ];

    for (version, source, active) in cases {
        let mut dtls = endpoint(version, source, active);
        dtls.handle_timeout(Instant::now())
            .expect("handle_timeout with a working source");

        // At least the 28 random bytes of the handshake Random (DTLS 1.2) or 32 (DTLS 1.3).
        let drawn = source.0.load(Ordering::Relaxed);
        assert!(
            drawn >= 28,
            "{version:?} active={active}: {drawn} bytes drawn from the provider"
        );
    }
}

#[test]
fn provider_random_failure_is_an_error() {
    static FAILING: Failing = Failing;

    for version in [Version::Dtls12, Version::Dtls13] {
        for active in [true, false] {
            let mut dtls = endpoint(version, &FAILING, active);
            assert!(
                dtls.handle_timeout(Instant::now()).is_err(),
                "{version:?} active={active}: a failing source must fail the handshake"
            );
        }
    }
}

#[test]
fn idle_server_does_not_require_cookie_randomness() {
    #[derive(Debug)]
    struct LimitedRandom {
        successful_handshake_draws: AtomicUsize,
        handshake_random_len: usize,
    }

    impl SecureRandom for LimitedRandom {
        fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
            let is_jitter = matches!(buf.len(), 4 | 8);
            let is_handshake_random = buf.len() == self.handshake_random_len
                && self
                    .successful_handshake_draws
                    .fetch_add(1, Ordering::Relaxed)
                    == 0;
            if is_jitter || is_handshake_random {
                return default_provider().secure_random.fill(buf);
            }
            Err(CryptoError::OperationFailed(CryptoOperation::FillRandom))
        }
    }

    static DTLS12: LimitedRandom = LimitedRandom {
        successful_handshake_draws: AtomicUsize::new(0),
        handshake_random_len: 28,
    };
    static DTLS13: LimitedRandom = LimitedRandom {
        successful_handshake_draws: AtomicUsize::new(0),
        handshake_random_len: 32,
    };

    for (version, source) in [(Version::Dtls12, &DTLS12), (Version::Dtls13, &DTLS13)] {
        let mut server = endpoint(version, source, false);
        server
            .handle_timeout(Instant::now())
            .expect("an idle server has no ClientHello to authenticate");
    }
}

/// The server of DTLS 1.2 that takes over needs a random of its own.
#[test]
fn a_failure_when_the_version_is_found_out_is_an_error_and_no_panic() {
    /// Has bytes for the server of DTLS 1.3 and nothing after it.
    #[derive(Debug)]
    struct One(AtomicUsize);

    impl SecureRandom for One {
        fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
            if buf.len() == 32 && self.0.fetch_add(1, Ordering::Relaxed) > 0 {
                return Err(CryptoError::OperationFailed(CryptoOperation::FillRandom));
            }
            default_provider().secure_random.fill(buf)
        }
    }

    static ONE: One = One(AtomicUsize::new(0));
    let mut buffer = [0; 2048];
    let now = Instant::now();
    let mut client = endpoint(Version::Dtls12, default_provider().secure_random, true);
    client.handle_timeout(now).expect("a ClientHello");
    let Output::Packet(hello) = client.poll_output(&mut buffer) else {
        panic!("no ClientHello");
    };

    let certificate = generate_self_signed_certificate().expect("certificate");
    let mut server = Dtls::new_auto(config(&ONE), certificate, now);
    server.handle_timeout(now).expect("a first random");
    let failure = CryptoError::OperationFailed(CryptoOperation::FillRandom);
    assert_eq!(server.handle_packet(hello), Err(failure.into()));

    let mut buffer = [0; 2048];
    while !matches!(server.poll_output(&mut buffer), Output::Timeout(_)) {}
    assert_eq!(server.handle_timeout(now), Ok(()));
    assert!(server.is_closed());
}

/// Without random bytes, and without a group that can go in a ClientHello for both versions.
#[test]
fn a_client_of_both_versions_without_a_client_hello_is_an_error_and_no_panic() {
    let without_group = Config::builder()
        .dtls12_cipher_suites(&[])
        .kx_groups(&[NamedGroup::X25519MLKEM768])
        .build();
    let without_group = Arc::new(without_group.expect("valid config"));
    let failure = CryptoError::OperationFailed(CryptoOperation::FillRandom);
    for (config, error) in [
        (config(&Failing), failure),
        (without_group, CryptoError::NoSupportedKeyExchangeGroups),
    ] {
        let now = Instant::now();
        let certificate = generate_self_signed_certificate().expect("certificate");
        let mut client = Dtls::new_auto(config, certificate, now);
        client.set_active(true);
        // Without a ClientHello nothing is an answer.
        assert_eq!(client.handle_packet(&HELLO_VERIFY_REQUEST), Ok(()));
        // The next call that can give the error is due at once.
        let mut buffer = [0; 2048];
        let output = client.poll_output(&mut buffer);
        assert!(matches!(output, Output::Timeout(at) if at == now.into()));
        assert_eq!(client.handle_timeout(now), Err(error.into()));

        assert!(client.is_closed());
        assert_eq!(client.handle_packet(&HELLO_VERIFY_REQUEST), Ok(()));
        assert_eq!(client.handle_timeout(now), Ok(()));
        let output = client.poll_output(&mut buffer);
        assert!(matches!(output, Output::Timeout(at) if at > now.into()));
    }
}

const HELLO_VERIFY_REQUEST: [u8; 29] = [
    22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, // the header of the record
    3, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, // the header of the message
    0xfe, 0xff, 1, 7,
];
