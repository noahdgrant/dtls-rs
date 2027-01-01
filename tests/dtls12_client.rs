//! The client that is only one of DTLS 1.2, with raw public keys (RFC 7250). `psk_client.rs` has it with
//! pre-shared keys.

// Only this provider lets a key exchange draw from a seed.
#![cfg(feature = "rust-crypto")]

use std::sync::Arc;
use std::time::Instant;

use dtls::crypto::{CryptoProvider, Digest, Dtls12CipherSuite, SecureRandom, SignatureAlgorithm};
use dtls::crypto::{SignatureScheme, SignatureVerifier, rust_crypto};
use dtls::{CertificateError, Config, ConfigBuilder, Credentials, CryptoError, CryptoOperation};
use dtls::{Dtls, Dtls12Client, Error, MemorySessionStore, Output, PeerRejected, PeerVerifier};
use dtls::{ReceivedAlert, Session};

/// The description handshake_failure (RFC 5246, section 7.2)
const HANDSHAKE_FAILURE: u8 = 40;

/// A device that has no source of random numbers in a `static`, and no X.509.
fn small_provider() -> CryptoProvider {
    CryptoProvider {
        secure_random: &NoRandom,
        signature_verification: &OnlyRawPublicKeys,
        dtls13_cipher_suites: &[],
        ..rust_crypto::default_provider()
    }
}

#[derive(Debug)]
struct NoRandom;

impl SecureRandom for NoRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::OperationFailed(CryptoOperation::FillRandom))
    }
}

#[derive(Debug)]
struct OnlyRawPublicKeys;

impl SignatureVerifier for OnlyRawPublicKeys {
    fn verify_signature(
        &self,
        _cert_der: &[u8],
        _digest: &Digest,
        _signature: &[u8],
        _sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        Err(CryptoError::UnsupportedPublicKeyAlgorithm)
    }

    fn verify_signature_with_public_key(
        &self,
        public_key: &[u8],
        digest: &Digest,
        signature: &[u8],
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        rust_crypto::default_provider()
            .signature_verification
            .verify_signature_with_public_key(public_key, digest, signature, sig_alg)
    }

    fn check_public_key(&self, public_key: &[u8]) -> Result<(), CryptoError> {
        let whole = rust_crypto::default_provider();
        whole.signature_verification.check_public_key(public_key)
    }
}

#[derive(Clone)]
struct Identity {
    public_key: Vec<u8>,
    private_key: Vec<u8>,
}

impl Identity {
    fn new() -> Self {
        // The SubjectPublicKeyInfo of an uncompressed point on P-256 (RFC 5480), up to the point
        const PREFIX: [u8; 26] = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        let keys = rust_crypto::default_provider().key_provider;
        let key = keys
            .generate_signing_key(SignatureScheme::ECDSA_SECP256R1_SHA256)
            .expect("a key");
        Identity {
            public_key: [&PREFIX[..], &key.public_key].concat(),
            private_key: key.private_key.clone(),
        }
    }

    /// Shows this, and trusts only `peer`.
    fn credentials(&self, peer: &Identity) -> Credentials {
        Credentials::new(Arc::new(Pinned(peer.public_key.clone())))
            .with_raw_public_key(self.public_key.clone(), self.private_key.clone())
    }
}

struct Pinned(Vec<u8>);

impl PeerVerifier for Pinned {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        let is_known = public_key == self.0;
        is_known
            .then_some(None)
            .ok_or(PeerRejected::CertificateUnknown)
    }
}

/// What an endpoint has given.
#[derive(Default)]
struct Given {
    packets: Vec<Vec<u8>>,
    connected: bool,
    public_key: Option<Vec<u8>>,
    data: Vec<Vec<u8>>,
    close_notify: bool,
}

impl Given {
    /// Take one output, and tell whether there may be more.
    fn take(&mut self, output: Output<'_>) -> bool {
        match output {
            Output::Packet(packet) => self.packets.push(packet.to_vec()),
            Output::Connected => self.connected = true,
            Output::PeerRawPublicKey(key) => self.public_key = Some(key.to_vec()),
            Output::ApplicationData(data) => self.data.push(data.to_vec()),
            Output::CloseNotify => self.close_notify = true,
            Output::Timeout(_) => return false,
            _ => {}
        }
        true
    }
}

struct Ends {
    client: Dtls12Client,
    server: Dtls,
    of_client: Given,
    of_server: Given,
}

impl Ends {
    fn new(client: Dtls12Client, server: Dtls) -> Self {
        let (of_client, of_server) = Default::default();
        let mut ends = Ends {
            client,
            server,
            of_client,
            of_server,
        };
        let now = Instant::now();
        ends.client.handle_timeout(now).expect("start client");
        ends.server.handle_timeout(now).expect("start server");
        ends
    }

    /// Pass on every datagram until neither has more to send. What the two say to them at the end is given back.
    fn run(&mut self) -> (Result<(), Error>, Result<(), Error>) {
        let (mut client_says, mut server_says) = (Ok(()), Ok(()));
        loop {
            self.poll();
            let to_server = std::mem::take(&mut self.of_client.packets);
            let to_client = std::mem::take(&mut self.of_server.packets);
            if to_server.is_empty() && to_client.is_empty() {
                return (client_says, server_says);
            }
            for packet in to_server {
                server_says = server_says.and(self.server.handle_packet(&packet));
                self.poll();
            }
            for packet in to_client {
                client_says = client_says.and(self.client.handle_packet(&packet));
                self.poll();
            }
        }
    }

    fn poll(&mut self) {
        let mut buffer = [0; 2048];
        while self.of_client.take(self.client.poll_output(&mut buffer)) {}
        while self.of_server.take(self.server.poll_output(&mut buffer)) {}
    }

    fn connect(&mut self) {
        assert_eq!(self.run(), (Ok(()), Ok(())));
        assert!(self.of_client.connected && self.of_server.connected);
    }

    fn exchange_data(&mut self) {
        self.client.send_application_data(b"ping").expect("send");
        self.server.send_application_data(b"pong").expect("send");
        assert_eq!(self.run(), (Ok(()), Ok(())));
        assert_eq!(self.of_server.data, [b"ping"]);
        assert_eq!(self.of_client.data, [b"pong"]);
    }
}

fn config() -> ConfigBuilder {
    Config::builder()
        .with_crypto_provider(small_provider())
        .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8])
}

fn client_with(config: ConfigBuilder, credentials: Credentials, seed: u8) -> Dtls12Client {
    let config = Arc::new(config.build().expect("config"));
    Dtls12Client::with_credentials(config, credentials, [seed; 32], Instant::now()).expect("client")
}

fn server_with(config: ConfigBuilder, credentials: Credentials) -> Dtls {
    let config = config.with_crypto_provider(rust_crypto::default_provider());
    let config = Arc::new(config.build().expect("config"));
    Dtls::new_12_with_credentials(config, credentials, Instant::now()).expect("server")
}

#[test]
fn connects_with_only_raw_public_keys_and_a_seed() {
    let (device, service) = (Identity::new(), Identity::new());
    let client = client_with(config(), device.credentials(&service), 1);
    let server = server_with(config(), service.credentials(&device));
    let mut ends = Ends::new(client, server);
    ends.connect();
    assert_eq!(ends.of_client.public_key, Some(service.public_key));
    assert_eq!(ends.of_server.public_key, Some(device.public_key));
    ends.exchange_data();

    ends.client.close().expect("close");
    assert_eq!(ends.run(), (Ok(()), Ok(())));
    assert!(ends.client.is_closed() && ends.of_server.close_notify);
}

#[test]
fn the_random_of_the_hello_comes_from_the_seed() {
    let (device, service) = (Identity::new(), Identity::new());
    let sent = |seed| {
        let client = client_with(config(), device.credentials(&service), seed);
        let server = config().dangerously_set_rng_seed(1);
        let mut ends = Ends::new(client, server_with(server, service.credentials(&device)));
        ends.poll();
        let hello = ends.of_client.packets.clone();
        ends.connect();
        // Random without the time at its start (RFC 5246, section 7.4.1.2), after the headers of the record
        // and the message, and the version
        hello[0][31..59].to_vec()
    };
    assert_eq!(sent(1), sent(1));
    assert_ne!(sent(1), sent(2));
}

#[test]
fn a_session_goes_on_in_another_connection() {
    let (device, service) = (Identity::new(), Identity::new());
    let store = Arc::new(MemorySessionStore::new(1));
    let connect = |session: Option<&Session>| {
        let credentials = device.credentials(&service);
        let mut client = client_with(config().keep_session(true), credentials, 1);
        if let Some(session) = session {
            assert!(client.resume(session));
        }
        let server = config().session_store(store.clone());
        let mut ends = Ends::new(client, server_with(server, service.credentials(&device)));
        ends.connect();
        ends.exchange_data();
        assert_eq!(ends.client.is_resumed(), session.is_some());
        assert_eq!(ends.server.is_resumed(), session.is_some());
        ends.client.session().expect("a session")
    };
    let first = connect(None);
    connect(Some(&first));
}

fn rejected() -> Error {
    CertificateError::PeerRejected(PeerRejected::CertificateUnknown).into()
}

/// LwM2M and other protocols name one key that the server has to have.
#[test]
fn a_server_with_another_key_is_refused_and_told() {
    let (device, service, other) = (Identity::new(), Identity::new(), Identity::new());
    let client = client_with(config(), device.credentials(&service), 1);
    let server = server_with(config(), other.credentials(&device));
    let mut ends = Ends::new(client, server);
    let (client_says, _) = ends.run();
    assert_eq!(client_says, Err(rejected()));
    assert!(!ends.of_client.connected && !ends.of_server.connected);
    let alert = ends.server.poll_alert().expect("an alert");
    assert_eq!(alert.description(), HANDSHAKE_FAILURE);
}

#[test]
fn an_alert_of_the_server_is_given() {
    let (device, service, other) = (Identity::new(), Identity::new(), Identity::new());
    let client = client_with(config(), other.credentials(&service), 1);
    let server = server_with(config(), service.credentials(&device));
    let mut ends = Ends::new(client, server);
    let (_, server_says) = ends.run();
    assert_eq!(server_says, Err(rejected()));
    assert!(!ends.of_client.connected && !ends.of_server.connected);
    let alert: ReceivedAlert = ends.client.poll_alert().expect("an alert");
    assert_eq!(alert.description(), HANDSHAKE_FAILURE);
}

#[test]
fn a_key_that_is_of_another_private_key_is_refused_at_once() {
    let (device, service, other) = (Identity::new(), Identity::new(), Identity::new());
    let config = Arc::new(config().build().expect("config"));
    let mixed = Identity {
        public_key: device.public_key,
        private_key: other.private_key,
    };
    let credentials = mixed.credentials(&service);
    let client = Dtls12Client::with_credentials(config, credentials, [1; 32], Instant::now());
    assert!(matches!(client, Err(Error::CertificateError(_))));
}
