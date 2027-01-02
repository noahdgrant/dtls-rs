//! The DTLS 1.2 client with only pre-shared keys.

// Only this provider has the suite without ECDHE.
#![cfg(feature = "rust-crypto")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::crypto::{CryptoProvider, Dtls12CipherSuite, SecureRandom, rust_crypto};
use dtls::{Config, ConfigBuilder, ConfigError, CryptoError, CryptoOperation, Dtls, Error, Output};
use dtls::{PskClient, PskResolver, SecurityError};

const IDENTITY: &[u8] = b"my-device";
const KEY: &[u8] = b"0123456789abcdef";

struct OneKey;

impl PskResolver for OneKey {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == IDENTITY).then(|| KEY.to_vec())
    }
}

#[derive(Default)]
struct Observed {
    packets: Vec<Vec<u8>>,
    connected: bool,
    app_data: Vec<Vec<u8>>,
    close_notify: bool,
    timeout: Option<Instant>,
}

impl Observed {
    /// Take one output, and tell whether there may be more.
    fn take(&mut self, output: Output<'_>) -> bool {
        match output {
            Output::Packet(packet) => self.packets.push(packet.to_vec()),
            Output::Connected => self.connected = true,
            Output::ApplicationData(data) => self.app_data.push(data.to_vec()),
            Output::CloseNotify => self.close_notify = true,
            Output::Timeout(at) => {
                self.timeout = Some(at.into());
                return false;
            }
            _ => {}
        }
        true
    }

    fn drain_client(&mut self, client: &mut PskClient) {
        let mut buffer = [0; 2048];
        while self.take(client.poll_output(&mut buffer)) {}
    }

    fn drain_server(&mut self, server: &mut Dtls) {
        let mut buffer = [0; 2048];
        while self.take(server.poll_output(&mut buffer)) {}
    }
}

fn config() -> ConfigBuilder {
    config_with(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
}

fn config_with(suites: &[Dtls12CipherSuite]) -> ConfigBuilder {
    Config::builder()
        .with_crypto_provider(rust_crypto::default_provider())
        .dtls12_cipher_suites(suites)
}

fn endpoints(config: impl Fn() -> ConfigBuilder, now: Instant) -> (PskClient, Dtls) {
    let client = config()
        .with_psk_client(IDENTITY.to_vec(), Arc::new(OneKey))
        .build()
        .expect("client config");
    let server = config()
        .with_psk_server(Some(b"hint".to_vec()), Arc::new(OneKey))
        .build()
        .expect("server config");
    (
        PskClient::new(Arc::new(client), now),
        Dtls::new_12_psk(Arc::new(server), now),
    )
}

/// Pass on every datagram until neither has more to send.
fn exchange(
    client: &mut PskClient,
    server: &mut Dtls,
    client_out: &mut Observed,
    server_out: &mut Observed,
) {
    loop {
        client_out.drain_client(client);
        server_out.drain_server(server);
        let to_server = std::mem::take(&mut client_out.packets);
        let to_client = std::mem::take(&mut server_out.packets);
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
        for packet in to_server {
            server.handle_packet(&packet).expect("server takes it");
            server_out.drain_server(server);
        }
        for packet in to_client {
            client.handle_packet(&packet).expect("client takes it");
            client_out.drain_client(client);
        }
    }
}

#[test]
fn connects_exchanges_data_and_closes() {
    let now = Instant::now();
    let (mut client, mut server) = endpoints(config, now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");
    // Sent once the handshake is done.
    let early = client.send_application_data(b"early").expect("queue data");
    assert_eq!(early, 5);

    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert!(client_out.connected && server_out.connected);
    server.send_application_data(b"pong").expect("server sends");
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert_eq!(server_out.app_data, [b"early"]);
    assert_eq!(client_out.app_data, [b"pong"]);

    assert!(!client.is_closing() && !client.is_closed());
    client.close().expect("close");
    assert!(client.is_closing());
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert!(client.is_closed());
    assert!(server_out.close_notify);
    let result = client.send_application_data(b"late");
    assert_eq!(result, Err(Error::ConnectionClosed));
}

/// RFC 5246, section 7.2.2, and RFC 6347, section 4.1.1.1. `refusals::dtls12::own_alert` and `sizes` have more.
#[test]
fn an_application_chooses_the_size_and_the_last_alert() {
    let now = Instant::now();
    let (mut client, mut server) = endpoints(config, now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");
    assert_eq!(client.max_data_in(100), None);
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert_eq!(client.max_data_in(100), Some(71));
    assert!(client.set_mtu(10).is_err());
    assert_eq!(client.set_mtu(100), Ok(()));

    let refused = client.close_with_alert(90);
    assert_eq!(refused, Err(Error::AlertNotToSend(90)));
    client.close_with_alert(40).expect("close");
    client_out.packets.clear();
    client_out.drain_client(&mut client);
    assert!(client.is_closed());
    let [alert] = &client_out.packets[..] else {
        panic!("one alert");
    };
    let error = SecurityError::FatalAlert { description: 40 };
    assert_eq!(server.handle_packet(alert), Err(error.into()));
}

/// Fails, as a device has that cannot have its source in a `static`.
#[derive(Debug)]
struct NoRandom;

impl SecureRandom for NoRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::OperationFailed(CryptoOperation::FillRandom))
    }
}

#[test]
fn a_client_with_a_seed_draws_nothing_from_the_provider() {
    let now = Instant::now();
    let suites = [
        Dtls12CipherSuite::PSK_AES128_CCM_8,
        // It has an exchange of keys, which only the provider of RustCrypto lets draw from elsewhere.
        Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256,
    ];
    for suite in suites {
        let config = || config_with(&[suite]);
        let provider = CryptoProvider {
            secure_random: &NoRandom,
            ..rust_crypto::default_provider()
        };
        let config_of_client = config()
            .with_crypto_provider(provider)
            .with_psk_client(IDENTITY.to_vec(), Arc::new(OneKey))
            .build()
            .expect("client config");
        let config_of_client = Arc::new(config_of_client);
        let mut without_seed = PskClient::new(config_of_client.clone(), now);
        assert!(without_seed.handle_timeout(now).is_err());

        let hello = |seed| {
            let mut client = PskClient::with_random_seed(config_of_client.clone(), seed, now);
            client.handle_timeout(now).expect("start client");
            let mut out = Observed::default();
            out.drain_client(&mut client);
            out.packets.remove(0)
        };
        assert_eq!(hello([1; 32]), hello([1; 32]));
        assert_ne!(hello([1; 32]), hello([2; 32]));

        let mut client = PskClient::with_random_seed(config_of_client.clone(), [3; 32], now);
        let (_, mut server) = endpoints(config, now);
        let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
        client.handle_timeout(now).expect("start client");
        server.handle_timeout(now).expect("start server");
        exchange(&mut client, &mut server, &mut client_out, &mut server_out);
        assert!(client_out.connected && server_out.connected, "{suite:?}");
    }
}

/// With the same seed, and the same from the server, every datagram is the same, those after the handshake too.
#[test]
fn a_seed_makes_the_whole_session() {
    let now = Instant::now();
    let suites = [
        Dtls12CipherSuite::PSK_AES128_CCM_8,
        // Each record has random bytes.
        #[cfg(feature = "cbc")]
        Dtls12CipherSuite::PSK_AES128_CBC_SHA256,
    ];
    for suite in suites {
        let session = |seed| {
            let config = || config_with(&[suite]).dangerously_set_rng_seed(1);
            let config_of_client = config()
                .with_psk_client(IDENTITY.to_vec(), Arc::new(OneKey))
                .build()
                .expect("client config");
            let mut client = PskClient::with_random_seed(Arc::new(config_of_client), seed, now);
            let (_, mut server) = endpoints(config, now);
            client.handle_timeout(now).expect("start client");
            server.handle_timeout(now).expect("start server");
            client.send_application_data(b"early").expect("queue data");
            let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
            let mut sent = Vec::new();
            for round in 0..10 {
                if round == 8 {
                    client.send_application_data(b"late").expect("send data");
                }
                client_out.drain_client(&mut client);
                for packet in client_out.packets.drain(..) {
                    server.handle_packet(&packet).expect("server takes it");
                    sent.push(packet);
                }
                server_out.drain_server(&mut server);
                for packet in server_out.packets.drain(..) {
                    client.handle_packet(&packet).expect("client takes it");
                }
            }
            assert_eq!(server_out.app_data, [&b"early"[..], b"late"], "{suite:?}");
            sent
        };
        assert_eq!(session([1; 32]), session([1; 32]), "{suite:?}");
        assert_ne!(session([1; 32]), session([2; 32]), "{suite:?}");
    }
}

#[test]
#[should_panic(expected = "requires a PSK client configuration")]
fn needs_an_identity() {
    let config = config()
        .with_psk_server(None, Arc::new(OneKey))
        .build()
        .expect("server config");
    let _ = PskClient::new(Arc::new(config), Instant::now());
}

#[test]
fn the_server_learns_the_name_that_the_client_asks_for() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    let mut without = 0;
    for name in [None, Some("lwm2m.example.org"), Some(&longest)] {
        let now = Instant::now();
        let config = || match name {
            Some(name) => config().with_server_name(name),
            None => config(),
        };
        let (mut client, mut server) = endpoints(config, now);
        let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
        client.handle_timeout(now).expect("start client");
        server.handle_timeout(now).expect("start server");
        assert_eq!(server.server_name(), None);

        // The extension has 9 bytes beside the name.
        client_out.drain_client(&mut client);
        assert_eq!(client_out.packets.len(), 1);
        let length = client_out.packets[0].len();
        match name {
            Some(name) => assert_eq!(length, without + 9 + name.len()),
            None => without = length,
        }

        exchange(&mut client, &mut server, &mut client_out, &mut server_out);
        assert!(client_out.connected && server_out.connected);
        assert_eq!(server.server_name(), name);
    }
}

#[test]
fn a_name_that_cannot_be_sent_is_refused_at_once() {
    for name in ["", "192.0.2.1", "2001:db8::1", "example.org.", "two words"] {
        let config = config()
            .with_psk_client(IDENTITY.to_vec(), Arc::new(OneKey))
            .with_server_name(name)
            .build();
        let expected = ConfigError::InvalidServerName.into();
        assert_eq!(config.err(), Some(expected), "{name}");
    }
}

/// Xorshift, so that each seed is always the same network.
struct Chance(u64);

impl Chance {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

struct Datagram {
    at: Instant,
    to_server: bool,
    data: Vec<u8>,
}

/// Datagrams get lost, arrive twice, and overtake each other, also by more
/// than the time after which they are sent again.
struct Network {
    chance: Chance,
    waiting: Vec<Datagram>,
}

impl Network {
    fn send(&mut self, now: Instant, to_server: bool, packets: &mut Vec<Vec<u8>>) {
        for data in packets.drain(..) {
            let copies = match self.chance.below(100) {
                0..15 => 0,
                15..35 => 2,
                _ => 1,
            };
            for _ in 0..copies {
                let delay = match self.chance.below(10) {
                    0 => self.chance.below(3000),
                    _ => self.chance.below(100),
                };
                let at = now + Duration::from_millis(delay);
                let data = data.clone();
                self.waiting.push(Datagram {
                    at,
                    to_server,
                    data,
                });
            }
        }
    }

    /// The next datagram that arrives until `end`.
    fn receive(&mut self, end: Instant) -> Option<Datagram> {
        let next = (0..self.waiting.len()).min_by_key(|&i| self.waiting[i].at)?;
        (self.waiting[next].at <= end).then(|| self.waiting.remove(next))
    }
}

#[test]
fn connects_over_a_network_that_loses_repeats_and_reorders() {
    connects_over_bad_networks(patient);
}

/// Every message of more than some bytes needs several datagrams.
#[test]
fn connects_with_fragments_over_a_network_that_loses_repeats_and_reorders() {
    connects_over_bad_networks(|| patient().mtu(80));
}

#[test]
fn connects_with_little_memory_over_a_network_that_loses_repeats_and_reorders() {
    connects_over_bad_networks(|| patient().mtu(100).max_queue_rx(5).max_queue_rx_bytes(2048));
}

/// Bad luck does not end the handshake.
fn patient() -> ConfigBuilder {
    config()
        .flight_retries(30)
        .handshake_timeout(Duration::from_secs(24 * 60 * 60))
}

fn connects_over_bad_networks(config: fn() -> ConfigBuilder) {
    for seed in 1..=200 {
        connects_over_bad_network(config, seed);
    }
}

fn connects_over_bad_network(config: fn() -> ConfigBuilder, seed: u64) {
    let mut now = Instant::now();
    let seeded = || config().dangerously_set_rng_seed(seed);
    let (mut client, mut server) = endpoints(seeded, now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    let mut network = Network {
        chance: Chance(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
        waiting: Vec::new(),
    };
    let mut next_message = now;

    for _ in 0..5000 {
        client.handle_timeout(now).expect("client in time");
        server.handle_timeout(now).expect("server in time");
        client_out.drain_client(&mut client);
        server_out.drain_server(&mut server);
        assert!(client_out.timeout > Some(now) && server_out.timeout > Some(now));
        // DTLS does not send application data again, so the test does.
        let send_message = now >= next_message;
        if send_message {
            next_message = now + Duration::from_millis(500);
        }
        if send_message && client_out.connected {
            client.send_application_data(b"ping").expect("client sends");
            client_out.drain_client(&mut client);
        }
        if send_message && server_out.connected {
            server.send_application_data(b"pong").expect("server sends");
            server_out.drain_server(&mut server);
        }
        network.send(now, true, &mut client_out.packets);
        network.send(now, false, &mut server_out.packets);

        if !client_out.app_data.is_empty() && !server_out.app_data.is_empty() {
            assert!(client_out.connected && server_out.connected);
            assert!(client_out.app_data.iter().all(|data| data == b"pong"));
            assert!(server_out.app_data.iter().all(|data| data == b"ping"));
            return;
        }

        let deadline = client_out.timeout.min(server_out.timeout).expect("polled");
        let deadline = deadline.min(now + Duration::from_millis(500));
        match network.receive(deadline) {
            Some(datagram) => {
                now = now.max(datagram.at);
                client.handle_timeout(now).expect("client in time");
                server.handle_timeout(now).expect("server in time");
                client_out.drain_client(&mut client);
                server_out.drain_server(&mut server);
                if datagram.to_server {
                    server
                        .handle_packet(&datagram.data)
                        .expect("server takes it");
                } else {
                    client
                        .handle_packet(&datagram.data)
                        .expect("client takes it");
                }
                client_out.drain_client(&mut client);
                server_out.drain_server(&mut server);
                assert!(client_out.timeout > Some(now) && server_out.timeout > Some(now));
            }
            // Waiting for no longer than they say always gets on.
            None => now = deadline,
        }
    }
    panic!("no data both ways with seed {seed}: {client:?}, {server:?}");
}

fn record(content_type: u8, epoch: u8, seq: u8, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type, 0xfe, 0xfd, 0, epoch, 0, 0, 0, 0, 0, seq];
    out.extend((fragment.len() as u16).to_be_bytes());
    out.extend(fragment);
    out
}

/// A whole handshake message in a record of its own.
fn message(kind: u8, epoch: u8, message_seq: u8, body: &[u8]) -> Vec<u8> {
    let length = &(body.len() as u32).to_be_bytes()[1..];
    let mut out = vec![kind];
    out.extend(length);
    out.extend([0, message_seq, 0, 0, 0]);
    out.extend(length);
    out.extend(body);
    record(22, epoch, 50 + 2 * message_seq, &out)
}

const DTLS_1_0: [u8; 2] = [0xfe, 0xff];
const DTLS_1_2: [u8; 2] = [0xfe, 0xfd];
const PSK_AES128_CCM_8: u16 = 0xc0a8;

fn server_hello(version: [u8; 2], suite: u16, compression: u8, ems: bool) -> Vec<u8> {
    let mut out = version.to_vec();
    out.extend([2; 32]);
    out.push(0);
    out.extend(suite.to_be_bytes());
    out.push(compression);
    // Extended master secret, and an empty renegotiation_info
    if ems {
        out.extend([0, 9, 0, 23, 0, 0]);
    } else {
        out.extend([0, 5]);
    }
    out.extend([0xff, 1, 0, 1, 0]);
    out
}

/// A client that has sent its ClientHello.
fn waiting_client(config: fn() -> ConfigBuilder) -> PskClient {
    let now = Instant::now();
    let (mut client, _) = endpoints(config, now);
    client.handle_timeout(now).expect("start");
    Observed::default().drain_client(&mut client);
    client
}

fn error_for(config: fn() -> ConfigBuilder, server_hello: &[u8]) -> SecurityError {
    let result = waiting_client(config).handle_packet(&message(2, 0, 0, server_hello));
    match result {
        Err(Error::SecurityError(error)) => error,
        other => panic!("not refused for its security: {other:?}"),
    }
}

#[test]
fn accepts_what_it_offered() {
    let hello = server_hello(DTLS_1_2, PSK_AES128_CCM_8, 0, true);
    waiting_client(config)
        .handle_packet(&message(2, 0, 0, &hello))
        .expect("what was offered");
}

#[test]
fn refuses_another_version() {
    let error = error_for(config, &server_hello(DTLS_1_0, PSK_AES128_CCM_8, 0, true));
    assert!(matches!(error, SecurityError::UnsupportedServerVersion(_)));
}

#[test]
fn refuses_compression() {
    let error = error_for(config, &server_hello(DTLS_1_2, PSK_AES128_CCM_8, 1, true));
    assert!(matches!(
        error,
        SecurityError::UnsupportedServerCompression(_)
    ));
}

#[test]
fn refuses_a_server_without_extended_master_secret() {
    let error = error_for(config, &server_hello(DTLS_1_2, PSK_AES128_CCM_8, 0, false));
    assert_eq!(error, SecurityError::ExtendedMasterSecretNotNegotiated);
}

#[test]
fn refuses_a_suite_that_was_not_offered() {
    // ECDHE_PSK_CHACHA20_POLY1305_SHA256 fits a pre-shared key too.
    let error = error_for(config, &server_hello(DTLS_1_2, 0xccac, 0, true));
    assert!(matches!(
        error,
        SecurityError::ServerSelectedDisallowedCipherSuite(_)
    ));

    // NULL_WITH_NULL_NULL and PSK_WITH_AES_128_CBC_SHA
    for suite in [0x0000, 0x008c] {
        let error = error_for(config, &server_hello(DTLS_1_2, suite, 0, true));
        assert_eq!(error, SecurityError::ServerSelectedUnknownCipherSuite);
    }
}

/// The configuration allows it, but the server would show a certificate that
/// nobody checks, and need not know the key.
#[test]
fn refuses_a_suite_without_the_pre_shared_key() {
    fn with_certificate_suite() -> ConfigBuilder {
        config_with(&[
            Dtls12CipherSuite::PSK_AES128_CCM_8,
            Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
        ])
    }

    let error = error_for(
        with_certificate_suite,
        &server_hello(DTLS_1_2, 0xc02b, 0, true),
    );
    assert!(matches!(
        error,
        SecurityError::ServerSelectedIncompatibleCipherSuite(_)
    ));
}

#[test]
fn a_server_with_another_key_never_connects() {
    struct OtherKey;

    impl PskResolver for OtherKey {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(b"another key 1234".to_vec())
        }
    }

    let now = Instant::now();
    let (mut client, _) = endpoints(config, now);
    let server = config()
        .with_psk_server(None, Arc::new(OtherKey))
        .build()
        .expect("server config");
    let mut server = Dtls::new_12_psk(Arc::new(server), now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");
    for _ in 0..10 {
        client_out.drain_client(&mut client);
        server_out.drain_server(&mut server);
        for packet in client_out.packets.drain(..) {
            let _ = server.handle_packet(&packet);
        }
        for packet in server_out.packets.drain(..) {
            let _ = client.handle_packet(&packet);
        }
    }
    assert!(!client_out.connected && !server_out.connected);
}

#[test]
fn a_finished_without_the_key_never_connects() {
    for length in [0, 1, 11, 12, 13, 48] {
        for epoch in [0, 1] {
            for finished_first in [false, true] {
                let mut client = waiting_client(config);
                let hello = server_hello(DTLS_1_2, PSK_AES128_CCM_8, 0, true);
                client
                    .handle_packet(&message(2, 0, 0, &hello))
                    .expect("ServerHello");
                client
                    .handle_packet(&message(14, 0, 1, &[]))
                    .expect("ServerHelloDone");
                let finished = message(20, epoch, 2, &vec![0; length]);
                let mut forged = [record(20, 0, 53, &[1]), finished];
                if finished_first {
                    forged.reverse();
                }
                for datagram in forged {
                    let _ = client.handle_packet(&datagram);
                }
                let mut observed = Observed::default();
                observed.drain_client(&mut client);
                assert!(!observed.connected);
            }
        }
    }
}

/// Before there are keys an alert ends the handshake, as nothing better is
/// known. With them, one that is not encrypted may come from anybody.
#[test]
fn ignores_plaintext_alerts_once_there_are_keys() {
    let now = Instant::now();
    let (mut client, mut server) = endpoints(config, now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert!(client_out.connected && server_out.connected);

    // Fatal handshake_failure, and close_notify
    for (seq, alert) in [(200, [2, 40]), (201, [1, 0])] {
        client
            .handle_packet(&record(21, 0, seq, &alert))
            .expect("ignore the alert");
        client_out.drain_client(&mut client);
        assert!(!client_out.close_notify);
    }
    server.send_application_data(b"pong").expect("server sends");
    client.send_application_data(b"ping").expect("client sends");
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert_eq!(client_out.app_data, [b"pong"]);
    assert_eq!(server_out.app_data, [b"ping"]);
}

/// Forged ChangeCipherSpec records arrive before most of the server's flight,
/// whose first fragment comes last.
#[test]
fn connects_after_forged_change_cipher_specs() {
    fn small() -> ConfigBuilder {
        patient().mtu(80).max_queue_rx_bytes(4096)
    }

    // One with nearly all of the memory, one as it should be, and more than
    // the queue can hold.
    for (count, body) in [(1, vec![1; 3500]), (1, vec![1]), (40, vec![1])] {
        let mut now = Instant::now();
        let (mut client, mut server) = endpoints(small, now);
        let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
        let mut forged = false;
        for _ in 0..40 {
            client.handle_timeout(now).expect("client in time");
            server.handle_timeout(now).expect("server in time");
            client_out.drain_client(&mut client);
            for packet in client_out.packets.drain(..) {
                server.handle_packet(&packet).expect("server takes it");
            }
            server_out.drain_server(&mut server);
            if server_out.packets.len() > 1 {
                server_out.packets.rotate_left(1);
            }
            for packet in server_out.packets.drain(..) {
                client.handle_packet(&packet).expect("client takes it");
                const HELLO_VERIFY_REQUEST: u8 = 3;
                if !forged && packet[13] != HELLO_VERIFY_REQUEST {
                    forged = true;
                    for seq in 0..count {
                        client
                            .handle_packet(&record(20, 0, seq, &body))
                            .expect("client drops or keeps it");
                    }
                }
            }
            client_out.drain_client(&mut client);
            if client_out.connected {
                break;
            }
            now += Duration::from_secs(3);
        }
        assert!(forged);
        assert!(
            client_out.connected,
            "{count} of {} bytes: {client:?}",
            body.len()
        );
    }
}
