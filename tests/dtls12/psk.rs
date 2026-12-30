//! DTLS 1.2 PSK handshake tests.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::crypto::{Dtls12CipherSuite, NamedGroup};
use dtls::{Config, Dtls, Error, ProtocolVersion, PskResolver, SecurityError};

use crate::common::{deliver_packets, drain_outputs};
use crate::ossl_helper::{DtlsEvent, OsslDtlsImpl};

const PSK_IDENTITY: &[u8] = b"test-device";
const PSK_KEY: &[u8] = b"0123456789abcdef"; // 16 bytes

/// Simple PSK resolver that returns a fixed key for a known identity.
struct FixedPsk {
    identity: Vec<u8>,
    key: Vec<u8>,
}

impl PskResolver for FixedPsk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        if identity == self.identity {
            Some(self.key.clone())
        } else {
            None
        }
    }
}

const PSK_SUITES: &[Dtls12CipherSuite] = &[
    #[cfg(feature = "rust-crypto")]
    Dtls12CipherSuite::PSK_AES128_CCM_8,
    Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256,
];

#[test]
fn dtls12_psk_self_handshake() {
    for &suite in PSK_SUITES {
        self_handshake(suite);
    }
}

#[test]
fn dtls12_psk_server_learns_the_name_that_the_client_asks_for() {
    for &suite in PSK_SUITES {
        let resolver = Arc::new(FixedPsk {
            identity: PSK_IDENTITY.to_vec(),
            key: PSK_KEY.to_vec(),
        });
        let client = Config::builder()
            .with_crypto_provider(psk_provider(&[suite]))
            .with_psk_client(PSK_IDENTITY.to_vec(), resolver)
            .with_psk_server_name("leshan.example.org")
            .build()
            .expect("build PSK client config");
        let (_, server) = psk_configs_for_suite(suite);
        let now = Instant::now();
        let mut client = Dtls::new_12_psk(Arc::new(client), now);
        client.set_active(true);
        let mut server = Dtls::new_12_psk(server, now);

        let (mut client_connected, mut server_connected) = (false, false);
        for _ in 0..10 {
            client.handle_timeout(now).unwrap();
            server.handle_timeout(now).unwrap();
            let client_out = drain_outputs(&mut client);
            client_connected |= client_out.connected;
            deliver_packets(&client_out.packets, &mut server);
            let server_out = drain_outputs(&mut server);
            server_connected |= server_out.connected;
            deliver_packets(&server_out.packets, &mut client);
        }
        assert!(client_connected && server_connected, "{suite:?}");
        assert_eq!(server.server_name(), Some("leshan.example.org"));
        assert_eq!(client.server_name(), None);
    }
}

fn self_handshake(suite: Dtls12CipherSuite) {
    let _ = env_logger::try_init();

    let (client_config, server_config) = psk_configs_for_suite(suite);
    let now = Instant::now();

    let mut client = Dtls::new_12_psk(client_config, now);
    client.set_active(true);

    let mut server = Dtls::new_12_psk(server_config, now);
    server.set_active(false);

    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..60 {
        client.handle_timeout(Instant::now()).unwrap();
        server.handle_timeout(Instant::now()).unwrap();

        // Drain client → server
        let client_out = drain_outputs(&mut client);
        if client_out.connected {
            client_connected = true;
        }
        deliver_packets(&client_out.packets, &mut server);

        // Drain server → client
        let server_out = drain_outputs(&mut server);
        if server_out.connected {
            server_connected = true;
        }
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }
    }

    assert!(client_connected, "PSK client should connect ({suite:?})");
    assert!(server_connected, "PSK server should connect ({suite:?})");
}

/// Returns (client_config, server_config) for PSK tests.
fn psk_configs_for_suite(suite: Dtls12CipherSuite) -> (Arc<Config>, Arc<Config>) {
    let identity = PSK_IDENTITY.to_vec();
    let key = PSK_KEY.to_vec();

    let resolver = Arc::new(FixedPsk {
        identity: identity.clone(),
        key,
    });

    let provider = psk_provider(&[suite]);

    let client = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_client(identity, resolver.clone())
            .build()
            .expect("build PSK client config"),
    );

    let server = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .with_psk_server(Some(b"hint".to_vec()), resolver)
            .build()
            .expect("build PSK server config"),
    );

    (client, server)
}

fn psk_provider(suites: &[Dtls12CipherSuite]) -> dtls::crypto::CryptoProvider {
    let mut provider = match suites {
        #[cfg(feature = "rust-crypto")]
        suites if suites.contains(&Dtls12CipherSuite::PSK_AES128_CCM_8) => {
            dtls::crypto::rust_crypto::default_provider()
        }
        _ => Config::default().crypto_provider().clone(),
    };
    let selected: Vec<_> = provider
        .cipher_suites
        .iter()
        .copied()
        .filter(|cs| suites.contains(&cs.suite()))
        .collect();
    assert_eq!(
        selected.len(),
        suites.len(),
        "missing PSK suite in provider"
    );
    provider.cipher_suites = Box::leak(selected.into_boxed_slice());
    provider
}

#[test]
fn dtls12_psk_application_data_roundtrip() {
    for &suite in PSK_SUITES {
        application_data_roundtrip(suite);
    }
}

fn application_data_roundtrip(suite: Dtls12CipherSuite) {
    let _ = env_logger::try_init();

    let (client_config, server_config) = psk_configs_for_suite(suite);
    let now = Instant::now();

    let mut client = Dtls::new_12_psk(client_config, now);
    client.set_active(true);

    let mut server = Dtls::new_12_psk(server_config, now);
    server.set_active(false);

    // Complete handshake
    for _ in 0..60 {
        client.handle_timeout(Instant::now()).unwrap();
        server.handle_timeout(Instant::now()).unwrap();

        let co = drain_outputs(&mut client);
        deliver_packets(&co.packets, &mut server);

        let so = drain_outputs(&mut server);
        deliver_packets(&so.packets, &mut client);

        if co.connected || so.connected {
            // One more round to let both sides finish
            client.handle_timeout(Instant::now()).unwrap();
            server.handle_timeout(Instant::now()).unwrap();

            let co2 = drain_outputs(&mut client);
            deliver_packets(&co2.packets, &mut server);

            let so2 = drain_outputs(&mut server);
            deliver_packets(&so2.packets, &mut client);
            break;
        }
    }

    // Send data client → server
    let payload = b"Hello from PSK client!";
    client
        .send_application_data(payload)
        .expect("send app data");

    let co = drain_outputs(&mut client);
    deliver_packets(&co.packets, &mut server);

    let so = drain_outputs(&mut server);
    assert!(
        so.app_data.iter().any(|d| d == payload),
        "Server should receive client's application data"
    );

    // Send data server → client
    let reply = b"Hello from PSK server!";
    server.send_application_data(reply).expect("send app data");

    let so = drain_outputs(&mut server);
    deliver_packets(&so.packets, &mut client);

    let co = drain_outputs(&mut client);
    assert!(
        co.app_data.iter().any(|d| d == reply),
        "Client should receive server's application data"
    );
}

/// The server refuses a client when a whole number of these has passed since its key exchange.
const REFUSAL_DELAY: Duration = Duration::from_millis(100);
/// A fatal decrypt_error.
const DECRYPT_ERROR: [u8; 2] = [2, 51];

/// A server that knows only [`PSK_IDENTITY`], and a client with these credentials.
fn endpoints(suite: Dtls12CipherSuite, identity: &[u8], key: &[u8], now: Instant) -> (Dtls, Dtls) {
    let resolver = Arc::new(FixedPsk {
        identity: identity.to_vec(),
        key: key.to_vec(),
    });
    let client = Config::builder()
        .with_crypto_provider(psk_provider(&[suite]))
        .with_psk_client(identity.to_vec(), resolver)
        .ignore_unprotected_alerts(false)
        .build()
        .expect("build PSK client config");
    let (_, server) = psk_configs_for_suite(suite);
    let mut client = Dtls::new_12_psk(Arc::new(client), now);
    client.set_active(true);
    let mut server = Dtls::new_12_psk(server, now);
    client.handle_timeout(now).unwrap();
    server.handle_timeout(now).unwrap();
    (client, server)
}

/// The datagram with which the handshake of the client would be done, which the server has not got.
fn last_flight(client: &mut Dtls, server: &mut Dtls) -> Vec<u8> {
    for _ in 0..2 {
        deliver_packets(&drain_outputs(client).packets, server);
        deliver_packets(&drain_outputs(server).packets, client);
    }
    let packets = drain_outputs(client).packets;
    let [packet] = &packets[..] else {
        panic!("{} datagrams", packets.len());
    };
    packet.clone()
}

/// The same flight before its Finished, which is encrypted, and that by itself.
fn split_finished(flight: &[u8]) -> (&[u8], &[u8]) {
    let mut at = 0;
    while flight[at + 3..at + 5] == [0, 0] {
        at += 13 + usize::from(u16::from_be_bytes([flight[at + 11], flight[at + 12]]));
    }
    assert_eq!(flight[at], 22);
    flight.split_at(at)
}

/// What the alerts are, of datagrams that have one each, not encrypted, and nothing else.
fn alerts(packets: &[Vec<u8>]) -> Vec<[u8; 2]> {
    let packets = packets.iter();
    packets
        .map(|packet| {
            assert_eq!(packet[..5], [21, 0xfe, 0xfd, 0, 0]);
            assert_eq!(packet.len(), 15);
            [packet[13], packet[14]]
        })
        .collect()
}

#[test]
fn an_unknown_identity_and_a_wrong_key_get_the_same_alert_at_the_same_time() {
    for &suite in PSK_SUITES {
        for (identity, key) in [
            (&b"stranger"[..], PSK_KEY),
            (PSK_IDENTITY, &b"another key of 1"[..]),
        ] {
            let start = Instant::now();
            let (mut client, mut server) = endpoints(suite, identity, key, start);
            let flight = last_flight(&mut client, &mut server);
            server.handle_packet(&flight).unwrap();
            let output = drain_outputs(&mut server);
            assert!(!output.connected && output.packets.is_empty());
            assert_eq!(server.peer_psk_identity(), None);
            let due = start + REFUSAL_DELAY;
            assert_eq!(output.timeout, Some(due));
            server
                .handle_timeout(due - Duration::from_nanos(1))
                .unwrap();
            assert!(drain_outputs(&mut server).packets.is_empty());
            server.handle_timeout(due).unwrap();
            let output = drain_outputs(&mut server);
            assert_eq!(alerts(&output.packets), [DECRYPT_ERROR]);
            let refused = SecurityError::FatalAlert { description: 51 };
            let result = client.handle_packet(&output.packets[0]);
            assert_eq!(result, Err(Error::SecurityError(refused)));

            // Once for each time that the client tries, and nothing else until the time is over
            let mut now = due;
            for _ in 0..3 {
                now += Duration::from_secs(1);
                server.handle_timeout(now).unwrap();
                assert!(drain_outputs(&mut server).packets.is_empty());
                server.handle_packet(&flight).unwrap();
                server.handle_packet(&flight).unwrap();
                assert!(drain_outputs(&mut server).packets.is_empty());
                now += REFUSAL_DELAY;
                server.handle_timeout(now).unwrap();
                let told = alerts(&drain_outputs(&mut server).packets);
                assert_eq!(told, [DECRYPT_ERROR]);
            }
            let end = drain_outputs(&mut server).timeout.unwrap();
            assert!(end > now + Duration::from_secs(10));
            assert!(matches!(server.handle_timeout(end), Err(Error::Timeout(_))));
        }
    }
}

/// The Finished comes before the keys of the server, and cannot be read with them. The client sends it again.
#[test]
fn a_datagram_that_waited_and_cannot_be_read_counts_as_lost() {
    for &suite in PSK_SUITES {
        let start = Instant::now();
        let (mut client, mut server) = endpoints(suite, PSK_IDENTITY, PSK_KEY, start);
        let flight = last_flight(&mut client, &mut server);
        let (plain, finished) = split_finished(&flight);
        let mut damaged = finished.to_vec();
        *damaged.last_mut().expect("a byte") ^= 1;
        server.handle_packet(&damaged).unwrap();
        server.handle_packet(plain).unwrap();
        for steps in 1..5 {
            assert!(drain_outputs(&mut server).packets.is_empty());
            server
                .handle_timeout(start + REFUSAL_DELAY * steps)
                .unwrap();
        }
        assert!(drain_outputs(&mut server).packets.is_empty());
        server.handle_packet(finished).unwrap();
        assert!(drain_outputs(&mut server).connected);
    }
}

/// What takes the server long before it gets the Finished does not show, if it is less than a step.
#[test]
fn the_time_of_the_alert_counts_from_the_key_exchange() {
    let ms = Duration::from_millis;
    for &suite in PSK_SUITES {
        for (finished_after, told_after) in [(0, 100), (30, 100), (99, 100), (100, 200), (250, 300)]
        {
            let start = Instant::now();
            let (mut client, mut server) = endpoints(suite, PSK_IDENTITY, b"wrong", start);
            let flight = last_flight(&mut client, &mut server);
            let (plain, finished) = split_finished(&flight);
            // Not from the start of the handshake
            let start = start + ms(77);
            server.handle_timeout(start).unwrap();
            server.handle_packet(plain).unwrap();
            assert!(drain_outputs(&mut server).packets.is_empty());
            server.handle_timeout(start + ms(finished_after)).unwrap();
            server.handle_packet(finished).unwrap();
            let output = drain_outputs(&mut server);
            assert!(output.packets.is_empty());
            assert_eq!(output.timeout, Some(start + ms(told_after)));
            server.handle_timeout(start + ms(told_after)).unwrap();
            let told = alerts(&drain_outputs(&mut server).packets);
            assert_eq!(told, [DECRYPT_ERROR]);
        }
    }
}

#[test]
fn a_forged_finished_in_a_session_gets_no_alert() {
    for &suite in PSK_SUITES {
        let start = Instant::now();
        let (mut client, mut server) = endpoints(suite, PSK_IDENTITY, PSK_KEY, start);
        let flight = last_flight(&mut client, &mut server);
        let (_, finished) = split_finished(&flight);
        server.handle_packet(&flight).unwrap();
        assert!(drain_outputs(&mut server).connected);
        let mut forged = finished.to_vec();
        // With a number that the server has not seen
        forged[10] = 9;
        server.handle_packet(&forged).unwrap();
        assert!(drain_outputs(&mut server).packets.is_empty());
        server.handle_timeout(start + REFUSAL_DELAY).unwrap();
        assert!(drain_outputs(&mut server).packets.is_empty());
    }
}

/// The same datagram, from a client whose version is this one.
fn of_version(hello: &[u8], version: [u8; 2]) -> Vec<u8> {
    let mut hello = hello.to_vec();
    for at in [1, 25] {
        hello[at..at + 2].copy_from_slice(&version);
    }
    hello
}

#[test]
fn a_client_with_a_higher_version_gets_1_2() {
    // An older one does not
    for (version, taken) in [
        ([0xfe, 0xfc], true),
        ([0xfe, 0], true),
        ([0xfe, 0xff], false),
    ] {
        let now = Instant::now();
        let suite = PSK_SUITES[0];
        let (mut client, mut server) = endpoints(suite, PSK_IDENTITY, PSK_KEY, now);
        let hello = of_version(&drain_outputs(&mut client).packets[0], version);
        server.handle_packet(&hello).unwrap();
        if !taken {
            let output = drain_outputs(&mut server);
            assert_eq!(output.packets.len(), 1);
            let alert = &output.packets[0];
            assert_eq!(alert[..3], [21, 0xfe, 0xff], "of DTLS 1.0");
            assert_eq!(alert[13..], [2, 70], "protocol_version");
            let error = SecurityError::UnsupportedClientVersion(ProtocolVersion::DTLS1_0);
            assert_eq!(output.refused, Some(error));
            assert!(!output.connected);
            assert!(!server.is_closed());
            continue;
        }
        deliver_packets(&drain_outputs(&mut server).packets, &mut client);
        let hello = of_version(&drain_outputs(&mut client).packets[0], version);
        server.handle_packet(&hello).unwrap();
        let answer = drain_outputs(&mut server).packets.remove(0);
        // A ServerHello with DTLS 1.2
        assert_eq!((answer[13], &answer[25..27]), (2, &[0xfe, 0xfd][..]));
    }
}

#[test]
fn a_forged_finished_does_not_keep_the_right_one_out() {
    for &suite in PSK_SUITES {
        // The right one is there before the server says anything, or after that
        for wait in [REFUSAL_DELAY / 2, REFUSAL_DELAY * 2] {
            let start = Instant::now();
            let (mut client, mut server) = endpoints(suite, PSK_IDENTITY, PSK_KEY, start);
            let flight = last_flight(&mut client, &mut server);
            let (plain, finished) = split_finished(&flight);
            let mut forged = finished.to_vec();
            *forged.last_mut().unwrap() ^= 1;
            server.handle_packet(plain).unwrap();
            server.handle_packet(&forged).unwrap();
            assert!(drain_outputs(&mut server).packets.is_empty());
            server.handle_timeout(start + wait).unwrap();
            let told = alerts(&drain_outputs(&mut server).packets);
            assert_eq!(told.is_empty(), wait < REFUSAL_DELAY);

            server.handle_packet(finished).unwrap();
            let output = drain_outputs(&mut server);
            assert!(output.connected);
            deliver_packets(&output.packets, &mut client);
            assert!(drain_outputs(&mut client).connected);
            // Nothing comes later
            server
                .handle_timeout(start + Duration::from_secs(5))
                .unwrap();
            assert!(drain_outputs(&mut server).packets.is_empty());
        }
    }
}

#[test]
fn data_of_another_session_is_no_wrong_finished() {
    for &suite in PSK_SUITES {
        let start = Instant::now();
        let (mut client, mut server) = endpoints(suite, PSK_IDENTITY, PSK_KEY, start);
        let flight = last_flight(&mut client, &mut server);
        let (plain, finished) = split_finished(&flight);
        server.handle_packet(plain).unwrap();
        let mut data = finished.to_vec();
        data[0] = 23;
        server.handle_packet(&data).unwrap();
        drain_outputs(&mut server);
        server.handle_timeout(start + REFUSAL_DELAY).unwrap();
        assert!(drain_outputs(&mut server).packets.is_empty());
    }
}

#[test]
fn psk_valid_identity_succeeds() {
    let _ = env_logger::try_init();

    struct AlwaysPassResolver;
    impl PskResolver for AlwaysPassResolver {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(vec![0u8; 32])
        }
    }

    let server_config = dtls::Config::builder()
        .with_psk_server(None, Arc::new(AlwaysPassResolver))
        .build()
        .expect("server config should build");
    let mut server = Dtls::new_12_psk(Arc::new(server_config), Instant::now());

    let client_config = dtls::Config::builder()
        .with_psk_client(b"test_identity".to_vec(), Arc::new(AlwaysPassResolver))
        .build()
        .expect("client config should build");
    let mut client = Dtls::new_12_psk(Arc::new(client_config), Instant::now());
    client.set_active(true);

    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..60 {
        client.handle_timeout(Instant::now()).unwrap();
        server.handle_timeout(Instant::now()).unwrap();

        let co = drain_outputs(&mut client);
        if co.connected {
            client_connected = true;
        }
        deliver_packets(&co.packets, &mut server);

        let so = drain_outputs(&mut server);
        if so.connected {
            server_connected = true;
        }
        deliver_packets(&so.packets, &mut client);

        if client_connected && server_connected {
            break;
        }
    }

    assert!(client_connected, "PSK client should connect");
    assert!(server_connected, "PSK server should connect");
}

/// Runs a PSK handshake and returns whether both sides connected.
fn psk_handshake_connects(client_config: Arc<Config>, server_config: Arc<Config>) -> bool {
    let now = Instant::now();

    let mut client = Dtls::new_12_psk(client_config, now);
    client.set_active(true);

    let mut server = Dtls::new_12_psk(server_config, now);
    server.set_active(false);

    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..60 {
        if client.handle_timeout(Instant::now()).is_err()
            || server.handle_timeout(Instant::now()).is_err()
        {
            return false;
        }

        let client_out = drain_outputs(&mut client);
        client_connected |= client_out.connected;
        deliver_packets(&client_out.packets, &mut server);

        let server_out = drain_outputs(&mut server);
        server_connected |= server_out.connected;
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            return true;
        }
    }
    false
}

fn psk_configs_with_groups(
    suites: &[Dtls12CipherSuite],
    client_groups: &[NamedGroup],
    server_groups: &[NamedGroup],
) -> (Arc<Config>, Arc<Config>) {
    let identity = b"test-device".to_vec();
    let resolver = Arc::new(FixedPsk {
        identity: identity.clone(),
        key: b"0123456789abcdef".to_vec(),
    });

    let provider = psk_provider(suites);

    let client = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .kx_groups(client_groups)
            .with_psk_client(identity, resolver.clone())
            .build()
            .expect("build PSK client config"),
    );
    let server = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .kx_groups(server_groups)
            .with_psk_server(None, resolver)
            .build()
            .expect("build PSK server config"),
    );
    (client, server)
}

#[cfg(feature = "rust-crypto")]
#[test]
fn ecdhe_psk_falls_back_to_plain_psk_without_common_group() {
    let _ = env_logger::try_init();

    // ECDHE_PSK is preferred, but the peers share no ECDHE group, so the server
    // must choose a plain PSK suite instead.
    let (client, server) = psk_configs_with_groups(
        &[
            Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256,
            Dtls12CipherSuite::PSK_AES128_CCM_8,
        ],
        &[NamedGroup::X25519],
        &[NamedGroup::Secp256r1],
    );

    assert!(
        psk_handshake_connects(client, server),
        "handshake should fall back to a plain PSK suite"
    );
}

#[test]
fn ecdhe_psk_only_fails_without_common_group() {
    let _ = env_logger::try_init();

    let (client, server) = psk_configs_with_groups(
        &[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256],
        &[NamedGroup::X25519],
        &[NamedGroup::Secp256r1],
    );

    assert!(
        !psk_handshake_connects(client, server),
        "ECDHE_PSK alone cannot connect without a common group"
    );
}

#[test]
fn ecdhe_psk_connects_with_common_group() {
    let _ = env_logger::try_init();

    let (client, server) = psk_configs_with_groups(
        &[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256],
        &[NamedGroup::X25519, NamedGroup::Secp256r1],
        &[NamedGroup::Secp256r1],
    );

    assert!(psk_handshake_connects(client, server));
}

/// OpenSSL's cipher-list name for a PSK suite.
fn ossl_cipher(suite: Dtls12CipherSuite) -> &'static str {
    match suite {
        // OpenSSL 3 only offers CCM_8 (an 8-byte tag) at security level 0
        Dtls12CipherSuite::PSK_AES128_CCM_8 => "PSK-AES128-CCM8:@SECLEVEL=0",
        Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256 => "ECDHE-PSK-CHACHA20-POLY1305",
        _ => panic!("no OpenSSL name for {suite:?}"),
    }
}

#[test]
fn dtls12_psk_dtls_rs_client_vs_ossl_server() {
    let _ = env_logger::try_init();

    for &suite in PSK_SUITES {
        let (client_config, _) = psk_configs_for_suite(suite);

        let mut server = OsslDtlsImpl::new_psk(ossl_cipher(suite), PSK_IDENTITY, PSK_KEY)
            .expect("create OpenSSL PSK server");
        server.set_active(false);

        let mut client = Dtls::new_12_psk(client_config, Instant::now());
        client.set_active(true);

        let mut server_events = VecDeque::new();
        let mut client_connected = false;
        let mut server_connected = false;

        for _ in 0..60 {
            client.handle_timeout(Instant::now()).unwrap();
            let client_out = drain_outputs(&mut client);
            client_connected |= client_out.connected;
            for packet in &client_out.packets {
                server
                    .handle_receive(packet, &mut server_events)
                    .expect("OpenSSL server failed to handle client packet");
            }

            while let Some(event) = server_events.pop_front() {
                if let DtlsEvent::Connected = event {
                    server_connected = true;
                }
            }

            while let Some(datagram) = server.poll_datagram() {
                client
                    .handle_packet(&datagram)
                    .expect("Client failed to handle server packet");
            }

            if client_connected && server_connected {
                break;
            }
        }

        assert!(
            client_connected,
            "dtls-rs client should connect ({suite:?})"
        );
        assert!(
            server_connected,
            "OpenSSL server should connect ({suite:?})"
        );

        // Application data in both directions checks the derived record keys
        client
            .send_application_data(b"ping")
            .expect("send app data");
        for packet in drain_outputs(&mut client).packets {
            server
                .handle_receive(&packet, &mut server_events)
                .expect("OpenSSL server failed to handle app data");
        }
        assert!(
            server_events
                .iter()
                .any(|e| matches!(e, DtlsEvent::Data(d) if d == b"ping")),
            "OpenSSL server should receive client's application data ({suite:?})"
        );

        server.handle_input(b"pong").expect("OpenSSL send app data");
        while let Some(datagram) = server.poll_datagram() {
            client
                .handle_packet(&datagram)
                .expect("Client failed to handle app data");
        }
        assert!(
            drain_outputs(&mut client)
                .app_data
                .iter()
                .any(|d| d == b"pong"),
            "dtls-rs client should receive server's application data ({suite:?})"
        );
    }
}

#[test]
fn dtls12_psk_ossl_client_vs_dtls_rs_server() {
    let _ = env_logger::try_init();

    for &suite in PSK_SUITES {
        let (_, server_config) = psk_configs_for_suite(suite);

        let mut client = OsslDtlsImpl::new_psk(ossl_cipher(suite), PSK_IDENTITY, PSK_KEY)
            .expect("create OpenSSL PSK client");
        client.set_active(true);

        let mut server = Dtls::new_12_psk(server_config, Instant::now());
        server.set_active(false);

        let mut client_events = VecDeque::new();
        let mut client_connected = false;
        let mut server_connected = false;

        for _ in 0..60 {
            server.handle_timeout(Instant::now()).unwrap();
            client.handle_handshake(&mut client_events).unwrap();

            while let Some(datagram) = client.poll_datagram() {
                server
                    .handle_packet(&datagram)
                    .expect("Server failed to handle client packet");
            }

            let server_out = drain_outputs(&mut server);
            server_connected |= server_out.connected;
            for packet in &server_out.packets {
                client
                    .handle_receive(packet, &mut client_events)
                    .expect("OpenSSL client failed to handle server packet");
            }

            while let Some(event) = client_events.pop_front() {
                if let DtlsEvent::Connected = event {
                    client_connected = true;
                }
            }

            while let Some(datagram) = client.poll_datagram() {
                server
                    .handle_packet(&datagram)
                    .expect("Server failed to handle client packet");
            }

            if client_connected && server_connected {
                break;
            }
        }

        assert!(
            client_connected,
            "OpenSSL client should connect ({suite:?})"
        );
        assert!(
            server_connected,
            "dtls-rs server should connect ({suite:?})"
        );
        assert_eq!(
            client.psk_hint().as_deref(),
            Some(&b"hint"[..]),
            "OpenSSL client should receive the server's identity hint ({suite:?})"
        );

        // Application data in both directions checks the derived record keys
        client.handle_input(b"ping").expect("OpenSSL send app data");
        while let Some(datagram) = client.poll_datagram() {
            server
                .handle_packet(&datagram)
                .expect("Server failed to handle app data");
        }
        assert!(
            drain_outputs(&mut server)
                .app_data
                .iter()
                .any(|d| d == b"ping"),
            "dtls-rs server should receive client's application data ({suite:?})"
        );

        server
            .send_application_data(b"pong")
            .expect("send app data");
        for packet in drain_outputs(&mut server).packets {
            client
                .handle_receive(&packet, &mut client_events)
                .expect("OpenSSL client failed to handle app data");
        }
        assert!(
            client_events
                .iter()
                .any(|e| matches!(e, DtlsEvent::Data(d) if d == b"pong")),
            "OpenSSL client should receive server's application data ({suite:?})"
        );
    }
}

/// Offset of the ECDH parameters in an ECDHE_PSK ServerKeyExchange body (after the hint).
fn ecdhe_psk_params_offset(body: &[u8]) -> usize {
    2 + u16::from_be_bytes([body[0], body[1]]) as usize
}

#[test]
fn ecdhe_psk_client_rejects_non_named_curve() {
    use crate::common::{client_error_with_tampered_server, server_key_exchange_body_mut};
    use dtls::SecurityError;

    let _ = env_logger::try_init();

    let (client_config, server_config) =
        psk_configs_for_suite(Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256);
    let mut client = Dtls::new_12_psk(client_config, Instant::now());
    client.set_active(true);
    let mut server = Dtls::new_12_psk(server_config, Instant::now());
    server.set_active(false);

    let error = client_error_with_tampered_server(&mut client, &mut server, |datagram| {
        if let Some(body) = server_key_exchange_body_mut(datagram) {
            let params = ecdhe_psk_params_offset(body);
            body[params] = 1; // curve_type: explicit_prime
        }
    });

    assert!(
        matches!(
            error,
            Some(Error::SecurityError(
                SecurityError::UnsupportedKeyExchangeAlgorithm
            ))
        ),
        "expected UnsupportedKeyExchangeAlgorithm, got {error:?}"
    );
}

#[test]
fn ecdhe_psk_client_rejects_group_it_did_not_offer() {
    use crate::common::{client_error_with_tampered_server, server_key_exchange_body_mut};
    use dtls::CryptoError;

    let _ = env_logger::try_init();

    // The client offers only X25519; P-256 is supported by the provider but filtered out.
    let (client_config, server_config) = psk_configs_with_groups(
        &[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256],
        &[NamedGroup::X25519],
        &[NamedGroup::X25519],
    );
    let mut client = Dtls::new_12_psk(client_config, Instant::now());
    client.set_active(true);
    let mut server = Dtls::new_12_psk(server_config, Instant::now());
    server.set_active(false);

    let error = client_error_with_tampered_server(&mut client, &mut server, |datagram| {
        if let Some(body) = server_key_exchange_body_mut(datagram) {
            // named_group follows the one-byte curve_type
            let group = ecdhe_psk_params_offset(body) + 1;
            body[group..group + 2].copy_from_slice(&NamedGroup::Secp256r1.as_u16().to_be_bytes());
        }
    });

    assert!(
        matches!(
            error,
            Some(Error::CryptoError(CryptoError::UnsupportedEcdheNamedGroup(
                NamedGroup::Secp256r1
            )))
        ),
        "expected UnsupportedEcdheNamedGroup(Secp256r1), got {error:?}"
    );
}
