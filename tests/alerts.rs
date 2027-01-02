//! The alerts that an endpoint has received.

#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

use std::sync::Arc;
use std::time::Instant;

use dtls::crypto::{
    Aad, Buf, Cipher, CryptoProvider, Dtls12CipherSuite, HashAlgorithm, Nonce,
    SupportedDtls12CipherSuite, TmpBuf,
};
use dtls::{
    Config, ConfigBuilder, CryptoError, Dtls, Error, Output, PskResolver, ReceivedAlert,
    SecurityError,
};

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

/// Only the RustCrypto provider has the first.
#[cfg(feature = "rust-crypto")]
const SUITE: Dtls12CipherSuite = Dtls12CipherSuite::PSK_AES128_CCM_8;
#[cfg(not(feature = "rust-crypto"))]
const SUITE: Dtls12CipherSuite = Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256;

/// Protects application data of two bytes as an alert, as dtls-rs sends no warnings.
#[derive(Debug)]
struct Alerting<T>(T);

impl SupportedDtls12CipherSuite for Alerting<&'static dyn SupportedDtls12CipherSuite> {
    fn suite(&self) -> Dtls12CipherSuite {
        self.0.suite()
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        self.0.hash_algorithm()
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        self.0.key_lengths()
    }

    fn explicit_nonce_len(&self) -> usize {
        self.0.explicit_nonce_len()
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(Alerting(self.0.create_cipher(key)?)))
    }
}

impl Cipher for Alerting<Box<dyn Cipher>> {
    fn encrypt(&mut self, text: &mut Buf, mut aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        if aad.0[8] == 23 && text.len() == 2 {
            aad.0[8] = 21;
        }
        self.0.encrypt(text, aad, nonce)
    }

    fn decrypt(&mut self, text: &mut TmpBuf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        self.0.decrypt(text, aad, nonce)
    }
}

fn provider() -> CryptoProvider {
    #[cfg(feature = "rust-crypto")]
    let mut provider = dtls::crypto::rust_crypto::default_provider();
    #[cfg(not(feature = "rust-crypto"))]
    let mut provider = Config::default().crypto_provider().clone();
    let suites = provider.cipher_suites.iter().map(|suite| {
        let suite: &'static dyn SupportedDtls12CipherSuite = Box::leak(Box::new(Alerting(*suite)));
        suite
    });
    provider.cipher_suites = Vec::leak(suites.collect());
    provider
}

/// A client and a server of DTLS 1.2.
fn endpoints(now: Instant) -> [Dtls; 2] {
    endpoints_with(Config::builder, now)
}

/// The same, with more in their configuration.
fn endpoints_with(builder: fn() -> ConfigBuilder, now: Instant) -> [Dtls; 2] {
    let config = || {
        builder()
            .with_crypto_provider(provider())
            .dtls12_cipher_suites(&[SUITE])
    };
    let client = config().with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
    let server = config().with_psk_server(None, Arc::new(FixedPsk));
    let mut endpoints = [client, server]
        .map(|config| Dtls::new_12_psk(Arc::new(config.build().expect("config")), now));
    endpoints[0].set_active(true);
    for endpoint in &mut endpoints {
        endpoint.handle_timeout(now).expect("start");
    }
    endpoints
}

/// The datagrams that the endpoint has to send, and whether it is connected now.
fn drain(endpoint: &mut Dtls) -> (Vec<Vec<u8>>, bool) {
    let mut buffer = [0; 2048];
    let mut packets = Vec::new();
    let mut connected = false;
    loop {
        match endpoint.poll_output(&mut buffer) {
            Output::Packet(packet) => packets.push(packet.to_vec()),
            Output::Connected => connected = true,
            Output::Timeout(_) => return (packets, connected),
            _ => {}
        }
    }
}

fn connect(endpoints: &mut [Dtls; 2]) {
    let mut connected = [false; 2];
    for _ in 0..10 {
        for from in [0, 1] {
            let (packets, is_connected) = drain(&mut endpoints[from]);
            connected[from] |= is_connected;
            for packet in packets {
                endpoints[1 - from].handle_packet(&packet).expect("take");
            }
        }
    }
    assert_eq!(connected, [true; 2]);
}

/// The alert as this endpoint would send it.
fn protected(sender: &mut Dtls, alert: [u8; 2]) -> Vec<u8> {
    sender.send_application_data(&alert).expect("send");
    let (mut packets, _) = drain(sender);
    let mut packet = packets.pop().expect("a datagram");
    assert_eq!(packet[0], 23);
    packet[0] = 21;
    packet
}

fn plain(record_seq: u8, alert: &[u8]) -> Vec<u8> {
    let mut packet = vec![21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 1, record_seq];
    packet.extend((alert.len() as u16).to_be_bytes());
    packet.extend(alert);
    packet
}

fn alerts(endpoint: &mut Dtls) -> Vec<(u8, u8, bool)> {
    std::iter::from_fn(|| endpoint.poll_alert())
        .map(|alert: ReceivedAlert| (alert.level(), alert.description(), alert.is_protected()))
        .collect()
}

fn fatal(description: u8) -> Result<(), Error> {
    let error = SecurityError::FatalAlert { description };
    Err(Error::SecurityError(error))
}

#[test]
fn warnings_are_reported_and_end_nothing() {
    for receiver in [0, 1] {
        let mut endpoints = endpoints(Instant::now());
        endpoints[receiver]
            .handle_packet(&plain(0, &[1, 112]))
            .expect("a warning before the handshake");
        // One that is cut short is none.
        endpoints[receiver]
            .handle_packet(&plain(1, &[1]))
            .expect("ignore it");
        connect(&mut endpoints);
        assert_eq!(alerts(&mut endpoints[receiver]), [(1, 112, false)]);

        for description in [90, 100] {
            let packet = protected(&mut endpoints[1 - receiver], [1, description]);
            for _ in 0..2 {
                // The second is a replay.
                endpoints[receiver].handle_packet(&packet).expect("take");
            }
            let expected = [(1, description, true)];
            assert_eq!(alerts(&mut endpoints[receiver]), expected);
        }
        endpoints[receiver]
            .send_application_data(b"still there")
            .expect("send");
        assert_eq!(drain(&mut endpoints[receiver]).0.len(), 1);
    }
}

#[test]
fn an_unprotected_alert_in_a_session_is_reported_as_such_and_ends_nothing() {
    for receiver in [0, 1] {
        let mut endpoints = endpoints(Instant::now());
        connect(&mut endpoints);
        let endpoint = &mut endpoints[receiver];
        for (record_seq, alert) in [[2, 40], [1, 0]].iter().enumerate() {
            endpoint
                .handle_packet(&plain(record_seq as u8, alert))
                .expect("ignore it");
        }
        assert_eq!(alerts(endpoint), [(2, 40, false), (1, 0, false)]);
        assert!(!endpoint.is_closing() && !endpoint.is_closed());
    }
}

#[test]
fn a_forged_ciphertext_is_no_alert() {
    let mut endpoints = endpoints(Instant::now());
    connect(&mut endpoints);
    let mut packet = protected(&mut endpoints[1], [2, 40]);
    *packet.last_mut().expect("a byte") ^= 1;
    endpoints[0].handle_packet(&packet).expect("ignore it");
    assert_eq!(alerts(&mut endpoints[0]), []);
}

#[test]
fn an_alert_that_ends_the_connection_is_reported_too() {
    for receiver in [0, 1] {
        let now = Instant::now();
        let mut in_handshake = endpoints_with(not_ignoring, now);
        let result = in_handshake[receiver].handle_packet(&plain(0, &[2, 115]));
        assert_eq!(result, fatal(115));
        assert_eq!(alerts(&mut in_handshake[receiver]), [(2, 115, false)]);

        let mut in_session = endpoints(now);
        connect(&mut in_session);
        let packet = protected(&mut in_session[1 - receiver], [2, 80]);
        assert_eq!(in_session[receiver].handle_packet(&packet), fatal(80));
        assert_eq!(alerts(&mut in_session[receiver]), [(2, 80, true)]);

        let mut closed = endpoints(now);
        connect(&mut closed);
        closed[1 - receiver].close().expect("close");
        let (packets, _) = drain(&mut closed[1 - receiver]);
        for packet in packets {
            closed[receiver].handle_packet(&packet).expect("take");
        }
        assert_eq!(alerts(&mut closed[receiver]), [(1, 0, true)]);
    }
}

#[test]
fn a_flood_of_forged_alerts_keeps_the_last_and_the_protected_ones() {
    let mut endpoints = endpoints(Instant::now());
    connect(&mut endpoints);
    let packet = protected(&mut endpoints[1], [1, 90]);
    endpoints[0].handle_packet(&packet).expect("take");
    for record_seq in 0..200 {
        endpoints[0]
            .handle_packet(&plain(record_seq, &[2, record_seq]))
            .expect("ignore it");
    }
    let mut expected = vec![(1, 90, true)];
    expected.extend((193..200).map(|description| (2, description, false)));
    assert_eq!(alerts(&mut endpoints[0]), expected);
}

fn not_ignoring() -> ConfigBuilder {
    Config::builder().ignore_unprotected_alerts(false)
}

/// Completes a handshake in which somebody has forged alerts before each datagram, and in it.
fn connect_among_forged_alerts(endpoints: &mut [Dtls; 2]) {
    // Of all kinds that could end something.
    let forged = [[2, 40], [1, 0], [2, 0]].map(|alert| plain(9, &alert));
    let mut connected = [false; 2];
    let mut reported = [0; 2];
    for _ in 0..10 {
        for from in [0, 1] {
            let (packets, is_connected) = drain(&mut endpoints[from]);
            connected[from] |= is_connected;
            let receiver = &mut endpoints[1 - from];
            for packet in packets {
                for alert in &forged {
                    receiver.handle_packet(alert).expect("ignore it");
                }
                let packet = [&*plain(9, &[2, 41]), &*packet, &*plain(9, &[2, 42])].concat();
                receiver.handle_packet(&packet).expect("take the rest");
                let expected = [(2, 40), (1, 0), (2, 0), (2, 41), (2, 42)];
                let expected = expected.map(|(level, description)| (level, description, false));
                assert_eq!(alerts(receiver), expected);
                reported[1 - from] += 1;
            }
        }
    }
    assert_eq!(connected, [true; 2]);
    assert!(reported.iter().all(|datagrams| *datagrams > 1));
}

#[test]
fn unprotected_alerts_end_no_handshake() {
    let mut endpoints = endpoints(Instant::now());
    connect_among_forged_alerts(&mut endpoints);
    // Protected ones do.
    let packet = protected(&mut endpoints[1], [2, 80]);
    assert_eq!(endpoints[0].handle_packet(&packet), fatal(80));
}

#[test]
fn a_flood_of_unprotected_alerts_in_a_handshake_keeps_the_last() {
    let mut endpoints = endpoints(Instant::now());
    for record_seq in 0..200 {
        endpoints[0]
            .handle_packet(&plain(record_seq, &[2, record_seq]))
            .expect("ignore it");
    }
    let expected = Vec::from_iter((192..200).map(|description| (2, description, false)));
    assert_eq!(alerts(&mut endpoints[0]), expected);
    connect(&mut endpoints);
}

#[cfg(feature = "rcgen")]
#[test]
fn unprotected_alerts_end_no_dtls13_handshake() {
    let now = Instant::now();
    let mut endpoints = [true, false].map(|is_client| {
        let certificate = dtls::certificate::generate_self_signed_certificate();
        let config = Arc::new(Config::default());
        let mut endpoint =
            Dtls::new_13(config, certificate.expect("certificate"), now).expect("a certificate");
        endpoint.set_active(is_client);
        endpoint.handle_timeout(now).expect("start");
        endpoint
    });
    connect_among_forged_alerts(&mut endpoints);
    let [client, server] = &mut endpoints;
    client.close().expect("close");
    for packet in drain(client).0 {
        server.handle_packet(&packet).expect("take");
    }
    assert_eq!(alerts(server), [(1, 0, true)]);
}

#[cfg(feature = "rcgen")]
type New = fn(Arc<Config>, dtls::DtlsCertificate, Instant) -> Result<Dtls, Error>;

/// A client that does not know the version yet, and one side or the other that finds it out.
#[cfg(feature = "rcgen")]
#[test]
fn unprotected_alerts_end_no_handshake_of_either_version() {
    let now = Instant::now();
    let both: New = Dtls::new_auto;
    for new in [
        [both, both],
        [both, Dtls::new_12],
        [both, Dtls::new_13],
        [Dtls::new_12, both],
        [Dtls::new_13, both],
    ] {
        let mut endpoints = [0, 1].map(|side| {
            let certificate = dtls::certificate::generate_self_signed_certificate();
            let config = Arc::new(Config::default());
            let mut endpoint =
                new[side](config, certificate.expect("certificate"), now).expect("a certificate");
            endpoint.set_active(side == 0);
            endpoint.handle_timeout(now).expect("start");
            endpoint
        });
        connect_among_forged_alerts(&mut endpoints);
    }
}

#[cfg(feature = "rcgen")]
#[test]
fn a_client_without_an_answer_takes_alerts_as_any_other() {
    let now = Instant::now();
    let new = |config: ConfigBuilder| {
        let certificate = dtls::certificate::generate_self_signed_certificate();
        let config = Arc::new(config.build().expect("config"));
        let mut client =
            Dtls::new_auto(config, certificate.expect("certificate"), now).expect("a certificate");
        client.set_active(true);
        client.handle_timeout(now).expect("start");
        assert_eq!(drain(&mut client).0.len(), 1);
        client
    };
    let mut client = new(Config::builder());
    // One that is cut short is none.
    client.handle_packet(&plain(0, &[1])).expect("ignore it");
    assert_eq!(alerts(&mut client), []);
    for record_seq in 0..200 {
        client
            .handle_packet(&plain(record_seq, &[2, record_seq]))
            .expect("ignore it");
    }
    let expected = Vec::from_iter((192..200).map(|description| (2, description, false)));
    assert_eq!(alerts(&mut client), expected);

    let mut client = new(not_ignoring());
    client
        .handle_packet(&plain(0, &[1, 90]))
        .expect("a warning");
    assert_eq!(client.handle_packet(&plain(1, &[2, 40])), fatal(40));
    assert_eq!(alerts(&mut client), [(1, 90, false), (2, 40, false)]);
}

#[cfg(feature = "rcgen")]
#[test]
fn dtls13_reports_them_too() {
    let now = Instant::now();
    let new = || {
        let certificate = dtls::certificate::generate_self_signed_certificate();
        let certificate = certificate.expect("certificate");
        Dtls::new_13(Arc::new(Config::default()), certificate, now).expect("a certificate")
    };
    for receiver in [0, 1] {
        let mut endpoints = [new(), new()];
        endpoints[0].set_active(true);
        for endpoint in &mut endpoints {
            endpoint.handle_timeout(now).expect("start");
        }
        endpoints[receiver]
            .handle_packet(&plain(0, &[1, 90]))
            .expect("ignore user_canceled");
        assert_eq!(alerts(&mut endpoints[receiver]), [(1, 90, false)]);

        connect(&mut endpoints);
        endpoints[receiver]
            .handle_packet(&plain(1, &[2, 40]))
            .expect("ignore it");
        assert_eq!(alerts(&mut endpoints[receiver]), [(2, 40, false)]);

        endpoints[1 - receiver].close().expect("close");
        for packet in drain(&mut endpoints[1 - receiver]).0 {
            endpoints[receiver].handle_packet(&packet).expect("take");
        }
        assert_eq!(alerts(&mut endpoints[receiver]), [(1, 0, true)]);
    }
}
