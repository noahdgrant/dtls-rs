//! What a session does before its first `handle_timeout`. For a client of one version, that makes its hello.

#![cfg(feature = "rcgen")]

use std::sync::Arc;
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigError, Dtls, Error, Output, PskClient, PskResolver, ReceivedAlert};

const DATA: &[u8] = b"sent before the start";

struct OneKey;

impl PskResolver for OneKey {
    fn resolve(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

/// What this file does with either type of session.
trait Session {
    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), dtls::Error>;
    fn handle_timeout(&mut self, now: Instant) -> Result<(), dtls::Error>;
    fn poll_output<'a>(&mut self, buffer: &'a mut [u8]) -> Output<'a>;
    fn poll_alert(&mut self) -> Option<ReceivedAlert>;
    fn send(&mut self, data: &[u8]) -> Result<usize, dtls::Error>;
    fn close(&mut self) -> Result<(), dtls::Error>;
    fn is_closed(&self) -> bool;
}

macro_rules! session {
    ($name:ident) => {
        impl Session for $name {
            fn handle_packet(&mut self, packet: &[u8]) -> Result<(), dtls::Error> {
                $name::handle_packet(self, packet)
            }
            fn handle_timeout(&mut self, now: Instant) -> Result<(), dtls::Error> {
                $name::handle_timeout(self, now)
            }
            fn poll_output<'a>(&mut self, buffer: &'a mut [u8]) -> Output<'a> {
                $name::poll_output(self, buffer)
            }
            fn poll_alert(&mut self) -> Option<ReceivedAlert> {
                $name::poll_alert(self)
            }
            fn send(&mut self, data: &[u8]) -> Result<usize, dtls::Error> {
                $name::send_application_data(self, data)
            }
            fn close(&mut self) -> Result<(), dtls::Error> {
                $name::close(self)
            }
            fn is_closed(&self) -> bool {
                $name::is_closed(self)
            }
        }
    };
}

session!(Dtls);
session!(PskClient);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    V12,
    V12Psk,
    PskClient,
    V13,
    Auto,
}

const DTLS12: [Kind; 3] = [Kind::V12, Kind::V12Psk, Kind::PskClient];
const DTLS13: [Kind; 1] = [Kind::V13];

fn psk_config(is_client: bool) -> Arc<Config> {
    let builder = Config::builder();
    let builder = match is_client {
        true => builder.with_psk_client(b"device".to_vec(), Arc::new(OneKey)),
        false => builder.with_psk_server(None, Arc::new(OneKey)),
    };
    Arc::new(builder.build().expect("config"))
}

fn session(kind: Kind, is_client: bool, now: Instant) -> Box<dyn Session> {
    let config = Arc::new(Config::default());
    let certificate = || generate_self_signed_certificate().expect("certificate");
    let mut session = match kind {
        Kind::PskClient if is_client => {
            return Box::new(PskClient::new(psk_config(true), now));
        }
        Kind::V12 => Dtls::new_12(config, certificate(), now).expect("a certificate"),
        Kind::V12Psk | Kind::PskClient => Dtls::new_12_psk(psk_config(is_client), now),
        Kind::V13 => Dtls::new_13(config, certificate(), now).expect("a certificate"),
        Kind::Auto => Dtls::new_auto(config, certificate(), now).expect("a certificate"),
    };
    session.set_active(is_client);
    Box::new(session)
}

/// One record in plaintext, with a version that both versions have in their records.
fn record(content_type: u8, content: &[u8]) -> Vec<u8> {
    let mut record = vec![content_type, 0xfe, 0xfd];
    record.extend_from_slice(&[0; 8]);
    record.extend_from_slice(&(content.len() as u16).to_be_bytes());
    record.extend_from_slice(content);
    record
}

fn handshake(message_type: u8, body: &[u8]) -> Vec<u8> {
    let length = &(body.len() as u32).to_be_bytes()[1..];
    let mut message = vec![message_type];
    message.extend_from_slice(length);
    message.extend_from_slice(&[0; 5]);
    message.extend_from_slice(length);
    message.extend_from_slice(body);
    record(22, &message)
}

fn datagrams() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("ChangeCipherSpec", record(20, &[1])),
        ("a warning", record(21, &[1, 0])),
        ("a fatal alert", record(21, &[2, 40])),
        ("a handshake record that is too short", record(22, &[9])),
        ("ServerHello", handshake(2, &[1, 2, 3])),
        ("HelloVerifyRequest", handshake(3, &[0xfe, 0xfd, 1, 9])),
        ("application data", record(23, &[1])),
        ("no record", vec![1, 2, 3]),
        ("nothing", vec![]),
    ]
}

#[derive(Default)]
struct Seen {
    packets: Vec<Vec<u8>>,
    connected: bool,
    data: Vec<u8>,
}

impl Seen {
    fn poll(&mut self, session: &mut dyn Session) {
        let mut buffer = [0; 2048];
        loop {
            match session.poll_output(&mut buffer) {
                Output::Packet(packet) => self.packets.push(packet.to_vec()),
                Output::Connected => self.connected = true,
                Output::ApplicationData(data) => self.data.extend_from_slice(data),
                Output::Timeout(_) => return,
                _ => {}
            }
        }
    }
}

/// Start both, and let them talk until neither has anything to say.
fn connect(client: &mut dyn Session, server: &mut dyn Session, now: Instant) -> (Seen, Seen) {
    client.handle_timeout(now).expect("start the client");
    server.handle_timeout(now).expect("start the server");
    let (mut of_client, mut of_server) = (Seen::default(), Seen::default());
    loop {
        of_client.poll(client);
        of_server.poll(server);
        if of_client.packets.is_empty() && of_server.packets.is_empty() {
            return (of_client, of_server);
        }
        for packet in of_client.packets.drain(..) {
            server.handle_packet(&packet).expect("the server takes it");
        }
        for packet in of_server.packets.drain(..) {
            client.handle_packet(&packet).expect("the client takes it");
        }
    }
}

/// It has nothing to send, and wants its time.
fn assert_waits(session: &mut dyn Session, context: &str) {
    let mut buffer = [0; 2048];
    let output = session.poll_output(&mut buffer);
    assert!(
        matches!(output, Output::Timeout(_)),
        "{context}: {output:?}"
    );
}

fn a_client_drops_what_comes_first(kinds: &[Kind]) {
    for &kind in kinds {
        for (what, datagram) in datagrams() {
            let context = format!("{kind:?}, {what}");
            let now = Instant::now();
            let mut client = session(kind, true, now);
            assert_eq!(client.handle_packet(&datagram), Ok(()), "{context}");
            assert_waits(&mut *client, &context);
            assert!(client.poll_alert().is_none(), "{context}");

            let mut server = session(kind, false, now);
            let (of_client, of_server) = connect(&mut *client, &mut *server, now);
            assert!(of_client.connected && of_server.connected, "{context}");
        }
    }
}

#[test]
fn a_client_of_12_drops_what_comes_before_its_hello() {
    a_client_drops_what_comes_first(&DTLS12);
}

#[test]
fn a_client_of_13_drops_what_comes_before_its_hello() {
    a_client_drops_what_comes_first(&DTLS13);
}

/// This one has its hello from the start. A HelloVerifyRequest is an answer to it, which says that the server
/// has DTLS 1.2.
#[test]
fn a_client_of_both_versions_connects_after_what_comes_before_the_first_timeout() {
    for version in [Kind::Auto, Kind::V12, Kind::V13] {
        for (what, datagram) in datagrams() {
            let context = format!("{what}, server: {version:?}");
            let now = Instant::now();
            let mut client = session(Kind::Auto, true, now);
            assert_eq!(client.handle_packet(&datagram), Ok(()), "{context}");
            if what == "HelloVerifyRequest" {
                continue;
            }

            let mut server = session(version, false, now);
            let (of_client, of_server) = connect(&mut *client, &mut *server, now);
            assert!(of_client.connected && of_server.connected, "{context}");
        }
    }
}

#[test]
fn a_server_connects_after_what_comes_before_the_first_timeout() {
    for kind in [Kind::V12, Kind::V12Psk, Kind::V13, Kind::Auto] {
        for (what, datagram) in datagrams() {
            let context = format!("{kind:?}, {what}");
            let now = Instant::now();
            let mut server = session(kind, false, now);
            assert_eq!(server.handle_packet(&datagram), Ok(()), "{context}");
            assert_waits(&mut *server, &context);

            let mut client = session(kind, true, now);
            let (of_client, of_server) = connect(&mut *client, &mut *server, now);
            assert!(of_client.connected && of_server.connected, "{context}");
        }
    }
}

#[test]
fn data_that_is_sent_before_the_start_arrives() {
    for kind in [
        Kind::V12,
        Kind::V12Psk,
        Kind::PskClient,
        Kind::V13,
        Kind::Auto,
    ] {
        for is_client in [true, false] {
            let context = format!("{kind:?}, client: {is_client}");
            let now = Instant::now();
            let mut client = session(kind, true, now);
            let mut server = session(kind, false, now);
            let early = if is_client { &mut client } else { &mut server };
            // One that does not know its version yet takes no data.
            let taken = if kind == Kind::Auto { 0 } else { DATA.len() };
            assert_eq!(early.send(DATA), Ok(taken), "{context}");
            if kind != Kind::Auto {
                assert_waits(&mut **early, &context);
            }

            let (of_client, of_server) = connect(&mut *client, &mut *server, now);
            assert!(of_client.connected && of_server.connected, "{context}");
            let arrived = if is_client { of_server } else { of_client };
            assert_eq!(arrived.data, DATA[..taken], "{context}");
        }
    }
}

#[test]
fn a_session_can_be_closed_before_the_start() {
    for kind in [
        Kind::V12,
        Kind::V12Psk,
        Kind::PskClient,
        Kind::V13,
        Kind::Auto,
    ] {
        for is_client in [true, false] {
            let context = format!("{kind:?}, client: {is_client}");
            let now = Instant::now();
            let mut closed = session(kind, is_client, now);
            assert_eq!(closed.close(), Ok(()), "{context}");
            for (_, datagram) in datagrams() {
                assert_eq!(closed.handle_packet(&datagram), Ok(()), "{context}");
            }
            assert_eq!(closed.handle_timeout(now), Ok(()), "{context}");

            let mut seen = Seen::default();
            seen.poll(&mut *closed);
            assert!(seen.packets.is_empty() && !seen.connected, "{context}");
            assert!(closed.is_closed(), "{context}");
        }
    }
}

/// RFC 5246, section 7.4.1.2, and RFC 8446, section 4.1.2: a hello has at least one cipher suite. A config can have
/// suites, and none for this client.
fn a_client_without_a_cipher_suite_says_so(
    new: impl Fn(Arc<Config>, Instant) -> Dtls,
    config: Config,
) {
    let now = Instant::now();
    let mut client = new(Arc::new(config), now);
    client.set_active(true);
    let error = Error::ConfigError(ConfigError::NoCipherSuitesAfterFiltering);
    assert_eq!(client.handle_timeout(now), Err(error));
    let mut seen = Seen::default();
    seen.poll(&mut client);
    // No hello, only an internal_error.
    assert_eq!(seen.packets, [record(21, &[2, 80])]);
    assert!(!seen.connected && client.is_closed());
}

#[test]
fn a_client_of_12_without_a_cipher_suite_says_so() {
    let certificate = || generate_self_signed_certificate().expect("certificate");
    let new = |config, now| Dtls::new_12(config, certificate(), now).expect("a certificate");
    let config = Config::builder().dtls12_cipher_suites(&[]);
    a_client_without_a_cipher_suite_says_so(new, config.build().expect("config"));

    // Those that it has are only for pre-shared keys, and it has a certificate.
    let config = Config::builder()
        .with_psk_client(b"device".to_vec(), Arc::new(OneKey))
        .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256]);
    a_client_without_a_cipher_suite_says_so(new, config.build().expect("config"));
}

#[test]
fn a_client_of_13_without_a_cipher_suite_says_so() {
    let certificate = || generate_self_signed_certificate().expect("certificate");
    let new = |config, now| Dtls::new_13(config, certificate(), now).expect("a certificate");
    let config = Config::builder().dtls13_cipher_suites(&[]);
    a_client_without_a_cipher_suite_says_so(new, config.build().expect("config"));
}

/// A client of both versions has a hello of the one that there are suites for.
#[test]
fn a_client_of_both_versions_connects_with_the_suites_of_one() {
    for (kind, config) in [
        (Kind::V13, Config::builder().dtls12_cipher_suites(&[])),
        (Kind::V12, Config::builder().dtls13_cipher_suites(&[])),
    ] {
        let now = Instant::now();
        let config = Arc::new(config.build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let mut client = Dtls::new_auto(config, certificate, now).expect("a certificate");
        client.set_active(true);
        let mut server = session(kind, false, now);
        let (of_client, of_server) = connect(&mut client, &mut *server, now);
        assert!(of_client.connected && of_server.connected, "{kind:?}");
    }
}
