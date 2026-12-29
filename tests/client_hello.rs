//! A server that keeps nothing for a client until it has sent back a cookie.

#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

use std::sync::{Arc, LazyLock};
use std::time::Instant;

use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigBuilder, Dtls, Error, HelloVerdict, InvalidStateError};
use dtls::{Output, ProtocolVersion, PskResolver, SecurityError};
use dtls::{VerifiedClientHello, verify_client_hello};

const ADDRESS: &[u8] = b"192.0.2.1:7";
const SECRET: [u8; 32] = [1; 32];
/// Where the version, the random and the session ID of a hello are, behind the headers.
const VERSION: usize = 13 + 12;
const RANDOM: usize = VERSION + 2;
const SESSION_ID: usize = RANDOM + 32;
const COOKIE: usize = SESSION_ID + 1;
/// What each refusal has: its length, and the alert.
const PROTOCOL_VERSION: [u8; 4] = [0, 2, 2, 70];
const HANDSHAKE_FAILURE: [u8; 4] = [0, 2, 2, 40];
const SERVER_NAME: u16 = 0;
const SUPPORTED_VERSIONS: u16 = 43;

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

fn new(config: ConfigBuilder, now: Instant) -> Dtls {
    new_with(Arc::new(config.build().expect("config")), now)
}

fn new_with(config: Arc<Config>, now: Instant) -> Dtls {
    let mut dtls = Dtls::new_12_psk(config, now);
    dtls.handle_timeout(now).expect("start");
    dtls
}

fn new_client(now: Instant) -> Dtls {
    let config = Config::builder().with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
    let mut client = new(config, now);
    client.set_active(true);
    client.handle_timeout(now).expect("start");
    client
}

fn server_config() -> ConfigBuilder {
    Config::builder().with_psk_server(None, Arc::new(FixedPsk))
}

fn server_with_one_suite() -> ConfigBuilder {
    server_config().dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256])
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

fn verify_with(secrets: &[[u8; 32]], address: &[u8], datagram: &[u8]) -> HelloVerdict {
    // The checks of a provider take their time.
    static CONFIG: LazyLock<Config> = LazyLock::new(Config::default);
    let verdict = verify_client_hello(CONFIG.crypto_provider(), secrets, address, datagram);
    if let HelloVerdict::SendCookie(answer) | HelloVerdict::Refuse(answer) = &verdict {
        assert!(answer.len() <= datagram.len());
    }
    verdict
}

fn verify(datagram: &[u8]) -> HelloVerdict {
    verify_with(&[SECRET], ADDRESS, datagram)
}

fn cookie_request(verdict: HelloVerdict) -> Vec<u8> {
    match verdict {
        HelloVerdict::SendCookie(answer) => answer,
        verdict => panic!("no cookie: {verdict:?}"),
    }
}

fn verified(verdict: HelloVerdict) -> VerifiedClientHello {
    match verdict {
        HelloVerdict::Verified(hello) => hello,
        verdict => panic!("not verified: {verdict:?}"),
    }
}

fn is_ignored(datagram: &[u8]) -> bool {
    matches!(verify(datagram), HelloVerdict::Ignore)
}

fn refusal(verdict: HelloVerdict) -> Vec<u8> {
    match verdict {
        HelloVerdict::Refuse(alert) => alert,
        verdict => panic!("not refused: {verdict:?}"),
    }
}

/// The hello of a new client, without a cookie and with it.
fn hellos(now: Instant) -> (Dtls, [Vec<u8>; 2]) {
    let mut client = new_client(now);
    let first = drain(&mut client).0.remove(0);
    let request = cookie_request(verify(&first));
    client.handle_packet(&request).expect("take the cookie");
    let second = drain(&mut client).0.remove(0);
    (client, [first, second])
}

/// The same hello with these lengths, which cover what was put in it.
fn grow(hello: &mut [u8], by: usize) {
    for at in [11, 13 + 2, 13 + 10] {
        let length = u16::from_be_bytes([hello[at], hello[at + 1]]) + by as u16;
        hello[at..at + 2].copy_from_slice(&length.to_be_bytes());
    }
}

/// The same hello with another extension.
fn with_extension(hello: &[u8], number: u16, data: &[u8]) -> Vec<u8> {
    let mut hello = hello.to_vec();
    let mut at = COOKIE + 1 + usize::from(hello[COOKIE]);
    at += 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    at += 1 + usize::from(hello[at]);
    let length = u16::from_be_bytes([hello[at], hello[at + 1]]) + 4 + data.len() as u16;
    hello[at..at + 2].copy_from_slice(&length.to_be_bytes());
    hello.extend(number.to_be_bytes());
    hello.extend((data.len() as u16).to_be_bytes());
    hello.extend(data);
    grow(&mut hello, 4 + data.len());
    hello
}

/// Where the length of the cookie is.
fn cookie_at(hello: &[u8]) -> usize {
    SESSION_ID + 1 + usize::from(hello[SESSION_ID])
}

/// The same hello with these cipher suites and compression methods only.
fn with_offer(hello: &[u8], suites: &[u16], methods: &[u8]) -> Vec<u8> {
    let at = cookie_at(hello);
    let at = at + 1 + usize::from(hello[at]);
    let methods_at = at + 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    let end = methods_at + 1 + usize::from(hello[methods_at]);
    let mut changed = hello[..at].to_vec();
    changed.extend((suites.len() as u16 * 2).to_be_bytes());
    changed.extend(suites.iter().flat_map(|suite| suite.to_be_bytes()));
    changed.push(methods.len() as u8);
    changed.extend(methods);
    changed.extend(&hello[end..]);
    let fragment = changed.len() as u16 - 13;
    for (at, length) in [(11, fragment), (15, fragment - 12), (23, fragment - 12)] {
        changed[at..at + 2].copy_from_slice(&length.to_be_bytes());
    }
    changed
}

/// The same hello, which has a cookie, with the one that it gets.
fn with_its_cookie(mut hello: Vec<u8>) -> Vec<u8> {
    let request = cookie_request(verify(&hello));
    let at = cookie_at(&hello) + 1;
    hello[at..at + 32].copy_from_slice(&request[28..]);
    hello
}

/// Lets both go on until there is nothing to send, and says whether both are connected.
fn connect(client: &mut Dtls, server: &mut Dtls) -> bool {
    let mut connected = [false; 2];
    for _ in 0..10 {
        let (packets, is_connected) = drain(server);
        connected[0] |= is_connected;
        for packet in packets {
            client.handle_packet(&packet).expect("take");
        }
        let (packets, is_connected) = drain(client);
        connected[1] |= is_connected;
        for packet in packets {
            server.handle_packet(&packet).expect("take");
        }
    }
    connected == [true; 2]
}

#[test]
fn a_session_starts_with_a_verified_hello() {
    let now = Instant::now();
    let (mut client, [first, second]) = hellos(now);
    let request = cookie_request(verify(&first));
    // Both numbers are those of the hello, and the version is always 1.0.
    let headers = [
        22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 3, 0, 0, 35, 0, 0,
    ];
    assert_eq!(request[..19], headers);
    assert_eq!(request[25..28], [0xfe, 0xff, 32]);
    assert_eq!(request.len(), 60);

    let hello = verified(verify(&second));
    assert_eq!(Some(hello.random()), client.client_random());
    let mut server = new(server_config(), now);
    assert_eq!(server.client_random(), None);
    server.handle_client_hello(&hello, now).expect("start");
    assert_eq!(server.client_random(), client.client_random());
    assert!(connect(&mut client, &mut server));
}

/// RFC 6347, section 4.2.1.
#[test]
fn the_server_hello_has_the_numbers_of_the_hello() {
    let now = Instant::now();
    let (_, [_, mut second]) = hellos(now);
    second[5..11].copy_from_slice(&[0xff; 6]);
    second[13 + 5] = 3;
    let mut server = new(server_config(), now);
    let hello = verified(verify(&second));
    server.handle_client_hello(&hello, now).expect("start");
    let answer = drain(&mut server).0.remove(0);
    assert_eq!(answer[5..11], [0xff; 6]);
    assert_eq!((answer[13], &answer[17..19]), (2, &[0, 3][..]));
}

#[test]
fn a_cookie_is_for_one_address() {
    let (_, [_, second]) = hellos(Instant::now());
    for other in [&b"192.0.2.1:8"[..], b"192.0.2.2:7", b""] {
        cookie_request(verify_with(&[SECRET], other, &second));
    }
    verified(verify(&second));
}

/// RFC 6347, section 4.2.1.
#[test]
fn a_cookie_is_for_the_parameters_of_a_hello() {
    let (_, [_, second]) = hellos(Instant::now());
    let change = |at: usize, to: u8| {
        let mut changed = second.clone();
        assert_ne!(changed[at], to);
        changed[at] = to;
        changed
    };
    let mut with_session_id = second.clone();
    with_session_id[SESSION_ID] = 1;
    with_session_id.insert(COOKIE, 7);
    grow(&mut with_session_id, 1);
    for changed in [
        change(VERSION + 1, 0xfc),
        change(RANDOM, second[RANDOM] ^ 1),
        change(RANDOM + 31, second[RANDOM + 31] ^ 1),
        change(COOKIE + 1, second[COOKIE + 1] ^ 1),
        change(COOKIE + 32, second[COOKIE + 32] ^ 1),
        with_session_id.clone(),
    ] {
        cookie_request(verify(&changed));
    }
    let mut with_session_id = with_its_cookie(with_session_id);
    verified(verify(&with_session_id));
    with_session_id[SESSION_ID + 1] ^= 1;
    cookie_request(verify(&with_session_id));
    // The numbers of cipher suites and compression methods, one of each that we do not have.
    let (suites, methods) = ([0xccac, 0x1301], [0, 1]);
    let offer = with_its_cookie(with_offer(&second, &suites, &methods));
    verified(verify(&offer));
    for (suites, methods) in [
        (&[0x1301, 0xccac][..], &methods[..]),
        (&[0xccac, 0xc0ae], &methods),
        (&[0xccac, 0x1302], &methods),
        (&[0xccac], &methods),
        (&suites, &[1, 0]),
        (&suites, &[0, 2]),
        (&suites, &[0]),
    ] {
        cookie_request(verify(&with_offer(&offer, suites, methods)));
    }
    // A client may repeat its hello with other extensions.
    verified(verify(&with_extension(&second, 4321, b"new")));
}

#[test]
fn a_secret_can_change_while_clients_have_cookies() {
    let (mut client, [first, second]) = hellos(Instant::now());
    let new = [2; 32];
    verified(verify_with(&[new, SECRET], ADDRESS, &second));
    // The new cookie is made with the new secret.
    let request = cookie_request(verify_with(&[new], ADDRESS, &second));
    assert_ne!(request[28..], cookie_request(verify(&first))[28..]);
    assert!(matches!(
        verify_with(&[], ADDRESS, &second),
        HelloVerdict::Ignore
    ));
    client.handle_packet(&request).expect("ignore it");
}

/// The ServerHello has the number of the request that the client does not take.
#[test]
fn a_client_with_a_cookie_goes_on_after_another_request() {
    let now = Instant::now();
    for has_all in [true, false] {
        let (mut client, [_, second]) = hellos(now);
        let mut request = cookie_request(verify_with(&[[2; 32]], ADDRESS, &second));
        assert_eq!(request[17..19], [0, 1]);
        if !has_all {
            let body_len = 5;
            request.truncate(VERSION + body_len);
            request[11..13].copy_from_slice(&[0, 12 + body_len as u8]);
            request[22..25].copy_from_slice(&[0, 0, body_len as u8]);
        }
        client.handle_packet(&request).expect("ignore it");
        let mut server = new(server_config(), now);
        let hello = verified(verify(&second));
        server.handle_client_hello(&hello, now).expect("start");
        assert!(connect(&mut client, &mut server), "{has_all}");
    }
}

#[test]
fn a_client_may_need_more_than_one_cookie() {
    let now = Instant::now();
    let (_, [first, second]) = hellos(now);
    let numbered = |hello: &[u8], number: u16| {
        let mut hello = hello.to_vec();
        hello[17..19].copy_from_slice(&number.to_be_bytes());
        hello
    };
    for number in 0..4 {
        let request = cookie_request(verify(&numbered(&first, number)));
        assert_eq!(request[17..19], number.to_be_bytes());
    }
    for number in 1..=4 {
        let hello = verified(verify(&numbered(&second, number)));
        let mut server = new(server_config(), now);
        server.handle_client_hello(&hello, now).expect("start");
    }
    for ignored in [
        numbered(&first, 4),
        numbered(&first, u16::MAX),
        numbered(&second, 0),
        numbered(&second, 5),
        numbered(&second, u16::MAX),
    ] {
        assert!(is_ignored(&ignored));
    }
}

#[test]
fn a_client_without_dtls_1_2_is_told_so() {
    for hello in hellos(Instant::now()).1 {
        let mut old = hello.clone();
        old[VERSION + 1] = 0xff;
        // The record has the version of the client, and its number.
        old[10] = 9;
        let headers = [21, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 9];
        assert_eq!(
            refusal(verify(&old)),
            [&headers[..], &PROTOCOL_VERSION].concat()
        );

        let only_1_3 = with_extension(&hello, SUPPORTED_VERSIONS, &[2, 0xfe, 0xfc]);
        let alert = refusal(verify(&only_1_3));
        assert_eq!(alert[..3], [21, 0xfe, 0xfd]);
        assert_eq!(alert[11..], PROTOCOL_VERSION);
        // It has none of our cipher suites either.
        let mut others = only_1_3.clone();
        let mut at = COOKIE + 1 + usize::from(others[COOKIE]);
        let suites = usize::from(u16::from_be_bytes([others[at], others[at + 1]]));
        at += 2;
        others[at..at + suites].fill(0x13);
        assert_eq!(refusal(verify(&others)), alert);

        for versions in [&[4, 0xfe, 0xfc, 0xfe, 0xfd][..], &[9, 0xfe, 0xfc], &[]] {
            let hello = with_extension(&hello, SUPPORTED_VERSIONS, versions);
            assert!(!matches!(
                verify(&hello),
                HelloVerdict::Refuse(_) | HelloVerdict::Ignore
            ));
        }
    }
}

/// The same as before there is a server.
#[test]
fn a_server_tells_a_client_without_dtls_1_2_so() {
    let now = Instant::now();
    let (_, [hello, _]) = hellos(now);
    let mut old = hello.clone();
    old[VERSION + 1] = 0xff;
    let only_1_3 = with_extension(&hello, SUPPORTED_VERSIONS, &[2, 0xfe, 0xfc]);
    // Versions that nobody knows, and then 1.3 (RFC 8701).
    let unknown_first = with_extension(
        &hello,
        SUPPORTED_VERSIONS,
        &[6, 0x0a, 0x0a, 0x1a, 0x1a, 0xfe, 0xfc],
    );
    let unknown = with_extension(&hello, SUPPORTED_VERSIONS, &[2, 0x0a, 0x0a]);
    let none = with_extension(&hello, SUPPORTED_VERSIONS, &[0]);
    for (hello, version) in [
        (old, ProtocolVersion::DTLS1_0),
        (only_1_3, ProtocolVersion::DTLS1_3),
        (unknown_first, ProtocolVersion::DTLS1_3),
        (unknown, ProtocolVersion::from_u16(0x0a0a)),
        (none, ProtocolVersion::from_u16(0)),
    ] {
        let mut server = new(server_config(), now);
        let error = SecurityError::UnsupportedClientVersion(version);
        let result = server.handle_packet(&hello);
        assert_eq!(result, Err(Error::SecurityError(error)));
        let alert = drain(&mut server).0;
        assert_eq!(alert.len(), 1);
        // It has the number of the server's first record.
        let mut expected = refusal(verify(&hello));
        expected[5..11].fill(0);
        assert_eq!(alert[0], expected);
        assert!(drain(&mut server).0.is_empty());
    }
}

/// RFC 5246, section 7.4.1.3.
#[test]
fn a_server_tells_a_client_without_a_cipher_suite_of_ours_so() {
    let now = Instant::now();
    let hello = drain(&mut new_client(now)).0.remove(0);
    // Two that nobody here knows, and one that the server does not have.
    for suites in [&[0x1301, 0x002f][..], &[0xc02b]] {
        let mut server = new(server_with_one_suite().use_server_cookie(false), now);
        let error = Error::SecurityError(SecurityError::NoMutuallyAcceptableCipherSuite);
        let result = server.handle_packet(&with_offer(&hello, suites, &[0]));
        assert_eq!(result, Err(error));
        let (packets, _) = drain(&mut server);
        assert_eq!(packets.len(), 1);
        assert_eq!(
            (packets[0][0], &packets[0][11..]),
            (21, &HANDSHAKE_FAILURE[..])
        );
    }
}

/// RFC 5246, section 7.4.1.3.
#[test]
fn a_client_without_a_cipher_suite_of_ours_is_told_so_once_it_is_at_its_address() {
    let now = Instant::now();
    let (_, [_, second]) = hellos(now);
    let others = with_offer(&second, &[0x1301, 0x002f], &[0]);
    // It gets a cookie first, as any other client.
    let mut others = with_its_cookie(others);
    others[10] = 9;
    let alert = refusal(verify(&others));
    let headers = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9];
    assert_eq!(alert, [&headers[..], &HANDSHAKE_FAILURE].concat());
    cookie_request(verify_with(&[SECRET], b"192.0.2.2:7", &others));

    // The provider has this one, and the server does not. It says so with the same alert.
    let error = Error::SecurityError(SecurityError::NoMutuallyAcceptableCipherSuite);
    let other = with_its_cookie(with_offer(&second, &[0xc02b], &[0]));
    let mut server = new(server_with_one_suite(), now);
    let hello = verified(verify(&other));
    let result = server.handle_client_hello(&hello, now);
    assert_eq!(result, Err(error));
    let (packets, _) = drain(&mut server);
    assert_eq!(packets.len(), 1);
    assert_eq!(
        (packets[0][0], &packets[0][11..]),
        (21, &HANDSHAKE_FAILURE[..])
    );
}

#[test]
fn only_a_whole_hello_in_the_first_record_counts() {
    for hello in hellos(Instant::now()).1 {
        for length in 0..hello.len() {
            assert!(is_ignored(&hello[..length]), "{length}");
            // Cut short, with a header of the record that agrees.
            if let Some(fragment) = length.checked_sub(13) {
                let mut short = hello[..length].to_vec();
                short[11..13].copy_from_slice(&(fragment as u16).to_be_bytes());
                assert!(is_ignored(&short), "{length}");
            }
        }
        let mut longer = hello.clone();
        longer.push(0);
        // Behind the record it does not matter, and inside it does.
        assert!(!is_ignored(&longer));
        grow(&mut longer, 1);
        assert!(is_ignored(&longer));

        let body = hello.len() - 25;
        for (offset, length) in [(0, body - 1), (1, body - 1), (0, 0)] {
            let mut fragment = hello[..25 + length].to_vec();
            fragment[11..13].copy_from_slice(&(12 + length as u16).to_be_bytes());
            fragment[19..22].copy_from_slice(&[0, 0, offset]);
            fragment[22..25].copy_from_slice(&(length as u32).to_be_bytes()[1..]);
            assert!(is_ignored(&fragment));
        }

        let alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0];
        assert!(is_ignored(&[&alert[..], &hello].concat()));
        // Of the next epoch, and another message.
        for (at, to) in [(4, 1), (13, 2)] {
            let mut other = hello.clone();
            other[at] = to;
            assert!(is_ignored(&other));
        }
    }
}

#[test]
fn no_change_of_a_hello_is_an_error_of_ours() {
    let now = Instant::now();
    let (_, hellos) = hellos(now);
    let config = Arc::new(server_config().build().expect("config"));
    for hello in hellos {
        for at in 0..hello.len() {
            for value in [0, 1, hello[at] ^ 0x80, 0xff] {
                let mut changed = hello.clone();
                changed[at] = value;
                if let HelloVerdict::Verified(hello) = verify(&changed) {
                    let mut server = new_with(Arc::clone(&config), now);
                    let _ = server.handle_client_hello(&hello, now);
                    drain(&mut server);
                }
            }
        }
    }
}

#[test]
fn a_hello_that_cannot_lead_to_a_handshake_is_an_error() {
    let now = Instant::now();
    let (_, [_, second]) = hellos(now);
    let mut server = new(server_config(), now);
    let malformed_name = with_extension(&second, SERVER_NAME, &[0, 9, 0]);
    let hello = verified(verify(&malformed_name));
    assert!(server.handle_client_hello(&hello, now).is_err());
    let (packets, _) = drain(&mut server);
    assert_eq!(packets.len(), 1);
    assert_eq!((packets[0][0], packets[0][13]), (21, 2));
}

#[test]
fn only_a_new_server_starts_with_a_hello() {
    let now = Instant::now();
    let not_taken = Err(Error::InvalidState(InvalidStateError::ClientHelloNotTaken));
    let (mut client, [first, second]) = hellos(now);
    let hello = verified(verify(&second));
    assert_eq!(client.handle_client_hello(&hello, now), not_taken);

    let mut server = new(server_config(), now);
    server.handle_packet(&first).expect("take");
    assert_eq!(server.handle_client_hello(&hello, now), not_taken);

    let mut server = new(server_config(), now);
    server.handle_client_hello(&hello, now).expect("start");
    assert_eq!(server.handle_client_hello(&hello, now), not_taken);
    assert!(connect(&mut client, &mut server));

    // It does not fit in what the server may keep.
    let mut server = new(server_config().max_queue_rx_bytes(10), now);
    assert_eq!(server.handle_client_hello(&hello, now), not_taken);
}

/// Or anyone could use up what the client may send.
#[test]
fn alerts_in_plaintext_do_not_count_as_what_a_client_has_sent() {
    let now = Instant::now();
    let (mut client, [_, second]) = hellos(now);
    let config = server_config()
        .ignore_unprotected_alerts(true)
        .max_handshake_bytes(1000);
    let mut server = new(config, now);
    let hello = verified(verify(&second));
    server.handle_client_hello(&hello, now).expect("start");
    let alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 1, 0, 0, 2, 1, 90];
    for count in [1, 3] {
        for _ in 0..100 {
            let alerts = alert.repeat(count);
            server.handle_packet(&alerts).expect("ignore it");
            let taken = std::iter::from_fn(|| server.poll_alert()).count();
            assert_eq!(taken, count);
        }
    }
    assert!(connect(&mut client, &mut server));
}

#[test]
fn a_handshake_takes_no_more_bytes_than_it_may_have() {
    let now = Instant::now();
    let junk = [
        &[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 1, 0, 0, 100][..],
        &[9; 100],
    ]
    .concat();
    for (count, connects) in [(3, true), (5, false)] {
        let (mut client, [_, second]) = hellos(now);
        let config = server_config().max_handshake_bytes(second.len() + 5 * junk.len());
        let mut server = new(config, now);
        let hello = verified(verify(&second));
        server.handle_client_hello(&hello, now).expect("start");
        for _ in 0..count {
            server.handle_packet(&junk).expect("ignore it");
        }
        assert_eq!(connect(&mut client, &mut server), connects, "{count}");
        // Not once there is a session.
        if connects {
            client.send_application_data(&[1; 1000]).expect("send");
            let packet = drain(&mut client).0.remove(0);
            server.handle_packet(&packet).expect("take");
            let mut buffer = [0; 2048];
            let output = server.poll_output(&mut buffer);
            assert!(matches!(output, Output::ApplicationData(data) if data == [1; 1000]));
        }
    }
}
