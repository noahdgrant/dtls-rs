//! A server that keeps nothing for a client until it has sent back a cookie.

#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigBuilder, CryptoError, Dtls, Error, HelloVerdict, InvalidStateError};
use dtls::{Output, ProtocolVersion, PskResolver, SecurityError};
use dtls::{TimeoutError, UnexpectedMessageError, VerifiedClientHello, verify_client_hello};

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
    new_client_with(Config::builder(), now)
}

fn new_client_with(config: ConfigBuilder, now: Instant) -> Dtls {
    let config = config.with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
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

/// What the server sends, and why it refused a hello.
fn drain_refusal(server: &mut Dtls) -> (Vec<Vec<u8>>, Option<SecurityError>) {
    let mut buffer = [0; 2048];
    let mut packets = Vec::new();
    let mut refused = None;
    loop {
        match server.poll_output(&mut buffer) {
            Output::Packet(packet) => packets.push(packet.to_vec()),
            Output::HelloRefused(error) => assert!(refused.replace(error).is_none()),
            Output::Timeout(_) => return (packets, refused),
            other => panic!("{other:?}"),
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
    second[5..11].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0]);
    second[13 + 5] = 3;
    let mut server = new(server_config(), now);
    let hello = verified(verify(&second));
    server.handle_client_hello(&hello, now).expect("start");
    let answer = drain(&mut server).0.remove(0);
    assert_eq!(answer[5..11], [0xff, 0xff, 0xff, 0xff, 0, 0]);
    assert_eq!((answer[13], &answer[17..19]), (2, &[0, 3][..]));
}

/// RFC 6347, section 4.1: numbers do not begin again, so no record follows the last one.
#[test]
fn nothing_follows_the_last_record_number() {
    let now = Instant::now();
    let (_, [_, mut second]) = hellos(now);
    second[5..11].copy_from_slice(&[0xff; 6]);
    let mut server = new(server_config(), now);
    let hello = verified(verify(&second));
    let exhausted = CryptoError::SendSequenceNumberExhausted { epoch: 0 };
    assert_eq!(
        server.handle_client_hello(&hello, now),
        Err(exhausted.into())
    );
    // There is none for an alert either.
    assert!(drain(&mut server).0.is_empty());
    assert!(server.is_closed());
}

/// The number of each record in these datagrams.
fn numbers(packets: Vec<Vec<u8>>) -> Vec<u64> {
    let mut numbers = Vec::new();
    for mut rest in packets.iter().map(Vec::as_slice) {
        while !rest.is_empty() {
            let number = rest[5..11].iter();
            numbers.push(number.fold(0, |number, byte| number << 8 | u64::from(*byte)));
            rest = &rest[13 + usize::from(u16::from_be_bytes([rest[11], rest[12]]))..];
        }
    }
    numbers
}

/// RFC 6347, section 4.1: a flight that is repeated after the last number is like one that is lost.
#[test]
fn a_flight_is_not_repeated_after_the_last_record_number() {
    const LAST: u64 = (1 << 48) - 1;
    let now = Instant::now();
    let (_, [_, second]) = hellos(now);
    let answer = |number: u64| {
        let mut hello = second.clone();
        hello[5..11].copy_from_slice(&number.to_be_bytes()[2..]);
        let mut server = new(server_config(), now);
        let result = server.handle_client_hello(&verified(verify(&hello)), now);
        result.map(|()| (numbers(drain(&mut server).0), server))
    };
    let flight = answer(0).expect("a flight").0.len() as u64;

    // One record of the flight can be repeated.
    let (sent, mut server) = answer(LAST - flight).expect("a flight");
    assert_eq!(sent, Vec::from_iter(LAST - flight..LAST));
    let repeated: Vec<u64> = (0..2)
        .flat_map(|_| numbers(after_timeout(&mut server).0))
        .collect();
    assert_eq!(repeated, [LAST]);
}

/// A client of `new_client`, and a server whose hello from it had this record number. The client has taken
/// what the server has sent, which is the number of records also.
fn halfway(number: u64, now: Instant) -> (Dtls, Dtls, u64) {
    let (mut client, [_, mut second]) = hellos(now);
    second[5..11].copy_from_slice(&number.to_be_bytes()[2..]);
    let mut server = new(server_config(), now);
    let hello = verified(verify(&second));
    server.handle_client_hello(&hello, now).expect("a hello");
    let flight = drain(&mut server).0;
    for packet in &flight {
        client.handle_packet(packet).expect("the server's flight");
    }
    let count = numbers(flight).len() as u64;
    (client, server, count)
}

/// A server is only connected once its last flight has gone, and has no more time for that than for the
/// rest of the handshake. ChangeCipherSpec needs a record number, and so does an alert (RFC 6347, section
/// 4.1).
#[test]
fn a_server_without_a_number_for_its_last_flight_does_not_connect() {
    const LAST: u64 = (1 << 48) - 1;
    let now = Instant::now();
    let flight = halfway(0, now).2;
    let exhausted: Error = CryptoError::SendSequenceNumberExhausted { epoch: 0 }.into();
    // With and without a repeated flight that nobody has polled yet when the client answers.
    for is_repeated in [false, true] {
        let count = flight * if is_repeated { 2 } else { 1 };
        let (mut client, mut server, _) = halfway(LAST + 1 - count, now);
        if is_repeated {
            let Output::Timeout(when) = server.poll_output(&mut [0; 2048]) else {
                panic!("not idle");
            };
            server.handle_timeout(when).expect("the flight again");
        }
        let answers = drain(&mut client).0;
        let results = answers.iter().map(|packet| server.handle_packet(packet));
        let results: Vec<_> = results.collect();
        assert_eq!(results.last(), Some(&Err(exhausted.clone())));
        for packet in after_timeout(&mut client).0 {
            assert_eq!(server.handle_packet(&packet), Ok(()));
        }
        assert_eq!(server.handle_timeout(now + Duration::from_secs(40)), Ok(()));
        let (packets, is_connected) = drain(&mut server);
        assert!(packets.is_empty());
        assert!(!is_connected);
        assert!(server.is_closed());
    }
}

/// A client, and a server that has made the ChangeCipherSpec of its last flight but not the Finished: they
/// are two datagrams here, and only one may wait.
#[cfg(feature = "rust-crypto")]
fn before_the_last_finished(now: Instant) -> (Dtls, Dtls) {
    let suites = [Dtls12CipherSuite::PSK_AES128_CCM_8];
    // aws-lc-rs, which a config takes where both are there, does not have this suite.
    let provider = dtls::crypto::rust_crypto::default_provider();
    let config = server_config().with_crypto_provider(provider.clone());
    let config = config.dtls12_cipher_suites(&suites);
    let config = config.mtu(64).max_queue_tx(1).use_server_cookie(false);
    let mut server = new(config, now);
    let mut client = new_client_with(Config::builder().with_crypto_provider(provider), now);
    for packet in drain(&mut client).0 {
        // There is more than one datagram in this flight too.
        let full = server.handle_packet(&packet);
        assert_eq!(full, Err(Error::TransmitQueueFull));
    }
    loop {
        let packets = drain(&mut server).0;
        if packets.is_empty() {
            break;
        }
        for packet in packets {
            client.handle_packet(&packet).expect("the server's flight");
        }
        // It makes the next datagram.
        let _ = server.handle_timeout(now);
    }

    let answers = drain(&mut client).0;
    let results = answers.iter().map(|packet| server.handle_packet(packet));
    let results: Vec<_> = results.collect();
    assert_eq!(results.last(), Some(&Err(Error::TransmitQueueFull)));
    let (packets, connected) = drain(&mut server);
    assert!(!connected && packets.len() == 1 && packets[0][0] == 20);
    client.handle_packet(&packets[0]).expect("ChangeCipherSpec");
    (client, server)
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_server_connects_when_all_of_its_last_flight_has_room() {
    let now = Instant::now();
    let (mut client, mut server) = before_the_last_finished(now);
    server.handle_timeout(now).expect("there is room now");
    let (packets, connected) = drain(&mut server);
    assert!(connected && packets.len() == 1 && packets[0][0] == 22);
    client.handle_packet(&packets[0]).expect("Finished");
    assert!(drain(&mut client).1);
}

/// RFC 6347, section 4.2.4: a server is connected once its Finished is made, whatever comes before that. If
/// its time runs out first, nothing was wrong with the Finished of the client.
#[test]
#[cfg(feature = "rust-crypto")]
fn a_server_connects_with_its_finished_after_any_record() {
    let now = Instant::now();
    let (mut client, mut server) = before_the_last_finished(now);
    let mut record = vec![22, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 77, 0, 40];
    record.extend([9; 40]);
    server.handle_packet(&record).expect("it is dropped");
    let (packets, connected) = drain(&mut server);
    assert!(!connected && packets.is_empty());

    let (mut told, mut late) = before_the_last_finished(now);
    late.handle_packet(&record).expect("it is dropped");
    let result = late.handle_timeout(now + Duration::from_secs(60));
    assert!(matches!(result, Err(Error::Timeout(_))));
    // Nothing but its close_notify goes, which is protected.
    let (packets, connected) = drain(&mut late);
    assert!(!connected && packets.len() == 1);
    assert_eq!(packets[0][..5], [21, 0xfe, 0xfd, 0, 1]);
    let _ = told.handle_packet(&packets[0]);
    let alert = told.poll_alert().expect("an alert");
    assert_eq!((alert.level(), alert.description()), (1, 0));

    let later = now + Duration::from_millis(100);
    server.handle_timeout(later).expect("there is room now");
    let (packets, connected) = drain(&mut server);
    assert!(connected && packets.len() == 1);
    assert_eq!(packets[0][..5], [22, 0xfe, 0xfd, 0, 1]);
    client.handle_packet(&packets[0]).expect("Finished");
    assert!(drain(&mut client).1);
}

/// A client, or a server, whose flight has more datagrams than may wait. The first of them has gone.
fn within_a_flight(is_client: bool, now: Instant) -> Dtls {
    let small = |config: ConfigBuilder| config.mtu(64).max_queue_tx(1).use_server_cookie(false);
    let (mut endpoint, result) = if is_client {
        let config = Config::builder().with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
        let mut client = new(small(config), now);
        client.set_active(true);
        let result = client.handle_timeout(now);
        (client, result)
    } else {
        let mut server = new(small(server_config()), now);
        let hello = drain(&mut new_client(now)).0.remove(0);
        let result = server.handle_packet(&hello);
        (server, result)
    };
    assert_eq!(result, Err(Error::TransmitQueueFull));
    assert_eq!(drain(&mut endpoint).0.len(), 1);
    endpoint
}

/// RFC 5246, section 7.2.2: only the alert goes then.
#[test]
fn nothing_of_a_flight_goes_after_an_error() {
    let now = Instant::now();
    for is_client in [true, false] {
        let mut endpoint = within_a_flight(is_client, now);
        // A ServerHelloDone, whose turn it is not.
        let mut done = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 12];
        let message_seq = if is_client { 0 } else { 1 };
        done.extend([14, 0, 0, 0, 0, message_seq, 0, 0, 0, 0, 0, 0]);
        let out_of_order = UnexpectedMessageError::HandshakeOutOfOrder;
        let result = endpoint.handle_packet(&done);
        assert_eq!(result, Err(Error::UnexpectedMessage(out_of_order)));
        let packets = drain(&mut endpoint).0;
        let unexpected_message = [2, 10];
        assert_eq!(packets.len(), 1, "client: {is_client}");
        assert_eq!(
            (packets[0][0], &packets[0][13..]),
            (21, &unexpected_message[..])
        );
        assert!(endpoint.is_closed());
    }
}

/// RFC 6347, section 4.2.4: an application that only calls at the time that it is given sends all of each
/// flight, and no time has to pass for that.
#[test]
fn the_rest_of_a_flight_goes_as_soon_as_there_is_room() {
    let start = Instant::now();
    let small = |config: ConfigBuilder| config.mtu(64).max_queue_tx(1);
    let client = Config::builder().with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
    let mut client = Dtls::new_12_psk(Arc::new(small(client).build().expect("config")), start);
    client.set_active(true);
    let mut ends = [client, new(small(server_config()), start)];
    let mut wake = [start; 2];
    let mut connected = [false; 2];
    let mut was_full = [false; 2];
    for _ in 0..100 {
        for from in [0, 1] {
            if wake[from] <= start {
                was_full[from] |= is_full(ends[from].handle_timeout(start));
            }
            let mut buffer = [0; 2048];
            loop {
                match ends[from].poll_output(&mut buffer) {
                    Output::Packet(packet) => {
                        was_full[1 - from] |= is_full(ends[1 - from].handle_packet(packet));
                    }
                    Output::Connected => connected[from] = true,
                    Output::Timeout(at) => {
                        wake[from] = at.into();
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    assert_eq!((was_full, connected), ([true; 2], [true; 2]));
    assert!(wake.iter().all(|at| *at > start), "nothing is left to send");
}

fn is_full(result: Result<(), Error>) -> bool {
    assert!(matches!(result, Ok(()) | Err(Error::TransmitQueueFull)));
    result.is_err()
}

#[test]
fn only_close_notify_of_a_flight_goes_after_close() {
    let now = Instant::now();
    for is_client in [true, false] {
        let mut endpoint = within_a_flight(is_client, now);
        endpoint.close().expect("close it");
        endpoint.handle_timeout(now).expect("nothing to do");
        let sent = drain(&mut endpoint).0;
        assert_eq!(sent.len(), 1, "client: {is_client}");
        assert_eq!((sent[0][0], &sent[0][13..]), (21, &[1, 0][..]));
        let Output::Timeout(at) = endpoint.poll_output(&mut [0; 2048]) else {
            panic!("not idle");
        };
        assert!(at > now.into(), "it asks for another call at once");
    }
}

/// RFC 6347, section 4.2.1: also the answers of a server that asks for the cookie itself.
#[test]
fn each_answer_to_a_hello_has_the_number_of_the_hello() {
    let now = Instant::now();
    let mut client = new_client(now);
    let mut server = new(server_config(), now);
    let mut hello = drain(&mut client).0.remove(0);
    // Also one that comes again gets an answer with its own number.
    for number in [7, 9] {
        hello[10] = number;
        server.handle_packet(&hello).expect("a hello");
        let answer = drain(&mut server).0.remove(0);
        assert_eq!((answer[10], answer[13]), (number, 3));
        client.handle_packet(&answer).expect("a cookie");
    }
    let mut second = drain(&mut client).0.remove(0);
    second[10] = 20;
    server.handle_packet(&second).expect("a hello");
    let answer = drain(&mut server).0.remove(0);
    assert_eq!((answer[10], answer[13]), (20, 2));
}

/// RFC 6347, section 4.2.1: the number is that of the record, whatever is in front of the hello in it.
#[test]
fn the_answer_has_the_number_of_the_record_with_the_hello() {
    let now = Instant::now();
    let hello = drain(&mut new_client(now)).0.remove(0);
    let mut server = new(server_config(), now);
    server.handle_packet(&hello).expect("a hello");
    drain(&mut server);
    // A HelloRequest, which is ignored.
    let mut both = hello.clone();
    both.splice(13..13, [0; 12]);
    let length = both.len() - 13;
    both[11..13].copy_from_slice(&(length as u16).to_be_bytes());
    for number in [7, 9] {
        both[10] = number;
        server.handle_packet(&both).expect("a hello");
        let answer = drain(&mut server).0.remove(0);
        assert_eq!((answer[10], answer[13]), (number, 3));
    }
}

/// RFC 6347, section 3.2.1: an answer without room is like one that is lost.
#[test]
fn hellos_that_nobody_polls_for_are_no_error() {
    let now = Instant::now();
    for datagrams in [1, 2, 10] {
        let mut client = new_client(now);
        let first = drain(&mut client).0.remove(0);
        let mut server = new(server_config().mtu(200).max_queue_tx(datagrams), now);
        for _ in 0..100 {
            assert_eq!(server.handle_packet(&first), Ok(()));
        }
        assert!(connect(&mut client, &mut server), "{datagrams}");
    }
}

/// These bytes of the body of a hello, in a record of their own.
fn part_of(hello: &[u8], range: std::ops::Range<usize>) -> Vec<u8> {
    let (header, body) = hello.split_at(25);
    let bytes = |number: usize| (number as u32).to_be_bytes();
    let mut part = header[..11].to_vec();
    part.extend(&bytes(12 + range.len())[2..]);
    part.extend(&header[13..19]);
    part.extend(&bytes(range.start)[1..]);
    part.extend(&bytes(range.len())[1..]);
    part.extend(&body[range]);
    part
}

/// RFC 6347, section 4.2.1: what came before the cookie does not count for the handshake.
#[test]
fn a_handshake_counts_from_the_hello_with_its_cookie() {
    let now = Instant::now();
    let mut client = new_client(now);
    let first = drain(&mut client).0.remove(0);
    let mut part = part_of(&first, 0..first.len() - 30);
    // It is of the same message as the hello with the cookie, and that is as long as this and the cookie.
    part[18] = 1;
    let most = first.len() + 50 + 5 * part.len();
    let mut server = new(server_config().max_handshake_bytes(most), now);
    for _ in 0..100 {
        server.handle_packet(&first).expect("a hello");
        let answers = drain(&mut server).0;
        assert_eq!(answers.len(), 1);
        client.handle_packet(&answers[0]).expect("a cookie");
    }
    for _ in 0..5 {
        server.handle_packet(&part).expect("a part");
    }
    assert!(connect(&mut client, &mut server));
}

/// Each hello without a cookie has the limit for itself.
#[test]
fn the_parts_of_a_hello_have_the_limit_of_a_handshake() {
    let now = Instant::now();
    let hello = drain(&mut new_client(now)).0.remove(0);
    let end = hello.len() - 25;
    let parts = [part_of(&hello, 0..60), part_of(&hello, 60..end)];
    let is_answered = |server: &mut Dtls, packet: &[u8]| {
        server.handle_packet(packet).expect("take or drop it");
        !drain(server).0.is_empty()
    };

    // What is no hello leaves all of it to the hello that follows.
    let other = with_type(&parts[0], 11);
    let most = hello.len() + 5 * other.len();
    let mut server = new(server_config().max_handshake_bytes(most), now);
    for _ in 0..5 {
        assert!(!is_answered(&mut server, &other));
    }
    assert!(!is_answered(&mut server, &parts[0]));
    assert!(is_answered(&mut server, &parts[1]));

    // The parts take more than the hello.
    let mut server = new(server_config().max_handshake_bytes(hello.len()), now);
    for _ in 0..10 {
        for part in &parts {
            assert!(!is_answered(&mut server, part));
        }
    }
    assert!(is_answered(&mut server, &hello));
}

/// The same with this type of message.
fn with_type(packet: &[u8], kind: u8) -> Vec<u8> {
    let mut packet = packet.to_vec();
    packet[13] = kind;
    packet
}

/// RFC 6347, sections 3.2.1 and 4.2.1: a hello that comes again gets an answer each time, with its number.
/// Without one nothing goes.
#[test]
fn only_a_hello_gets_a_verify_request() {
    let now = Instant::now();
    let mut hello = drain(&mut new_client(now)).0.remove(0);
    let mut server = new(server_config(), now);
    for number in [7, 7, 9, 9, 9, 7] {
        hello[10] = number;
        server.handle_packet(&hello).expect("a hello");
        let answers = drain(&mut server).0;
        assert_eq!(answers.len(), 1);
        assert_eq!((answers[0][10], answers[0][13]), (number, 3));
    }
    let mut later = now;
    loop {
        later += Duration::from_millis(100);
        let result = server.handle_timeout(later);
        assert!(drain(&mut server).0.is_empty());
        if let Err(error) = result {
            // The time for the handshake is over.
            assert_eq!(error, Error::Timeout(TimeoutError::Connect));
            break;
        }
    }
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
    client.handle_packet(&request).expect("take it");
}

/// The handshake of a client that has sent these hellos, with a server that keeps nothing before the last.
fn assert_connects(client: &mut Dtls, hello: &[u8], now: dtls::Instant) {
    let hello = verified(verify(hello));
    let mut server = new_at(server_config(), now);
    server.handle_client_hello(&hello, now).expect("start");
    assert!(connect(client, &mut server));
}

fn new_at(config: ConfigBuilder, now: dtls::Instant) -> Dtls {
    let config = Arc::new(config.build().expect("config"));
    let mut dtls = Dtls::new_12_psk(config, now);
    dtls.handle_timeout(now).expect("start");
    dtls
}

/// A HelloVerifyRequest with this number and cookie.
fn request(number: u16, cookie: &[u8]) -> Vec<u8> {
    let body = [&[0xfe, 0xff, cookie.len() as u8], cookie].concat();
    request_with(number, &body)
}

fn request_with(number: u16, body: &[u8]) -> Vec<u8> {
    piece_of_request(number, body, 0..body.len())
}

/// Some of the body of a HelloVerifyRequest.
fn piece_of_request(number: u16, body: &[u8], range: std::ops::Range<usize>) -> Vec<u8> {
    let length = |length: usize| (length as u32).to_be_bytes();
    let piece = &body[range.clone()];
    [
        &[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 7],
        &length(12 + piece.len())[2..],
        &[3],
        &length(body.len())[1..],
        &number.to_be_bytes(),
        &length(range.start)[1..],
        &length(piece.len())[1..],
        piece,
    ]
    .concat()
}

/// The number of the message, and the cookie.
fn number_and_cookie(hello: &[u8]) -> (u16, &[u8]) {
    let at = cookie_at(hello) + 1;
    let number = u16::from_be_bytes([hello[17], hello[18]]);
    (number, &hello[at..at + usize::from(hello[at - 1])])
}

/// RFC 6347, section 4.2.1
#[test]
fn the_cookie_of_the_first_hello_is_empty() {
    let mut client = new_client(Instant::now());
    let (first, _) = drain(&mut client);
    assert_eq!(number_and_cookie(&first[0]), (0, &[][..]));
    let (again, _) = after_timeout(&mut client);
    assert_eq!(number_and_cookie(&again[0]), (0, &[][..]));
}

/// The datagrams that a client sends once its timer has run out, and when that is.
fn after_timeout(client: &mut Dtls) -> (Vec<Vec<u8>>, dtls::Instant) {
    let when = match client.poll_output(&mut [0; 2048]) {
        Output::Timeout(when) => when,
        output => panic!("not idle: {output:?}"),
    };
    client.handle_timeout(when).expect("in time");
    (drain(client).0, when)
}

fn take(client: &mut Dtls, request: &[u8]) -> Vec<Vec<u8>> {
    client.handle_packet(request).expect("take it");
    drain(client).0
}

/// RFC 6347, section 4.2.1: a client may get several with different cookies.
#[test]
fn a_client_answers_the_newest_verify_request() {
    for others in [1, 4, 10] {
        for number in [0, 1, 7] {
            let mut client = new_client(Instant::now());
            drain(&mut client);
            let second = take(&mut client, &request(number, &[0; 20])).remove(0);
            assert_eq!(number_and_cookie(&second), (1, &[0; 20][..]));
            for i in 1..others {
                assert!(take(&mut client, &request(number, &[i; 20])).is_empty());
            }
            // The one of the server comes last.
            assert!(take(&mut client, &cookie_request(verify(&second))).is_empty());
            let (hellos, now) = after_timeout(&mut client);
            assert_eq!(hellos.len(), 1);
            assert_eq!(number_and_cookie(&hellos[0]).0, 2);
            assert_connects(&mut client, &hellos[0], now);
        }
    }
}

/// The same with a server that has a session from the start, and gives each hello the next number.
#[test]
fn a_client_answers_the_newest_verify_request_of_a_server_with_a_session() {
    let mut client = new_client(Instant::now());
    let mut server = new(server_config(), Instant::now());
    let first = drain(&mut client).0.remove(0);
    let second = take(&mut client, &request(0, b"another")).remove(0);
    for hello in [first, second] {
        let answer = take(&mut server, &hello).remove(0);
        assert!(take(&mut client, &answer).is_empty());
    }
    let (hellos, now) = after_timeout(&mut client);
    server.handle_timeout(now).expect("in time");
    drain(&mut server);
    for hello in hellos {
        server.handle_packet(&hello).expect("take it");
    }
    assert!(connect(&mut client, &mut server));
}

/// As when the server was started again.
#[test]
fn a_client_goes_on_with_a_server_that_has_another_secret() {
    let mut client = new_client(Instant::now());
    let first = drain(&mut client).0.remove(0);
    let old = cookie_request(verify_with(&[[2; 32]], ADDRESS, &first));
    let second = take(&mut client, &old).remove(0);
    let new = cookie_request(verify(&second));
    assert_eq!(new[17..19], [0, 1]);
    assert!(take(&mut client, &new).is_empty());
    let (hellos, now) = after_timeout(&mut client);
    assert_eq!(hellos.len(), 1);
    assert_connects(&mut client, &hellos[0], now);
}

/// The server may be answering the last hello already, so a later cookie waits for the timeout.
#[test]
fn a_client_answers_only_its_first_verify_request_at_once() {
    let mut client = new_client(Instant::now());
    drain(&mut client);
    let mut number = 0;
    for round in 0..4 {
        for i in 0..100 {
            let hellos = take(&mut client, &request(0, &[round, i]));
            let is_first = (round, i) == (0, 0);
            assert_eq!(hellos.len(), usize::from(is_first));
            if is_first {
                number += 1;
                assert_eq!(number_and_cookie(&hellos[0]), (number, &[0, 0][..]));
            }
        }
        let (hellos, _) = after_timeout(&mut client);
        number += 1;
        assert_eq!(hellos.len(), 1);
        assert_eq!(number_and_cookie(&hellos[0]), (number, &[round, 99][..]));
    }
}

#[test]
fn a_cookie_that_waits_is_answered_with_the_timeout() {
    let start = Instant::now();
    let mut client = new_client(start);
    drain(&mut client);
    take(&mut client, &request(0, b"first"));
    assert!(take(&mut client, &request(0, b"second")).is_empty());
    let Output::Timeout(when) = client.poll_output(&mut [0; 2048]) else {
        panic!("not idle");
    };
    let early = [dtls::Instant::from(start), when - Duration::from_millis(1)];
    for now in early {
        client.handle_timeout(now).expect("in time");
        assert!(drain(&mut client).0.is_empty());
    }
    let (second, _) = after_timeout(&mut client);
    assert_eq!(second.len(), 1);
    assert_eq!(number_and_cookie(&second[0]), (2, &b"second"[..]));
    // It took the place of the one before, so it is all that is repeated.
    let (repeated, _) = after_timeout(&mut client);
    assert_eq!(repeated.len(), 1);
    assert_eq!(repeated[0][13..], second[0][13..]);
}

/// RFC 6347, section 4.2.1: a HelloVerifyRequest has the record number of the hello that it answers.
#[test]
fn a_client_drops_a_verify_request_for_an_older_hello() {
    let numbered = |record: u8, cookie: &[u8]| {
        let mut request = request(0, cookie);
        request[10] = record;
        request
    };
    let mut client = new_client(Instant::now());
    assert_eq!(drain(&mut client).0[0][10], 0);
    // The answer to the repeated hello comes before that to the first, and both are for the same.
    assert_eq!(after_timeout(&mut client).0[0][10], 1);
    let second = take(&mut client, &numbered(1, b"first")).remove(0);
    assert_eq!(second[10], 2);
    for record in [0, 1] {
        assert!(take(&mut client, &numbered(record, b"old")).is_empty());
    }
    let (repeated, _) = after_timeout(&mut client);
    assert_eq!(repeated[0][13..], second[13..]);
    // This one is for the hello before it was repeated.
    assert!(take(&mut client, &numbered(2, b"new")).is_empty());
    let (third, _) = after_timeout(&mut client);
    assert_eq!(number_and_cookie(&third[0]), (2, &b"new"[..]));
    assert!(third[0][10] > repeated[0][10]);
}

/// Only the first cookie begins a flight, so the client gives up when it has sent that often enough.
#[test]
fn verify_requests_do_not_give_a_client_more_retries() {
    let config = Config::builder()
        .flight_retries(2)
        .with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
    let mut client = new(config, Instant::now());
    client.set_active(true);
    client.handle_timeout(Instant::now()).expect("start");
    drain(&mut client);
    for i in 0..3 {
        take(&mut client, &request(0, &[i, 0]));
        take(&mut client, &request(0, &[i, 1]));
        if i < 2 {
            assert_eq!(after_timeout(&mut client).0.len(), 1);
        }
    }
    let Output::Timeout(when) = client.poll_output(&mut [0; 2048]) else {
        panic!("not idle");
    };
    assert!(matches!(
        client.handle_timeout(when),
        Err(Error::Timeout(_))
    ));
}

#[test]
fn a_client_answers_a_repeated_verify_request_once() {
    let mut client = new_client(Instant::now());
    let first = drain(&mut client).0.remove(0);
    let mut ours = cookie_request(verify(&first));
    // As if it were for the hello after that.
    ours[10] = 1;
    let second = take(&mut client, &ours).remove(0);
    assert!(take(&mut client, &ours).is_empty());
    // It is also the newest cookie after another one, whatever its number.
    assert!(take(&mut client, &request(1, b"another")).is_empty());
    let mut again = ours.clone();
    again[18] = 1;
    assert!(take(&mut client, &again).is_empty());
    let (hellos, now) = after_timeout(&mut client);
    assert_eq!(hellos.len(), 1);
    assert_eq!(hellos[0][13..], second[13..]);
    assert!(take(&mut client, &ours).is_empty());
    assert_connects(&mut client, &hellos[0], now);
}

/// The ServerHello can have the same number.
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
        assert!(take(&mut client, &request).is_empty());
        assert_connects(&mut client, &second, now.into());
    }
}

/// RFC 6347, section 4.2.3.
#[test]
fn a_client_takes_a_verify_request_in_fragments() {
    let mut client = new_client(Instant::now());
    let first = drain(&mut client).0.remove(0);
    let ours = cookie_request(verify(&first));
    let body = &ours[VERSION..];
    // Parts of another one, of the same length, do not get into it.
    let mut other = body.to_vec();
    other[3..].fill(9);
    for (number, body, range) in [
        (4, &other[..], 0..20),
        (5, body, 20..35),
        (5, body, 0..5),
        (5, body, 1..19),
    ] {
        let piece = piece_of_request(number, body, range);
        assert!(take(&mut client, &piece).is_empty());
    }
    let hellos = take(&mut client, &piece_of_request(5, body, 19..20));
    assert_eq!(number_and_cookie(&hellos[0]), (1, &body[3..]));
    assert_connects(&mut client, &hellos[0], Instant::now().into());
}

#[test]
fn a_client_answers_an_empty_cookie() {
    let mut client = new_client(Instant::now());
    let first = drain(&mut client).0.remove(0);
    let second = take(&mut client, &request(0, &[])).remove(0);
    assert_eq!(number_and_cookie(&second), (1, &[][..]));
    assert_eq!(second[19..], first[19..]);
    // It is the same cookie when it comes again, so there is nothing to answer.
    assert!(take(&mut client, &request(0, &[])).is_empty());
    let third = take(&mut client, &request(0, b"cookie"));
    assert!(third.is_empty(), "it waits for the timeout");
    let (third, _) = after_timeout(&mut client);
    assert_eq!(number_and_cookie(&third[0]), (2, &b"cookie"[..]));
}

#[test]
fn a_client_drops_a_verify_request_that_cannot_be_read() {
    let longest = [&[0xfe, 0xff, 255][..], &[7; 255]].concat();
    // Its version does not count (RFC 6347, section 4.2.1).
    let of_another_version = [&[3, 3][..], &longest[2..]].concat();
    let too_long = [&longest[..], &[0]].concat();
    for body in [
        &[][..],
        &[0xfe, 0xff],
        &[0xfe, 0xff, 2, 1],
        &[0xfe, 0xff, 1, 1, 1],
        &too_long,
    ] {
        let mut client = new_client(Instant::now());
        drain(&mut client);
        assert!(take(&mut client, &request_with(0, body)).is_empty());
        let hellos = take(&mut client, &request_with(0, &of_another_version));
        assert_eq!(hellos.len(), 1);
        assert!(take(&mut client, &request_with(0, body)).is_empty());
        let (hellos, _) = after_timeout(&mut client);
        assert_eq!(number_and_cookie(&hellos[0]), (1, &longest[3..]));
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
    for number in 0..16 {
        let request = cookie_request(verify(&numbered(&first, number)));
        assert_eq!(request[17..19], number.to_be_bytes());
    }
    for number in 1..=16 {
        let hello = verified(verify(&numbered(&second, number)));
        let mut server = new(server_config(), now);
        server.handle_client_hello(&hello, now).expect("start");
    }
    for ignored in [
        numbered(&first, 16),
        numbered(&first, u16::MAX),
        numbered(&second, 0),
        numbered(&second, 17),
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
        assert_eq!(server.handle_packet(&hello), Ok(()));
        let (alert, refused) = drain_refusal(&mut server);
        assert_eq!(refused, Some(error));
        assert_eq!(alert.len(), 1);
        // It has the number of the server's first record.
        let mut expected = refusal(verify(&hello));
        expected[5..11].fill(0);
        assert_eq!(alert[0], expected);
        assert_eq!(drain_refusal(&mut server), (vec![], None));
        assert!(!server.is_closed());
    }
}

/// RFC 5246, section 7.4.1.2. A list that is empty cannot be read.
#[test]
fn a_client_that_wants_compression_is_told_so() {
    for hello in hellos(Instant::now()).1 {
        for (methods, is_wrong) in [
            (&[1][..], true),
            (&[1, 64], true),
            (&[1, 0], false),
            (&[], false),
        ] {
            let verdict = verify(&with_offer(&hello, &[0xc0a8], methods));
            assert_eq!(matches!(verdict, HelloVerdict::Refuse(_)), is_wrong);
            assert_eq!(matches!(verdict, HelloVerdict::Ignore), methods.is_empty());
            if is_wrong {
                assert_eq!(refusal(verdict)[11..], [0, 2, 2, 47], "illegal_parameter");
            }
        }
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
    let config = server_config().max_handshake_bytes(1000);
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
