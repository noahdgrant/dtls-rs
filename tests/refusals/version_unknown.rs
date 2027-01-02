//! A client of DTLS 1.2 and 1.3 until the first message of the server tells it the version.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{CryptoProvider, SecureRandom};
use dtls::{Config, ConfigBuilder, Dtls, Error, NamedGroup, ProtocolVersion, SecurityError};
use dtls::{
    CryptoError, CryptoOperation, Output, ReceivedAlert, TimeoutError, UnexpectedMessageError,
};

use crate::peer::*;

/// The peer only has P-256.
fn config() -> ConfigBuilder {
    Config::builder().kx_groups(&[NamedGroup::Secp256r1])
}

fn client(config: ConfigBuilder) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(
        Dtls::new_auto(config, certificate, now).expect("a certificate"),
        true,
        now,
    )
}

fn default_client() -> Subject {
    client(config())
}

const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::DTLS1_2, ProtocolVersion::DTLS1_3];

/// The handshake with a server of this version, which is honest but for what `change` does.
fn accept(version: ProtocolVersion, change: fn(&mut Peer), client: Subject) -> Subject {
    if version == ProtocolVersion::DTLS1_2 {
        let mut peer = dtls12::peer(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256, None);
        change(&mut peer);
        dtls12::Session::accept(peer, client).subject
    } else {
        let mut peer = dtls13::peer(dtls13::AES_128_GCM_SHA256);
        change(&mut peer);
        dtls13::Session::accept(peer, client).subject
    }
}

#[track_caller]
fn assert_connects(version: ProtocolVersion, change: fn(&mut Peer), client: Subject) {
    let subject = accept(version, change, client);
    assert_eq!(subject.error, None, "{version:?}");
    assert!(subject.connected, "{version:?}");
    assert_eq!(subject.dtls.protocol_version(), Some(version));
}

/// The body of a ServerHello up to its extensions.
fn server_hello(suite: u16) -> Vec<u8> {
    let mut hello = DTLS_1_2.to_be_bytes().to_vec();
    hello.extend([7; 32]);
    hello.push(0); // no session ID
    hello.extend(suite.to_be_bytes());
    hello.push(0); // no compression
    hello
}

/// RFC 6347, section 4.1.2.7, and RFC 9147, section 4.5.2
#[test]
fn what_cannot_be_read_does_not_tell_the_version() {
    let handshake = |seq, kind, body: &[u8]| record(HANDSHAKE, 0, seq, &message(kind, 0, body));
    let hello_12 = server_hello(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256);
    let hello_13 = server_hello(dtls13::AES_128_GCM_SHA256);
    let with = |hello: &[u8], extensions: &[u8]| [hello, extensions].concat();
    let request = handshake(0, HELLO_VERIFY_REQUEST, &[0xfe, 0xfd, 1, 7]);
    let in_parts = |kind, body: &[u8]| {
        let (header, middle) = (message(kind, 0, body), body.len() / 2);
        let part = |from: usize, to: usize| {
            let place = [0, 0, from as u8, 0, 0, (to - from) as u8];
            let part = [&header[..6], &place, &body[from..to]].concat();
            record(HANDSHAKE, 0, from as u64, &part)
        };
        [part(0, middle), part(middle, body.len())].concat()
    };
    let mut other_version = request.clone();
    other_version[1..3].copy_from_slice(&[3, 3]);
    for (datagram, why) in [
        (vec![], "nothing"),
        (other_version, "a record with the version of TLS"),
        (vec![0xff; 64], "no record"),
        (
            request[..request.len() - 1].to_vec(),
            "a record that is cut",
        ),
        (
            record(HANDSHAKE, 1, 0, &request[RECORD_HEADER..]),
            "epoch 1",
        ),
        (record(HANDSHAKE, 0, 0, &[2, 0, 0]), "a header that is cut"),
        (record(CHANGE_CIPHER_SPEC, 0, 0, &[1]), "a ChangeCipherSpec"),
        (record(APPLICATION_DATA, 0, 0, b"data"), "data"),
        (record(99, 0, 0, b"data"), "an unknown type"),
        (handshake(0, SERVER_HELLO, b"garbage"), "a short hello"),
        (handshake(5, SERVER_HELLO, &[0xff; 80]), "garbage"),
        (
            handshake(0, SERVER_HELLO, &with(&hello_12, &[0, 9, 0])),
            "extensions that are cut",
        ),
        (
            handshake(0, SERVER_HELLO, &with(&hello_12, &[0, 4, 0, 14, 0, 0])),
            "an extension of 1.2 that cannot be read",
        ),
        (
            in_parts(SERVER_HELLO, &with(&hello_12, &[0, 4, 0, 14, 0, 0])),
            "the same in two parts",
        ),
        (
            // It has the version, but its key share is empty.
            handshake(
                0,
                SERVER_HELLO,
                &with(&hello_13, &[0, 10, 0, 43, 0, 2, 0xfe, 0xfc, 0, 51, 0, 0]),
            ),
            "an extension of 1.3 that cannot be read",
        ),
        (
            handshake(0, HELLO_VERIFY_REQUEST, &[0xfe, 0xfd, 9, 7]),
            "a cookie that is cut",
        ),
        (
            handshake(0, HELLO_VERIFY_REQUEST, &[0xfe, 0xfd, 1, 7, 7]),
            "more than a cookie",
        ),
        (
            // RFC 5246, section 7.4.1.1: it is no part of a handshake.
            handshake(0, 0, &[]),
            "a HelloRequest",
        ),
        (
            record(HANDSHAKE, 0, 0, &message(CERTIFICATE, 1, &[0; 9])),
            "a message whose turn is later",
        ),
    ] {
        for version in VERSIONS {
            let mut client = default_client();
            for _ in 0..3 {
                client.give(&datagram);
                assert_eq!(client.error, None, "{why}");
                assert_eq!(client.dtls.protocol_version(), None, "{why}");
            }
            // It goes on as if nothing had come.
            assert_connects(version, |_| {}, client);
        }
    }
}

/// RFC 6347, section 4.1.2.7, and RFC 9147, section 4.5.2: a record that is dropped does not take those after
/// it with it.
#[test]
fn what_follows_a_dropped_record_in_a_datagram_counts() {
    for (dropped, why) in [
        (record(HANDSHAKE, 1, 0, &[0; 40]), "epoch 1"),
        (vec![0x2e, 0, 1, 0, 3, 7, 7, 7], "a protected record of 1.3"),
        (record(CHANGE_CIPHER_SPEC, 0, 0, &[1]), "a ChangeCipherSpec"),
        (
            record(HANDSHAKE, 0, 0, &message(0, 0, &[])),
            "a HelloRequest",
        ),
        (record(HANDSHAKE, 0, 0, &[2, 0]), "a header that is cut"),
    ] {
        let mut client = default_client();
        client.take();
        let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 1, 7]);
        client.give(&[dropped, record(HANDSHAKE, 0, 1, &request)].concat());
        assert_eq!(client.error, None, "{why}");
        let version = client.dtls.protocol_version();
        assert_eq!(version, Some(ProtocolVersion::DTLS1_2), "{why}");
        assert_eq!(client.take().len(), 1, "{why}: the second ClientHello");
    }
}

/// RFC 9147, section 5.5, and RFC 6347, section 4.2.3: the client of the version gets each record with a part
/// that counts, whatever else is in it.
#[test]
fn a_part_counts_though_the_one_behind_it_does_not() {
    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 2, 7, 8]);
    let (header, body) = request.split_at(MESSAGE_HEADER);
    let part = |from: u8, to: u8| {
        let place = [0, 0, from, 0, 0, to - from];
        [&header[..6], &place, &body[from.into()..to.into()]].concat()
    };
    let far_ahead = message(CERTIFICATE, 500, &[0; 9]);
    let mut client = default_client();
    client.take();
    client.give(&record(HANDSHAKE, 0, 0, &[part(0, 2), far_ahead].concat()));
    assert_eq!(client.dtls.protocol_version(), None);
    client.give(&record(HANDSHAKE, 0, 1, &part(2, 5)));
    assert_eq!(client.error, None);
    let version = client.dtls.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::DTLS1_2));
    assert_eq!(client.take().len(), 1, "the ClientHello with the cookie");
}

/// RFC 9147, section 5.5, and RFC 6347, section 4.2.3
#[test]
fn the_first_message_of_a_server_can_come_in_parts() {
    for version in VERSIONS {
        assert_connects(version, |peer| peer.in_parts = true, default_client());
    }
    let mut peer = dtls13::peer(dtls13::AES_128_GCM_SHA256);
    (peer.in_parts, peer.retries) = (true, true);
    let session = dtls13::Session::accept(peer, default_client());
    assert_eq!(session.subject.error, None);
    assert!(session.subject.connected);

    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 2, 7, 8]);
    let (header, body) = request.split_at(MESSAGE_HEADER);
    let mut client = default_client();
    client.take();
    for (seq, at) in [3, 1, 4, 0, 2].into_iter().enumerate() {
        assert_eq!(client.dtls.protocol_version(), None);
        let part = [&header[..6], &[0, 0, at as u8, 0, 0, 1], &body[at..=at]].concat();
        client.give(&record(HANDSHAKE, 0, seq as u64, &part));
    }
    assert_eq!(client.error, None);
    let version = client.dtls.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::DTLS1_2));
    assert_eq!(client.take().len(), 1, "the ClientHello with the cookie");
}

/// RFC 6347, section 4.1.2.7, and RFC 9147, section 4.5.2: the client of the version does not get parts of a
/// message that could not be read.
#[test]
fn no_part_of_a_message_that_cannot_be_read_is_left() {
    let mut retry = server_hello(dtls13::AES_128_GCM_SHA256);
    retry[2..34].copy_from_slice(&dtls13::RETRY);
    retry.extend([0, 13, 0, 43, 0, 2, 0xfe, 0xfc, 0, 44, 0, 3, 0, 1, 7]);
    let request = vec![0xfe, 0xfd, 2, 7, 8];
    // Where the length of the cookie or of the session ID is, which is wrong in the first message.
    for (version, kind, right, length_at) in [
        (ProtocolVersion::DTLS1_2, HELLO_VERIFY_REQUEST, request, 2),
        (ProtocolVersion::DTLS1_3, SERVER_HELLO, retry, 34),
    ] {
        let mut wrong = right.clone();
        wrong[length_at] = 99;
        let (header, middle) = (message(kind, 0, &right), length_at + 1);
        let mut client = default_client();
        client.take();
        let mut give = |body: &[u8], from: usize, to: usize| {
            let place = [0, 0, from as u8, 0, 0, (to - from) as u8];
            let part = [&header[..6], &place, &body[from..to]].concat();
            client.give(&record(HANDSHAKE, 0, 0, &part));
            client.dtls.protocol_version()
        };
        let end = right.len();
        assert_eq!(give(&wrong, 0, middle), None);
        assert_eq!(give(&wrong, middle, end), None);
        assert_eq!(give(&right, middle, end), None);
        assert_eq!(give(&right, 0, middle), Some(version));
        assert_eq!(client.error, None);
        assert_eq!(
            client.take().len(),
            1,
            "{version:?}: the second ClientHello"
        );
    }
}

/// What is kept until then has a limit, and what is new counts more than what is old.
#[test]
fn parts_of_a_message_that_never_ends_do_not_keep_the_server_out() {
    for version in VERSIONS {
        let mut client = client(config().max_queue_rx_bytes(4096));
        for number in 0..2000_u16 {
            let seq = (number % 10).to_be_bytes();
            let part = [&[SERVER_HELLO, 0, 1, 0], &seq[..], &[0, 0, 0, 0, 0, 90]].concat();
            let part = [&part[..], &[number as u8; 90]].concat();
            client.give(&record(HANDSHAKE, 0, number.into(), &part));
        }
        assert_eq!(client.error, None);
        assert_eq!(client.dtls.protocol_version(), None);
        assert_connects(version, |peer| peer.in_parts = true, client);
    }
}

fn assert_ended(client: &mut Subject, error: Error, alert: &[u8]) {
    assert_eq!(client.error, Some(error));
    assert_eq!(client.take(), [record(ALERT, 0, 1, alert)]);
    assert!(client.dtls.is_closed());
    // Nothing counts any more, and nothing is sent.
    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 1, 7]);
    client.give(&record(HANDSHAKE, 0, 9, &request));
    client.wait();
    assert_eq!(client.dtls.protocol_version(), None);
    assert!(client.take().is_empty());
    let sent = client.dtls.send_application_data(b"data");
    assert_eq!(sent, Err(Error::ConnectionClosed));
}

/// RFC 8446, section 4
#[test]
fn another_message_in_place_of_the_first_ends_the_handshake() {
    for kind in [
        CLIENT_HELLO,
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
        FINISHED,
        99,
    ] {
        let mut client = default_client();
        assert_eq!(client.take().len(), 1);
        client.give(&record(HANDSHAKE, 0, 0, &message(kind, 0, &[0; 40])));
        let error = Error::UnexpectedMessage(UnexpectedMessageError::HandshakeOutOfOrder);
        assert_ended(&mut client, error, &[2, 10]);
    }
}

/// RFC 8446, sections 4.1.2 and 4.2.2: the second one has the cookie of the server beside all of the first.
#[test]
fn a_client_hello_is_as_long_as_its_length_can_say() {
    // Behind the random are two empty fields, and the lists of suites and of compression methods.
    let len_at =
        |hello: &[u8], at: usize| usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    let config = || config().max_queue_rx_bytes(1 << 20).max_queue_tx(1000);
    let new: [fn(_, _, _) -> _; 2] = [Dtls::new_13, Dtls::new_auto];
    for new in new {
        let now = Instant::now();
        let client = || {
            let config = Arc::new(config().build().expect("config"));
            let certificate = generate_self_signed_certificate().expect("certificate");
            Subject::new(
                new(config, certificate, now).expect("a certificate"),
                true,
                now,
            )
        };
        let first = client().take().remove(0);
        let hello = &first[RECORD_HEADER + MESSAGE_HEADER..];
        let suites = len_at(hello, 36);
        let extensions = len_at(hello, 38 + suites + 2);
        assert_eq!(hello.len(), 38 + suites + 4 + extensions);
        // The header of the extension and the length of the cookie are 6 bytes.
        let room = usize::from(u16::MAX) - extensions - 6;
        for (cookie, fits) in [(room, true), (room + 1, false)] {
            let cookie = with_len::<2>(&with_len::<2>(&vec![7; cookie]));
            let version = [0, 43, 0, 2, 0xfe, 0xfc, 0, 44];
            let mut retry = server_hello(dtls13::AES_128_GCM_SHA256);
            retry[2..34].copy_from_slice(&dtls13::RETRY);
            retry.extend(with_len::<2>(&[&version[..], &cookie].concat()));
            let retry = message(SERVER_HELLO, 0, &retry);
            let (header, body) = retry.split_at(MESSAGE_HEADER);
            let mut client = client();
            client.take();
            for (seq, part) in body.chunks(1 << 13).enumerate() {
                let number = |number: usize| (number as u32).to_be_bytes();
                let (from, len) = (number(seq << 13), number(part.len()));
                let part = [&header[..6], &from[1..], &len[1..], part].concat();
                client.give(&record(HANDSHAKE, 0, seq as u64, &part));
            }
            let sent = client.take();
            if fits {
                assert_eq!(client.error, None);
                let parts = sent
                    .iter()
                    .map(|part| part.len() - RECORD_HEADER - MESSAGE_HEADER);
                assert_eq!(parts.sum::<usize>(), hello.len() + 6 + room);
            } else {
                let error = Error::SecurityError(SecurityError::ClientHelloTooLong);
                assert_eq!(client.error, Some(error));
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0][RECORD_HEADER..], [2, 47], "illegal_parameter");
                assert!(client.dtls.is_closed());
            }
        }
    }
}

/// Has no random bytes.
#[derive(Debug)]
struct NoRandom;

const NO_RANDOM: CryptoError = CryptoError::OperationFailed(CryptoOperation::FillRandom);

impl SecureRandom for NoRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
        Err(NO_RANDOM)
    }
}

/// It has no random bytes for a ClientHello.
fn client_without_a_hello(now: Instant) -> Dtls {
    let provider = CryptoProvider {
        secure_random: &NoRandom,
        ..Config::default().crypto_provider().clone()
    };
    let config = Config::builder().with_crypto_provider(provider);
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let mut client = Dtls::new_auto(config, certificate, now).expect("a certificate");
    client.set_active(true);
    client
}

/// RFC 8446, section 4: another message ends a handshake, but here none has begun.
#[test]
fn without_a_client_hello_nothing_is_an_answer() {
    let now = Instant::now();
    let mut client = client_without_a_hello(now);
    let other = record(HANDSHAKE, 0, 0, &message(CERTIFICATE, 0, &[0; 40]));
    assert_eq!(client.handle_packet(&other), Ok(()));
    let mut buffer = [0; 2048];
    let output = client.poll_output(&mut buffer);
    assert!(matches!(output, Output::Timeout(at) if at == now.into()));
    assert_eq!(client.handle_timeout(now), Err(NO_RANDOM.into()));
}

#[test]
fn a_client_without_a_client_hello_rests_once_it_is_closed() {
    let now = Instant::now();
    let mut client = client_without_a_hello(now);
    client.close().expect("close");
    assert!(client.is_closed());
    let mut buffer = [0; 2048];
    let output = client.poll_output(&mut buffer);
    assert!(matches!(output, Output::Timeout(at) if at > now.into()));
    assert_eq!(client.handle_timeout(now), Ok(()));
}

/// Also if the server tells its version before the first ClientHello was taken from the client.
#[test]
fn the_time_for_the_handshake_runs_from_the_version_on() {
    const TIME: Duration = Duration::from_secs(5);
    let now = Instant::now();
    let config = config().handshake_timeout(TIME);
    let config = config.flight_start_rto(Duration::from_secs(100));
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let mut client = Dtls::new_auto(config, certificate, now).expect("a certificate");
    client.set_active(true);
    client.handle_timeout(now).expect("a ClientHello");
    let mut hello = server_hello(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256);
    hello.extend([0, 9, 0, 23, 0, 0, 0xff, 1, 0, 1, 0]);
    let hello = record(HANDSHAKE, 0, 0, &message(SERVER_HELLO, 0, &hello));
    client.handle_packet(&hello).expect("a ServerHello");
    let version = client.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::DTLS1_2));
    let mut buffer = [0; 2048];
    let output = client.poll_output(&mut buffer);
    assert!(matches!(output, Output::Timeout(at) if at == (now + TIME).into()));
    let error = client.handle_timeout(now + TIME);
    assert_eq!(error, Err(Error::Timeout(TimeoutError::Connect)));
}

/// RFC 8446, section 6.2: the session is over once the alert has gone.
#[test]
fn a_client_that_refuses_the_first_message_is_closing_until_its_alert_has_gone() {
    let mut client = default_client();
    assert!(!client.dtls.is_closing());
    let other = record(HANDSHAKE, 0, 0, &message(CERTIFICATE, 0, &[0; 40]));
    client.dtls.handle_packet(&other).expect_err("refused");
    assert!(client.dtls.is_closing() && !client.dtls.is_closed());
    client.take();
    client.take_output();
    assert_eq!(client.take(), [record(ALERT, 0, 1, &[2, 10])]);
    assert!(!client.dtls.is_closing() && client.dtls.is_closed());
}

/// RFC 8446, section 4.2.1: only a server of DTLS 1.3 sends the version in an extension.
#[test]
fn another_version_in_supported_versions_ends_the_handshake() {
    let mut client = default_client();
    client.take();
    let mut hello = server_hello(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256);
    hello.extend([0, 6, 0, 43, 0, 2, 0xfe, 0xfd]);
    client.give(&record(HANDSHAKE, 0, 0, &message(SERVER_HELLO, 0, &hello)));
    let error = SecurityError::ServerDidNotNegotiateDtls13;
    assert_eq!(client.error, Some(Error::SecurityError(error)));
    assert_eq!(client.take(), [record(ALERT, 0, 1, &[2, 47])]);
}

/// RFC 8446, section 4.1.3: its random is that of DTLS 1.3, and it says so in `supported_versions` too.
#[test]
fn a_hello_retry_request_is_of_dtls_13() {
    let mut client = default_client();
    client.take();
    let mut retry = server_hello(dtls13::AES_128_GCM_SHA256);
    retry[2..34].copy_from_slice(&dtls13::RETRY);
    client.give(&record(HANDSHAKE, 0, 0, &message(SERVER_HELLO, 0, &retry)));
    let error = SecurityError::HrrDidNotSelectDtls13;
    assert_eq!(client.error, Some(Error::SecurityError(error)));
    assert_eq!(client.take(), [record(ALERT, 0, 1, &[2, 70])]);
}

/// Unless there is an alert, which may be forged, and the application wants it to count.
#[test]
fn an_alert_ends_the_handshake_only_if_the_application_wants_it() {
    let alert = record(ALERT, 0, 0, &[2, 40]);
    let expected = |alert: Option<ReceivedAlert>| {
        let alert = alert.expect("an alert");
        assert_eq!((alert.level(), alert.description()), (2, 40));
        assert!(!alert.is_protected());
    };
    for version in VERSIONS {
        let mut client = default_client();
        client.give(&alert);
        expected(client.dtls.poll_alert());
        assert_connects(version, |_| {}, client);
    }

    let mut client = client(config().ignore_unprotected_alerts(false));
    assert_eq!(client.take().len(), 1);
    client.give(&alert);
    let error = SecurityError::FatalAlert { description: 40 };
    assert_eq!(client.error, Some(Error::SecurityError(error)));
    // RFC 8446, section 6.2: nothing is sent after it.
    assert!(client.take().is_empty());
    assert!(client.dtls.is_closed());
    expected(client.dtls.poll_alert());
    client.wait();
    assert!(client.take().is_empty());
}

/// RFC 9147, sections 4.2 and 5.8.1: the time for the next repeat begins when the last one has gone.
#[test]
fn a_client_hello_that_has_not_gone_is_not_repeated() {
    let mut client = default_client();
    client.take();
    let now = Instant::now();
    for seconds in [5, 10, 15] {
        let result = client
            .dtls
            .handle_timeout(now + Duration::from_secs(seconds));
        result.expect("in time");
    }
    client.take_output();
    let hellos = client.take();
    assert_eq!(hellos.len(), 1);
    assert_eq!(dtls12::seq(&hellos[0]), 1);
}

/// RFC 6347, section 4.2.4: the client of the version repeats the ClientHello, also
/// if a repeat had not gone yet when the server told its version.
#[test]
fn the_client_of_the_version_goes_on_to_repeat_the_client_hello() {
    let mut hello = server_hello(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256);
    hello.extend([0, 9, 0, 23, 0, 0, 0xff, 1, 0, 1, 0]);
    let mut client = client(Config::builder().kx_groups(&[NamedGroup::X25519]));
    let first = client.take();
    let later = Instant::now() + Duration::from_secs(5);
    client.dtls.handle_timeout(later).expect("in time");
    let hello = record(HANDSHAKE, 0, 0, &message(SERVER_HELLO, 0, &hello));
    client.dtls.handle_packet(&hello).expect("a ServerHello");
    let version = client.dtls.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::DTLS1_2));
    client.take_output();
    client.take();
    client.wait();
    assert_eq!(client.error, None);
    let repeat = client.take();
    assert_eq!(repeat.len(), 1);
    assert_eq!(repeat[0][RECORD_HEADER..], first[0][RECORD_HEADER..]);
}

/// RFC 9147, sections 4.2 and 5.2
#[test]
fn each_repeat_of_the_client_hello_has_a_number_of_its_own() {
    for version in VERSIONS {
        let mut client = default_client();
        client.wait();
        client.wait();
        let hellos = client.take();
        assert_eq!(hellos.len(), 3);
        for (number, hello) in hellos.iter().enumerate() {
            assert_eq!(dtls12::seq(hello), number as u64);
            assert_eq!(hello[RECORD_HEADER..], hellos[0][RECORD_HEADER..]);
        }
        // The client of the version goes on from there.
        let mut answer = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 1, 7]);
        if version == ProtocolVersion::DTLS1_3 {
            let mut retry = DTLS_1_2.to_be_bytes().to_vec();
            retry.extend(dtls13::RETRY);
            retry.extend([0, 0x13, 1, 0]);
            retry.extend([0, 13, 0, 43, 0, 2, 0xfe, 0xfc, 0, 44, 0, 3, 0, 1, 7]);
            answer = message(SERVER_HELLO, 0, &retry);
        }
        client.give(&record(HANDSHAKE, 0, 2, &answer));
        assert_eq!(client.error, None);
        assert_eq!(client.dtls.protocol_version(), Some(version));
        let second = client.take();
        assert_eq!(dtls12::seq(&second[0]), 3, "{version:?}");
    }
}
