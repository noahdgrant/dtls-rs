//! The alert that tells a peer why its session ends (RFC 5246, section 7.2.2).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const BAD_CERTIFICATE: u8 = 42;
const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;
const PROTOCOL_VERSION: u8 = 70;
const UNSUPPORTED_EXTENSION: u8 = 110;

const PLAINTEXT: u16 = 0;
const PROTECTED: u16 = 1;

type Start = fn(Peer) -> Session;

/// The peer got this one alert, and the session is over: it sends and takes nothing more, though the
/// application goes on.
#[track_caller]
fn assert_told(mut session: Session, epoch: u16, description: u8, why: &str) {
    let error = session.subject.error.clone();
    assert!(error.is_some(), "{why}");
    let told = [(epoch, vec![2, description])];
    assert_eq!(session.alerts(), told, "{why}: {error:?}");
    assert_silent(&mut session.subject, why);
}

#[track_caller]
fn assert_silent(subject: &mut Subject, why: &str) {
    let hello = message(CLIENT_HELLO, 0, &[7; 60]);
    let sent = subject.dtls.send_application_data(b"data");
    assert_eq!(sent, Err(Error::ConnectionClosed), "{why}");
    for seq in 100..110 {
        let packet = record(HANDSHAKE, 0, seq, &hello);
        assert_eq!(subject.dtls.handle_packet(&packet), Ok(()), "{why}");
        subject.wait();
    }
    assert!(subject.take().is_empty(), "{why}");
    assert!(subject.dtls.is_closed(), "{why}");
}

fn altered(kind: u8, change: fn(&mut Vec<u8>)) -> Peer {
    honest().alter(Part::Message(kind), change)
}

/// The hello of a server and that of a client are the same up to here, as the session ID is empty.
const SUITE_OF_SERVER: usize = 35;

/// RFC 5246, sections 7.4.1.3 and 7.4.1.4, RFC 5764, section 4.1.1, and RFC 7627, section 5.2.
#[test]
fn a_server_is_told_what_is_wrong_with_its_hello() {
    let with_version = || {
        let mut peer = honest();
        peer.version = 0xfeff; // DTLS 1.0
        peer
    };
    let with_compression = || {
        let mut peer = honest();
        peer.compression = 1;
        peer
    };
    let without_ems = || {
        let mut peer = honest();
        peer.without_extensions = vec![EXTENDED_MASTER_SECRET];
        peer
    };
    let without_extensions = |body: &mut Vec<u8>| body.truncate(SUITE_OF_SERVER + 3);
    let unknown_suite = |body: &mut Vec<u8>| body[SUITE_OF_SERVER..][..2].fill(0xfe);
    let with_srtp = || {
        let mut peer = honest();
        peer.more_extensions = vec![(USE_SRTP, SRTP_WITH_AES_128_GCM.to_vec())];
        peer
    };
    for (peer, alert, why) in [
        (with_version(), PROTOCOL_VERSION, "DTLS 1.0"),
        (with_compression(), ILLEGAL_PARAMETER, "a compression"),
        (
            without_ems(),
            HANDSHAKE_FAILURE,
            "no extended master secret",
        ),
        (
            altered(SERVER_HELLO, without_extensions),
            HANDSHAKE_FAILURE,
            "no extensions",
        ),
        (
            altered(SERVER_HELLO, unknown_suite),
            ILLEGAL_PARAMETER,
            "an unknown suite",
        ),
    ] {
        assert_told(client(peer), PLAINTEXT, alert, why);
    }

    let accept = |peer, config| Session::accept(peer, with_certificate(config, true));
    let suites = [Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384];
    let session = accept(honest(), config().dtls12_cipher_suites(&suites));
    assert_told(session, PLAINTEXT, ILLEGAL_PARAMETER, "another suite");
    let session = accept(with_srtp(), config().srtp_profiles(&[]));
    assert_told(session, PLAINTEXT, UNSUPPORTED_EXTENSION, "SRTP");
    let another = [SrtpProfile::AES128_CM_SHA1_80];
    let session = accept(with_srtp(), config().srtp_profiles(&another));
    assert_told(session, PLAINTEXT, ILLEGAL_PARAMETER, "another profile");
}

/// RFC 5246, section 7.4.1.2, and RFC 7627, section 5.2. A server that asks for a cookie says it to the
/// hello without one, too.
#[test]
fn a_client_is_told_what_is_wrong_with_its_hello() {
    for start in [server, server_with_cookie] {
        let mut version = honest();
        version.version = 0xfeff; // DTLS 1.0
        let mut session = start(version);
        assert_eq!(session.alerts(), [(PLAINTEXT, vec![2, PROTOCOL_VERSION])]);
        assert!(session.subject.dtls.is_closed());

        let mut without_ems = honest();
        without_ems.without_extensions = vec![EXTENDED_MASTER_SECRET];
        assert_told(start(without_ems), PLAINTEXT, HANDSHAKE_FAILURE, "no EMS");
    }
    let suites = [Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384];
    let subject = with_certificate(config().dtls12_cipher_suites(&suites), false);
    let session = Session::connect(honest(), subject);
    assert_told(session, PLAINTEXT, HANDSHAKE_FAILURE, "no suite in common");
}

/// RFC 5246, sections 7.4.2, 7.4.3 and 7.4.8, and RFC 8422, section 5.11.
#[test]
fn either_side_is_told_what_is_wrong_with_its_key_exchange() {
    // It comes after a length, or after the hint and what says which curve it is on.
    let no_point_of_client = |body: &mut Vec<u8>| body[1 + 40] ^= 1;
    let no_point_of_server = |body: &mut Vec<u8>| body[2 + 4 + 40] ^= 1;
    let empty = |body: &mut Vec<u8>| *body = vec![0, 0, 0];
    let with_bad_certificate = || {
        let mut peer = honest();
        peer.identity.certificate = vec![1, 2, 3];
        peer
    };
    let without = |kind| {
        let mut peer = honest();
        peer.without_messages = vec![kind];
        peer
    };
    for (start, peer, alert, why) in [
        (
            client as Start,
            altered(SERVER_KEY_EXCHANGE, damage),
            DECRYPT_ERROR,
            "a wrong signature",
        ),
        (
            server,
            altered(CERTIFICATE_VERIFY, damage),
            DECRYPT_ERROR,
            "a wrong signature",
        ),
        (
            server,
            altered(CLIENT_KEY_EXCHANGE, no_point_of_client),
            ILLEGAL_PARAMETER,
            "no point",
        ),
        (
            client,
            altered(CERTIFICATE, empty),
            DECODE_ERROR,
            "an empty Certificate",
        ),
        (
            client,
            with_bad_certificate(),
            BAD_CERTIFICATE,
            "a damaged certificate",
        ),
        (
            server,
            with_bad_certificate(),
            BAD_CERTIFICATE,
            "a damaged certificate",
        ),
        (
            client,
            without(CERTIFICATE),
            UNEXPECTED_MESSAGE,
            "no Certificate",
        ),
        (
            server,
            without(CERTIFICATE),
            UNEXPECTED_MESSAGE,
            "no Certificate",
        ),
        (
            server,
            without(CLIENT_KEY_EXCHANGE),
            UNEXPECTED_MESSAGE,
            "no key exchange",
        ),
    ] {
        assert_told(start(peer), PLAINTEXT, alert, why);
    }
    let with_psk = honest_psk().alter(Part::Message(SERVER_KEY_EXCHANGE), no_point_of_server);
    assert_told(client(with_psk), PLAINTEXT, ILLEGAL_PARAMETER, "no point");
}

/// RFC 5246, section 7.4.9. The keys of a client are in use by then, and a server has not sent its
/// ChangeCipherSpec, after which the peer reads nothing else (section 7.1).
#[test]
fn either_side_is_told_what_is_wrong_with_its_finished() {
    for suite in suites() {
        for (start, epoch) in [(client as Start, PROTECTED), (server, PLAINTEXT)] {
            let peer = honest_with(suite).alter(Part::Message(FINISHED), damage);
            assert_told(start(peer), epoch, DECRYPT_ERROR, "a wrong Finished");
        }
    }
    let lengths: [fn(&mut Vec<u8>); 3] = [Vec::clear, |body| body.truncate(4), |body| body.push(0)];
    for change in lengths {
        for (start, epoch) in [(client as Start, PROTECTED), (server, PLAINTEXT)] {
            let session = start(altered(FINISHED, change));
            assert_told(session, epoch, DECODE_ERROR, "the length of Finished");
        }
    }
}

/// RFC 5246, section 7.2.2.
#[test]
fn a_wrong_message_after_the_handshake_ends_the_session() {
    for start in SIDES {
        for kind in [CERTIFICATE, FINISHED, 99] {
            let mut session = start(honest());
            // The next one from a client, and from a server.
            for number in [FINISHED_SEQ_OF_CLIENT, FINISHED_SEQ_OF_SERVER].map(|seq| seq + 1) {
                session.give(HANDSHAKE, PROTECTED, &message(kind, number, &[0; 12]));
            }
            assert_told(session, PROTECTED, UNEXPECTED_MESSAGE, "");
        }
    }
}

/// RFC 5246, section 7.2.2: both sides forget the session at once, and nothing answers the alert.
#[test]
fn a_fatal_alert_gets_no_answer_and_closes_the_session() {
    for start in SIDES {
        let mut session = start(honest());
        session.subject.take();
        session.give(ALERT, PROTECTED, &[2, HANDSHAKE_FAILURE]);
        let alert = FatalAlert {
            description: HANDSHAKE_FAILURE,
        };
        assert_eq!(session.subject.error, Some(alert.into()));
        session.give(APPLICATION_DATA, PROTECTED, b"late");
        assert!(session.subject.data.is_empty());
        assert_silent(&mut session.subject, "a fatal alert");
    }
}

/// Our close_notify is the last that we send (RFC 5246, section 7.2.1).
#[test]
fn nothing_follows_our_close_notify() {
    for start in SIDES {
        let mut session = start(honest());
        session.subject.dtls.close().expect("close");
        let finished = message(FINISHED, 40, &[0; 12]);
        session.give(HANDSHAKE, PROTECTED, &finished);
        let hello = message(CLIENT_HELLO, FINISHED_SEQ_OF_CLIENT + 1, &[0; 50]);
        session.give(HANDSHAKE, PROTECTED, &hello);
        assert_eq!(session.alerts(), [(PROTECTED, vec![1, 0])]);
    }
}

/// Who gives up says nothing, as nobody is there (RFC 6347, section 4.2.4).
#[test]
fn a_session_that_gives_up_waiting_is_closed_and_silent() {
    for (start, kind) in [
        (client as Start, SERVER_HELLO_DONE),
        (server, CLIENT_KEY_EXCHANGE),
    ] {
        let mut peer = honest();
        peer.without_messages = vec![kind, CERTIFICATE_VERIFY, FINISHED];
        let mut session = start(peer);
        for _ in 0..40 {
            session.subject.wait();
        }
        assert!(matches!(session.subject.error, Some(Error::Timeout(_))));
        assert_eq!(session.alerts(), []);
        assert_silent(&mut session.subject, "a timeout");
    }
}

/// RFC 6347, section 4.1.2.7: anyone can send what is not protected. What cannot be read, comes late, or
/// comes again is dropped at any point of a handshake, and nobody is told.
#[test]
fn nobody_is_told_of_what_is_dropped() {
    let of_server = [SERVER_HELLO, CERTIFICATE, SERVER_HELLO_DONE, FINISHED];
    let of_client = [CLIENT_HELLO, CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
    for (start, kinds) in [
        (client as Start, of_server),
        (server, of_client),
        (server_with_cookie, of_client),
    ] {
        let hello = kinds[0];
        let captured = Rc::new(RefCell::new(Vec::new()));
        let keep = captured.clone();
        let session = start(honest().alter(Part::Message(hello), move |body| {
            keep.borrow_mut().push(body.clone());
        }));
        assert!(session.subject.connected);
        let first = captured.borrow()[0].clone();
        for kind in kinds {
            let mut datagrams = vec![
                record(HANDSHAKE, 0, 90, &[hello, 0, 0]),
                record(ALERT, 0, 92, &[2]),
                record(99, 0, 93, &[7; 20]),
                record(CHANGE_CIPHER_SPEC, 0, 94, &[2]),
                record(HANDSHAKE, 1, 95, &[7; 40]),
            ];
            // It has come before, unless this is before the first one.
            if kind != hello {
                datagrams.push(record(HANDSHAKE, 0, 96, &message(hello, 0, &first)));
                datagrams.push(record(HANDSHAKE, 0, 97, &message(hello, 30, &[1])));
            }
            for datagram in datagrams {
                let mut peer = honest();
                peer.forged = vec![(Part::Message(kind), datagram.clone())];
                let mut session = start(peer);
                let error = &session.subject.error;
                assert_eq!(*error, None, "{datagram:?} before {kind}");
                assert!(session.subject.connected, "{datagram:?} before {kind}");
                assert_eq!(session.alerts(), [], "{datagram:?} before {kind}");
            }
        }
    }
}

/// The hello of a client of dtls-rs, with another number.
fn hello_with(number: u16, first: &[u8]) -> Vec<u8> {
    let mut hello = first.to_vec();
    hello[RECORD_HEADER + 4..][..2].copy_from_slice(&number.to_be_bytes());
    hello
}

fn first_hello() -> Vec<u8> {
    let config = config().use_server_cookie(true);
    with_certificate(config, true).take().remove(0)
}

fn server_that_asks() -> Subject {
    with_certificate(config().use_server_cookie(true), false)
}

/// RFC 6347, section 4.2.1: a server that has not checked a cookie has no state for the client. The
/// answer has the numbers of the hello.
#[test]
fn a_server_answers_any_hello_before_its_cookie() {
    let hello = first_hello();
    let mut server = server_that_asks();
    let numbers = [0, 1, 2, 9, 7, 300, 3, 65534, 0];
    for number in numbers {
        server.give(&hello_with(number, &hello));
        let answers = records(&server.take());
        assert_eq!(answers.len(), 1, "to number {number}");
        assert_eq!(answers[0][RECORD_HEADER], HELLO_VERIFY_REQUEST);
        let answered = &answers[0][RECORD_HEADER + 4..][..2];
        assert_eq!(answered, number.to_be_bytes());
    }
    assert_eq!(server.error, None);
}

/// The answer has the same number, and none can follow.
#[test]
fn a_server_drops_a_hello_with_the_last_number() {
    let hello = first_hello();
    let mut server = server_that_asks();
    server.give(&hello_with(u16::MAX, &hello));
    assert!(server.take().is_empty());
    assert_eq!(server.error, None);
    server.give(&hello);
    assert_eq!(server.take().len(), 1);
}

/// Anyone can send the first part of a hello and leave out the rest.
#[test]
fn half_a_hello_does_not_hold_up_a_server_before_its_cookie() {
    let part = {
        let mut part = message(CLIENT_HELLO, 40, &[0; 50]);
        part[1..4].copy_from_slice(&[0, 0, 200]);
        record(HANDSHAKE, 0, 90, &part)
    };
    let mut peer = honest();
    peer.forged = vec![(Part::Message(CLIENT_HELLO), part)];
    let mut session = server_with_cookie(peer);
    assert_connected(&mut session);
}

/// The part that came twice is not another hello, so what has come of the first one counts.
#[test]
fn a_hello_whose_first_part_comes_twice_is_answered() {
    let hello = first_hello();
    let (header, body) = hello[RECORD_HEADER..].split_at(MESSAGE_HEADER);
    let part = |seq: u64, from: usize, to: usize| {
        let place = [from, to - from].map(|n| (n as u32).to_be_bytes());
        let place = place.each_ref().map(|bytes| &bytes[1..]).concat();
        let part = [&header[..4], &[0, 5], &place, &body[from..to]].concat();
        record(HANDSHAKE, 0, seq, &part)
    };
    let (a, b) = (body.len() / 3, 2 * body.len() / 3);
    let mut server = server_that_asks();
    server.give(&part(1, 0, a));
    server.give(&part(2, b, body.len()));
    server.give(&part(3, 0, a));
    assert!(server.take().is_empty());
    server.give(&part(4, a, b));
    assert_eq!(server.take().len(), 1);
}

/// RFC 6347, section 4.2.1: what comes back is no more than what came.
#[test]
fn an_alert_before_the_cookie_is_smaller_than_the_hello() {
    let mut hello = Vec::new();
    hello.extend(0xfeffu16.to_be_bytes()); // DTLS 1.0
    hello.extend([7; 32]);
    hello.extend([0, 0, 0, 2]); // no session ID, no cookie, one cipher suite
    hello.extend(ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
    hello.extend([1, 0]);
    let hello = record(HANDSHAKE, 0, 0, &message(CLIENT_HELLO, 0, &hello));
    let mut server = server_that_asks();
    for _ in 0..5 {
        server.give(&hello);
    }
    let sent = server.take();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].len() < hello.len());
    assert_eq!(sent[0][RECORD_HEADER..], [2, PROTOCOL_VERSION]);
}
