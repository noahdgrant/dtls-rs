//! The alert that tells a peer why its session ends (RFC 5246, section 7.2.2).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use dtls::ProtocolVersion;
use dtls::SecurityError::{UnsupportedClientCompression, UnsupportedClientVersion};

use super::*;

const UNEXPECTED_MESSAGE: u8 = 10;
const BAD_RECORD_MAC: u8 = 20;
const HANDSHAKE_FAILURE: u8 = 40;
const BAD_CERTIFICATE: u8 = 42;
const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;
const PROTOCOL_VERSION: u8 = 70;
const UNSUPPORTED_EXTENSION: u8 = 110;

const PLAINTEXT: u16 = 0;
const PROTECTED: u16 = 1;

/// Longer than any timer of a handshake.
const LONG: Duration = Duration::from_secs(3600);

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
pub(super) fn assert_silent(subject: &mut Subject, why: &str) {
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
    assert!(subject.rests_for() > LONG, "{why}");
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
    let null_suite = |body: &mut Vec<u8>| body[SUITE_OF_SERVER..][..2].fill(0);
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
        (
            altered(SERVER_HELLO, null_suite),
            ILLEGAL_PARAMETER,
            "TLS_NULL_WITH_NULL_NULL",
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
    for (start, asks) in [(server as Start, false), (server_with_cookie, true)] {
        let mut version = honest();
        version.version = 0xfeff; // DTLS 1.0
        let mut session = start(version);
        assert_eq!(session.alerts(), [(PLAINTEXT, vec![2, PROTOCOL_VERSION])]);
        let error = UnsupportedClientVersion(ProtocolVersion::DTLS1_0);
        if asks {
            session.subject.assert_waits_after(&error, "DTLS 1.0");
        } else {
            assert_eq!(session.subject.error, Some(Error::SecurityError(error)));
            assert!(session.subject.dtls.is_closed());
        }

        let mut compression = honest();
        compression.compression = 1;
        let mut session = start(compression);
        assert_eq!(session.alerts(), [(PLAINTEXT, vec![2, ILLEGAL_PARAMETER])]);
        let error = UnsupportedClientCompression;
        if asks {
            session.subject.assert_waits_after(&error, "compression");
        } else {
            assert_eq!(session.subject.error, Some(Error::SecurityError(error)));
            assert!(session.subject.dtls.is_closed());
        }

        let mut without_ems = honest();
        without_ems.without_extensions = vec![EXTENDED_MASTER_SECRET];
        assert_told(start(without_ems), PLAINTEXT, HANDSHAKE_FAILURE, "no EMS");
    }
    let suites = [Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384];
    let subject = with_certificate(config().dtls12_cipher_suites(&suites), false);
    let session = Session::connect(honest(), subject);
    assert_told(session, PLAINTEXT, HANDSHAKE_FAILURE, "no suite in common");
    // Behind the lengths of the cookie and of the list.
    let null_suite = |body: &mut Vec<u8>| body[SUITE_OF_SERVER + 3..][..2].fill(0);
    let session = server(altered(CLIENT_HELLO, null_suite));
    assert_told(
        session,
        PLAINTEXT,
        HANDSHAKE_FAILURE,
        "TLS_NULL_WITH_NULL_NULL",
    );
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
    let with_psk = honest_psk().alter(Part::Message(CLIENT_KEY_EXCHANGE), |body| {
        let at = body.len() - 5;
        body[at] ^= 1;
    });
    assert_told(server(with_psk), PLAINTEXT, ILLEGAL_PARAMETER, "no point");

    // The client has P-256 and nothing else.
    let p384: [u8; 2] = [0, 24];
    let group = altered(SERVER_KEY_EXCHANGE, |body| {
        body[1..3].copy_from_slice(&[0, 24]);
    });
    assert_told(client(group), PLAINTEXT, ILLEGAL_PARAMETER, "a group");
    let group = honest_psk().alter(Part::Message(SERVER_KEY_EXCHANGE), move |body| {
        body[3..5].copy_from_slice(&p384);
    });
    assert_told(client(group), PLAINTEXT, ILLEGAL_PARAMETER, "a group");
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

/// Our close_notify is the last that we send (RFC 5246, section 7.2.1), whoever closes first. A Finished
/// that comes again before that starts a timer in a server, which ends too with an error. Once both have
/// closed there is no error.
#[test]
fn nothing_follows_our_close_notify() {
    let next = FINISHED_SEQ_OF_CLIENT + 1;
    for (start, is_client) in SIDES.into_iter().zip([true, false]) {
        for peer_is_first in [true, false] {
            let mut session = start(honest());
            let repeated = message(FINISHED, FINISHED_SEQ_OF_CLIENT, &[0; 12]);
            session.give(HANDSHAKE, PROTECTED, &repeated);
            match peer_is_first {
                true => session.give(ALERT, PROTECTED, &[1, 0]),
                false => session.subject.dtls.close().expect("close"),
            }
            let wrong = message(CERTIFICATE, next, &[0; 12]);
            session.give(HANDSHAKE, PROTECTED, &wrong);
            assert_eq!(session.subject.error.is_some(), !peer_is_first);
            let packet = session.record(HANDSHAKE, PROTECTED, &message(FINISHED, next + 1, &[]));
            assert_eq!(session.subject.dtls.handle_packet(&packet), Ok(()));
            session.subject.wait();
            assert_eq!(session.alerts(), [(PROTECTED, vec![1, 0])]);
            // A server may still have to send its last flight again.
            if is_client || !peer_is_first {
                assert_silent(&mut session.subject, "after our close_notify");
            }
        }
    }
}

/// RFC 5246, section 7.2.1. A client has no keys any more to read this with. A server reads on, as the peer
/// may not have its last flight and ask for it (RFC 6347, section 4.2.4).
#[test]
fn what_comes_after_both_have_closed_is_ignored() {
    let next = FINISHED_SEQ_OF_CLIENT + 1;
    for (start, is_client) in SIDES.into_iter().zip([true, false]) {
        for peer_is_first in [true, false] {
            let mut session = start(honest());
            if !peer_is_first {
                session.subject.dtls.close().expect("close");
            }
            session.give(ALERT, PROTECTED, &[1, 0]);
            assert_eq!(session.alerts(), [(PROTECTED, vec![1, 0])]);
            session.subject.take();
            assert!(session.subject.dtls.poll_alert().is_some());

            session.give(ALERT, PROTECTED, &[2, HANDSHAKE_FAILURE]);
            session.give(ALERT, PROTECTED, &[1, 0]);
            assert_eq!(session.subject.dtls.poll_alert(), None);
            for (kind, seq) in [(CERTIFICATE, next), (FINISHED, next), (CLIENT_HELLO, 0)] {
                session.give(HANDSHAKE, PROTECTED, &message(kind, seq, &[0; 12]));
            }
            assert_eq!(session.subject.error, None);
            assert!(session.subject.take().is_empty());

            let repeated = message(FINISHED, FINISHED_SEQ_OF_CLIENT, &[0; 12]);
            session.give(HANDSHAKE, PROTECTED, &repeated);
            assert_eq!(session.subject.error, None);
            let kinds: Vec<_> = records(&session.subject.take())
                .iter()
                .map(|r| r[0])
                .collect();
            let last_flight = [CHANGE_CIPHER_SPEC, HANDSHAKE];
            assert_eq!(kinds, if is_client { &[][..] } else { &last_flight });
        }
    }
}

/// A peer without our ChangeCipherSpec reads no alert under the keys (RFC 5246, section 7.1).
#[test]
fn an_alert_is_in_plaintext_until_our_change_cipher_spec_has_gone() {
    let holding = |kind| Peer {
        held_back: Some(kind),
        ..honest()
    };
    // What ends the session comes in the same datagram as what lets it make its last flight.
    let mut session = server(holding(FINISHED));
    let wrong = message(CERTIFICATE, FINISHED_SEQ_OF_CLIENT + 1, &[0; 12]);
    let wrong = session.record(HANDSHAKE, PROTECTED, &wrong);
    let datagram = [&session.held[..], &wrong].concat();
    session.subject.give(&datagram);
    assert_told(session, PLAINTEXT, UNEXPECTED_MESSAGE, "a server");

    let subject = with_certificate(config().authentication_failure_limit(1), true);
    let mut session = Session::accept(holding(SERVER_HELLO_DONE), subject);
    let change = record(CHANGE_CIPHER_SPEC, 0, 90, &[1]);
    let forged = [0, 1, 2].map(|seq| record(HANDSHAKE, 1, seq, &[7; 40]));
    let datagram = [&session.held[..], &change, &forged.concat()].concat();
    session.subject.give(&datagram);
    assert_told(session, PLAINTEXT, BAD_RECORD_MAC, "a client");
}

/// The alert for a wrong pre-shared key goes at the end of the handshake, but not once the application has
/// closed the session.
#[test]
fn an_alert_that_is_still_to_go_does_not_go_after_a_close() {
    let mut session = server(peer(
        ECDHE_PSK_CHACHA20_POLY1305_SHA256,
        Some((IDENTITY, b"another key")),
    ));
    assert_eq!(session.alerts(), []);
    session.subject.dtls.close().expect("close");
    session.subject.take_output();
    assert_eq!(session.alerts(), [(PLAINTEXT, vec![1, 0])]);
    assert_silent(&mut session.subject, "a close");
}

/// RFC 5246, section 7.2.1: without a fatal alert there is a close_notify.
#[test]
fn a_session_that_gives_up_waiting_closes() {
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
        // The client has sent its ChangeCipherSpec by then, if it got that far.
        assert_eq!(session.alerts(), [(PLAINTEXT, vec![1, 0])]);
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

    // The last one again is another hello, once a part of one with another number has come.
    let mut part = message(CLIENT_HELLO, 40, &[0; 50]);
    part[1..4].copy_from_slice(&[0, 0, 200]);
    server.give(&record(HANDSHAKE, 0, 90, &part));
    for _ in 0..2 {
        server.give(&hello);
        assert_eq!(server.take().len(), 1);
    }
}

/// RFC 6347, section 4.2.1: without state, there is nothing that another message could belong to.
#[test]
fn another_message_changes_nothing_before_the_cookie() {
    let hello = first_hello();
    let mut server = server_that_asks();
    for _ in 0..2 {
        // Those that are awaited before and after the hello are among them.
        for number in [0, 1, 2, 300, u16::MAX] {
            for kind in [CERTIFICATE, CLIENT_KEY_EXCHANGE, FINISHED, SERVER_HELLO, 99] {
                let other = message(kind, number, &[0; 12]);
                server.give(&record(HANDSHAKE, 0, 90, &other));
            }
        }
        assert!(server.take().is_empty());
        assert_eq!(server.error, None);
        server.give(&hello);
        assert_eq!(server.take().len(), 1);
    }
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
    // Neither is a later part of one with another number, nor what cannot be read.
    let mut other = part(4, a, b);
    other[RECORD_HEADER + 5] = 9;
    server.give(&other);
    let mut other = message(CLIENT_HELLO, 9, &[7; 20]);
    other[1..4].copy_from_slice(&[0, 0, 10]);
    server.give(&record(HANDSHAKE, 0, 5, &other));
    assert!(server.take().is_empty());
    server.give(&part(6, a, b));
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
    // Each has its own.
    let sent = server.take();
    assert_eq!(sent.len(), 5);
    for sent in sent {
        assert!(sent.len() < hello.len());
        assert_eq!(sent[RECORD_HEADER..], [2, PROTOCOL_VERSION]);
    }
}

/// Answers share a datagram if there is room.
#[test]
fn a_datagram_with_many_wrong_hellos_has_one_datagram_as_its_answer() {
    let mut hello = first_hello();
    hello[RECORD_HEADER + MESSAGE_HEADER + 1] = 0xff;
    let mut server = server_that_asks();
    server.give(&hello.repeat(10));
    let sent = server.take();
    assert_eq!(sent.len(), 1);
    let alert = &sent[0][..RECORD_HEADER + 2];
    assert_eq!(alert[RECORD_HEADER..], [2, PROTOCOL_VERSION]);
    assert_eq!(sent[0], alert.repeat(10));
    assert_connected(&mut Session::connect(honest(), server));
}

/// RFC 5246, appendix E.1: the client has no later version, and may drop a record of one.
#[test]
fn a_client_of_dtls_10_gets_its_alert_in_a_record_of_that() {
    let mut hello = first_hello();
    hello[RECORD_HEADER + MESSAGE_HEADER + 1] = 0xff;
    for asks in [false, true] {
        let mut server = with_certificate(config().use_server_cookie(asks), false);
        server.give(&hello);
        let sent = server.take();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][..3], [ALERT, 0xfe, 0xff]);
        assert_eq!(sent[0][RECORD_HEADER..], [2, PROTOCOL_VERSION]);
    }
}

/// RFC 6347, section 4.2.1: there is no state for a client without its cookie, so there is no handshake that
/// its hello could end.
#[test]
fn a_server_waits_on_after_a_first_hello_that_it_refuses() {
    let hello = first_hello();
    // Behind the version, the random, two empty fields, and the suites
    let suites = RECORD_HEADER + MESSAGE_HEADER + 2 + 32 + 2;
    let methods = suites + 2 + usize::from(hello[suites + 1]);
    let refused = [
        (
            RECORD_HEADER + MESSAGE_HEADER + 1,
            0xff,
            UnsupportedClientVersion(ProtocolVersion::DTLS1_0),
            PROTOCOL_VERSION,
        ),
        (
            methods + 1,
            1,
            UnsupportedClientCompression,
            ILLEGAL_PARAMETER,
        ),
    ];
    for (at, value, error, alert) in &refused {
        // It can have any number that has an answer.
        for number in [0, 1, 7, 65534] {
            let mut wrong = hello_with(number, &hello);
            wrong[*at] = *value;
            let mut server = server_that_asks();
            server.give(&wrong);
            let sent = server.take();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0][RECORD_HEADER..], [2, *alert]);
            assert!(sent[0].len() < wrong.len());
            server.assert_waits_after(error, "a first hello");
            assert_connected(&mut Session::connect(honest(), server));
        }
    }
    // Of many that the application did not ask for, it gets the last, and as many alerts as may wait.
    // There is room for 13 in a datagram.
    let small = config().use_server_cookie(true).mtu(200);
    let mut server = with_certificate(small, false);
    for at in 0..150 {
        let (at, value, ..) = refused[if at < 149 { 0 } else { 1 }];
        let mut wrong = hello.clone();
        wrong[at] = value;
        assert_eq!(server.dtls.handle_packet(&wrong), Ok(()));
    }
    server.take_output();
    let sent = server.take();
    assert_eq!(sent.len(), 10, "max_queue_tx");
    for sent in sent {
        assert_eq!(sent.len(), 13 * (RECORD_HEADER + 2));
    }
    server.assert_waits_after(&refused[1].2, "the last");
    assert_connected(&mut Session::connect(honest(), server));
}
