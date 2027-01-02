//! The extension `renegotiation_info` (RFC 5746), and what a peer is told that asks for another handshake.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

const HELLO_REQUEST: u8 = 0;

const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;
const NO_RENEGOTIATION: u8 = 100;

/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV
const SCSV: [u8; 2] = [0x00, 0xff];

/// What is not an empty `renegotiated_connection`, which is a length of 0 and nothing else.
const NOT_EMPTY: [&[u8]; 4] = [&[], &[1, 7], &[1], &[0, 0]];

/// What dtls-rs gets from a peer that wants another handshake.
fn ask(is_client: bool, number: u16) -> Vec<u8> {
    match is_client {
        true => message(HELLO_REQUEST, number, &[]),
        false => message(CLIENT_HELLO, number, &[7; 60]),
    }
}

type Start = fn(Peer) -> Session;

/// Both sides, and whether dtls-rs is the client.
const BOTH: [(Start, bool); 2] = [(client, true), (server, false)];

/// A client whose configuration says whether the server has to acknowledge.
fn client_that_requires(peer: Peer, require: bool) -> Session {
    let subject = new(&peer, config().require_renegotiation_info(require), true);
    Session::accept(peer, subject)
}

/// One that takes both versions, with the same setting.
fn auto_client_that_requires(peer: Peer, require: bool) -> Session {
    let now = Instant::now();
    let config = config().require_renegotiation_info(require).build();
    let certificate = generate_self_signed_certificate().expect("certificate");
    let dtls =
        Dtls::new_auto(Arc::new(config.expect("config")), certificate, now).expect("a certificate");
    Session::accept(peer, Subject::new(dtls, true, now))
}

/// With this in the extension, or without it.
fn with_info(mut peer: Peer, info: Option<&[u8]>) -> Peer {
    peer.without_extensions = vec![RENEGOTIATION_INFO];
    let instead = info.map(|info| (RENEGOTIATION_INFO, info.to_vec()));
    peer.more_extensions = instead.into_iter().collect();
    peer
}

#[track_caller]
fn assert_told_and_refused(session: &mut Session, error: &SecurityError) {
    assert_refused_with(session, error.clone(), HANDSHAKE_FAILURE);
}

/// RFC 5746, section 3.4.
#[test]
fn a_client_always_sends_an_empty_renegotiation_info() {
    for require in [true, false] {
        for mut session in [
            client_that_requires(honest(), require),
            client_that_requires(honest_psk(), require),
            auto_client_that_requires(honest(), require),
        ] {
            let info = session.extension_of_hello(RENEGOTIATION_INFO);
            assert_eq!(info.as_deref(), Some(&[0][..]));
            assert_connected(&mut session);
        }
    }
}

/// RFC 5746, section 3.4, and RFC 9325, section 3.5.
#[test]
fn a_client_refuses_a_server_that_does_not_acknowledge() {
    let error = &SecurityError::RenegotiationInfoNotAcknowledged;
    // It is on unless the configuration says something else.
    assert_told_and_refused(&mut client(with_info(honest(), None)), error);
    for peer in [honest, honest_psk] {
        let mut session = client_that_requires(with_info(peer(), None), true);
        assert_told_and_refused(&mut session, error);
        assert_connected(&mut client_that_requires(with_info(peer(), None), false));
    }
    let mut session = auto_client_that_requires(with_info(honest(), None), true);
    assert_told_and_refused(&mut session, error);
    let mut session = auto_client_that_requires(with_info(honest(), None), false);
    assert_connected(&mut session);
}

/// RFC 5746, section 3.4: also of a client of both versions whose server sent a HelloVerifyRequest first.
#[test]
fn a_client_of_both_versions_wants_it_after_a_verify_request_too() {
    let info = [&RENEGOTIATION_INFO.to_be_bytes()[..], &[0, 1, 0]].concat();
    let not_acknowledged = SecurityError::RenegotiationInfoNotAcknowledged;
    for (require, info, error) in [
        (true, &info[..], None),
        (false, &[], None),
        (true, &[], Some(not_acknowledged)),
    ] {
        let now = Instant::now();
        let config = config().require_renegotiation_info(require).build();
        let certificate = generate_self_signed_certificate().expect("certificate");
        let dtls = Dtls::new_auto(Arc::new(config.expect("config")), certificate, now)
            .expect("a certificate");
        let mut client = Subject::new(dtls, true, now);
        client.take();
        let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 1, 7]);
        client.give(&record(HANDSHAKE, 0, 0, &request));
        assert_eq!(client.take().len(), 1, "the ClientHello with the cookie");

        let mut hello = DTLS_1_2.to_be_bytes().to_vec();
        hello.extend([7; 32]);
        hello.push(0); // no session ID
        hello.extend(ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
        hello.push(0); // no compression
        hello.extend(with_len::<2>(&[&[0, 23, 0, 0], info].concat()));
        client.give(&record(HANDSHAKE, 0, 1, &message(SERVER_HELLO, 1, &hello)));
        let refusal = error.is_some().then(|| [2, HANDSHAKE_FAILURE].to_vec());
        assert_eq!(client.error, error.map(Error::SecurityError));
        let sent = client.take();
        let sent = sent.first().map(|alert| alert[RECORD_HEADER..].to_vec());
        assert_eq!(sent, refusal);
    }
}

/// RFC 5746, section 3.3.
#[test]
fn a_client_refuses_the_value_as_a_cipher_suite() {
    for peer in [honest, honest_psk] {
        // It comes after the version, the random, and the session ID with its length.
        let select = |hello: &mut Vec<u8>| {
            let at = 2 + 32 + 1 + usize::from(hello[2 + 32]);
            hello[at..at + 2].copy_from_slice(&SCSV);
        };
        let mut session = client(peer().alter(Part::Message(SERVER_HELLO), select));
        let error = SecurityError::ServerSelectedUnknownCipherSuite;
        assert_refused_with(&mut session, error, ILLEGAL_PARAMETER);
    }
}

/// RFC 5746, section 3.4. Whatever the configuration says.
#[test]
fn a_client_refuses_an_acknowledgement_that_is_not_empty() {
    for require in [true, false] {
        for info in NOT_EMPTY {
            for run in [client_that_requires, auto_client_that_requires] {
                let mut session = run(with_info(honest(), Some(info)), require);
                assert_told_and_refused(&mut session, &SecurityError::RenegotiationInfoNotEmpty);
            }
        }
    }
}

/// Put the value that stands for the extension behind the cipher suite of a ClientHello without a cookie.
fn add_scsv(hello: &mut Vec<u8>) {
    // The version, the random, and the lengths of the session ID and the cookie.
    let at = 2 + 32 + 2;
    assert_eq!(hello[at..at + 2], [0, 2]);
    hello[at + 1] = 4;
    hello.splice(at + 4..at + 4, SCSV);
}

/// RFC 5746, section 3.6. A client that has neither is taken, and gets no extension that it did not ask for.
#[test]
fn a_server_acknowledges_only_who_asks_for_it() {
    let scsv = |peer: Peer| peer.alter(Part::Message(CLIENT_HELLO), add_scsv);
    let acknowledged = Some(vec![0]);
    for (peer, expected) in [
        (honest(), acknowledged.clone()),
        (scsv(honest()), acknowledged.clone()),
        (scsv(with_info(honest(), None)), acknowledged),
        (with_info(honest(), None), None),
    ] {
        let mut session = server(peer);
        assert_eq!(session.extension_of_hello(RENEGOTIATION_INFO), expected);
        assert_connected(&mut session);
    }
}

/// RFC 5746, section 3.3: it is a cipher suite, and not the end of one and the start of the next.
#[test]
fn a_server_finds_the_value_only_where_a_cipher_suite_is() {
    let peer = with_info(honest(), None).alter(Part::Message(CLIENT_HELLO), |hello| {
        add_scsv(hello);
        // Behind the first suite.
        let at = 2 + 32 + 2 + 4;
        assert_eq!(hello[at..at + 2], SCSV);
        hello[at - 3] = 6;
        hello.splice(at..at + 2, [0xc0, SCSV[0], SCSV[1], 0x01]);
    });
    let mut session = server(peer);
    assert_eq!(session.extension_of_hello(RENEGOTIATION_INFO), None);
    assert_connected(&mut session);
}

/// RFC 5746, section 3.6.
#[test]
fn a_server_refuses_a_renegotiation_info_that_is_not_empty() {
    let error = &SecurityError::RenegotiationInfoNotEmpty;
    for info in NOT_EMPTY {
        let peer = || with_info(honest(), Some(info));
        assert_told_and_refused(&mut server(peer()), error);
        let with_scsv = peer().alter(Part::Message(CLIENT_HELLO), add_scsv);
        assert_told_and_refused(&mut server(with_scsv), error);
    }
}

/// RFC 5246, section 7.2.2, and RFC 7925, section 17: the session goes on, and the application gets no
/// error. A peer may number its messages from 0 again (RFC 6347, section 4.2.2) or go on.
#[test]
fn who_asks_for_another_handshake_is_told_that_there_is_none() {
    for (start, is_client) in BOTH {
        let mut session = start(honest());
        let next = FINISHED_SEQ_OF_CLIENT + 1;
        for (i, number) in [0, next, next + 1, u16::MAX, 0].into_iter().enumerate() {
            session.give(HANDSHAKE, 1, &ask(is_client, number));
            let told = vec![(1, vec![1, NO_RENEGOTIATION]); i + 1];
            assert_eq!(session.alerts(), told, "number {number}");
        }
        assert_connected(&mut session);
        assert!(!session.subject.dtls.is_closed());
    }
}

/// A part of the message `whole`, from one byte of its body to another.
fn part(whole: &[u8], from: usize, to: usize) -> Vec<u8> {
    let (header, body) = whole.split_at(MESSAGE_HEADER);
    let place = [from, to - from].map(|n| (n as u32).to_be_bytes());
    let place = place.each_ref().map(|bytes| &bytes[1..]).concat();
    [&header[..6], &place, &body[from..to]].concat()
}

/// A ClientHello in parts gets one answer.
#[test]
fn a_hello_in_parts_is_answered_once_and_leaves_nothing() {
    let next = FINISHED_SEQ_OF_CLIENT + 1;
    let mut session = server(honest());
    let hello = ask(false, next);
    for (from, to) in [(40, 60), (0, 20), (20, 40)] {
        session.give(HANDSHAKE, 1, &part(&hello, from, to));
    }
    let told = (1, vec![1, NO_RENEGOTIATION]);
    assert_eq!(session.alerts(), vec![told.clone(); 1]);
    session.give(HANDSHAKE, 1, &part(&hello, 0, 20));
    assert_eq!(session.alerts(), [told.clone(), told.clone()]);
    assert_connected(&mut session);

    // The number is still awaited, and no part of the hello is there that contradicts this.
    session.give(HANDSHAKE, 1, &message(CERTIFICATE, next, &[0; 12]));
    let ended = (1, vec![2, UNEXPECTED_MESSAGE]);
    assert_eq!(session.alerts(), [told.clone(), told, ended]);
}

/// The part that is the start counts wherever it is in the record.
#[test]
fn a_hello_whose_parts_come_in_one_record_is_answered_once() {
    let hello = ask(false, FINISHED_SEQ_OF_CLIENT + 1);
    let (start, rest) = (part(&hello, 0, 20), part(&hello, 20, 60));
    for parts in [[&start, &rest], [&rest, &start]] {
        let mut session = server(honest());
        session.give(HANDSHAKE, 1, &parts.map(Vec::as_slice).concat());
        assert_eq!(session.alerts(), [(1, vec![1, NO_RENEGOTIATION])]);
        assert_connected(&mut session);
    }
}

/// RFC 6347, section 4.2.2. A ClientHello has a body, and no part goes beyond the end of its message.
#[test]
fn what_cannot_be_a_hello_gets_no_answer() {
    let next = FINISHED_SEQ_OF_CLIENT + 1;
    let mut session = server(honest());
    session.give(HANDSHAKE, 1, &message(CLIENT_HELLO, next, &[]));
    let mut too_long = part(&ask(false, next), 0, 20);
    // The length of the message.
    too_long[1..4].copy_from_slice(&[0, 0, 5]);
    session.give(HANDSHAKE, 1, &too_long);
    assert_eq!(session.alerts(), []);
    assert_connected(&mut session);
}

/// Another ClientHello does not stand in the way of a server that has to send its last flight again (RFC
/// 6347, section 4.2.4).
#[test]
fn the_last_flight_goes_again_after_a_hello_that_was_refused() {
    let captured = Rc::new(RefCell::new(Vec::new()));
    let keep = captured.clone();
    let mut session = server(honest().alter(Part::Message(FINISHED), move |body| {
        keep.borrow_mut().clone_from(body);
    }));
    session.give(HANDSHAKE, 1, &ask(false, 0));
    let before = session.opened().len();
    let finished = message(FINISHED, FINISHED_SEQ_OF_CLIENT, &captured.borrow());
    session.give(HANDSHAKE, 1, &finished);
    let opened = session.opened();
    assert_eq!(opened[before][0], FINISHED);
}

/// However often it is asked, one answer waits at most, behind all else. It takes no room of the
/// application, and is no error when there is none.
#[test]
fn many_questions_fill_nothing() {
    for (start, is_client) in BOTH {
        let mut session = start(honest());
        let packets: Vec<_> = (0..200)
            .map(|_| session.record(HANDSHAKE, 1, &ask(is_client, 0)))
            .collect();
        // An answer finds no room in the same datagram.
        let data = [5; 1100];
        let mut sent = 0;
        for packet in packets {
            assert_eq!(session.subject.dtls.handle_packet(&packet), Ok(()));
            if session.subject.dtls.send_application_data(&data).is_ok() {
                sent += 1;
            }
        }
        // As many as a queue has room for that has nothing else in it.
        assert_eq!(sent, 10);
        session.subject.wait();
        let opened = session.opened();
        let opened = &opened[opened.len() - sent - 1..];
        assert!(opened[..sent].iter().all(|content| content[..] == data));
        assert_eq!(opened[sent], [1, NO_RENEGOTIATION]);
        assert_eq!(session.alerts().len(), 1);
    }
}

/// RFC 5246, section 7.2.2: a fatal alert is the last that is sent. What was asked in the same datagram
/// gets no answer.
#[test]
fn no_answer_follows_a_fatal_alert() {
    let next = FINISHED_SEQ_OF_CLIENT + 1;
    for (start, is_client) in BOTH {
        let mut session = start(honest());
        let question = session.record(HANDSHAKE, 1, &ask(is_client, next));
        let wrong = session.record(HANDSHAKE, 1, &message(CERTIFICATE, next, &[0; 12]));
        session.subject.give(&[question, wrong].concat());
        session.subject.wait();
        assert_eq!(session.alerts(), [(1, vec![2, UNEXPECTED_MESSAGE])]);
        assert!(session.subject.dtls.is_closed());
    }
}

/// Only the peer can ask, so nothing that is not protected gets an answer, and neither does what comes in a
/// handshake that goes on (RFC 5246, section 7.4.1.1) or after our close_notify.
#[test]
fn nobody_else_is_told_and_nobody_at_another_time() {
    for (start, is_client) in BOTH {
        let mut session = start(honest());
        for number in 0..10 {
            let ask = record(
                HANDSHAKE,
                0,
                100 + u64::from(number),
                &ask(is_client, number),
            );
            session.subject.give(&ask);
        }
        assert_eq!(session.alerts(), []);
        assert_connected(&mut session);

        let ask = session.record(HANDSHAKE, 1, &ask(is_client, 0));
        assert_eq!(session.subject.dtls.handle_packet(&ask), Ok(()));
        session.subject.dtls.close().expect("close");
        session.subject.wait();
        assert_eq!(session.alerts(), [(1, vec![1, 0])]);
    }
    for kind in [SERVER_HELLO, CERTIFICATE, SERVER_HELLO_DONE, FINISHED] {
        let mut peer = honest();
        let request = record(HANDSHAKE, 0, 90, &ask(true, 0));
        peer.forged = vec![(Part::Message(kind), request)];
        let mut session = client(peer);
        assert_connected(&mut session);
        assert_eq!(session.alerts(), []);
    }
}

/// A server that has closed still has its keys, as the client may not have its last flight. They are not for an
/// answer after our close_notify (RFC 5246, section 7.2.1).
#[test]
fn a_question_after_our_close_notify_gets_no_answer() {
    for peer_is_first in [true, false] {
        let mut session = server(honest());
        match peer_is_first {
            true => session.give(21, 1, &[1, 0]),
            false => session.subject.dtls.close().expect("a close"),
        }
        session.give(HANDSHAKE, 1, &ask(false, 0));
        let alerts = session.alerts();
        assert_eq!(alerts, [(1, vec![1, 0])], "peer first: {peer_is_first}");
    }
}
