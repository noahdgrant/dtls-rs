//! A fatal alert that the application chooses (RFC 5246, section 7.2.2).

use dtls::UnexpectedMessageError::UnknownRecordType;

use super::alerts::assert_silent;
use super::sessions::{KINDS, Pair, exchange};
use super::*;

const UNEXPECTED_MESSAGE: u8 = 10;
const USER_CANCELED: u8 = 90;
const UNRECOGNIZED_NAME: u8 = 112;

const PLAINTEXT: u16 = 0;
const PROTECTED: u16 = 1;

/// A client whose ClientHello the test gives to the server, and that server.
fn holding_its_hello(server: Subject) -> Session {
    let mut peer = honest();
    peer.more_extensions = vec![(SERVER_NAME, [&[0, 6, 0, 0, 3][..], b"one"].concat())];
    peer.held_back = Some(CLIENT_HELLO);
    Session::connect(peer, server)
}

/// RFC 6066, section 3: a server that does not know the name ends the handshake with this.
#[test]
fn an_alert_goes_in_the_place_of_the_server_hello() {
    let mut session = holding_its_hello(with_certificate(config(), false));
    let subject = &mut session.subject;
    subject.dtls.handle_packet(&session.held).expect("a hello");
    assert_eq!(subject.dtls.server_name(), Some("one"));
    let told = subject.dtls.close_with_alert(UNRECOGNIZED_NAME);
    assert_eq!(told, Ok(()));
    subject.take_output();
    assert_eq!(session.alerts(), [(PLAINTEXT, vec![2, UNRECOGNIZED_NAME])]);
    assert_eq!(session.received.len(), 1);
    assert!(!session.subject.connected);
    assert_silent(&mut session.subject, "a server");
}

/// RFC 6347, section 4.2.1: a server keeps nothing of a client before its cookie, so it has nobody to tell.
#[test]
fn nobody_is_told_before_a_handshake() {
    for (has_hello, description) in [
        (false, USER_CANCELED),
        (false, 0),
        (true, USER_CANCELED),
        (true, 0),
    ] {
        let server = with_certificate(config().use_server_cookie(true), false);
        let mut session = holding_its_hello(server);
        if has_hello {
            session.subject.give(&session.held);
            assert_eq!(session.subject.take().len(), 1);
        }
        let told = session.subject.dtls.close_with_alert(description);
        assert_eq!(told, Ok(()));
        session.subject.take_output();
        assert!(!session.subject.has_sent());
        assert_silent(&mut session.subject, "a server");
    }

    // The client of before has begun one.
    let mut client = with_certificate(config(), true);
    assert_eq!(client.take().len(), 1);
    assert_eq!(client.dtls.close_with_alert(USER_CANCELED), Ok(()));
    client.take_output();
    let sent = client.take();
    assert_eq!(sent, [record(ALERT, 0, 1, &[2, USER_CANCELED])]);
    assert_silent(&mut client, "a client");
}

/// It is protected once there are keys. Nobody goes on with such a session, and 0 is no error.
#[test]
fn an_alert_ends_a_session_that_is_open() {
    for kind in KINDS {
        for is_client in [true, false] {
            for description in [USER_CANCELED, 0] {
                let pair = Pair::new(kind);
                let mut open = pair.connect(None);
                let session = open.session();
                let (ours, theirs) = match is_client {
                    true => (&mut open.client, &mut open.server),
                    false => (&mut open.server, &mut open.client),
                };
                assert_eq!(ours.dtls.close_with_alert(description), Ok(()));
                ours.take_output();
                exchange(ours, theirs);
                let is_fatal = description != 0;
                let error = is_fatal.then(|| FatalAlert { description }.into());
                assert_eq!(theirs.error, error, "{kind:?}");
                assert_eq!(theirs.close_notify, !is_fatal, "{kind:?}");
                let alert = theirs.dtls.poll_alert().expect("an alert");
                assert!(alert.is_protected());
                assert_eq!(alert.description(), description);
                assert_eq!(ours.error, None);
                assert!(ours.dtls.is_closed() || !is_fatal);
                let sent = ours.dtls.send_application_data(b"data");
                assert_eq!(sent, Err(Error::ConnectionClosed));

                // A second one changes nothing.
                assert_eq!(ours.dtls.close_with_alert(USER_CANCELED), Ok(()));
                ours.take_output();
                assert!(!ours.has_sent(), "{kind:?}, {description}");

                let mut again = pair.connect(Some(&session));
                assert_eq!(again.is_resumed(), !is_fatal, "{kind:?}, {is_client}");
            }
        }
    }
}

/// RFC 5246, section 6: a type that there is not gets this alert. Without protection it can be of anybody, and after
/// the closure alerts it says nothing.
#[test]
fn a_record_of_an_unknown_type_ends_a_session() {
    for start in SIDES {
        for kind in [19, 24, 25, 77, 255] {
            let mut session = start(honest());
            session.give(kind, 0, b"from anybody");
            assert_connected(&mut session);
            session.give(kind, 1, b"from the peer");
            let error = UnknownRecordType(kind);
            assert_eq!(session.subject.error, Some(Error::UnexpectedMessage(error)));
            let told = [(PROTECTED, vec![2, UNEXPECTED_MESSAGE])];
            assert_eq!(session.alerts(), told);
            assert_silent(&mut session.subject, "an unknown type");

            let mut session = start(honest());
            session.give(ALERT, 1, &[1, 0]);
            session.give(kind, 1, b"from the peer");
            assert_eq!(session.subject.error, None);
        }
    }
}
