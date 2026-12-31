//! When a new handshake is due (RFC 9325, section 4.4).

use super::*;

/// Of these, the first is our Finished.
const LIMIT: usize = 5;

/// Both roles with each suite, after a handshake.
fn sessions(limit: usize) -> impl Iterator<Item = Session> {
    let both = move |suite| {
        [true, false].map(|is_client| {
            let peer = honest_with(suite);
            let config = config().aead_encryption_limit(limit as u64);
            let subject = new(&peer, config, is_client);
            match is_client {
                true => Session::accept(peer, subject),
                false => Session::connect(peer, subject),
            }
        })
    };
    suites().flat_map(both)
}

/// Send all that the limit allows, and take no output.
fn reach_the_limit(session: &mut Session) {
    for _ in 1..LIMIT {
        let sent = session.subject.dtls.send_application_data(b"data");
        sent.expect("send data");
    }
}

/// The session goes on.
#[test]
fn a_new_handshake_is_due_once_when_as_many_records_as_the_setting_says_have_gone() {
    for mut session in sessions(LIMIT) {
        assert!(session.subject.connected);
        for sent in 2..3 * LIMIT {
            session.subject.send(b"data");
            let due = usize::from(sent >= LIMIT);
            assert_eq!(session.subject.new_handshakes_due, due, "{sent}");
        }
        session.give(APPLICATION_DATA, 1, b"answer");
        assert_eq!(session.subject.data, [b"answer"]);
        assert_eq!(session.subject.error, None);
        assert_eq!(session.opened().last(), Some(&b"data".to_vec()));
    }
}

/// What it is about is over by then, however low the setting is.
#[test]
fn a_new_handshake_is_due_only_after_the_first_one() {
    for session in sessions(1) {
        assert!(session.subject.connected);
        assert_eq!(session.subject.new_handshakes_due, 1);
    }
}

#[test]
fn what_the_peer_sends_makes_no_new_handshake_due() {
    for mut session in sessions(LIMIT) {
        for _ in 0..3 * LIMIT {
            session.give(APPLICATION_DATA, 1, b"data");
        }
        assert_eq!(session.subject.data.len(), 3 * LIMIT);
        assert_eq!(session.subject.new_handshakes_due, 0);
    }
}

#[test]
fn no_new_handshake_is_due_once_the_session_is_closed() {
    for mut session in sessions(LIMIT) {
        reach_the_limit(&mut session);
        session.subject.dtls.close().expect("close");
        session.subject.take_output();
        assert_eq!(session.subject.new_handshakes_due, 0);
    }
    for mut session in sessions(LIMIT) {
        reach_the_limit(&mut session);
        session.give(ALERT, 1, &[1, 0]);
        assert!(session.subject.close_notify);
        assert_eq!(session.subject.new_handshakes_due, 0);
    }
}

#[test]
fn no_new_handshake_is_due_once_the_session_has_failed() {
    for mut session in sessions(LIMIT) {
        reach_the_limit(&mut session);
        let handshake_failure = [2, 40];
        session.give(ALERT, 1, &handshake_failure);
        assert!(session.subject.error.is_some());
        assert_eq!(session.subject.new_handshakes_due, 0);
    }
}
