//! How much fits in a datagram, and a path that takes less (RFC 6347, section 4.1.1.1).

use dtls::ConfigError;

use super::*;

#[test]
fn an_application_learns_how_much_fits_in_a_datagram() {
    for start in SIDES {
        for suite in suites() {
            let mut session = start(honest_with(suite));
            let more = match suite {
                ECDHE_ECDSA_AES128_GCM_SHA256 | ECDHE_ECDSA_AES256_GCM_SHA384 => 37,
                _ => 29,
            };
            let dtls = &session.subject.dtls;
            for (size, most) in [
                (0, None),
                (more - 1, None),
                (more, Some(0)),
                (more + 1, Some(1)),
                (1200, Some(1200 - more)),
                // A record has no more (RFC 5246, section 6.2.1).
                (usize::MAX, Some(1 << 14)),
            ] {
                assert_eq!(dtls.max_data_in(size), most, "{suite:04x}, {size}");
            }
            session.subject.take();
            let most = session.subject.dtls.max_data_in(1200).expect("room");
            session.subject.send(&vec![7; most]);
            assert_eq!(session.subject.take()[0].len(), 1200);

            session.subject.dtls.close_with_alert(40).expect("close");
            assert_eq!(session.subject.dtls.max_data_in(1200), None);
        }
    }
    for is_client in [true, false] {
        let waiting = with_certificate(config(), is_client);
        assert_eq!(waiting.dtls.max_data_in(1200), None);
    }
}

/// The messages of a flight, each in its parts.
fn flight_of(packets: &[Vec<u8>]) -> Vec<(u8, Vec<u8>)> {
    let mut messages: Vec<(u8, Vec<u8>)> = Vec::new();
    for record in records(packets) {
        let content = &record[RECORD_HEADER..];
        let (kind, offset) = (content[0], &content[6..9]);
        if offset == [0; 3] {
            messages.push((kind, Vec::new()));
        }
        let (_, body) = messages.last_mut().expect("its first part");
        body.extend(&content[MESSAGE_HEADER..]);
    }
    messages
}

#[test]
fn a_flight_goes_again_at_once_if_a_path_takes_less() {
    let mut peer = honest();
    peer.held_back = Some(CLIENT_HELLO);
    let mut session = Session::connect(peer, with_certificate(config().mtu(1150), false));
    session.subject.give(&session.held);
    let mut waiting = session.subject;
    let first = waiting.take();
    assert!(first.iter().any(|packet| packet.len() > 200));

    // As much or more changes nothing for what has gone.
    for mtu in [1150, 1400] {
        assert_eq!(waiting.dtls.set_mtu(mtu), Ok(()));
        waiting.take_output();
        assert!(!waiting.has_sent(), "{mtu}");
    }
    let too_small = ConfigError::MtuTooSmall {
        mtu: 20,
        minimum: 64,
    };
    assert_eq!(waiting.dtls.set_mtu(20), Err(too_small.into()));
    waiting.take_output();
    assert!(!waiting.has_sent());

    assert_eq!(waiting.dtls.set_mtu(200), Ok(()));
    waiting.take_output();
    let again = waiting.take();
    assert!(again.iter().all(|packet| packet.len() <= 200));
    assert_eq!(flight_of(&again), flight_of(&first));
    assert!(!waiting.dtls.is_closed());
}

/// RFC 6347, section 4.1.1.1: also once the flight goes in smaller datagrams by itself.
#[test]
fn a_flight_in_smaller_datagrams_keeps_to_the_size_of_a_path() {
    let mut peer = honest();
    peer.held_back = Some(CLIENT_HELLO);
    let mut session = Session::connect(peer, with_certificate(config().mtu(1150), false));
    session.subject.give(&session.held);
    let mut waiting = session.subject;
    let first = waiting.take();
    for _ in 0..3 {
        waiting.wait();
    }
    let longest = |packets: &[Vec<u8>]| packets.iter().map(Vec::len).max();
    assert!(longest(&waiting.take()) > Some(200));

    // What has gone last fits.
    assert_eq!(waiting.dtls.set_mtu(600), Ok(()));
    waiting.take_output();
    assert!(!waiting.has_sent());

    assert_eq!(waiting.dtls.set_mtu(200), Ok(()));
    waiting.take_output();
    let again = waiting.take();
    assert!(longest(&again) <= Some(200));
    assert_eq!(flight_of(&again), flight_of(&first));
    waiting.wait();
    assert!(longest(&waiting.take()) <= Some(200));
}

/// What a client says first stays as it is: a server reads it before it keeps anything of it (RFC 6347, section 4.2.1).
#[test]
fn a_first_hello_does_not_go_again_for_a_smaller_path() {
    let mut client = with_certificate(config(), true);
    assert_eq!(client.take().len(), 1);
    assert_eq!(client.dtls.set_mtu(100), Ok(()));
    client.take_output();
    assert!(!client.has_sent());
}

#[test]
fn an_open_session_sends_nothing_for_a_smaller_path() {
    for start in SIDES {
        let mut session = start(honest());
        session.subject.take();
        assert_eq!(session.subject.dtls.set_mtu(100), Ok(()));
        session.subject.take_output();
        assert!(!session.subject.has_sent());
    }
}
