//! The name that a client asks for, and its pre-shared key (RFC 7925, section 4.2).

use super::*;

const OTHER_KEY: &[u8] = b"the other server";

/// Two servers at one address. The client has the same identity with both, and with each another key.
struct TwoServers;

impl PskResolver for TwoServers {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        panic!("a server asks for the key of a name")
    }

    fn resolve_for_server(&self, identity: &[u8], server_name: Option<&str>) -> Option<Vec<u8>> {
        assert_eq!(identity, IDENTITY);
        match server_name? {
            "one.example" => Some(KEY.to_vec()),
            "two.example" => Some(OTHER_KEY.to_vec()),
            _ => None,
        }
    }
}

/// The peer asks for this name, if there is one.
pub(super) fn asking_for(mut peer: Peer, name: Option<&str>) -> Peer {
    let extension = |name: &str| {
        let host_name = [&[0], &with_len::<2>(name.as_bytes())[..]].concat();
        (SERVER_NAME, with_len::<2>(&host_name))
    };
    peer.more_extensions.extend(name.map(extension));
    peer
}

#[test]
fn the_server_name_guides_the_choice_of_the_key() {
    let [one, two] = ["one.example", "two.example"];
    for (name, key, is_right) in [
        (Some(one), KEY, true),
        (Some(two), OTHER_KEY, true),
        (Some(one), OTHER_KEY, false),
        (Some(two), KEY, false),
        (Some("three.example"), KEY, false),
        (None, KEY, false),
    ] {
        for uses_cookie in [false, true] {
            for peer in psk_peers((IDENTITY, key)) {
                let config = config().use_server_cookie(uses_cookie);
                let server = with_psk_of(Arc::new(TwoServers), config, false);
                let mut session = Session::connect(asking_for(peer, name), server);
                if is_right {
                    assert_connected(&mut session);
                } else {
                    // It is as with an unknown identity: the server says nothing before its time is over.
                    assert!(!session.subject.connected);
                    assert_eq!(session.subject.error, None);
                    assert_eq!(session.alerts(), []);
                }
            }
        }
    }
}

/// RFC 6066, section 3: the answer is an empty extension. `resumption` has a session that goes on.
#[test]
fn a_server_says_that_it_uses_the_name() {
    for suite in suites() {
        for uses_cookie in [false, true] {
            for name in [None, Some("one.example")] {
                let peer = asking_for(honest_with(suite), name);
                let config = config().use_server_cookie(uses_cookie);
                let subject = new(&peer, config, false);
                let mut session = Session::connect(peer, subject);
                let answer = session.extension_of_hello(SERVER_NAME);
                assert_eq!(answer, name.map(|_| Vec::new()));
                assert_connected(&mut session);
            }
        }
    }
}

/// An application with one server does not need the name.
#[test]
fn without_a_lookup_by_name_the_identity_is_enough() {
    for name in [None, Some("one.example")] {
        for peer in psk_peers((IDENTITY, KEY)) {
            assert_connected(&mut server(asking_for(peer, name)));
        }
    }
}
