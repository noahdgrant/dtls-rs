//! `application_layer_protocol_negotiation`, in both hellos (RFC 7301, and RFC 9325, section 3.8).

use dtls::SecurityError::{MalformedProtocolNames, NoCommonProtocol, ProtocolNotOffered};

use super::*;

const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// Lists that cannot be read, or have an empty name (RFC 7301, section 3.1).
const MALFORMED: [&[u8]; 8] = [
    b"",
    b"\0",
    b"\0\0",
    b"\0\x01\0",
    b"\0\x03\x02bc\0",
    b"\0\x04\x02bc",
    b"\0\x04\x02bc\0",
    b"\0\x04\x02bc\x01",
];

fn speaking() -> ConfigBuilder {
    config().alpn_protocols(&[b"a", b"bc"])
}

/// A peer that has this in the extension of its hello.
fn with_list(mut peer: Peer, data: &[u8]) -> Peer {
    let extension = (APPLICATION_LAYER_PROTOCOL_NEGOTIATION, data.to_vec());
    peer.more_extensions.push(extension);
    peer
}

fn client_with(config: ConfigBuilder, peer: Peer) -> Session {
    let subject = new(&peer, config, true);
    Session::accept(peer, subject)
}

fn server_with(config: ConfigBuilder, peer: Peer) -> Session {
    let subject = new(&peer, config, false);
    Session::connect(peer, subject)
}

fn sent(session: &Session) -> Option<Vec<u8>> {
    session.extension_of_hello(APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
}

/// RFC 7301, section 3.1.
#[test]
fn a_client_lists_its_protocols_in_their_order() {
    let now = Instant::now();
    for new in [Dtls::new_12, Dtls::new_auto] {
        for (config, list) in [
            (speaking(), Some(b"\0\x05\x01a\x02bc".to_vec())),
            (config(), None),
        ] {
            let config = Arc::new(config.build().expect("config"));
            let certificate = generate_self_signed_certificate().expect("certificate");
            let client = Subject::new(
                new(config, certificate, now).expect("a certificate"),
                true,
                now,
            );
            let mut session = Session::accept(honest(), client);
            assert_eq!(sent(&session), list);
            // The server has said nothing of it.
            assert_connected(&mut session);
            assert_eq!(session.subject.dtls.alpn_protocol(), None);
        }
    }
}

/// RFC 7301, section 3.2: the order of the server counts.
#[test]
fn a_server_takes_the_first_of_its_protocols_that_the_client_has() {
    for suite in suites() {
        for (offered, chosen) in [
            (&b"\0\x05\x02bc\x01a"[..], b"a".to_vec()),
            (b"\0\x07\x03abc\x02bc", b"bc".to_vec()),
        ] {
            let peer = with_list(honest_with(suite), offered);
            let mut session = server_with(speaking(), peer);
            assert_connected(&mut session);
            let answer = with_len::<2>(&with_len::<1>(&chosen));
            assert_eq!(sent(&session), Some(answer));
            assert_eq!(session.subject.dtls.alpn_protocol(), Some(&chosen[..]));
        }
    }
}

/// RFC 7301, section 3.2, and RFC 9325, section 3.8.
#[test]
fn a_server_refuses_a_client_without_a_protocol_in_common() {
    for suite in suites() {
        for list in [&b"\0\x02\x01b"[..], b"\0\x06\x02ab\x02b\0"] {
            let peer = with_list(honest_with(suite), list);
            let mut session = server_with(speaking(), peer);
            assert_refused_with(&mut session, NoCommonProtocol, NO_APPLICATION_PROTOCOL);
            assert_eq!(session.subject.dtls.alpn_protocol(), None);
        }
    }
}

/// RFC 7301, section 3.1: it does not answer if it does not have the extension, or if the client has not.
#[test]
fn a_server_without_a_list_on_either_side_goes_on() {
    for mut session in [
        server_with(config(), with_list(honest(), b"\0\x02\x01b")),
        server_with(speaking(), honest()),
    ] {
        assert_connected(&mut session);
        assert_eq!(sent(&session), None);
        assert_eq!(session.subject.dtls.alpn_protocol(), None);
    }
}

/// RFC 9325, section 3.8.
#[test]
fn a_client_refuses_a_protocol_that_it_did_not_offer() {
    for suite in suites() {
        let answer = |data: &[u8]| with_list(honest_with(suite), data);
        let mut session = client_with(speaking(), answer(b"\0\x03\x02bc"));
        assert_connected(&mut session);
        assert_eq!(session.subject.dtls.alpn_protocol(), Some(&b"bc"[..]));

        for other in [&b"\0\x02\x01b"[..], b"\0\x04\x03abc"] {
            let mut session = client_with(speaking(), answer(other));
            assert_refused_with(&mut session, ProtocolNotOffered, ILLEGAL_PARAMETER);
        }
        // A server chooses one.
        let mut session = client_with(speaking(), answer(b"\0\x05\x01a\x02bc"));
        assert_refused_with(&mut session, MalformedProtocolNames, DECODE_ERROR);
    }
}

#[test]
fn neither_side_takes_a_list_that_it_cannot_read() {
    for data in MALFORMED {
        for with in [client_with, server_with] {
            let mut session = with(speaking(), with_list(honest(), data));
            assert_refused_with(&mut session, MalformedProtocolNames, DECODE_ERROR);
        }
    }
}

#[test]
fn a_list_of_protocols_has_names_that_can_be_sent() {
    let long = [b'x'; 256];
    let many: Vec<[u8; 255]> = (0..5).map(|i| [i; 255]).collect();
    let many: Vec<&[u8]> = many.iter().map(|name| &name[..]).collect();
    let build = |names: &[&[u8]]| config().alpn_protocols(names).build().map(drop);
    for right in [&[][..], &[&long[..255]], &many[..4]] {
        assert_eq!(build(right), Ok(()));
    }
    for wrong in [&[&b""[..]][..], &[&long], &[b"a", b"b", b"a"], &many] {
        let error = dtls::ConfigError::InvalidAlpnProtocols;
        assert_eq!(build(wrong), Err(error.into()));
    }
}
