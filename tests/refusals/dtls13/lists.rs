//! What a peer lists: a value that is there twice, and one that has to be there (RFC 8446).

use dtls::CertificateError::ChainTooLong;
use dtls::SecurityError::{
    MalformedServerName, NoCommonSignatureAlgorithm, RepeatedKeyShare,
    ServerMustSelectOneSrtpProfile, ServerNameNotPermitted,
};

use super::*;
use crate::srtp::{ERROR, provider_without_srtp_keys};

const BAD_CERTIFICATE: u8 = 42;
const DECODE_ERROR: u8 = 50;
const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;
const INTERNAL_ERROR: u8 = 80;

/// The number of times that a value is there, up to more than any list of ours has room for.
const TIMES: [usize; 8] = [1, 2, 3, 4, 5, 6, 7, 40];

fn server_of(new: New, peer: Peer) -> Session {
    let now = Instant::now();
    let config = Arc::new(config().build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Session::connect(
        peer,
        Subject::new(
            new(config, certificate, now).expect("a certificate"),
            false,
            now,
        ),
    )
}

/// The client has this in the extension, and not what it usually has.
fn with_extension(kind: u16, data: Vec<u8>) -> Peer {
    let mut peer = honest();
    peer.without_extensions = vec![kind];
    peer.more_extensions = vec![(kind, data)];
    peer
}

fn numbers(numbers: &[u16]) -> Vec<u8> {
    numbers.iter().flat_map(|one| one.to_be_bytes()).collect()
}

/// Which of [`SERVERS`] ask for a cookie.
const ASKS: [bool; 3] = [false, true, false];

/// A server that asks for a cookie tells the same to the first hello, and waits for another. One that does not
/// ends the session.
#[track_caller]
fn assert_hello_is_refused(
    (session, asks_for_cookie): (Session, bool),
    error: SecurityError,
    alert: u8,
    why: &str,
) {
    if !asks_for_cookie {
        return assert_told(session, error, alert, why);
    }
    let mut session = session;
    session.opened();
    let alerts: Vec<_> = session.alerts.iter().map(|(_, alert)| &alert[..]).collect();
    assert_eq!(alerts, [[2, alert]], "{why}");
    session.subject.assert_waits_after(&error, why);
    let session = Session::connect(honest(), session.subject);
    assert!(session.subject.connected, "{why}");
}

#[track_caller]
fn assert_told(mut session: Session, error: impl Into<Error>, alert: u8, why: &str) {
    session.opened();
    assert_eq!(session.subject.error, Some(error.into()), "{why}");
    let alerts: Vec<_> = session.alerts.iter().map(|(_, alert)| &alert[..]).collect();
    assert_eq!(alerts, [[2, alert]], "{why}");
    assert!(!session.subject.connected, "{why}");
}

/// The names of a ClientHello, each with its type.
fn names(names: &[(u8, &[u8])]) -> Vec<u8> {
    let names = names.iter();
    let names = names.flat_map(|(kind, name)| [&[*kind][..], &with_len::<2>(name)].concat());
    with_len::<2>(&names.collect::<Vec<_>>())
}

/// RFC 6066, section 3. The alert says whether the name can be read (RFC 8446, section 6).
#[test]
fn a_client_that_names_the_server_wrongly_is_refused() {
    let unread = (MalformedServerName, DECODE_ERROR);
    let not_permitted = (ServerNameNotPermitted, ILLEGAL_PARAMETER);
    for (data, (error, alert), why) in [
        (Vec::new(), &unread, "no list"),
        (names(&[]), &unread, "no name"),
        (names(&[(0, b"")]), &unread, "an empty name"),
        (
            [&names(&[(0, b"a.example")])[..], &[0]].concat(),
            &unread,
            "more behind the list",
        ),
        (
            names(&[(0, b"a.example"), (0, b"b.example")]),
            &not_permitted,
            "two names",
        ),
        (
            names(&[(0, b"a.example."), (9, b"x")]),
            &not_permitted,
            "a dot at the end",
        ),
        (
            names(&[(0, "bücher.example".as_bytes())]),
            &not_permitted,
            "not in ASCII",
        ),
    ] {
        for (start, asks_for_cookie) in SERVERS.iter().zip(ASKS) {
            let session = start(with_extension(SERVER_NAME, data.clone()));
            assert_hello_is_refused((session, asks_for_cookie), error.clone(), *alert, why);
        }
    }
}

/// RFC 6066, section 3: an IP address is no name, and nobody knows the other types.
#[test]
fn a_server_goes_on_without_a_name_that_it_does_not_know() {
    for (data, expected) in [
        (names(&[(0, b"a.example")]), Some("a.example")),
        (names(&[(9, b"x"), (0, b"a.example")]), Some("a.example")),
        (names(&[(9, b"x")]), None),
        (names(&[(0, b"192.0.2.1")]), None),
        (names(&[(0, b"2001:db8::1")]), None),
    ] {
        for start in SERVERS {
            let session = start(with_extension(SERVER_NAME, data.clone()));
            assert!(session.subject.connected, "{:?}", session.subject.error);
            assert_eq!(session.subject.dtls.server_name(), expected);
        }
    }
}

#[test]
fn a_value_that_a_client_lists_twice_counts_once() {
    for times in TIMES {
        let p256 = NamedGroup::Secp256r1.as_u16();
        let of = |value: u16| numbers(&vec![value; times]);
        let srtp = [with_len::<2>(&of(7)), vec![0]].concat(); // no MKI
        for (kind, data) in [
            (SUPPORTED_GROUPS, with_len::<2>(&of(p256))),
            (
                SIGNATURE_ALGORITHMS,
                with_len::<2>(&of(ECDSA_SECP256R1_SHA256)),
            ),
            (SUPPORTED_VERSIONS, with_len::<1>(&of(DTLS_1_3))),
            (USE_SRTP, srtp),
        ] {
            for new in [Dtls::new_13 as New, Dtls::new_auto] {
                let session = server_of(new, with_extension(kind, data.clone()));
                let subject = &session.subject;
                assert_eq!(subject.error, None, "{kind}, {times} times");
                assert!(subject.connected, "{kind}, {times} times");
            }
        }
    }
}

#[test]
fn an_algorithm_that_a_server_lists_twice_counts_once() {
    for times in TIMES {
        let mut peer = honest();
        peer.requested = vec![ECDSA_SECP256R1_SHA256; times];
        let session = client(peer);
        assert_eq!(session.subject.error, None, "{times} times");
        assert!(session.subject.connected, "{times} times");
    }
}

/// RFC 5764, section 4.1.1: the client may list many profiles, but the server selects one.
#[test]
fn a_client_takes_exactly_one_srtp_profile() {
    let select = |profiles: &'static [u16]| {
        let data = [with_len::<2>(&numbers(profiles)), vec![0]].concat();
        let extension = [&USE_SRTP.to_be_bytes()[..], &with_len::<2>(&data)].concat();
        let change = move |body: &mut Vec<u8>| *body = with_len::<2>(&extension);
        let peer = honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), change);
        let config = config().srtp_profiles(SrtpProfile::ALL);
        Session::accept(peer, subject(config, true))
    };
    let session = select(&[7]);
    assert_eq!(session.subject.error, None);
    assert!(session.subject.connected);
    for profiles in [&[7, 1][..], &[7, 7], &[7, 0xfafa], &[0xfafa, 7], &[0xfafa]] {
        let why = format!("{profiles:x?}");
        let error = ServerMustSelectOneSrtpProfile;
        assert_told(select(profiles), error, ILLEGAL_PARAMETER, &why);
    }
}

/// RFC 5764, section 4.2: SRTP has no other keys, so the session is not complete without them.
#[test]
fn neither_side_connects_without_the_keys_for_srtp() {
    let selected = |body: &mut Vec<u8>| {
        let data = with_len::<2>(&SRTP_WITH_AES_128_GCM);
        *body = with_len::<2>(&[&USE_SRTP.to_be_bytes()[..], &data].concat());
    };
    for has_srtp in [true, false] {
        let config = || {
            let config = config().srtp_profiles(SrtpProfile::ALL);
            config.with_crypto_provider(provider_without_srtp_keys())
        };
        let peers = match has_srtp {
            true => [
                honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), selected),
                with_extension(USE_SRTP, SRTP_WITH_AES_128_GCM.to_vec()),
            ],
            false => [honest(), honest()],
        };
        let [server, client] = peers;
        for session in [
            Session::accept(server, subject(config(), true)),
            Session::connect(client, subject(config(), false)),
        ] {
            if has_srtp {
                assert_told(session, ERROR, INTERNAL_ERROR, "no keys");
            } else {
                assert_eq!(session.subject.error, None);
                assert!(session.subject.connected);
            }
        }
    }
}

/// RFC 8446, section 4.2.8.
#[test]
fn a_server_refuses_two_key_shares_of_one_group() {
    // Both are keys.
    for more in [1, 2, 6] {
        let repeat = move |body: &mut Vec<u8>| {
            let at = place_of(body, KEY_SHARE);
            let share = body[at + 6..at + 6 + 69].to_vec();
            let more = share.repeat(more);
            for len_at in [EXTENSIONS - 2, at + 2, at + 4] {
                let len = u16::from_be_bytes([body[len_at], body[len_at + 1]]);
                let len = len + more.len() as u16;
                body[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
            }
            body.splice(at + 6..at + 6, more);
        };
        for (start, asks) in SERVERS.into_iter().zip(ASKS) {
            let peer = honest().alter(Part::Message(CLIENT_HELLO), repeat);
            let error = RepeatedKeyShare(NamedGroup::Secp256r1);
            let why = format!("{more} more");
            assert_hello_is_refused((start(peer), asks), error, ILLEGAL_PARAMETER, &why);
        }
    }
}

#[test]
fn neither_side_takes_a_chain_of_more_than_32_certificates() {
    for start in SIDES {
        for count in [32, 33, 40] {
            let repeat = move |body: &mut Vec<u8>| {
                let entries = body[4..].repeat(count);
                body.truncate(1); // no context
                body.extend(with_len::<3>(&entries));
            };
            let session = start(honest().alter(Part::Message(CERTIFICATE), repeat));
            if count > 32 {
                assert_told(session, ChainTooLong, BAD_CERTIFICATE, &count.to_string());
            } else {
                assert_eq!(session.subject.error, None);
                assert!(session.subject.connected);
            }
        }
    }
}

/// RFC 8446, sections 4.1.1 and 4.4.3. The key of the server is one of P-256.
#[test]
fn a_server_signs_only_with_an_algorithm_that_the_client_lists() {
    const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    const ED25519: u16 = 0x0807;
    let list = |schemes: &[u16]| {
        let data = with_len::<2>(&numbers(schemes));
        with_extension(SIGNATURE_ALGORITHMS, data)
    };
    for (start, asks) in SERVERS.into_iter().zip(ASKS) {
        for schemes in [
            &[ECDSA_SECP384R1_SHA384][..],
            &[ED25519],
            &[RSA_PSS_RSAE_SHA256],
            &[ED25519, RSA_PSS_RSAE_SHA256, ECDSA_SECP384R1_SHA384],
        ] {
            let why = format!("{schemes:x?}");
            let error = NoCommonSignatureAlgorithm;
            assert_hello_is_refused((start(list(schemes)), asks), error, HANDSHAKE_FAILURE, &why);
        }
        let last = [ED25519, ECDSA_SECP384R1_SHA384, ECDSA_SECP256R1_SHA256];
        let session = start(list(&last));
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
    }
}
