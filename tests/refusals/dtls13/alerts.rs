//! The alert that tells a peer why its handshake fails (RFC 8446, section 6.2).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dtls::UnexpectedMessageError::HandshakeOutOfOrder;
use dtls::crypto::{Buf, CryptoProvider, Digest, HashAlgorithm, KeyProvider};
use dtls::crypto::{SignatureAlgorithm, SigningKey};
use dtls::{CryptoError, MaxFragmentLength, ProtocolVersion};
use openssl::nid::Nid;

use super::*;

const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const BAD_CERTIFICATE: u8 = 42;
const UNSUPPORTED_CERTIFICATE: u8 = 43;
const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;
const PROTOCOL_VERSION: u8 = 70;
const INTERNAL_ERROR: u8 = 80;
const MISSING_EXTENSION: u8 = 109;
const UNSUPPORTED_EXTENSION: u8 = 110;
const CERTIFICATE_REQUIRED: u8 = 116;
const NO_APPLICATION_PROTOCOL: u8 = 120;

const PLAINTEXT: u16 = 0;

type Start = fn(Peer) -> Session;

/// The peer got this one alert, and the session is over: it sends and takes nothing more, though the
/// application goes on.
#[track_caller]
fn assert_told(mut session: Session, epoch: u16, description: u8, why: &str) {
    session.opened();
    let error = session.subject.error.clone();
    assert!(error.is_some(), "{why}");
    assert_eq!(
        session.alerts,
        [(epoch, vec![2, description])],
        "{why}: {error:?}"
    );

    let hello = message(CLIENT_HELLO, 0, &[7; 60]);
    let _ = session.subject.dtls.send_application_data(b"data");
    for seq in 100..110 {
        let packet = record(HANDSHAKE, 0, seq, &hello);
        assert_eq!(session.subject.dtls.handle_packet(&packet), Ok(()), "{why}");
        session.subject.wait();
    }
    assert!(session.subject.take().is_empty(), "{why}");
    assert!(session.subject.dtls.is_closed(), "{why}");
    assert_eq!(session.subject.errors, 1, "{why}");
}

fn client_with(config: ConfigBuilder, peer: Peer) -> Session {
    Session::accept(peer, subject(config, true))
}

fn server_with(config: ConfigBuilder, peer: Peer) -> Session {
    Session::connect(peer, subject(config, false))
}

/// A key share with a point that is not on the curve.
#[allow(clippy::ptr_arg)] // so that it fits Peer::alter
fn damage_share(body: &mut Vec<u8>) {
    let start = [&SECP256R1.to_be_bytes()[..], &[0, 65, 4]].concat();
    let mut places = body.windows(start.len());
    let at = places.position(|bytes| bytes == start).expect("a share");
    body[at + start.len() + 40] ^= 1;
}

/// RFC 8446, sections 4.1.3, 4.2, 4.2.1, 4.2.8, 9.2 and D.1.
#[test]
fn a_server_is_told_what_is_wrong_with_its_hello() {
    let without = |kind| {
        let mut peer = honest();
        peer.without_extensions = vec![kind];
        peer
    };
    let with_session_id = |body: &mut Vec<u8>| {
        body[RANDOM_END] = 1;
        body.insert(RANDOM_END + 1, 7);
    };
    let of_12 = |body: &mut Vec<u8>| {
        let version = [
            SUPPORTED_VERSIONS.to_be_bytes(),
            [0, 2],
            DTLS_1_3.to_be_bytes(),
        ]
        .concat();
        let mut places = body.windows(version.len());
        let at = places.position(|bytes| bytes == version).expect("version");
        body[at + 4..at + 6].copy_from_slice(&DTLS_1_2.to_be_bytes());
    };
    let mut compression = honest();
    compression.compression = 1;
    let of_nobody = |body: &mut Vec<u8>| body[RANDOM_END + 1] = 0xee;
    let of_another_group = |body: &mut Vec<u8>| {
        let share = [KEY_SHARE.to_be_bytes(), [0, 69], SECP256R1.to_be_bytes()].concat();
        let mut places = body.windows(share.len());
        let at = places.position(|bytes| bytes == share).expect("share");
        body[at + 5] += 1;
    };
    let hello = Part::Message(SERVER_HELLO);
    // As a server of DTLS 1.2 answers.
    let suite_of_12 =
        |body: &mut Vec<u8>| body[RANDOM_END + 1..][..2].copy_from_slice(&[0xc0, 0x2b]);
    let without_extensions = |body: &mut Vec<u8>| body.truncate(RANDOM_END + 4);
    let mut all_of_12 = without(SUPPORTED_VERSIONS);
    all_of_12.more_extensions = vec![
        (EXTENDED_MASTER_SECRET, vec![]),
        (RENEGOTIATION_INFO, vec![0]),
    ];
    let all_of_12 = all_of_12.alter(hello, move |body| {
        suite_of_12(body);
        with_session_id(body);
    });
    for (peer, alert, why) in [
        (
            without(SUPPORTED_VERSIONS).alter(hello, suite_of_12),
            PROTOCOL_VERSION,
            "no version, and a suite of DTLS 1.2",
        ),
        (
            all_of_12,
            PROTOCOL_VERSION,
            "no version, and a session ID and extensions of DTLS 1.2",
        ),
        (
            honest().alter(hello, without_extensions),
            PROTOCOL_VERSION,
            "no extensions",
        ),
        (without(SUPPORTED_VERSIONS), PROTOCOL_VERSION, "no version"),
        (
            honest().alter(hello, of_12),
            ILLEGAL_PARAMETER,
            "a version that was not offered",
        ),
        (compression, ILLEGAL_PARAMETER, "compression"),
        (
            honest().alter(hello, with_session_id),
            ILLEGAL_PARAMETER,
            "a session ID that was not sent",
        ),
        (honest().alter(hello, of_nobody), ILLEGAL_PARAMETER, "suite"),
        (without(KEY_SHARE), MISSING_EXTENSION, "no key share"),
        (
            honest().alter(hello, of_another_group),
            ILLEGAL_PARAMETER,
            "a key share of another group",
        ),
        (
            honest().alter(hello, damage_share),
            ILLEGAL_PARAMETER,
            "a key share that is no key",
        ),
    ] {
        assert_told(client(peer), PLAINTEXT, alert, why);
    }
    let suites = [Dtls13CipherSuite::AES_256_GCM_SHA384];
    let session = client_with(config().dtls13_cipher_suites(&suites), honest());
    assert_told(session, PLAINTEXT, ILLEGAL_PARAMETER, "a suite not offered");
}

/// RFC 9846, sections 4.2.2 and 4.2.3: `supported_versions` alone says that a hello is one of DTLS 1.3. Then
/// its `legacy_version` has to be that of DTLS 1.2 (RFC 9147, sections 5.3 and 5.4).
#[test]
fn a_peer_is_told_that_its_legacy_version_is_wrong() {
    let automatic = |peer| {
        let now = Instant::now();
        let config = Arc::new(config().build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let server = Dtls::new_auto(config, certificate, now).expect("a certificate");
        Session::connect(peer, Subject::new(server, false, now))
    };
    for version in WRONG_LEGACY_VERSIONS {
        let expected = SecurityError::WrongLegacyVersion(ProtocolVersion::from_u16(version));
        for (start, why) in [
            (client as Start, "a ServerHello"),
            (server, "a ClientHello"),
            (automatic, "a ClientHello for a server of both versions"),
        ] {
            let mut peer = honest();
            peer.version = version;
            let session = start(peer);
            let error = Some(Error::SecurityError(expected.clone()));
            assert_eq!(session.subject.error, error, "{why}");
            assert_told(session, PLAINTEXT, PROTOCOL_VERSION, why);
        }

        // A server that asks for a cookie waits for another hello.
        let mut peer = honest();
        peer.version = version;
        let mut session = server_with_cookie(peer);
        session.opened();
        assert_eq!(session.alerts, [(PLAINTEXT, vec![2, PROTOCOL_VERSION])]);
        session.subject.assert_waits_after(&expected, "no cookie");

        let mut has_first = false;
        let second = honest().alter(Part::Message(CLIENT_HELLO), move |body| {
            if std::mem::replace(&mut has_first, true) {
                body[..2].copy_from_slice(&version.to_be_bytes());
            }
        });
        let session = server_with_cookie(second);
        let error = Some(Error::SecurityError(expected));
        assert_eq!(session.subject.error, error, "after a retry");
        assert_told(session, PLAINTEXT, PROTOCOL_VERSION, "after a retry");
    }
}

/// RFC 8446, sections 4.1.4, 4.2 and 4.2.8, and RFC 9846, section 4.2.4.
#[test]
fn a_server_is_told_what_is_wrong_with_its_retry() {
    const VERSION: &[u8] = &[0, 43, 0, 2, 0xfe, 0xfc];
    const OLDER: &[u8] = &[0, 43, 0, 2, 0xfe, 0xfd];
    const COOKIE: &[u8] = &[0, 44, 0, 3, 0, 1, 7];
    const SECP256R1: &[u8] = &[0, 51, 0, 2, 0, 23];
    const SECP384R1: &[u8] = &[0, 51, 0, 2, 0, 24];
    const GROUPS: &[u8] = &[0, 10, 0, 4, 0, 2, 0, 23];
    const UNKNOWN: &[u8] = &[0xfa, 0xfa, 0, 0];
    let right = retry(AES_128_GCM_SHA256, &[VERSION, COOKIE].concat());
    let mut with_compression = right.clone();
    with_compression[RANDOM_END + 3] = 1;
    let mut with_session_id = right.clone();
    with_session_id[RANDOM_END] = 1;
    with_session_id.insert(RANDOM_END + 1, 7);
    let mut with_legacy_version = right.clone();
    with_legacy_version[..2].copy_from_slice(&DTLS_1_3.to_be_bytes());
    let retry_with = |extensions: &[&[u8]]| retry(AES_128_GCM_SHA256, &extensions.concat());
    for (retries, alert, why) in [
        (
            vec![right.clone(), right],
            UNEXPECTED_MESSAGE,
            "a second one",
        ),
        (
            vec![retry_with(&[COOKIE])],
            PROTOCOL_VERSION,
            "without a version",
        ),
        (
            vec![retry_with(&[OLDER, COOKIE])],
            ILLEGAL_PARAMETER,
            "a version that was not offered",
        ),
        (
            vec![retry_with(&[VERSION, SECP384R1])],
            ILLEGAL_PARAMETER,
            "a group that was not offered",
        ),
        (
            vec![retry(0x13ee, &[VERSION, COOKIE].concat())],
            ILLEGAL_PARAMETER,
            "a suite that was not offered",
        ),
        (
            vec![retry_with(&[VERSION])],
            ILLEGAL_PARAMETER,
            "nothing to change",
        ),
        (
            vec![retry_with(&[VERSION, SECP256R1])],
            ILLEGAL_PARAMETER,
            "the group of the share that was sent",
        ),
        (
            vec![retry_with(&[VERSION, COOKIE, SECP256R1])],
            ILLEGAL_PARAMETER,
            "the group of the share that was sent, and a cookie",
        ),
        (vec![with_compression], ILLEGAL_PARAMETER, "compression"),
        (
            vec![with_legacy_version],
            PROTOCOL_VERSION,
            "another legacy version",
        ),
        (
            vec![with_session_id],
            ILLEGAL_PARAMETER,
            "a session ID that was not sent",
        ),
        (
            vec![retry_with(&[VERSION, COOKIE, GROUPS])],
            ILLEGAL_PARAMETER,
            "an extension of another message",
        ),
        (
            vec![retry_with(&[VERSION, COOKIE, UNKNOWN])],
            UNSUPPORTED_EXTENSION,
            "an extension that was not offered",
        ),
    ] {
        let mut client = subject(config(), true);
        for (seq, body) in retries.iter().enumerate() {
            client.take();
            let message = message(SERVER_HELLO, seq as u16, body);
            client.give(&record(HANDSHAKE, 0, seq as u64, &message));
        }
        assert!(client.error.is_some(), "{why}");
        let sent = client.take();
        assert_eq!(sent.len(), 1, "{why}");
        assert_eq!(sent[0][0], ALERT, "{why}");
        assert_eq!(sent[0][RECORD_HEADER..], [2, alert], "{why}");
        client.wait();
        assert!(client.take().is_empty(), "{why}");
        assert!(client.dtls.is_closed(), "{why}");
    }
}

/// RFC 8446, sections 4.1.1, 4.1.2, 4.2.8, 9.2 and D.2, and RFC 9147, sections 5.1 and 5.3.
#[test]
fn a_client_is_told_what_is_wrong_with_its_hello() {
    let without = |kinds: &[u16]| {
        let mut peer = honest();
        peer.without_extensions = kinds.to_vec();
        peer
    };
    let hello = Part::Message(CLIENT_HELLO);
    // Behind the random are an empty session ID, an empty cookie, the suite, and one compression method.
    const SUITE: usize = RANDOM_END + 4;
    const COMPRESSION: usize = SUITE + 2;
    let compressed = |methods: &'static [u8]| {
        honest().alter(hello, move |body: &mut Vec<u8>| {
            body.splice(COMPRESSION..COMPRESSION + 2, with_len::<1>(methods));
        })
    };
    let with_suite =
        |suite: [u8; 2]| move |body: &mut Vec<u8>| body[SUITE..COMPRESSION].copy_from_slice(&suite);
    let another_group = |body: &mut Vec<u8>| {
        let groups = [SUPPORTED_GROUPS.to_be_bytes(), [0, 4], [0, 2]].concat();
        let mut places = body.windows(groups.len());
        let at = places.position(|bytes| bytes == groups).expect("groups");
        body[at + groups.len() + 1] += 1;
    };
    let of_an_unlisted_group = honest().alter(hello, another_group);
    let legacy_cookie = |body: &mut Vec<u8>| {
        body[RANDOM_END + 1] = 1;
        body.insert(RANDOM_END + 2, 7);
    };
    // The first is right, and the second is of a group that is not listed.
    let second_share = |body: &mut Vec<u8>| {
        let share = [
            NamedGroup::Secp384r1.as_u16().to_be_bytes().to_vec(),
            with_len::<2>(&[4; 97]),
        ];
        let share = share.concat();
        let start = [KEY_SHARE.to_be_bytes(), [0, 71], [0, 69]].concat();
        let mut places = body.windows(start.len());
        let at = places.position(|bytes| bytes == start).expect("share");
        for len_at in [COMPRESSION + 2, at + 2, at + 4] {
            let len = u16::from_be_bytes([body[len_at], body[len_at + 1]]) + share.len() as u16;
            body[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        }
        body.splice(at + 6 + 69..at + 6 + 69, share);
    };
    // As a client of DTLS 1.2 may offer it.
    let deflate_of_12 = move |body: &mut Vec<u8>| {
        with_suite([0xc0, 0x2b])(body);
        body.splice(COMPRESSION..COMPRESSION + 2, [2, 1, 0]);
    };
    for (peer, alert, why) in [
        (
            without(&[SUPPORTED_VERSIONS]).alter(hello, deflate_of_12),
            PROTOCOL_VERSION,
            "a hello of DTLS 1.2 with compression",
        ),
        (
            honest().alter(hello, second_share),
            ILLEGAL_PARAMETER,
            "a second key share of a group that is not listed",
        ),
        (
            without(&[SUPPORTED_VERSIONS]).alter(hello, with_suite([0xc0, 0x2b])),
            PROTOCOL_VERSION,
            "a hello of DTLS 1.2",
        ),
        (
            honest().alter(hello, with_suite([0x13, 0xee])),
            HANDSHAKE_FAILURE,
            "only a suite that nobody knows",
        ),
        (
            honest().alter(hello, with_suite([0xc0, 0x2b])),
            HANDSHAKE_FAILURE,
            "only a suite of DTLS 1.2",
        ),
        (compressed(&[1]), ILLEGAL_PARAMETER, "compression"),
        (
            compressed(&[0, 1]),
            ILLEGAL_PARAMETER,
            "compression or none",
        ),
        (
            compressed(&[0, 0]),
            ILLEGAL_PARAMETER,
            "no compression twice",
        ),
        (compressed(&[]), ILLEGAL_PARAMETER, "no list of compression"),
        (
            without(&[SIGNATURE_ALGORITHMS]),
            MISSING_EXTENSION,
            "no signature algorithms",
        ),
        (
            without(&[SUPPORTED_GROUPS]),
            MISSING_EXTENSION,
            "a key share, but no groups",
        ),
        (
            of_an_unlisted_group,
            ILLEGAL_PARAMETER,
            "a key share of a group that is not listed",
        ),
        (
            without(&[SUPPORTED_VERSIONS]),
            PROTOCOL_VERSION,
            "no version",
        ),
        (
            without(&[SUPPORTED_VERSIONS]).alter(hello, legacy_cookie),
            PROTOCOL_VERSION,
            "no version, and a cookie of DTLS 1.2",
        ),
        (
            honest().alter(hello, legacy_cookie),
            ILLEGAL_PARAMETER,
            "a cookie of DTLS 1.2",
        ),
        (without(&[KEY_SHARE]), MISSING_EXTENSION, "no key share"),
        (
            honest().alter(hello, key_share_of_no_known_group),
            ILLEGAL_PARAMETER,
            "another group after a retry",
        ),
        (
            without(&[KEY_SHARE, SUPPORTED_GROUPS]),
            MISSING_EXTENSION,
            "no groups",
        ),
        (
            honest().alter(hello, damage_share),
            ILLEGAL_PARAMETER,
            "a key share that is no key",
        ),
    ] {
        assert_told(server(peer), PLAINTEXT, alert, why);
    }
    let suites = [Dtls13CipherSuite::AES_256_GCM_SHA384];
    let session = server_with(config().dtls13_cipher_suites(&suites), honest());
    assert_told(session, PLAINTEXT, HANDSHAKE_FAILURE, "no suite in common");
    let groups = config().kx_groups(&[NamedGroup::Secp384r1]);
    let session = server_with(groups, honest());
    assert_told(session, PLAINTEXT, HANDSHAKE_FAILURE, "no group in common");
    // A server that asks for a cookie says it to the hello without one too, and waits for another.
    let mut session = server_with_cookie(compressed(&[1]));
    session.opened();
    assert_eq!(session.alerts, [(PLAINTEXT, vec![2, ILLEGAL_PARAMETER])]);
    let error = SecurityError::ClientHelloMustOfferNullCompression;
    session
        .subject
        .assert_waits_after(&error, "no use for a cookie");
    // The rules are the same for the ClientHello after a retry.
    let second = |change: fn(&mut Vec<u8>)| {
        let mut has_first = false;
        honest().alter(hello, move |body: &mut Vec<u8>| {
            if std::mem::replace(&mut has_first, true) {
                change(body);
            }
        })
    };
    for (change, alert, why) in [
        (
            (|body| body[COMPRESSION + 1] = 1) as fn(&mut Vec<u8>),
            ILLEGAL_PARAMETER,
            "compression after a retry",
        ),
        (
            |body| hide_extension(body, SIGNATURE_ALGORITHMS),
            MISSING_EXTENSION,
            "no signature algorithms after a retry",
        ),
        (
            damage_share,
            ILLEGAL_PARAMETER,
            "a key share that is no key after a retry",
        ),
    ] {
        assert_told(server_with_cookie(second(change)), PLAINTEXT, alert, why);
    }
}

/// RFC 8446, sections 4.2 and 4.3.1: one that we know has a message of its own, and another was not asked for.
#[test]
fn a_server_is_told_about_an_extension_that_a_message_must_not_have() {
    const ALPN: u16 = 16;
    const EXTENDED_MASTER_SECRET: u16 = 23;
    const EARLY_DATA: u16 = 42;
    const OF_NOBODY: u16 = 0xfafa;
    let extension = |kind: u16| {
        let data = match kind {
            SUPPORTED_VERSIONS => DTLS_1_3.to_be_bytes().to_vec(),
            COOKIE => with_len::<2>(b"cookie"),
            USE_SRTP => SRTP_WITH_AES_128_GCM.to_vec(),
            _ => Vec::new(),
        };
        (kind, data)
    };
    for (kind, alert) in [
        (COOKIE, ILLEGAL_PARAMETER),
        (USE_SRTP, ILLEGAL_PARAMETER),
        (SUPPORTED_GROUPS, ILLEGAL_PARAMETER),
        (SIGNATURE_ALGORITHMS, ILLEGAL_PARAMETER),
        (EXTENDED_MASTER_SECRET, ILLEGAL_PARAMETER),
        (ALPN, UNSUPPORTED_EXTENSION),
        (EARLY_DATA, UNSUPPORTED_EXTENSION),
        (OF_NOBODY, UNSUPPORTED_EXTENSION),
    ] {
        let mut peer = honest();
        peer.more_extensions = vec![extension(kind)];
        let why = format!("{kind} in ServerHello");
        assert_told(client(peer), PLAINTEXT, alert, &why);
    }
    for (kind, alert) in [
        (COOKIE, ILLEGAL_PARAMETER),
        (KEY_SHARE, ILLEGAL_PARAMETER),
        (SUPPORTED_VERSIONS, ILLEGAL_PARAMETER),
        (SIGNATURE_ALGORITHMS, ILLEGAL_PARAMETER),
        (EXTENDED_MASTER_SECRET, ILLEGAL_PARAMETER),
        (ALPN, UNSUPPORTED_EXTENSION),
        (EARLY_DATA, UNSUPPORTED_EXTENSION),
        (OF_NOBODY, UNSUPPORTED_EXTENSION),
    ] {
        let (_, data) = extension(kind);
        let add = move |body: &mut Vec<u8>| {
            *body = with_len::<2>(&[&kind.to_be_bytes()[..], &with_len::<2>(&data)].concat());
        };
        let peer = honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), add);
        let why = format!("{kind} in EncryptedExtensions");
        assert_told(client(peer), HANDSHAKE_EPOCH, alert, &why);
    }
}

/// RFC 6066, section 3, and RFC 8446, sections 4.2 and 4.3.1.
#[test]
fn a_server_may_only_say_that_it_used_the_name_it_was_given() {
    let answer = |data: &'static [u8]| {
        let extension = [&SERVER_NAME.to_be_bytes()[..], &with_len::<2>(data)].concat();
        let extensions = with_len::<2>(&extension);
        honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), move |body| {
            body.clone_from(&extensions);
        })
    };
    let named = || config().with_server_name("server.example");
    for retries in [false, true] {
        let mut peer = answer(&[]);
        peer.retries = retries;
        let session = client_with(named(), peer);
        assert!(session.subject.connected, "{:?}", session.subject.error);
    }

    let session = client(answer(&[]));
    assert_eq!(
        session.subject.error,
        Some(SecurityError::UnaskedExtension(SERVER_NAME).into())
    );
    assert_told(session, HANDSHAKE_EPOCH, UNSUPPORTED_EXTENSION, "no name");
    let session = client_with(named(), answer(b"\0\x04\0\0\x01a"));
    assert_told(session, HANDSHAKE_EPOCH, DECODE_ERROR, "a name back");

    // In another message
    let mut peer = honest();
    peer.more_extensions = vec![(SERVER_NAME, Vec::new())];
    let session = client_with(named(), peer);
    assert_told(session, PLAINTEXT, ILLEGAL_PARAMETER, "in ServerHello");
}

/// RFC 7301, sections 3.1 and 3.2, and RFC 9325, section 3.8.
#[test]
fn both_ends_agree_on_a_protocol_or_say_why_not() {
    let answer = |data: &'static [u8]| {
        let kind = APPLICATION_LAYER_PROTOCOL_NEGOTIATION.to_be_bytes();
        let extensions = with_len::<2>(&[&kind[..], &with_len::<2>(data)].concat());
        honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), move |body| {
            body.clone_from(&extensions);
        })
    };
    let speaking = || config().alpn_protocols(&[b"a", b"bc"]);

    let session = client_with(speaking(), answer(b"\0\x03\x02bc"));
    assert!(session.subject.connected, "{:?}", session.subject.error);
    assert_eq!(session.subject.dtls.alpn_protocol(), Some(&b"bc"[..]));
    let session = client_with(speaking(), honest());
    assert!(session.subject.connected, "{:?}", session.subject.error);
    assert_eq!(session.subject.dtls.alpn_protocol(), None);
    for (config, data, alert) in [
        (speaking(), &b"\0\x02\x01b"[..], ILLEGAL_PARAMETER),
        (speaking(), b"\0\x05\x01a\x02bc", DECODE_ERROR),
        (speaking(), b"", DECODE_ERROR),
        (config(), b"\0\x02\x01a", UNSUPPORTED_EXTENSION),
    ] {
        let session = client_with(config, answer(data));
        assert_told(session, HANDSHAKE_EPOCH, alert, &format!("{data:?}"));
    }

    let offer = |data: &[u8]| {
        let mut peer = honest();
        peer.more_extensions = vec![(APPLICATION_LAYER_PROTOCOL_NEGOTIATION, data.to_vec())];
        peer
    };
    // In another message than EncryptedExtensions
    let session = client_with(speaking(), offer(b"\0\x02\x01a"));
    assert_told(session, PLAINTEXT, ILLEGAL_PARAMETER, "in ServerHello");

    let session = server_with(speaking(), offer(b"\0\x05\x02bc\x01a"));
    assert!(session.subject.connected, "{:?}", session.subject.error);
    assert_eq!(session.subject.dtls.alpn_protocol(), Some(&b"a"[..]));
    for (data, alert) in [
        (&b"\0\x02\x01b"[..], NO_APPLICATION_PROTOCOL),
        (b"\0\0", DECODE_ERROR),
    ] {
        let session = server_with(speaking(), offer(data));
        assert_told(session, PLAINTEXT, alert, &format!("{data:?}"));
    }
}

/// RFC 6066, section 4, and RFC 8446, section 4.2.
#[test]
fn a_server_may_only_agree_to_the_size_it_was_asked_for() {
    let answer = |data: &'static [u8]| {
        let extension = [&MAX_FRAGMENT_LENGTH.to_be_bytes()[..], &with_len::<2>(data)].concat();
        let extensions = with_len::<2>(&extension);
        honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), move |body| {
            body.clone_from(&extensions);
        })
    };
    let size = MaxFragmentLength::Bytes1024;
    let asking = || config().max_fragment_length(size);
    let agreed = |session: &Session| session.subject.dtls.max_fragment_length();

    let session = client_with(asking(), honest());
    assert!(session.subject.connected, "{:?}", session.subject.error);
    assert_eq!(agreed(&session), None);

    let mut session = client_with(asking(), answer(&[2]));
    assert!(session.subject.connected, "{:?}", session.subject.error);
    assert_eq!(agreed(&session), Some(size));
    let most = vec![b'x'; 1024];
    let more = vec![b'x'; 1025];
    session.give(APPLICATION_DATA, DATA_EPOCH, &most);
    assert_eq!(session.subject.data, [&most[..]]);
    session.subject.send(&most);
    let sent = session.subject.dtls.send_application_data(&more);
    assert_eq!(sent, Err(Error::RecordTooLarge));
    session.give(APPLICATION_DATA, DATA_EPOCH, &more);
    assert_eq!(session.subject.data, [&most[..]]);
    let error = SecurityError::RecordOverflow;
    assert_eq!(session.subject.error, Some(error.into()));

    for other in [&[0], &[1], &[3], &[5]] {
        let session = client_with(asking(), answer(other));
        let error = SecurityError::WrongMaxFragmentLength(other[0]);
        assert_eq!(session.subject.error, Some(error.into()));
        assert_told(session, HANDSHAKE_EPOCH, ILLEGAL_PARAMETER, "another size");
    }
    for malformed in [&[][..], &[2, 2]] {
        let session = client_with(asking(), answer(malformed));
        assert_told(session, HANDSHAKE_EPOCH, DECODE_ERROR, "not one byte");
    }
    let session = client(answer(&[2]));
    let error = SecurityError::UnaskedExtension(MAX_FRAGMENT_LENGTH);
    assert_eq!(session.subject.error, Some(error.into()));
    assert_told(session, HANDSHAKE_EPOCH, UNSUPPORTED_EXTENSION, "not asked");
}

/// RFC 8446, sections 4.2 and 4.3.1, and RFC 5764, section 4.1.1.
#[test]
fn a_server_is_told_about_an_srtp_profile_that_was_not_offered() {
    let select = |body: &mut Vec<u8>| {
        let profile = with_len::<2>(&SRTP_WITH_AES_128_GCM);
        *body = with_len::<2>(&[&USE_SRTP.to_be_bytes()[..], &profile].concat());
    };
    let peer = || honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), select);
    let session = client_with(config().srtp_profiles(&[]), peer());
    assert_told(session, HANDSHAKE_EPOCH, UNSUPPORTED_EXTENSION, "");
    let another = config().srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80]);
    let session = client_with(another, peer());
    assert_told(session, HANDSHAKE_EPOCH, ILLEGAL_PARAMETER, "");
}

/// The keys of a client are those of the handshake then. A server has sent its Finished, so its newest are
/// those of the data.
const PROTECTED: [(Start, u16); 2] = [(client, HANDSHAKE_EPOCH), (server, DATA_EPOCH)];

/// RFC 8446, sections 4.4.2 to 4.4.4 and 6.
#[test]
fn either_side_is_told_what_is_wrong_with_its_proof() {
    let with_scheme = |scheme: u16| {
        let change = move |body: &mut Vec<u8>| body[..2].copy_from_slice(&scheme.to_be_bytes());
        honest().alter(Part::Message(CERTIFICATE_VERIFY), change)
    };
    let with_certificate = |certificate: &[u8]| {
        let mut peer = honest();
        peer.identity.certificate = certificate.to_vec();
        peer
    };
    let with_p521 = || {
        let mut peer = honest();
        peer.identity = Identity::with_curve(Nid::SECP521R1);
        // Its scheme is not one that we have, so it says that of another key.
        let p256 = |body: &mut Vec<u8>| {
            body[..2].copy_from_slice(&ECDSA_SECP256R1_SHA256.to_be_bytes());
        };
        peer.alter(Part::Message(CERTIFICATE_VERIFY), p256)
    };
    let with_context = |body: &mut Vec<u8>| {
        body[0] = 1;
        body.insert(1, 7);
    };
    // At the certificate. It has none, so its list ends with a length of 0.
    let with_extension = |extension: &'static [u8]| {
        honest().alter(Part::Message(CERTIFICATE), move |body| {
            let list = body[4..body.len() - 2].to_vec();
            let list = [list, with_len::<2>(extension)].concat();
            *body = [&[0], &with_len::<3>(&list)[..]].concat();
        })
    };
    let cut = |body: &mut Vec<u8>| body.truncate(5);
    let without_certificate = || {
        let mut peer = honest();
        peer.without_messages = vec![CERTIFICATE];
        peer
    };
    let altered = |kind, change: fn(&mut Vec<u8>)| honest().alter(Part::Message(kind), change);
    for (start, epoch) in PROTECTED {
        for (peer, alert, why) in [
            (without_certificate(), UNEXPECTED_MESSAGE, "no Certificate"),
            (altered(CERTIFICATE, cut), DECODE_ERROR, "a cut Certificate"),
            (
                altered(CERTIFICATE, with_context),
                ILLEGAL_PARAMETER,
                "a context",
            ),
            (
                with_extension(&[0, 5, 0, 0]),
                UNSUPPORTED_EXTENSION,
                "a status_request that was not asked for",
            ),
            (
                with_extension(&[0, 51, 0, 0]),
                ILLEGAL_PARAMETER,
                "a key_share",
            ),
            (
                with_extension(&[0, 5, 0]),
                DECODE_ERROR,
                "an extension that is cut",
            ),
            (
                with_certificate(&[1, 2, 3]),
                BAD_CERTIFICATE,
                "a damaged certificate",
            ),
            (with_p521(), UNSUPPORTED_CERTIFICATE, "an unknown curve"),
            (with_scheme(0x0203), ILLEGAL_PARAMETER, "ecdsa_sha1"),
            (with_scheme(0x0503), ILLEGAL_PARAMETER, "of another curve"),
            (
                altered(CERTIFICATE_VERIFY, damage),
                DECRYPT_ERROR,
                "a wrong signature",
            ),
            (altered(FINISHED, damage), DECRYPT_ERROR, "a wrong Finished"),
        ] {
            assert_told(start(peer), epoch, alert, why);
        }
    }
}

/// RFC 8446, sections 4.2 and 4.3.2.
#[test]
fn a_server_is_told_what_is_wrong_with_its_certificate_request() {
    const SCHEMES: [u8; 8] = [0, 13, 0, 4, 0, 2, 4, 3];
    let of_nobody = &[0xfa, 0xfa, 0, 0][..];
    let key_share = [&SCHEMES[..], &[0, 51, 0, 0]].concat();
    for (extensions, alert, why) in [
        (of_nobody, MISSING_EXTENSION, "no signature algorithms"),
        (&key_share, ILLEGAL_PARAMETER, "a key_share"),
        (&[], DECODE_ERROR, "no extensions"),
        (&[&SCHEMES[..]; 2].concat(), DECODE_ERROR, "the same twice"),
    ] {
        let body = [&[0], &with_len::<2>(extensions)[..]].concat();
        let mut peer = honest().alter(Part::Message(CERTIFICATE_REQUEST), move |request| {
            request.clone_from(&body);
        });
        peer.requested = vec![ECDSA_SECP256R1_SHA256];
        assert_told(client(peer), HANDSHAKE_EPOCH, alert, why);
    }
}

/// RFC 8446, section 4.4.2.4.
#[test]
fn either_side_is_told_that_it_showed_no_certificate() {
    let alerts = [DECODE_ERROR, CERTIFICATE_REQUIRED];
    for ((start, epoch), alert) in PROTECTED.into_iter().zip(alerts) {
        let empty = |body: &mut Vec<u8>| *body = vec![0; 4];
        let mut peer = honest().alter(Part::Message(CERTIFICATE), empty);
        peer.without_messages = vec![CERTIFICATE_VERIFY];
        assert_told(start(peer), epoch, alert, "");
    }
}

/// RFC 8446, sections 4.1.2, 4.6.3 and 6.2.
#[test]
fn a_wrong_message_after_the_handshake_ends_the_session() {
    for start in SIDES {
        for (kind, body, alert) in [
            (KEY_UPDATE, &[2][..], ILLEGAL_PARAMETER),
            (KEY_UPDATE, &[0, 0], DECODE_ERROR),
            (CLIENT_HELLO, &[0; 50], UNEXPECTED_MESSAGE),
        ] {
            let mut session = start(honest());
            let message = message(kind, session.message_seq, body);
            session.give(HANDSHAKE, DATA_EPOCH, &message);
            assert_told(session, DATA_EPOCH, alert, "");
        }
    }
}

/// RFC 9147, section 5.5: the fragments of a message agree about its length. One that is larger than we
/// take is our limit, and no fault of the peer.
#[test]
fn a_message_that_cannot_be_put_together_ends_the_session() {
    let part = |seq, len: u32| {
        let mut part = message(KEY_UPDATE, seq, &[0]);
        part[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        part
    };
    for start in SIDES {
        for (lens, alert) in [
            (&[2, 3][..], ILLEGAL_PARAMETER),
            (&[0xff_ffff], INTERNAL_ERROR),
        ] {
            let mut session = start(honest());
            for len in lens {
                assert_eq!(session.subject.error, None);
                let part = part(session.message_seq, *len);
                session.give(HANDSHAKE, DATA_EPOCH, &part);
            }
            assert_told(session, DATA_EPOCH, alert, "");
        }
    }
}

/// The keys of the default provider, which stop to sign once they are told to.
#[derive(Debug, Default)]
struct Keys {
    refuse: AtomicBool,
}

#[derive(Debug)]
struct Key(Box<dyn SigningKey>, &'static Keys);

impl KeyProvider for &'static Keys {
    fn load_private_key(&self, der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        let config = Config::default();
        let key = config
            .crypto_provider()
            .key_provider
            .load_private_key(der)?;
        Ok(Box::new(Key(key, self)))
    }
}

impl SigningKey for Key {
    fn sign_digest(&mut self, digest: &Digest, out: &mut Buf) -> Result<(), CryptoError> {
        if self.1.refuse.load(Ordering::Relaxed) {
            return Err(CryptoError::InvalidPrivateKey);
        }
        self.0.sign_digest(digest, out)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        self.0.hash_algorithm()
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        self.0.supported_hash_algorithms()
    }
}

/// One that cannot sign what it sends in the handshake.
fn without_signature(is_client: bool) -> Subject {
    let keys: &'static Keys = Box::leak(Box::default());
    let provider = CryptoProvider {
        key_provider: Box::leak(Box::new(keys)),
        ..Config::default().crypto_provider().clone()
    };
    let subject = subject(config().with_crypto_provider(provider), is_client);
    // The keys are tested before.
    keys.refuse.store(true, Ordering::Relaxed);
    subject
}

/// RFC 8446, sections 2 and 4.4.4: the server reads the keys of the handshake until it has the Finished
/// of the client.
#[test]
fn a_server_can_read_why_a_client_has_no_proof() {
    let mut peer = honest();
    peer.requested = vec![ECDSA_SECP256R1_SHA256];
    let session = Session::accept(peer, without_signature(true));
    assert_told(session, HANDSHAKE_EPOCH, INTERNAL_ERROR, "");

    let (mut client, mut server) = (without_signature(true), subject(config(), false));
    pass_both_ways(&mut client, &mut server);
    let alert = FatalAlert {
        description: INTERNAL_ERROR,
    };
    assert_eq!(server.error, Some(alert.into()));
}

/// RFC 8446, section 2: a client has no keys before it has the ServerHello, which goes with the proof.
#[test]
fn a_client_can_read_why_a_server_has_no_proof() {
    let (mut client, mut server) = (subject(config(), true), without_signature(false));
    let sent = pass_both_ways(&mut client, &mut server);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0][0], ALERT);
    assert_eq!(sent[0][RECORD_HEADER..], [2, INTERNAL_ERROR]);
    let error = CryptoError::InvalidPrivateKey;
    assert_eq!(server.error, Some(error.into()));
}

/// Deliver what each sends, until nothing comes. What the server sent is returned.
fn pass_both_ways(client: &mut Subject, server: &mut Subject) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let hellos = client.take();
        hellos.iter().for_each(|datagram| server.give(datagram));
        let answers = server.take();
        answers.iter().for_each(|datagram| client.give(datagram));
        if hellos.is_empty() && answers.is_empty() {
            return all;
        }
        all.extend(answers);
    }
}

/// RFC 8446, section 6.2: both sides forget the session at once, and nothing answers the alert.
#[test]
fn a_fatal_alert_gets_no_answer_and_closes_the_session() {
    for start in SIDES {
        let mut session = start(honest());
        session.opened();
        session.give(ALERT, DATA_EPOCH, &[2, HANDSHAKE_FAILURE]);
        let alert = FatalAlert {
            description: HANDSHAKE_FAILURE,
        };
        assert_eq!(session.subject.error, Some(alert.into()));
        session.give(APPLICATION_DATA, DATA_EPOCH, b"late");
        assert!(session.subject.data.is_empty());
        assert!(session.subject.take().is_empty());
        assert!(session.subject.dtls.is_closed());
    }
}

/// RFC 9147, section 4.5.2: a ClientHello without a cipher suite, or with half of one, cannot be read.
#[test]
fn a_hello_whose_list_of_suites_cannot_be_read_is_dropped() {
    for suites in [&[][..], &[0x13, 1, 0x13]] {
        let mut hello = DTLS_1_2.to_be_bytes().to_vec();
        hello.extend([7; 32]);
        hello.extend([0, 0]); // no session ID, and no cookie
        hello.extend(with_len::<2>(suites));
        hello.extend([1, 0]); // no compression
        hello.extend(with_len::<2>(&[0, 43, 0, 3, 2, 0xfe, 0xfc]));
        let mut peer = honest();
        let forged = record(HANDSHAKE, 0, 90, &message(CLIENT_HELLO, 0, &hello));
        peer.forged = vec![(Part::Message(CLIENT_HELLO), forged)];
        let mut session = server(peer);
        session.opened();
        assert_eq!(session.subject.error, None, "{suites:?}");
        assert!(session.subject.connected, "{suites:?}");
        assert_eq!(session.alerts, [], "{suites:?}");
    }
}

/// RFC 9147, section 4.5.2: anyone can send what is not protected. What cannot be read, comes late, or
/// comes again is dropped at any point of a handshake, and nobody is told.
#[test]
fn nobody_is_told_of_what_is_dropped() {
    let captured = Rc::new(RefCell::new(Vec::new()));
    for (start, hello, kinds) in [
        (
            client as fn(_) -> _,
            SERVER_HELLO,
            &[ENCRYPTED_EXTENSIONS, CERTIFICATE, FINISHED][..],
        ),
        (
            server_with_cookie,
            CLIENT_HELLO,
            &[CLIENT_HELLO, CERTIFICATE, FINISHED],
        ),
    ] {
        captured.borrow_mut().clear();
        let keep = captured.clone();
        let session: Session = start(honest().alter(Part::Message(hello), move |body| {
            keep.borrow_mut().push(body.clone());
        }));
        assert!(session.subject.connected);
        let first = captured.borrow()[0].clone();
        for kind in kinds {
            let damaged = [&[0x2e, 0, 1, 0, 40][..], &[7; 40]].concat();
            let mut datagrams = vec![
                record(HANDSHAKE, 0, 90, &[hello, 0, 0]),
                record(HANDSHAKE, 0, 91, &message(hello, 9, &[1])),
                record(ALERT, 0, 92, &[2]),
                record(99, 0, 93, &[7; 20]),
                damaged,
            ];
            // It has come before, unless this is before the first one.
            if *kind != hello {
                for seq in 0..2 {
                    let again = message(hello, seq, &first);
                    datagrams.push(record(HANDSHAKE, 0, 94 + u64::from(seq), &again));
                }
            }
            let mut peer = honest();
            peer.forged = datagrams
                .into_iter()
                .map(|datagram| (Part::Message(*kind), datagram))
                .collect();
            let mut session: Session = start(peer);
            session.opened();
            let error = &session.subject.error;
            assert!(session.subject.connected, "before {kind}: {error:?}");
            assert_eq!(*error, None, "before message {kind}");
            assert_eq!(session.alerts, [], "before message {kind}");
        }
    }
}

/// Who gives up says nothing, as nobody is there. It is closed and wants no more calls.
#[test]
fn a_session_that_gives_up_waiting_is_closed_and_rests() {
    let update_without_ack = |start: fn(Peer) -> Session| {
        let mut session = start(honest());
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        session.give(HANDSHAKE, DATA_EPOCH, &request);
        assert_eq!(key_updates(&mut session).len(), 1);
        session.subject
    };
    let without = |kind, start: fn(Peer) -> Session| {
        let mut peer = honest();
        peer.without_messages = vec![kind];
        start(peer).subject
    };
    let auto = {
        let config = Arc::new(config().build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let now = Instant::now();
        Subject::new(
            Dtls::new_auto(config, certificate, now).expect("a certificate"),
            true,
            now,
        )
    };
    for (mut subject, why) in [
        (subject(config(), true), "a hello without an answer"),
        (auto, "a hello of both versions without an answer"),
        (without(FINISHED, client), "no Finished of a server"),
        (without(FINISHED, server), "no Finished of a client"),
        (client(honest_without_ack()).subject, "no ACK for Finished"),
        (update_without_ack(client), "no ACK for a KeyUpdate"),
        (update_without_ack(server), "no ACK for a KeyUpdate"),
    ] {
        for _ in 0..100 {
            if subject.error.is_some() {
                break;
            }
            subject.take();
            subject.wait();
        }
        assert!(matches!(subject.error, Some(Error::Timeout(_))), "{why}");
        assert!(subject.take().is_empty(), "{why}");
        assert!(subject.dtls.is_closed(), "{why}");
        for _ in 0..3 {
            assert!(subject.rests_for() > Duration::from_secs(3600), "{why}");
            subject.wait();
        }
        let sent = subject.dtls.send_application_data(b"data");
        assert_eq!(sent, Err(Error::ConnectionClosed), "{why}");
        assert!(subject.take().is_empty(), "{why}");
    }
}

/// A full queue is no failure of the handshake. The rest goes once there is room, and no time has to pass.
#[test]
fn a_flight_that_does_not_fit_in_the_queue_goes_on_when_there_is_room() {
    let small = || config().mtu(200).max_queue_tx(1);
    let (mut client, mut server) = (subject(small(), true), subject(small(), false));
    for _ in 0..100 {
        for datagram in client.take() {
            server.give(&datagram);
        }
        for datagram in server.take() {
            client.give(&datagram);
        }
        for end in [&mut client, &mut server] {
            if end.rests_for().is_zero() {
                end.wait();
            }
        }
    }
    for end in [client, server] {
        assert!(end.connected);
        assert_eq!(end.error, Some(Error::TransmitQueueFull));
    }
}

/// RFC 9147, section 5.8.1: a server that has taken the Finished of the client is connected, also if its ACK
/// finds no room.
#[test]
fn a_server_with_a_full_queue_is_connected_by_the_last_flight() {
    let certificate = generate_self_signed_certificate().expect("certificate");
    let now = Instant::now();
    let server = |mtu| {
        let config = config().mtu(mtu).max_queue_tx(1).build().expect("config");
        let server =
            Dtls::new_13(Arc::new(config), certificate.clone(), now).expect("a certificate");
        Subject::new(server, false, now)
    };
    let answer = |server: &mut Subject| {
        let mut client = subject(config(), true);
        client.take().iter().for_each(|hello| server.give(hello));
        let flight = server.take();
        assert_eq!(flight.len(), 1);
        client.give(&flight[0]);
        (flight[0].len(), client.take())
    };
    let (len, _) = answer(&mut server(2000));
    // A signature can have some bytes more, and an ACK needs more than these.
    let mut server = server(len + 10);
    let (_, last_flight) = answer(&mut server);

    // The flight goes again, and nobody has taken it yet.
    let later = now + Duration::from_secs(10);
    server.dtls.handle_timeout(later).expect("the flight again");
    for datagram in last_flight {
        assert_eq!(server.dtls.handle_packet(&datagram), Ok(()));
    }
    server.pass(Duration::from_secs(10));
    assert!(server.connected);
}

/// RFC 8446, section 6.2: a client that has a part of the flight has keys, so it is told nothing in
/// plaintext.
#[test]
fn the_alert_of_a_server_within_its_flight_is_protected() {
    let mut session = server_with(config().mtu(200).max_queue_tx(1), honest());
    assert_eq!(session.subject.error, Some(Error::TransmitQueueFull));
    // The session has read the ServerHello, so it has these keys.
    let message = message(CERTIFICATE_VERIFY, session.message_seq, &[0]);
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &message);
    let sent = session.subject.take();
    assert!(session.subject.dtls.is_closed());
    assert_eq!(sent.len(), 1);
    // RFC 9147, section 4: the last two bits of the epoch
    assert_eq!(sent[0][0] & 0b1110_0011, 0b0010_0000 | DATA_EPOCH as u8);
}

/// What the peer sends after its first mistake does not count.
#[test]
fn only_the_first_error_is_told() {
    for (start, epoch) in PROTECTED {
        let mut peer = honest().alter(Part::Message(FINISHED), damage);
        peer.without_messages = vec![CERTIFICATE];
        let session = start(peer);
        let error = Error::UnexpectedMessage(HandshakeOutOfOrder);
        assert_eq!(session.subject.error, Some(error));
        assert_told(session, epoch, UNEXPECTED_MESSAGE, "");
    }
}
