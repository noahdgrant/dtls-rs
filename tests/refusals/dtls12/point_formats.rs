//! `ec_point_formats`, in both hellos (RFC 8422, sections 4, 5.1, 5.1.2 and 5.2).

use super::*;

const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;

const SECP521R1: u16 = 25;
const X25519: u16 = 29;
const X448: u16 = 30;
/// It is no curve (RFC 7919).
const FFDHE2048: u16 = 256;

/// Lists of formats without the uncompressed one. The last format is not in use.
const WITHOUT_UNCOMPRESSED: [&[u8]; 4] = [&[1], &[2], &[1, 2], &[255]];

/// With these formats in its hello, or without the extension.
fn with_formats(mut peer: Peer, formats: Option<&[u8]>) -> Peer {
    peer.without_extensions.push(EC_POINT_FORMATS);
    let instead = formats.map(|formats| (EC_POINT_FORMATS, with_len::<1>(formats)));
    peer.more_extensions.extend(instead);
    peer
}

/// With this group in its hello, or without the extension.
fn with_group(mut peer: Peer, group: Option<u16>) -> Peer {
    peer.without_extensions.push(SUPPORTED_GROUPS);
    let instead = group.map(|group| (SUPPORTED_GROUPS, with_len::<2>(&group.to_be_bytes())));
    peer.more_extensions.extend(instead);
    peer
}

/// RFC 8422, section 5.1.2: a client that names a curve has to take uncompressed points, whatever the suite.
#[test]
fn a_server_refuses_a_client_that_takes_no_uncompressed_points() {
    let error = &SecurityError::UncompressedPointFormatMissing;
    for suite in suites() {
        for formats in WITHOUT_UNCOMPRESSED {
            let mut session = server(with_formats(honest_with(suite), Some(formats)));
            assert_refused_with(&mut session, error.clone(), ILLEGAL_PARAMETER);
        }
        // Also with curves that we do not have here.
        for curve in [SECP384R1, SECP521R1, X25519, X448] {
            let peer = with_group(with_formats(honest_with(suite), Some(&[1])), Some(curve));
            assert_refused_with(&mut server(peer), error.clone(), ILLEGAL_PARAMETER);
        }
    }
}

/// RFC 8422, section 5.1: without a curve of the RFC, the list of formats counts all the same. There is no suite with a
/// curve for this client then, and one without a curve is as good as ever.
#[test]
fn a_client_without_uncompressed_points_gets_no_suite_with_a_curve() {
    for suite in suites() {
        for formats in WITHOUT_UNCOMPRESSED {
            for group in [None, Some(FFDHE2048)] {
                let peer = with_group(with_formats(honest_with(suite), Some(formats)), group);
                if suite != PSK_AES128_CCM_8 {
                    let error = SecurityError::NoMutuallyAcceptableCipherSuite;
                    assert_refused_with(&mut server(peer), error, HANDSHAKE_FAILURE);
                    continue;
                }
                // It would rather have one with a curve.
                let peer = peer.alter(Part::Message(CLIENT_HELLO), |body| {
                    // After the version, the random, and no session ID nor cookie.
                    let suites = 2 + 32 + 1 + 1;
                    assert_eq!(body[suites..suites + 2], [0, 2]);
                    body[suites + 1] = 4;
                    let after = suites + 2;
                    let preferred = ECDHE_PSK_CHACHA20_POLY1305_SHA256.to_be_bytes();
                    body.splice(after..after, preferred);
                });
                assert_connected(&mut server(peer));
            }
        }
    }
}

/// RFC 8422, section 5.2: only with a suite that has a curve, and only if the client sent it.
#[test]
fn a_server_answers_with_its_point_formats() {
    for suite in suites() {
        let has_curve = suite != PSK_AES128_CCM_8;
        for formats in [Some(&[0][..]), Some(&[1, 0]), Some(&[0, 1, 2]), None] {
            let mut session = server(with_formats(honest_with(suite), formats));
            let expected = (has_curve && formats.is_some()).then(|| vec![1, 0]);
            let answer = session.extension_of_hello(EC_POINT_FORMATS);
            assert_eq!(answer, expected, "{suite:04x} and {formats:?}");
            assert_connected(&mut session);
        }
    }
}

/// RFC 8422, sections 4 and 5.1.2: exactly the uncompressed format, and neither extension without a suite
/// that has a curve.
#[test]
fn a_client_sends_its_groups_and_point_formats_only_with_a_curve() {
    for suite in suites() {
        let ours = Dtls12CipherSuite::from_u16(suite);
        let config = config().dtls12_cipher_suites(&[ours]);
        let peer = honest_with(suite);
        let subject = new(&peer, config, true);
        let mut session = Session::accept(peer, subject);
        let has_curve = suite != PSK_AES128_CCM_8;
        let formats = session.extension_of_hello(EC_POINT_FORMATS);
        assert_eq!(formats, has_curve.then(|| vec![1, 0]), "{suite:04x}");
        let groups = session.extension_of_hello(SUPPORTED_GROUPS);
        assert_eq!(groups.is_some(), has_curve, "{suite:04x}");
        assert_connected(&mut session);
    }
}

/// RFC 8422, section 5.1.1: what it likes best comes first.
#[test]
fn a_client_lists_its_groups_in_the_order_of_its_config() {
    const P256: NamedGroup = NamedGroup::Secp256r1;
    const P384: NamedGroup = NamedGroup::Secp384r1;
    const X25519: NamedGroup = NamedGroup::X25519;

    for groups in [
        &[X25519, P256, P384][..],
        &[P384, P256, X25519],
        &[P256, X25519],
        &[P256],
    ] {
        let numbers = groups.iter().flat_map(|group| group.as_u16().to_be_bytes());
        let expected = with_len::<2>(&numbers.collect::<Vec<_>>());
        for new in [Dtls::new_12, Dtls::new_auto] {
            let now = Instant::now();
            let config = Arc::new(config().kx_groups(groups).build().expect("config"));
            let certificate = generate_self_signed_certificate().expect("certificate");
            let subject = Subject::new(
                new(config, certificate, now).expect("a certificate"),
                true,
                now,
            );
            let mut session = Session::accept(honest(), subject);
            let listed = session.extension_of_hello(SUPPORTED_GROUPS);
            assert_eq!(listed.as_ref(), Some(&expected));
            assert_connected(&mut session);
        }
    }

    // After a HelloVerifyRequest a client of both versions leaves out what only DTLS 1.3 has.
    const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
    let numbers = [P384, X25519, P256].map(|group| group.as_u16().to_be_bytes());
    let expected = with_len::<2>(&numbers.concat());
    for new in [Dtls::new_12, Dtls::new_auto] {
        let now = Instant::now();
        let groups = [P384, HYBRID, X25519, P256];
        let config = Arc::new(config().kx_groups(&groups).build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let mut client = Subject::new(
            new(config, certificate, now).expect("a certificate"),
            true,
            now,
        );
        client.take();
        let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xff, 1, 7]);
        client.give(&record(HANDSHAKE, 0, 0, &request));
        let hello = client.take().concat();
        let hello = Hello::parse(&hello[RECORD_HEADER + MESSAGE_HEADER..], true);
        let listed = hello.extension(SUPPORTED_GROUPS).map(<[u8]>::to_vec);
        assert_eq!(listed.as_ref(), Some(&expected));
    }
}

/// RFC 8422, section 5.2: the server's list has the uncompressed format.
#[test]
fn a_client_refuses_a_server_that_takes_no_uncompressed_points() {
    let error = &SecurityError::UncompressedPointFormatMissing;
    for peer in [honest, honest_psk] {
        for formats in WITHOUT_UNCOMPRESSED {
            let mut session = client(with_formats(peer(), Some(formats)));
            assert_refused_with(&mut session, error.clone(), ILLEGAL_PARAMETER);
        }
        for formats in [None, Some(&[0][..]), Some(&[1, 0])] {
            assert_connected(&mut client(with_formats(peer(), formats)));
        }
    }
}
