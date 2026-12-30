//! `ec_point_formats`, in both hellos (RFC 8422, sections 4, 5.1.2 and 5.2).

use super::*;

const ILLEGAL_PARAMETER: u8 = 47;

const SECP384R1: u16 = 24;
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

/// The rule is for a client that names a curve of RFC 8422.
#[test]
fn a_client_without_a_curve_may_say_anything_about_points() {
    for suite in suites() {
        let peer = |group| with_group(with_formats(honest_with(suite), Some(&[1])), group);
        assert_connected(&mut server(peer(None)));
        let mut session = server(peer(Some(FFDHE2048)));
        if suite == PSK_AES128_CCM_8 {
            assert_connected(&mut session);
        } else {
            // It has no curve for this suite.
            let error = SecurityError::NoMutuallyAcceptableCipherSuite;
            assert_refused_for(&session, error);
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
