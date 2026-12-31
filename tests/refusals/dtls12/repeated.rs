//! A value that comes more than once in a list. RFC 5246 does not forbid it, so it counts once.

use super::*;
use crate::srtp::AES_128_GCM;

const NULL: u8 = 0;
const ECDSA_SIGN: u8 = 64;

/// More often than any of these lists has room for what we know.
const TIMES: usize = 20;

fn repeated(value: u16) -> Vec<u8> {
    value.to_be_bytes().repeat(TIMES)
}

/// Change what comes after the random of the ClientHello, without a session ID and cookie: the suites, and
/// then the compression methods.
fn with_hello(peer: Peer, change: impl Fn(&mut Vec<u8>) + 'static) -> Peer {
    peer.alter(Part::Message(CLIENT_HELLO), move |body| {
        let suites = 2 + 32 + 1 + 1;
        let mut rest = body.split_off(suites);
        change(&mut rest);
        body.extend(rest);
    })
}

fn with_extension(mut peer: Peer, extension: u16, data: Vec<u8>) -> Peer {
    peer.without_extensions.push(extension);
    peer.more_extensions.push((extension, data));
    peer
}

/// RFC 5246, section 7.4.1.2.
#[test]
fn a_cipher_suite_of_a_client_may_come_again() {
    for suite in suites() {
        let peer = with_hello(honest_with(suite), move |rest| {
            rest.splice(..4, with_len::<2>(&repeated(suite)));
        });
        assert_connected(&mut server(peer));
    }
}

/// RFC 5246, section 7.4.1.2.
#[test]
fn a_compression_method_of_a_client_may_come_again() {
    let peer = with_hello(honest(), |rest| {
        rest.splice(4..6, with_len::<1>(&[NULL; TIMES]));
    });
    assert_connected(&mut server(peer));
}

/// RFC 8422, section 5.1.1.
#[test]
fn a_group_of_a_client_may_come_again() {
    let groups = with_len::<2>(&repeated(SECP256R1));
    let peer = with_extension(honest(), SUPPORTED_GROUPS, groups);
    assert_connected(&mut server(peer));
}

/// RFC 5246, section 7.4.1.4.1.
#[test]
fn a_signature_algorithm_of_a_client_may_come_again() {
    let mut peer = honest();
    peer.listed = vec![ECDSA_SECP256R1_SHA256; TIMES];
    assert_connected(&mut server(peer));
}

/// RFC 5764, section 4.1.1.
#[test]
fn an_srtp_profile_of_a_client_may_come_again() {
    let profiles = repeated(AES_128_GCM);
    let without_mki = [with_len::<2>(&profiles), vec![0]].concat();
    let peer = with_extension(honest(), USE_SRTP, without_mki);
    let config = config().srtp_profiles(SrtpProfile::ALL);
    let mut session = Session::connect(peer, with_certificate(config, false));
    assert_connected(&mut session);
    assert!(session.extension_of_hello(USE_SRTP).is_some());
}

/// RFC 5246, section 7.4.4.
#[test]
fn what_a_server_requests_may_come_again() {
    let request = Part::Message(CERTIFICATE_REQUEST);
    let types = honest().alter(request, |body| {
        body.splice(..2, with_len::<1>(&[ECDSA_SIGN; TIMES]));
    });
    assert_connected(&mut client_with_certificate(types));

    let mut algorithms = honest();
    algorithms.requested = vec![ECDSA_SECP256R1_SHA256; TIMES];
    assert_connected(&mut client(algorithms));
}
