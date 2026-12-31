//! `signature_algorithms` of a client, and what a server makes of it (RFC 5246, sections 7.4.1.4.1, 7.4.2 and
//! 7.4.3).

use dtls::crypto::HashAlgorithm;
use dtls::{Credentials, PeerRejected, PeerVerifier};

use super::*;

const HANDSHAKE_FAILURE: u8 = 40;

const ECDSA_SHA1: u16 = 0x0203;
const RSA_PKCS1_SHA256: u16 = 0x0401;
const ECDSA_SECP521R1_SHA512: u16 = 0x0603;

/// What a client can check, and we cannot sign. One without the extension can check SHA-1.
const NONE_OF_OURS: [Option<&[u16]>; 4] = [
    None,
    Some(&[ECDSA_SHA1]),
    Some(&[RSA_PKCS1_SHA256]),
    Some(&[RSA_PKCS1_SHA256, ECDSA_SHA1, ECDSA_SECP521R1_SHA512]),
];

struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// With these algorithms in its hello, or without the extension.
fn with_algorithms(mut peer: Peer, algorithms: Option<&[u16]>) -> Peer {
    match algorithms {
        Some(algorithms) => peer.listed = algorithms.to_vec(),
        None => peer.without_extensions.push(SIGNATURE_ALGORITHMS),
    }
    peer
}

/// The peer with a server of dtls-rs that has a certificate and pre-shared keys. This suite comes before the
/// one of the peer in the hello.
fn server_with_both(peer: Peer, preferred: u16) -> Session {
    let config = config().with_psk_server(None, Arc::new(Keys));
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let credentials = Credentials::new(Arc::new(TrustAll)).with_certificate(certificate);
    let now = Instant::now();
    let server = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
    let peer = peer.alter(Part::Message(CLIENT_HELLO), move |body| {
        // After the version, the random, and no session ID nor cookie.
        let suites = 2 + 32 + 1 + 1;
        assert_eq!(body[suites..suites + 2], [0, 2]);
        body[suites + 1] = 4;
        let after = suites + 2;
        body.splice(after..after, preferred.to_be_bytes());
    });
    Session::connect(peer, Subject::new(server, false, now))
}

/// What the ServerKeyExchange is signed with.
fn algorithm_of_server(session: &Session) -> u16 {
    let mut messages = &session.transcript[..];
    while let Some((header, rest)) = messages.split_at_checked(MESSAGE_HEADER) {
        let len = u32::from_be_bytes([0, header[1], header[2], header[3]]);
        let (body, rest) = rest.split_at(len as usize);
        if header[0] == SERVER_KEY_EXCHANGE {
            // After the type of the curve, the curve and the key share.
            let at = 4 + usize::from(body[3]);
            return u16::from_be_bytes([body[at], body[at + 1]]);
        }
        messages = rest;
    }
    panic!("no ServerKeyExchange");
}

/// RFC 5246, section 7.4.3: the algorithm "MUST be" one of the client's. There is no other suite here.
#[test]
fn a_server_refuses_a_client_that_cannot_check_its_signature() {
    let error = SecurityError::NoCommonSignatureAlgorithm;
    for suite in suites().filter(|suite| !PSK_SUITES.contains(suite)) {
        for algorithms in NONE_OF_OURS {
            let mut session = server(with_algorithms(honest_with(suite), algorithms));
            assert_refused_with(&mut session, error.clone(), HANDSHAKE_FAILURE);
        }
    }
}

/// A pre-shared key needs no signature.
#[test]
fn a_client_with_a_pre_shared_key_need_not_check_a_signature() {
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        for algorithms in NONE_OF_OURS {
            let peer = || with_algorithms(honest_with(suite), algorithms);
            assert_connected(&mut server(peer()));
            // It would rather have a certificate, and gets the other suite that it has.
            let mut session = server_with_both(peer(), ECDHE_ECDSA_AES128_GCM_SHA256);
            assert_connected(&mut session);
            assert_eq!(session.subject.dtls.peer_psk_identity(), Some(IDENTITY));
        }
    }
}

/// It gets no chain that it has not listed (RFC 5246, section 7.4.2), and a pre-shared key has none.
#[test]
fn a_client_that_cannot_check_a_chain_gets_a_pre_shared_key() {
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        let mut peer = honest_with(suite);
        let listed = [&[0, 2][..], &RSA_PKCS1_SHA256.to_be_bytes()].concat();
        peer.more_extensions = vec![(SIGNATURE_ALGORITHMS_CERT, listed)];
        // It would rather have a certificate, and could check the signature of the server.
        let mut session = server_with_both(peer, ECDHE_ECDSA_AES128_GCM_SHA256);
        assert_connected(&mut session);
        assert_eq!(session.subject.dtls.peer_psk_identity(), Some(IDENTITY));
    }
}

/// The hash that goes with the curve of the key comes first, and then the other one, if the key can sign with
/// it. That depends on the provider.
#[test]
fn a_server_signs_with_what_the_client_can_check() {
    let [sha256, sha384] = [ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384];
    let certificate = generate_self_signed_certificate().expect("certificate");
    let keys = Config::default().crypto_provider().key_provider;
    let key = keys.load_private_key(&certificate.private_key);
    let hashes = key.expect("key").supported_hash_algorithms().to_vec();
    let has_sha384 = hashes.contains(&HashAlgorithm::SHA384);
    for (algorithms, expected) in [
        (&[sha256][..], sha256),
        (&[sha384], sha384),
        (&[sha384, sha256], sha256),
        (&[RSA_PKCS1_SHA256, ECDSA_SHA1, sha384], sha384),
    ] {
        for suite in suites().filter(|suite| !PSK_SUITES.contains(suite)) {
            let mut peer = with_algorithms(honest_with(suite), Some(algorithms));
            // We ask for its certificate too, with the algorithms that both have.
            peer.signs_with = Some(expected);
            let mut session = Session::connect(peer, with_certificate(any_chain(), false));
            if expected == sha384 && !has_sha384 {
                let error = SecurityError::NoCommonSignatureAlgorithm;
                assert_refused_with(&mut session, error, HANDSHAKE_FAILURE);
                continue;
            }
            assert_connected(&mut session);
            assert_eq!(algorithm_of_server(&session), expected, "{algorithms:04x?}");
        }
    }
}
