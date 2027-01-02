//! The key that a server shows is on a curve that the client lists (RFC 5246, section 7.4.2, and RFC 8422, section
//! 5.3).

use dtls::{CertificateError, Credentials, DtlsCertificate, PeerRejected, PeerVerifier};

use super::*;

const HANDSHAKE_FAILURE: u8 = 40;

const X25519: u16 = 29;

struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// A client with these curves in its hello, or without the extension.
fn with_curves(mut peer: Peer, curves: Option<&[u16]>) -> Peer {
    peer.without_extensions.push(SUPPORTED_GROUPS);
    let list = |curves: &[u16]| {
        let curves = curves.iter().flat_map(|curve| curve.to_be_bytes());
        with_len::<2>(&curves.collect::<Vec<_>>())
    };
    let instead = curves.map(|curves| (SUPPORTED_GROUPS, list(curves)));
    peer.more_extensions.extend(instead);
    peer
}

/// It shows the certificate whatever the client lists of signatures.
fn server_with(identity: Identity, has_psk: bool, peer: Peer) -> Session {
    let now = Instant::now();
    let [p256, p384] = [NamedGroup::Secp256r1, NamedGroup::Secp384r1];
    let config = any_chain().kx_groups(&[p256, NamedGroup::X25519, p384]);
    let config = match has_psk {
        true => config.with_psk_server(None, Arc::new(Keys)),
        false => config,
    };
    let config = Arc::new(config.build().expect("config"));
    let certificate = DtlsCertificate {
        certificate: identity.certificate,
        private_key: identity.private_key,
    };
    let credentials = Credentials::new(Arc::new(TrustAll)).with_certificate(certificate);
    let server = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
    Session::connect(peer, Subject::new(server, false, now))
}

#[test]
fn a_server_shows_only_a_key_on_a_curve_that_the_client_lists() {
    let error = CertificateError::CurveNotListedByPeer;
    let curves: [(u16, fn() -> Identity); 2] =
        [(SECP256R1, Identity::new), (SECP384R1, Identity::with_p384)];
    for suite in suites().filter(|suite| !PSK_SUITES.contains(suite)) {
        for (curve, identity) in curves {
            for listed in [
                &[X25519][..],
                &[SECP256R1],
                &[SECP384R1],
                &[X25519, SECP256R1],
                &[X25519, SECP384R1],
            ] {
                if listed.contains(&curve) {
                    continue;
                }
                let peer = with_curves(honest_with(suite), Some(listed));
                let mut session = server_with(identity(), false, peer);
                assert_refused_with(&mut session, error.clone(), HANDSHAKE_FAILURE);
            }
            // The peer does its key exchange with P-256. One without a list takes any curve (RFC 8422, section 4).
            for listed in [Some(&[SECP256R1, SECP384R1][..]), None] {
                let peer = with_curves(honest_with(suite), listed);
                assert_connected(&mut server_with(identity(), false, peer));
            }
        }
    }
}

/// `new_auto` takes DTLS 1.2 from this client, and the rule with it.
#[test]
fn a_server_of_both_versions_shows_only_a_key_on_a_curve_that_the_client_lists() {
    for (listed, connects) in [(&[SECP256R1][..], false), (&[SECP256R1, SECP384R1], true)] {
        let now = Instant::now();
        let identity = Identity::with_p384();
        let certificate = DtlsCertificate {
            certificate: identity.certificate,
            private_key: identity.private_key,
        };
        let config = Arc::new(any_chain().build().expect("config"));
        let server = Subject::new(
            Dtls::new_auto(config, certificate, now).expect("a certificate"),
            false,
            now,
        );
        let mut session = Session::connect(with_curves(honest(), Some(listed)), server);
        if connects {
            assert_connected(&mut session);
        } else {
            let error = CertificateError::CurveNotListedByPeer;
            assert_refused_with(&mut session, error, HANDSHAKE_FAILURE);
        }
    }
}

/// A pre-shared key has no curve.
#[test]
fn a_client_that_does_not_list_the_curve_gets_a_pre_shared_key() {
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        let peer = with_curves(honest_with(suite), Some(&[SECP256R1]));
        // It would rather have a certificate.
        let peer = peer.alter(Part::Message(CLIENT_HELLO), |body| {
            // After the version, the random, and no session ID nor cookie.
            let suites = 2 + 32 + 1 + 1;
            assert_eq!(body[suites..suites + 2], [0, 2]);
            body[suites + 1] = 4;
            let after = suites + 2;
            body.splice(after..after, ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
        });
        let mut session = server_with(Identity::with_p384(), true, peer);
        assert_connected(&mut session);
        assert_eq!(session.subject.dtls.peer_psk_identity(), Some(IDENTITY));
    }
}
