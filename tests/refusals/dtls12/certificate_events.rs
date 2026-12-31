//! When the application gets the certificates of the peer, or its raw public key: once the peer has proven that
//! it has the private key, with the signature of ServerKeyExchange (RFC 5246, section 7.4.3) or
//! CertificateVerify (section 7.4.8).

use std::panic::catch_unwind;

use dtls::{CertificateType, Credentials, DtlsCertificate, PeerRejected, PeerVerifier};
use openssl::nid::Nid;

use super::*;

const CLIENT_CERTIFICATE_TYPE: u16 = 19;
const SERVER_CERTIFICATE_TYPE: u16 = 20;
const RAW_PUBLIC_KEY: u8 = 2;

const INTERMEDIATE: &[u8] = b"an intermediate";

struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }

    fn verify_raw_public_key(&self, _: &[u8]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// One that asks a verifier whether to trust the peer.
fn with_verifier(is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config().build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let credentials = Credentials::new(Arc::new(TrustAll))
        .with_certificate(certificate)
        .accept(&[CertificateType::X509, CertificateType::RawPublicKey]);
    let dtls = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
    Subject::new(dtls, is_client, now)
}

/// What a peer shows.
#[derive(Clone, Copy)]
enum Kind {
    Chain,
    RawPublicKey,
}

/// An honest peer that shows this, and what the application is to get of it. What the peer signs is `changed`.
fn showing(kind: Kind, is_client: bool, changed: fn(&mut Vec<u8>)) -> (Peer, Vec<Shown>) {
    showing_key_of(honest(), kind, is_client, changed)
}

/// The same with the identity of this peer.
fn showing_key_of(
    mut peer: Peer,
    kind: Kind,
    is_client: bool,
    changed: fn(&mut Vec<u8>),
) -> (Peer, Vec<Shown>) {
    let shown = match kind {
        Kind::Chain => vec![
            Shown::Intermediate(INTERMEDIATE.to_vec()),
            Shown::Certificate(peer.identity.certificate.clone()),
        ],
        Kind::RawPublicKey => {
            peer.more_extensions = vec![match is_client {
                true => (CLIENT_CERTIFICATE_TYPE, vec![1, RAW_PUBLIC_KEY]),
                false => (SERVER_CERTIFICATE_TYPE, vec![RAW_PUBLIC_KEY]),
            }];
            vec![Shown::RawPublicKey(peer.identity.public_key())]
        }
    };
    let message = match kind {
        Kind::Chain => {
            let chain = [&peer.identity.certificate[..], INTERMEDIATE];
            with_len::<3>(&chain.map(with_len::<3>).concat())
        }
        // No list (RFC 7250, section 3).
        Kind::RawPublicKey => with_len::<3>(&peer.identity.public_key()),
    };
    peer.alter = Box::new(move |part, bytes| match part {
        Part::Message(CERTIFICATE) => bytes.clone_from(&message),
        Part::Signed => changed(bytes),
        _ => {}
    });
    (peer, shown)
}

type Way = (Kind, fn(Peer) -> Session);

const CLIENTS: [Way; 3] = [
    (Kind::Chain, client),
    (Kind::Chain, |peer| {
        Session::accept(peer, with_verifier(true))
    }),
    (Kind::RawPublicKey, |peer| {
        Session::accept(peer, with_verifier(true))
    }),
];

const SERVERS: [Way; 3] = [
    (Kind::Chain, server),
    (Kind::Chain, |peer| {
        Session::connect(peer, with_verifier(false))
    }),
    (Kind::RawPublicKey, |peer| {
        Session::connect(peer, with_verifier(false))
    }),
];

/// `proof` is the message with the signature, and `next` the one after it.
fn assert_shown_after(proof: u8, next: u8, ways: [Way; 3], is_client: bool) {
    for (kind, start) in ways {
        let (peer, shown) = showing(kind, is_client, |_| {});
        let session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
        assert_eq!(session.subject.shown, shown);

        // Without the proof, whether the session goes on or ends.
        for left_out in [vec![proof], vec![proof, next]] {
            let (mut peer, _) = showing(kind, is_client, |_| {});
            peer.without_messages = left_out;
            let mut session = start(peer);
            assert_eq!(session.subject.shown, []);
            let _ = session.subject.dtls.close();
            session.subject.wait();
            assert_eq!(session.subject.shown, []);
        }

        let (peer, _) = showing(kind, is_client, damage);
        let mut session = start(peer);
        assert!(session.subject.error.is_some());
        session.subject.wait();
        assert_eq!(session.subject.shown, []);
    }
}

#[test]
fn a_client_shows_what_it_got_once_the_server_has_proven_its_key() {
    assert_shown_after(SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE, CLIENTS, false);
}

#[test]
fn a_server_shows_what_it_got_once_the_client_has_proven_its_key() {
    assert_shown_after(CERTIFICATE_VERIFY, FINISHED, SERVERS, true);
}

/// Those that come after the 32nd would be left out otherwise (RFC 5246, section 7.4.2).
#[test]
fn neither_side_takes_a_chain_of_more_than_32_certificates() {
    const BAD_CERTIFICATE: u8 = 42;
    for start in SIDES {
        for count in [32, 33, 40] {
            let repeat = move |body: &mut Vec<u8>| *body = with_len::<3>(&body[3..].repeat(count));
            let mut session = start(honest().alter(Part::Message(CERTIFICATE), repeat));
            if count > 32 {
                let error = CertificateError::ChainTooLong;
                assert_refused_with(&mut session, error, BAD_CERTIFICATE);
            } else {
                assert_connected(&mut session);
            }
        }
    }
}

/// RFC 8422, sections 5.1.2 and 5.6: the point of the key that signs the handshake is uncompressed. What comes
/// behind its certificate is for the application to look at.
#[test]
fn neither_side_takes_a_compressed_point_as_the_key_of_the_peer() {
    const HANDSHAKE_FAILURE: u8 = 40;
    const BAD_CERTIFICATE: u8 = 42;

    for (curve, group) in [
        (Nid::X9_62_PRIME256V1, NamedGroup::Secp256r1),
        (Nid::SECP384R1, NamedGroup::Secp384r1),
    ] {
        for is_compressed in [false, true] {
            for (ways, is_client) in [(CLIENTS, false), (SERVERS, true)] {
                for (kind, start) in ways {
                    let mut peer = honest();
                    peer.identity = Identity::with_format(curve, is_compressed);
                    let (peer, shown) = showing_key_of(peer, kind, is_client, |_| {});
                    let mut session = start(peer);
                    if !is_compressed {
                        assert_connected(&mut session);
                        assert_eq!(session.subject.shown, shown);
                        continue;
                    }
                    // The one alert is only for certificates (RFC 7925, section 6).
                    let alert = match kind {
                        Kind::Chain => BAD_CERTIFICATE,
                        Kind::RawPublicKey => HANDSHAKE_FAILURE,
                    };
                    assert_refused_with(&mut session, CryptoError::InvalidPublicKey(group), alert);
                    assert_eq!(session.subject.shown, []);
                }
            }
        }
    }
}

/// The same for our own key, which is refused at once. DTLS 1.3 takes the certificate, as RFC 5480 does.
#[test]
fn a_compressed_point_of_our_own_is_refused_at_once() {
    type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

    for curve in [Nid::X9_62_PRIME256V1, Nid::SECP384R1] {
        for is_compressed in [false, true] {
            let identity = Identity::with_format(curve, is_compressed);
            let certificate = DtlsCertificate {
                certificate: identity.certificate.clone(),
                private_key: identity.private_key.clone(),
            };
            let expected = is_compressed.then(|| CertificateError::CompressedPublicKey.into());
            let now = Instant::now();
            let nobody = || Credentials::new(Arc::new(TrustAll));
            for credentials in [
                nobody().with_certificate(certificate.clone()),
                nobody().with_raw_public_key(identity.public_key(), identity.private_key.clone()),
            ] {
                let made = Dtls::new_12_with_credentials(Arc::default(), credentials, now);
                assert_eq!(made.err(), expected);
            }
            for (new, is_taken) in [
                (Dtls::new_12 as New, !is_compressed),
                (Dtls::new_auto, !is_compressed),
                (Dtls::new_13, true),
            ] {
                let certificate = certificate.clone();
                let made = catch_unwind(move || drop(new(Arc::default(), certificate, now)));
                assert_eq!(made.is_ok(), is_taken);
            }
        }
    }
}
