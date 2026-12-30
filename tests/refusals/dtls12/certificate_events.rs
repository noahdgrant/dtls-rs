//! When the application gets the certificates of the peer, or its raw public key: once the peer has proven that
//! it has the private key, with the signature of ServerKeyExchange (RFC 5246, section 7.4.3) or
//! CertificateVerify (section 7.4.8).

use dtls::{CertificateType, Credentials, PeerRejected, PeerVerifier};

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
    let mut peer = honest();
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
