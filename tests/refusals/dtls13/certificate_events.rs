//! When the application gets the certificates of the peer: once CertificateVerify has proven that the peer has
//! the private key (RFC 8446, section 4.4.3).

use super::*;

const INTERMEDIATE: &[u8] = b"an intermediate";

/// An honest peer with a chain, and what the application is to get of it. What the peer signs is `changed`.
fn with_chain(changed: fn(&mut Vec<u8>)) -> (Peer, [Shown; 2]) {
    let mut peer = honest();
    let certificate = peer.identity.certificate.clone();
    let shown = [
        Shown::Intermediate(INTERMEDIATE.to_vec()),
        Shown::Certificate(certificate.clone()),
    ];
    peer.alter = Box::new(move |part, bytes| match part {
        Part::Message(CERTIFICATE) => {
            // Each without extensions, behind an empty context.
            let chain = [&certificate[..], INTERMEDIATE];
            let list = chain.map(|one| [&with_len::<3>(one)[..], &[0, 0]].concat());
            *bytes = [&[0], &with_len::<3>(&list.concat())[..]].concat();
        }
        Part::Signed => changed(bytes),
        _ => {}
    });
    (peer, shown)
}

fn assert_shown_after_proof(ways: [fn(Peer) -> Session; 2]) {
    for start in ways {
        let (peer, shown) = with_chain(|_| {});
        let session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
        assert_eq!(session.subject.shown, shown);

        // Without the proof, whether the session goes on or ends.
        for left_out in [vec![CERTIFICATE_VERIFY], vec![CERTIFICATE_VERIFY, FINISHED]] {
            let (mut peer, _) = with_chain(|_| {});
            peer.without_messages = left_out;
            let mut session = start(peer);
            assert_eq!(session.subject.shown, []);
            let _ = session.subject.dtls.close();
            session.subject.wait();
            assert_eq!(session.subject.shown, []);
        }

        let (peer, _) = with_chain(damage);
        let mut session = start(peer);
        assert!(session.subject.error.is_some());
        session.subject.wait();
        assert_eq!(session.subject.shown, []);
    }
}

#[test]
fn a_client_shows_what_it_got_once_the_server_has_proven_its_key() {
    assert_shown_after_proof([client, client_with_retry]);
}

#[test]
fn a_server_shows_what_it_got_once_the_client_has_proven_its_key() {
    assert_shown_after_proof([server, server_with_cookie]);
}
