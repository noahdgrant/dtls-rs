//! The messages with a pre-shared key (RFC 4279 and RFC 5489). What a server says of a key that is not right is in
//! `alerts`.

use super::*;

/// Knows one identity.
struct Known(Vec<u8>, Vec<u8>);

impl PskResolver for Known {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == self.0).then(|| self.1.clone())
    }
}

/// The body of the first message of this type, of either side.
fn body_of(session: &Session, kind: u8) -> Option<Vec<u8>> {
    let mut rest = &session.transcript[..];
    while let [first, a, b, c, ..] = *rest {
        let len = u32::from_be_bytes([0, a, b, c]) as usize;
        let (message, after) = rest.split_at(MESSAGE_HEADER + len);
        if first == kind {
            return Some(message[MESSAGE_HEADER..].to_vec());
        }
        rest = after;
    }
    None
}

/// RFC 4279, section 5.3: each identity of up to 128 bytes, and each key of up to 64. Longer ones work too.
#[test]
fn keys_of_64_bytes_and_identities_of_128_work() {
    let umlauts = "\u{fc}".repeat(64).into_bytes();
    let long = [vec![b'i'; 1], vec![b'i'; 127], umlauts, vec![b'i'; 200]];
    for (identity, key_len) in long.into_iter().zip([2, 63, 64, 100]) {
        let key: Vec<u8> = (1..=key_len).collect();
        for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
            for is_client in [true, false] {
                let known = Arc::new(Known(identity.clone(), key.clone()));
                let config = match is_client {
                    true => config().with_psk_client(identity.clone(), known),
                    false => config().with_psk_server(None, known),
                };
                let config = Arc::new(config.build().expect("config"));
                let now = Instant::now();
                let subject = Subject::new(Dtls::new_12_psk(config, now), is_client, now);
                let peer = peer(suite, Some((&identity, &key)));
                let mut session = match is_client {
                    true => Session::accept(peer, subject),
                    false => Session::connect(peer, subject),
                };
                assert_connected(&mut session);
                let named = body_of(&session, CLIENT_KEY_EXCHANGE).expect("an identity");
                assert!(named.starts_with(&with_len::<2>(&identity)));
            }
        }
    }
}

/// RFC 4279, section 2: without a hint the message is left out. RFC 5489, section 2: with ECDHE it always comes.
#[test]
fn a_server_without_a_hint_leaves_out_what_would_be_empty() {
    for hint in [None, Some(b"a hint".to_vec())] {
        for peer in psk_peers((IDENTITY, KEY)) {
            let has_ecdhe = peer.suite == ECDHE_PSK_CHACHA20_POLY1305_SHA256;
            let config = config().with_psk_server(hint.clone(), Arc::new(Keys));
            let config = Arc::new(config.build().expect("config"));
            let now = Instant::now();
            let server = Subject::new(Dtls::new_12_psk(config, now), false, now);
            let mut session = Session::connect(peer, server);
            assert_connected(&mut session);

            let sent = body_of(&session, SERVER_KEY_EXCHANGE);
            let hint_sent = with_len::<2>(hint.as_deref().unwrap_or_default());
            match has_ecdhe {
                // A named curve, which one, and a point of 65 bytes.
                true => {
                    let params = [&hint_sent[..], &[3, 0, 23, 65, 4]].concat();
                    assert!(sent.expect("a share").starts_with(&params));
                }
                false => assert_eq!(sent, hint.is_some().then_some(hint_sent)),
            }
            // There is no certificate, and nobody asks for one.
            assert_eq!(body_of(&session, CERTIFICATE), None);
            assert_eq!(body_of(&session, CERTIFICATE_REQUEST), None);
        }
    }
}

/// RFC 4279, section 5.2. `dtls12_psk_application_data_roundtrip` has one without ECDHE too.
#[test]
fn a_client_passes_over_the_hint() {
    let hint = with_len::<2>(b"another device");
    let mut session = client(
        honest_psk().alter(Part::Message(SERVER_KEY_EXCHANGE), move |body| {
            // That of the peer is empty.
            body.splice(..2, hint.iter().copied());
        }),
    );
    assert_connected(&mut session);
    let named = body_of(&session, CLIENT_KEY_EXCHANGE).expect("an identity");
    assert!(named.starts_with(&with_len::<2>(IDENTITY)));
}
