//! The order of the cipher suites in our hello, and which one a server takes (RFC 9325, section 4.1).

use dtls::{Credentials, DtlsCertificate, PeerRejected, PeerVerifier};

use super::*;

struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

type New = fn(Arc<Config>, Instant) -> Dtls;

/// The numbers of the cipher suites in the first hello of this client, in its order.
fn offered(new: New, config: ConfigBuilder) -> Vec<Dtls12CipherSuite> {
    let now = Instant::now();
    let config = config.with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
    let config = Arc::new(config.build().expect("config"));
    let hello = Subject::new(new(config, now), true, now).take().concat();
    // The version, the random, and no session ID nor cookie
    let suites = &hello[RECORD_HEADER + MESSAGE_HEADER + 2 + 32 + 1 + 1..];
    let len = usize::from(u16::from_be_bytes([suites[0], suites[1]]));
    let numbers = suites[2..][..len].chunks(2);
    let suites = numbers.map(|number| u16::from_be_bytes([number[0], number[1]]));
    suites.map(Dtls12CipherSuite::from_u16).collect()
}

fn credentials() -> Credentials {
    let identity = Identity::new();
    let certificate = DtlsCertificate {
        certificate: identity.certificate,
        private_key: identity.private_key,
    };
    Credentials::new(Arc::new(TrustAll)).with_certificate(certificate)
}

#[test]
fn a_client_offers_pre_shared_keys_with_forward_secrecy_first() {
    let with_certificate: New = |config, now| {
        Dtls::new_12_with_credentials(config, credentials(), now).expect("credentials")
    };
    // In the order of the config too, those without it would come first.
    let mut all = Dtls12CipherSuite::all().to_vec();
    #[cfg(feature = "cbc")]
    all.push(Dtls12CipherSuite::PSK_AES128_CBC_SHA256);
    all.reverse();

    for named in [None, Some(&all)] {
        for new in [Dtls::new_12_psk, with_certificate] {
            let config = match named {
                Some(suites) => config().dtls12_cipher_suites(suites),
                None => config(),
            };
            let has_cbc = cfg!(feature = "cbc") && named.is_some();
            let mut offered = offered(new, config);
            offered.retain(|suite| suite.is_psk());
            // Only the RustCrypto provider has CCM, and a config takes aws-lc-rs where both are there.
            let has_ccm = cfg!(all(feature = "rust-crypto", not(feature = "aws-lc-rs")));
            let without = usize::from(has_ccm) + usize::from(has_cbc);
            let (first, others) = offered.split_at(offered.len() - without);
            assert!(!first.is_empty());
            assert!(first.iter().all(Dtls12CipherSuite::has_ecc), "{offered:?}");
            assert!(
                !others.iter().any(Dtls12CipherSuite::has_ecc),
                "{offered:?}"
            );
        }
    }
}

/// A server with certificates and pre-shared keys, and the peer, which lists these suites too, before or behind
/// its own one.
fn session(is_auto: bool, mut peer: Peer, others: &[u16], are_first: bool) -> Session {
    let now = Instant::now();
    let config = any_chain().with_psk_server(None, Arc::new(Keys));
    let config = Arc::new(config.build().expect("config"));
    let server = match is_auto {
        true => {
            let certificate = generate_self_signed_certificate().expect("certificate");
            Dtls::new_auto(config, certificate, now).expect("a certificate")
        }
        false => Dtls::new_12_with_credentials(config, credentials(), now).expect("credentials"),
    };
    let others: Vec<_> = others
        .iter()
        .flat_map(|suite| suite.to_be_bytes())
        .collect();
    peer = peer.alter(Part::Message(CLIENT_HELLO), move |body| {
        // After the version, the random, and no session ID nor cookie
        let len = 2 + 32 + 1 + 1;
        assert_eq!(body[len..len + 2], [0, 2]);
        body[len + 1] += others.len() as u8;
        let at = len + if are_first { 2 } else { 4 };
        body.splice(at..at, others.iter().copied());
    });
    Session::connect(peer, Subject::new(server, false, now))
}

/// Otherwise the order of the client counts. The peer only goes on with its own suite.
#[test]
fn a_server_takes_a_suite_with_forward_secrecy_first() {
    let has_it = |suite: &u16| Dtls12CipherSuite::from_u16(*suite).has_ecc();
    for is_auto in [false, true] {
        for own in suites().filter(has_it) {
            let (with, without): (Vec<_>, Vec<_>) =
                suites().filter(|other| *other != own).partition(has_it);
            assert_connected(&mut session(is_auto, honest_with(own), &without, true));
            assert_connected(&mut session(is_auto, honest_with(own), &with, false));
        }
    }
}

/// Without a curve in common there is no other one.
#[test]
fn a_server_takes_a_suite_without_forward_secrecy_if_there_is_no_other() {
    let without = |suite: &u16| !Dtls12CipherSuite::from_u16(*suite).has_ecc();
    for own in suites().filter(without) {
        for is_auto in [false, true] {
            for are_first in [false, true] {
                let mut peer = honest_with(own);
                peer.without_extensions.push(SUPPORTED_GROUPS);
                peer.more_extensions
                    .push((SUPPORTED_GROUPS, with_len::<2>(&[0, 24])));
                let others: Vec<_> = suites().filter(|other| *other != own).collect();
                assert_connected(&mut session(is_auto, peer, &others, are_first));
            }
        }
    }
}
