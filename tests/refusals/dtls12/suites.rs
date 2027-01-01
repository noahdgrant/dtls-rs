//! The order of the cipher suites in our hello (RFC 9325, section 4.1).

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

#[test]
fn a_client_offers_pre_shared_keys_with_forward_secrecy_first() {
    let with_certificate: New = |config: Arc<Config>, now| {
        let identity = Identity::new();
        let certificate = DtlsCertificate {
            certificate: identity.certificate,
            private_key: identity.private_key,
        };
        let credentials = Credentials::new(Arc::new(TrustAll)).with_certificate(certificate);
        Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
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
            // Only the RustCrypto provider has CCM.
            let without = usize::from(cfg!(feature = "rust-crypto")) + usize::from(has_cbc);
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
