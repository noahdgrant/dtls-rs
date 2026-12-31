//! The signature algorithms that we take in the certificates of the peer, and how each message says so
//! (RFC 8446, section 4.2.3).

use alloc::vec::Vec;

use crate::ConfigError;
use crate::crypto::SignatureScheme;

const MAX_ALGORITHMS: usize = 16;

/// Those that the application can check in a chain. Without any, they are the same as for the messages of
/// the handshake.
#[derive(Debug, Clone, Default)]
pub struct ChainAlgorithms(Vec<SignatureScheme>);

impl ChainAlgorithms {
    pub fn new(listed: &[SignatureScheme]) -> Result<Self, ConfigError> {
        let is_repeated = |i: usize| listed[..i].contains(&listed[i]);
        let is_wrong = listed.is_empty()
            || listed.len() > MAX_ALGORITHMS
            || listed.iter().any(is_obsolete)
            || (0..listed.len()).any(is_repeated)
            // Those with SHA-1 have to come after all others (RFC 8446, section 4.2.3).
            || !listed.is_sorted_by_key(has_sha1);
        match is_wrong {
            true => Err(ConfigError::InvalidChainSignatureAlgorithms),
            false => Ok(ChainAlgorithms(listed.to_vec())),
        }
    }

    /// What the application has listed, if it has.
    pub fn listed(&self) -> Option<&[SignatureScheme]> {
        (!self.0.is_empty()).then_some(&self.0)
    }

    /// Those that can also be in `signature_algorithms`, where a peer of DTLS 1.2 looks for them (RFC 5246,
    /// sections 7.4.2 and 7.4.6).
    ///
    /// The peer may sign its messages with what is in there. These are for an RSA key: DTLS 1.3 does not have
    /// them for messages (RFC 8446, section 4.2.3), and in DTLS 1.2 none of our suites and types of client
    /// certificate goes with such a key. With any other the peer could sign in a way that we do not take.
    ///
    /// The one with SHA-1 must not be in there (RFC 9155, sections 2 and 3).
    pub fn for_12(&self) -> Vec<SignatureScheme> {
        let for_12 = |one: &SignatureScheme| is_rsa_pkcs1(one) && !has_sha1(one);
        self.0.iter().copied().filter(for_12).collect()
    }

    /// The content of `signature_algorithms` in a ClientHello. `ours` are those for messages.
    pub fn signature_algorithms(&self, ours: &[SignatureScheme]) -> Vec<u8> {
        write(&[ours, &self.for_12()].concat())
    }

    /// The content of `signature_algorithms_cert`, unless it says the same as those for messages.
    pub fn signature_algorithms_cert(&self, ours: &[SignatureScheme]) -> Option<Vec<u8>> {
        let listed = self.listed().filter(|listed| *listed != ours)?;
        Some(write(listed))
    }
}

/// A SignatureSchemeList.
fn write(algorithms: &[SignatureScheme]) -> Vec<u8> {
    let mut data = Vec::from((algorithms.len() as u16 * 2).to_be_bytes());
    for algorithm in algorithms {
        data.extend_from_slice(&algorithm.as_u16().to_be_bytes());
    }
    data
}

/// SHA-1, SHA-256, SHA-384 and SHA-512
fn is_rsa_pkcs1(algorithm: &SignatureScheme) -> bool {
    matches!(algorithm.as_u16(), 0x0201 | 0x0401 | 0x0501 | 0x0601)
}

/// `rsa_pkcs1_sha1` and `ecdsa_sha1`
fn has_sha1(algorithm: &SignatureScheme) -> bool {
    matches!(algorithm.as_u16(), 0x0201 | 0x0203)
}

/// The pairs of DTLS 1.2 that must not be offered or negotiated any more, as those with MD5, SHA-224 and DSA (RFC 8446,
/// section 4.2.3 and appendix B.3.1.3).
pub fn is_obsolete(algorithm: &SignatureScheme) -> bool {
    let pair = algorithm.as_u16();
    pair < 0x0700 && !is_rsa_pkcs1(algorithm) && !matches!(pair, 0x0203 | 0x0403 | 0x0503 | 0x0603)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    const P384: SignatureScheme = SignatureScheme::ECDSA_SECP384R1_SHA384;
    const RSA: SignatureScheme = SignatureScheme::RSA_PKCS1_SHA256;
    const PSS: SignatureScheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
    const OURS: [SignatureScheme; 2] = [P256, P384];

    #[test]
    fn a_list_that_no_peer_may_get_is_refused() {
        let [md5, sha1, dsa, ecdsa_sha1] =
            [0x0101, 0x0201, 0x0402, 0x0203].map(SignatureScheme::from_u16);
        // All others of DTLS 1.2, with hashes up to SHA-512
        for pair in 0..0x0700 {
            let is_right =
                (2..=6).contains(&(pair >> 8)) && pair >> 8 != 3 && [1, 3].contains(&(pair & 0xff));
            let one = ChainAlgorithms::new(&[SignatureScheme::from_u16(pair)]);
            assert_eq!(one.is_ok(), is_right, "{pair:04x}");
        }
        let many: Vec<_> = (0x0900..0x0911).map(SignatureScheme::from_u16).collect();
        for wrong in [
            &[][..],
            &many,
            &[P256, RSA, P256],
            &[P256, md5],
            &[dsa],
            &[sha1, P256],
            &[P256, ecdsa_sha1, RSA],
        ] {
            let error = ChainAlgorithms::new(wrong).unwrap_err();
            assert_eq!(error, ConfigError::InvalidChainSignatureAlgorithms);
        }
        for right in [&many[1..], &[RSA], &[P256, sha1, ecdsa_sha1]] {
            let chain = ChainAlgorithms::new(right).unwrap();
            assert_eq!(chain.listed(), Some(right));
        }
    }

    #[test]
    fn each_list_has_what_a_peer_may_do_with_it() {
        let none = ChainAlgorithms::default();
        assert_eq!(none.listed(), None);
        assert_eq!(none.signature_algorithms(&OURS), [0, 4, 4, 3, 5, 3]);
        assert_eq!(none.signature_algorithms_cert(&OURS), None);

        let same = ChainAlgorithms::new(&OURS).unwrap();
        assert_eq!(same.signature_algorithms(&OURS), [0, 4, 4, 3, 5, 3]);
        assert_eq!(same.signature_algorithms_cert(&OURS), None);

        // The order says which one is preferred.
        let turned = ChainAlgorithms::new(&[P384, P256]).unwrap();
        assert_eq!(turned.signature_algorithms(&OURS), [0, 4, 4, 3, 5, 3]);
        let certificates = [0, 4, 5, 3, 4, 3];
        assert_eq!(
            turned.signature_algorithms_cert(&OURS).as_deref(),
            Some(&certificates[..])
        );

        let more = ChainAlgorithms::new(&[PSS, RSA, P256]).unwrap();
        let messages = [0, 6, 4, 3, 5, 3, 4, 1];
        assert_eq!(more.signature_algorithms(&OURS), messages);
        let certificates = [0, 6, 8, 4, 4, 1, 4, 3];
        assert_eq!(
            more.signature_algorithms_cert(&OURS).as_deref(),
            Some(&certificates[..])
        );
    }
}
