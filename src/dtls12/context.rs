//! DTLS 1.2 cryptographic context for a session.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::CryptoError;
use crate::buffer::Buf;
use crate::cached_info;
use crate::credentials::CertificateType;
use crate::crypto;
#[cfg(feature = "cbc")]
use crate::crypto::cbc::CbcCipher;
use crate::crypto::{Digest, SupportedDtls12CipherSuite};
use crate::dtls12::auth::CertificateAuth;
use crate::dtls12::message::{Dtls12CipherSuite, HashAlgorithm, SignatureAlgorithm};
use crate::dtls12::message::{SignatureAndHashAlgorithm, SignatureAndHashAlgorithmVec};
use crate::own_chain;
#[cfg(feature = "cbc")]
use crate::records::Cbc12;
use crate::records::{Aead12, Protection};
use crate::sync::Arc;

/// What we authenticate with, and what goes with the cryptography that both sides chose. The secrets are not
/// here: the state that needs one has it.
pub struct CryptoContext {
    /// Configuration (contains crypto provider)
    config: Arc<crate::Config>,

    /// Whether both sides want encrypt-then-MAC (RFC 7366) for a suite with CBC.
    #[cfg(feature = "cbc")]
    encrypt_then_mac: bool,

    /// Authentication mode: certificate or PSK.
    auth: AuthMode,
}

/// Authentication mode for a DTLS 1.2 session.
pub enum AuthMode {
    /// Certificates or raw public keys (ECDHE_ECDSA suites).
    Certificate(Box<CertificateAuth>),
    /// Pre-shared key authentication (PSK suites).
    /// The key itself is asked for in the handshake.
    Psk,
}

impl CryptoContext {
    /// Create a new crypto context with the given authentication mode.
    pub fn new(auth: AuthMode, config: Arc<crate::Config>) -> Self {
        CryptoContext {
            config,
            #[cfg(feature = "cbc")]
            encrypt_then_mac: false,
            auth,
        }
    }

    pub fn provider(&self) -> &crypto::CryptoProvider {
        self.config.crypto_provider()
    }

    /// What protects the records of the client, and of the server, with these keys (RFC 5246, section 6.3).
    pub fn protections(
        &self,
        suite: &dyn SupportedDtls12CipherSuite,
        key_block: &[u8],
    ) -> Result<[Box<dyn Protection>; 2], CryptoError> {
        // For each kind of key, that of the client comes first.
        let (mac_key_len, enc_key_len, fixed_iv_len) = suite.key_lengths();
        #[cfg_attr(not(feature = "cbc"), allow(unused_variables))]
        let (mac_keys, rest) = key_block.split_at(2 * mac_key_len);
        let (keys, ivs) = rest.split_at(2 * enc_key_len);
        fn of(keys: &[u8], len: usize, side: usize) -> &[u8] {
            &keys[side * len..][..len]
        }
        let new = |side: usize| -> Result<Box<dyn Protection>, CryptoError> {
            let key = of(keys, enc_key_len, side);
            #[cfg(feature = "cbc")]
            if suite.suite().is_cbc() {
                let mac_key = of(mac_keys, mac_key_len, side);
                let cipher = CbcCipher::new(mac_key, key, self.encrypt_then_mac)?;
                return Ok(Box::new(Cbc12::new(cipher)));
            }
            Ok(Box::new(Aead12::new(
                suite.suite(),
                suite.create_cipher(key)?,
                of(ivs, fixed_iv_len, side),
                suite.explicit_nonce_len(),
                suite.tag_len(),
            )?))
        };
        Ok([new(0)?, new(1)?])
    }

    /// Use encrypt-then-MAC (RFC 7366), if the suite is one with CBC. Before the keys are made.
    #[cfg(feature = "cbc")]
    pub fn set_encrypt_then_mac(&mut self, encrypt_then_mac: bool) {
        self.encrypt_then_mac = encrypt_then_mac;
    }

    /// Our certificates and raw public keys. `None` in PSK-only mode.
    pub fn certificate_auth(&self) -> Option<&CertificateAuth> {
        match &self.auth {
            AuthMode::Certificate(auth) => Some(auth),
            AuthMode::Psk => None,
        }
    }

    /// Mutable access to our certificates and raw public keys.
    pub fn certificate_auth_mut(&mut self) -> Option<&mut CertificateAuth> {
        match &mut self.auth {
            AuthMode::Certificate(auth) => Some(auth),
            AuthMode::Psk => None,
        }
    }

    /// Whether the peer's Certificate message has a raw public key.
    pub fn peer_has_raw_public_key(&self) -> bool {
        let peer_type = self.certificate_auth().and_then(|auth| auth.peer_type());
        peer_type == Some(CertificateType::RawPublicKey)
    }

    fn private_key(&self) -> Option<&dyn crypto::SigningKey> {
        self.certificate_auth()?.private_key()
    }

    /// The body of our Certificate message.
    ///
    /// PSK handshakes never send one (RFC 4279): the state machines route around it.
    pub fn serialize_certificate(&self, output: &mut Buf) -> Result<(), CryptoError> {
        let auth = self
            .certificate_auth()
            .ok_or(CryptoError::NoPrivateKeyConfigured)?;
        auth.serialize_certificate(self.config.intermediates(), output);
        Ok(())
    }

    /// The fingerprint of our Certificate message (RFC 7924, section 5), if there is one.
    pub fn certificate_fingerprint(&self) -> Option<Digest> {
        let mut body = Buf::new();
        self.serialize_certificate(&mut body).ok()?;
        cached_info::fingerprint(&body, self.provider())
    }

    /// Sign a digest using the private key of the type that the two ends agreed on.
    /// Returns an error if no private key is configured (PSK-only mode).
    pub fn sign_digest(&mut self, digest: &Digest, out: &mut Buf) -> Result<(), CryptoError> {
        let private_key = self
            .certificate_auth_mut()
            .and_then(|auth| auth.private_key_mut())
            .ok_or(CryptoError::NoPrivateKeyConfigured)?;
        private_key.sign_digest(digest, out)
    }

    /// Signature algorithm of the private key in use.
    /// Returns None in PSK-only mode, and before the two ends agreed on a type.
    pub fn signature_algorithm(&self) -> Option<SignatureAlgorithm> {
        self.private_key().map(|key| key.algorithm())
    }

    /// Default hash algorithm of the private key in use.
    /// Returns None in PSK-only mode, and before the two ends agreed on a type.
    pub fn private_key_default_hash_algorithm(&self) -> Option<HashAlgorithm> {
        self.private_key().map(|key| key.hash_algorithm())
    }

    /// Hash algorithms that the private key in use can sign with, of those that DTLS 1.2 has here.
    /// None in PSK-only mode, and before the two ends agreed on a type.
    pub fn private_key_supported_hash_algorithms(&self) -> Vec<HashAlgorithm> {
        let of_key = self
            .private_key()
            .map(|key| key.supported_hash_algorithms());
        let of_key = of_key.unwrap_or_default();
        let ours = self.signature_algorithms().into_iter().map(|a| a.hash);
        ours.filter(|hash| of_key.contains(hash)).collect()
    }

    /// The signature algorithms that we can check, which are all that we offer.
    pub fn signature_algorithms(&self) -> SignatureAndHashAlgorithmVec {
        SignatureAndHashAlgorithm::supported_by(self.provider())
    }

    /// Check if what we have to authenticate with is compatible with a given cipher suite.
    pub fn is_cipher_suite_compatible(&self, cipher_suite: Dtls12CipherSuite) -> bool {
        match &self.auth {
            AuthMode::Certificate(auth) => auth.is_cipher_suite_compatible(cipher_suite),
            AuthMode::Psk => cipher_suite.signature_algorithm().is_none(),
        }
    }

    /// Verify the signature of a digest against the public key of the peer, which is in its
    /// certificate, or is all that it sent (RFC 7250). Its point has to be uncompressed (RFC 8422, sections 5.1.2
    /// and 5.6).
    pub fn verify_signature(
        &self,
        digest: &Digest,
        signature: &[u8],
        algorithm: SignatureAlgorithm,
        peer: &[u8],
    ) -> Result<(), CryptoError> {
        let verifier = self.provider().signature_verification;
        let is_raw = self.peer_has_raw_public_key();
        match is_raw {
            true => verifier.verify_signature_with_public_key(peer, digest, signature, algorithm),
            false => verifier.verify_signature(peer, digest, signature, algorithm),
        }?;
        own_chain::check_format_of_peer(peer, is_raw)
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use super::*;
    use crate::Config;

    #[cfg(feature = "rcgen")]
    fn cert_auth_mode(config: &Config) -> AuthMode {
        let cert = crate::certificate::generate_self_signed_certificate().expect("generate cert");
        let auth = CertificateAuth::new(cert, config).expect("a certificate");
        AuthMode::Certificate(Box::new(auth))
    }

    fn every_suite() -> Vec<Dtls12CipherSuite> {
        let cbc: &[u16] = if cfg!(feature = "cbc") {
            &[0xC023, 0x00AE]
        } else {
            &[]
        };
        let cbc = cbc.iter().map(|suite| Dtls12CipherSuite::from_u16(*suite));
        let others = Dtls12CipherSuite::supported().iter().copied();
        others.chain(cbc).collect()
    }

    #[test]
    #[cfg(feature = "rcgen")]
    fn certificate_mode_rejects_psk_suites() {
        let config = Arc::new(Config::default());
        let auth = cert_auth_mode(&config);
        let ctx = CryptoContext::new(auth, config);

        for suite in &every_suite() {
            if suite.is_psk() {
                assert!(
                    !ctx.is_cipher_suite_compatible(*suite),
                    "Certificate-mode context must reject PSK suite {:?}",
                    suite
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "rcgen")]
    fn certificate_mode_accepts_ecdhe_suites() {
        let config = Arc::new(Config::default());
        let auth = cert_auth_mode(&config);
        let ctx = CryptoContext::new(auth, config);

        // At least one ECDHE_ECDSA suite should be compatible
        assert!(
            every_suite()
                .iter()
                .filter(|s| !s.is_psk())
                .any(|s| ctx.is_cipher_suite_compatible(*s)),
            "Certificate-mode context must accept at least one ECDHE suite"
        );
    }

    #[test]
    fn psk_mode_rejects_certificate_suites() {
        let config = Arc::new(Config::default());
        let ctx = CryptoContext::new(AuthMode::Psk, config);

        for suite in &every_suite() {
            if !suite.is_psk() {
                assert!(
                    !ctx.is_cipher_suite_compatible(*suite),
                    "PSK-mode context must reject certificate suite {:?}",
                    suite
                );
            }
        }
    }

    #[test]
    fn psk_mode_accepts_psk_suites() {
        let config = Arc::new(Config::default());
        let ctx = CryptoContext::new(AuthMode::Psk, config);

        assert!(
            every_suite()
                .iter()
                .filter(|s| s.is_psk())
                .any(|s| ctx.is_cipher_suite_compatible(*s)),
            "PSK-mode context must accept at least one PSK suite"
        );
    }
}
