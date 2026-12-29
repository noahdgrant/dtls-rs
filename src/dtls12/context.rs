//! DTLS 1.2 cryptographic context for a session.

use alloc::boxed::Box;
use alloc::vec::Vec;

use arrayvec::ArrayVec;

use crate::CryptoError;
use crate::SeededRng;
use crate::buffer::Buf;
use crate::credentials::CertificateType;
use crate::crypto;
use crate::crypto::SrtpProfile;
#[cfg(feature = "cbc")]
use crate::crypto::cbc::CbcCipher;
use crate::dtls12::auth::CertificateAuth;
use crate::dtls12::message::DigitallySigned;
use crate::dtls12::message::{CurveType, Dtls12CipherSuite, HashAlgorithm};
use crate::dtls12::message::{NamedGroup, SignatureAlgorithm};
use crate::dtls12::message::{SignatureAndHashAlgorithm, SignatureAndHashAlgorithmVec};
#[cfg(feature = "cbc")]
use crate::records::Cbc12;
use crate::records::{Aead12, Protection};
use crate::sync::Arc;

/// DTLS 1.2 crypto context holding negotiated keys and ciphers for a session.
pub struct CryptoContext {
    /// Configuration (contains crypto provider)
    config: Arc<crate::Config>,

    /// Key exchange mechanism
    key_exchange: Option<Box<dyn crypto::ActiveKeyExchange>>,

    /// Our public key from the key exchange (stored for reuse)
    key_exchange_public_key: Option<Vec<u8>>,

    /// Group info from the key exchange (stored for reuse)
    key_exchange_group: Option<NamedGroup>,

    /// Master secret
    master_secret: Option<ArrayVec<u8, 128>>,

    /// Pre-master secret (temporary)
    pre_master_secret: Option<Buf>,

    /// Whether both sides want encrypt-then-MAC (RFC 7366) for a suite with CBC.
    #[cfg(feature = "cbc")]
    encrypt_then_mac: bool,

    /// Authentication mode: certificate or PSK.
    auth: AuthMode,

    /// Resolved PSK value (set during handshake after identity exchange)
    psk: Option<PreSharedKey>,

    /// Client random (needed for SRTP key export per RFC 5705)
    client_random: Option<ArrayVec<u8, 32>>,

    /// Server random (needed for SRTP key export per RFC 5705)
    server_random: Option<ArrayVec<u8, 32>>,
}

/// Authentication mode for a DTLS 1.2 session.
pub enum AuthMode {
    /// Certificates or raw public keys (ECDHE_ECDSA suites).
    Certificate(Box<CertificateAuth>),
    /// Pre-shared key authentication (PSK suites).
    /// The actual PSK value is resolved during the handshake via [`CryptoContext::set_psk`].
    Psk,
}

/// A pre-shared key, which has at least one byte.
pub struct PreSharedKey(Vec<u8>);

impl PreSharedKey {
    /// `None` if it is empty.
    pub fn new(key: Vec<u8>) -> Option<Self> {
        (!key.is_empty()).then_some(PreSharedKey(key))
    }
}

impl From<[u8; 32]> for PreSharedKey {
    fn from(key: [u8; 32]) -> Self {
        PreSharedKey(key.to_vec())
    }
}

impl CryptoContext {
    /// Create a new crypto context with the given authentication mode.
    pub fn new(auth: AuthMode, config: Arc<crate::Config>) -> Self {
        CryptoContext {
            config,
            key_exchange: None,
            key_exchange_public_key: None,
            key_exchange_group: None,
            master_secret: None,
            pre_master_secret: None,
            #[cfg(feature = "cbc")]
            encrypt_then_mac: false,
            auth,
            psk: None,
            client_random: None,
            server_random: None,
        }
    }

    pub fn provider(&self) -> &crypto::CryptoProvider {
        self.config.crypto_provider()
    }

    /// Generate key exchange public key
    pub fn maybe_init_key_exchange(&mut self) -> Result<&[u8], CryptoError> {
        // If we already have the public key stored, return it
        if let Some(ref pk) = self.key_exchange_public_key {
            return Ok(pk);
        }

        // Otherwise, get it from the key exchange and store it
        match &self.key_exchange {
            Some(ke) => {
                let pub_key = ke.pub_key().to_vec();
                let group = ke.group();
                self.key_exchange_public_key = Some(pub_key);
                self.key_exchange_group = Some(group);
                Ok(self.key_exchange_public_key.as_ref().unwrap())
            }
            None => Err(CryptoError::KeyExchangeNotInitialized),
        }
    }

    /// Process peer's public key and compute shared secret
    pub fn compute_shared_secret(
        &mut self,
        peer_public_key: &[u8],
        mut buf: Buf,
    ) -> Result<(), CryptoError> {
        let ke = self
            .key_exchange
            .take()
            .ok_or(CryptoError::KeyExchangeNotInitialized)?;
        ke.complete(peer_public_key, &mut buf)?;
        self.pre_master_secret = Some(buf);
        // Note: we keep key_exchange_public_key since it may be needed later
        Ok(())
    }

    /// Set the resolved PSK value for this session.
    pub fn set_psk(&mut self, psk: PreSharedKey) {
        self.psk = Some(psk);
    }

    /// Compute PSK pre-master secret per RFC 4279 §2.
    ///
    /// Format: `uint16(N) || zeros(N) || uint16(N) || PSK(N)`
    /// where N is the PSK length.
    pub fn compute_psk_pre_master_secret(&mut self) -> Result<(), CryptoError> {
        let PreSharedKey(psk) = self.psk.as_ref().ok_or(CryptoError::PskNotSet)?;
        let n = psk.len();
        // Total: 2 + N + 2 + N = 2N + 4
        // This secret is dropped after deriving the master secret, never pooled.
        let mut pms = Buf::new();
        pms.extend_from_slice(&(n as u16).to_be_bytes());
        pms.resize(pms.len() + n, 0);
        pms.extend_from_slice(&(n as u16).to_be_bytes());
        pms.extend_from_slice(psk);
        self.pre_master_secret = Some(pms);
        Ok(())
    }

    /// Compute the ECDHE_PSK pre-master secret per RFC 5489 §2 from the ECDH shared secret
    /// and the PSK.
    /// `compute_shared_secret` leaves the ECDH shared secret in `pre_master_secret`; this
    /// replaces it with the combined value.
    ///
    /// Format: `uint16(Z) || Z || uint16(N) || PSK(N)`, where Z is the ECDH shared secret.
    pub fn compute_ecdhe_psk_pre_master_secret(&mut self) -> Result<(), CryptoError> {
        let PreSharedKey(psk) = self.psk.as_ref().ok_or(CryptoError::PskNotSet)?;
        let z = self
            .pre_master_secret
            .take()
            .ok_or(CryptoError::PreMasterSecretNotAvailable)?;
        // Not taken from the buffer pool: the secret is dropped after deriving the master secret.
        let mut pms = Buf::new();
        pms.extend_from_slice(&(z.len() as u16).to_be_bytes());
        pms.extend_from_slice(&z);
        pms.extend_from_slice(&(psk.len() as u16).to_be_bytes());
        pms.extend_from_slice(psk);
        self.pre_master_secret = Some(pms);
        Ok(())
    }

    /// Initialize ECDHE key exchange (server role) and return our ephemeral public key
    pub fn init_ecdh_server(
        &mut self,
        named_group: NamedGroup,
        kx_buf: Buf,
        rng: &mut SeededRng,
    ) -> Result<&[u8], CryptoError> {
        // Find the matching key exchange group from the provider
        let kx_group = self
            .provider()
            .supported_kx_groups()
            .find(|g| g.name().is_supported() && g.name() == named_group)
            .ok_or(CryptoError::UnsupportedEcdheNamedGroup(named_group))?;

        self.key_exchange =
            Some(kx_group.start_exchange_with_rng(kx_buf, &mut |bytes| rng.fill_secret(bytes))?);
        self.maybe_init_key_exchange()
    }

    /// Process a ServerKeyExchange message and set up key exchange accordingly
    pub fn process_ecdh_params(
        &mut self,
        group: NamedGroup,
        server_public: &[u8],
        kx_buf: Buf,
        shared_secret: Buf,
        rng: &mut SeededRng,
    ) -> Result<(), CryptoError> {
        // Find the matching key exchange group from the provider
        let kx_group = self
            .provider()
            .supported_kx_groups()
            .find(|g| g.name().is_supported() && g.name() == group)
            .ok_or(CryptoError::UnsupportedEcdheNamedGroup(group))?;

        // Create a new ECDH key exchange
        self.key_exchange =
            Some(kx_group.start_exchange_with_rng(kx_buf, &mut |bytes| rng.fill_secret(bytes))?);

        // Generate our keypair
        let _our_public = self.maybe_init_key_exchange()?;

        // Compute shared secret with the server's public key
        self.compute_shared_secret(server_public, shared_secret)?;

        Ok(())
    }

    /// Derive master secret using Extended Master Secret (RFC 7627)
    pub fn derive_extended_master_secret(
        &mut self,
        session_hash: &[u8],
        hash: HashAlgorithm,
        out: &mut Buf,
        scratch: &mut Buf,
    ) -> Result<(), CryptoError> {
        trace!("Deriving extended master secret");
        let Some(pms) = &self.pre_master_secret else {
            return Err(CryptoError::PreMasterSecretNotAvailable);
        };
        crypto::prf_hkdf::prf_tls12(
            self.provider().hmac_provider,
            pms,
            "extended master secret",
            session_hash,
            out,
            48,
            scratch,
            hash,
        )?;
        let mut master_secret = ArrayVec::new();
        master_secret
            .try_extend_from_slice(out)
            .map_err(|_| CryptoError::MasterSecretTooLong)?;
        self.master_secret = Some(master_secret);
        // Clear pre-master secret after use (security measure)
        self.pre_master_secret = None;
        Ok(())
    }

    /// Derive the keys: what protects the records of the client, and of the server.
    pub fn derive_keys(
        &mut self,
        cipher_suite: Dtls12CipherSuite,
        client_random: &[u8],
        server_random: &[u8],
        key_block: &mut Buf,
        scratch: &mut Buf,
    ) -> Result<[Box<dyn Protection>; 2], CryptoError> {
        let Some(master_secret) = &self.master_secret else {
            return Err(CryptoError::MasterSecretNotAvailable);
        };

        // Store the randoms for later SRTP key export (RFC 5705)
        let mut client_random_arr = ArrayVec::new();
        client_random_arr
            .try_extend_from_slice(client_random)
            .expect("client_random too long");
        self.client_random = Some(client_random_arr);

        let mut server_random_arr = ArrayVec::new();
        server_random_arr
            .try_extend_from_slice(server_random)
            .expect("server_random too long");
        self.server_random = Some(server_random_arr);

        // Find the cipher suite from the provider
        let supported_cipher_suite = self
            .config
            .find_dtls12_cipher_suite(cipher_suite)
            .ok_or(CryptoError::UnsupportedCipherSuite(cipher_suite))?;

        // Get key sizes from the provider
        let (mac_key_len, enc_key_len, fixed_iv_len) = supported_cipher_suite.key_lengths();

        // Calculate total key material length
        let key_material_len = 2 * (mac_key_len + enc_key_len + fixed_iv_len);

        // Compute seed for key expansion: server_random + client_random
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(server_random);
        seed[32..].copy_from_slice(client_random);

        // Generate key material using PRF
        crypto::prf_hkdf::prf_tls12(
            self.provider().hmac_provider,
            master_secret,
            "key expansion",
            &seed,
            key_block,
            key_material_len,
            scratch,
            cipher_suite.hash_algorithm(),
        )?;

        // For each kind of key, that of the client comes first (RFC 5246, section 6.3)
        #[cfg_attr(not(feature = "cbc"), allow(unused_variables))]
        let (mac_keys, rest) = key_block.split_at(2 * mac_key_len);
        let (keys, ivs) = rest.split_at(2 * enc_key_len);
        fn of(keys: &[u8], len: usize, side: usize) -> &[u8] {
            &keys[side * len..][..len]
        }
        let new = |side: usize| -> Result<Box<dyn Protection>, CryptoError> {
            let key = of(keys, enc_key_len, side);
            #[cfg(feature = "cbc")]
            if cipher_suite.is_cbc() {
                let mac_key = of(mac_keys, mac_key_len, side);
                let cipher = CbcCipher::new(mac_key, key, self.encrypt_then_mac)?;
                return Ok(Box::new(Cbc12::new(cipher)));
            }
            Ok(Box::new(Aead12::new(
                cipher_suite,
                supported_cipher_suite.create_cipher(key)?,
                of(ivs, fixed_iv_len, side),
                supported_cipher_suite.explicit_nonce_len(),
                supported_cipher_suite.tag_len(),
            )?))
        };
        Ok([new(0)?, new(1)?])
    }

    /// Use encrypt-then-MAC (RFC 7366), if the suite is one with CBC. Before `derive_keys`.
    #[cfg(feature = "cbc")]
    pub fn set_encrypt_then_mac(&mut self, encrypt_then_mac: bool) {
        self.encrypt_then_mac = encrypt_then_mac;
    }

    #[cfg(feature = "cbc")]
    pub fn encrypt_then_mac(&self) -> bool {
        self.encrypt_then_mac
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

    /// Sign the provided data using the private key of the type that the two ends agreed on.
    /// Returns an error if no private key is configured (PSK-only mode).
    pub fn sign_data(
        &mut self,
        data: &[u8],
        hash_alg: HashAlgorithm,
        out: &mut Buf,
    ) -> Result<(), CryptoError> {
        let digest = self.provider().digest(hash_alg, data)?;
        let private_key = self
            .certificate_auth_mut()
            .and_then(|auth| auth.private_key_mut())
            .ok_or(CryptoError::NoPrivateKeyConfigured)?;
        private_key.sign_digest(&digest, out)
    }

    /// Generate verify data for a Finished message using PRF
    pub fn generate_verify_data(
        &self,
        handshake_hash: &[u8],
        is_client: bool,
        hash: HashAlgorithm,
        out: &mut Buf,
        scratch: &mut Buf,
    ) -> Result<ArrayVec<u8, 128>, CryptoError> {
        let master_secret = match &self.master_secret {
            Some(ms) => ms,
            None => return Err(CryptoError::MasterSecretNotAvailable),
        };

        let label = if is_client {
            "client finished"
        } else {
            "server finished"
        };

        // Generate 12 bytes of verify data using PRF
        crypto::prf_hkdf::prf_tls12(
            self.provider().hmac_provider,
            master_secret,
            label,
            handshake_hash,
            out,
            12,
            scratch,
            hash,
        )?;
        let mut verify_data = ArrayVec::new();
        verify_data
            .try_extend_from_slice(out)
            .map_err(|_| CryptoError::VerifyDataTooLong)?;
        Ok(verify_data)
    }

    /// Extract SRTP keying material from the master secret
    /// This is per RFC 5764 (DTLS-SRTP) section 4.2 and RFC 5705 (TLS Exporter)
    pub fn extract_srtp_keying_material(
        &self,
        profile: SrtpProfile,
        hash: HashAlgorithm,
        out: &mut Buf,
        scratch: &mut Buf,
    ) -> Result<ArrayVec<u8, 88>, CryptoError> {
        const DTLS_SRTP_KEY_LABEL: &str = "EXTRACTOR-dtls_srtp";

        let master_secret = match &self.master_secret {
            Some(ms) => ms,
            None => return Err(CryptoError::MasterSecretNotAvailable),
        };

        let client_random = match &self.client_random {
            Some(cr) => cr,
            None => return Err(CryptoError::ClientRandomNotAvailable),
        };

        let server_random = match &self.server_random {
            Some(sr) => sr,
            None => return Err(CryptoError::ServerRandomNotAvailable),
        };

        // Per RFC 5705, the exporter uses: PRF(master_secret, label, client_random + server_random)
        // The seed for DTLS-SRTP exporter is client_random + server_random (no additional context)
        let mut seed = ArrayVec::<u8, 64>::new();
        seed.try_extend_from_slice(client_random)
            .expect("client_random too long");
        seed.try_extend_from_slice(server_random)
            .expect("server_random too long");

        crypto::prf_hkdf::prf_tls12(
            self.provider().hmac_provider,
            master_secret,
            DTLS_SRTP_KEY_LABEL,
            &seed,
            out,
            profile.keying_material_len(),
            scratch,
            hash,
        )?;
        let mut keying_material = ArrayVec::new();
        keying_material
            .try_extend_from_slice(out)
            .map_err(|_| CryptoError::KeyingMaterialTooLong)?;

        Ok(keying_material)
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

    /// Hash algorithms that the private key in use can sign with, and that the provider has.
    /// None in PSK-only mode, and before the two ends agreed on a type.
    pub fn private_key_supported_hash_algorithms(&self) -> Vec<HashAlgorithm> {
        let of_key = self
            .private_key()
            .map(|key| key.supported_hash_algorithms());
        let of_key = of_key.unwrap_or_default().iter().copied();
        of_key.filter(|h| self.provider().has_hash(*h)).collect()
    }

    /// Create a hash context for the hash of a cipher suite.
    pub fn create_hash(&self, algorithm: HashAlgorithm) -> Box<dyn crypto::HashContext> {
        let hash = self.provider().hash_provider.create_hash(algorithm);
        // expect: the configuration was only made with the hash of each suite
        hash.expect("the hash of a cipher suite")
    }

    /// The signature algorithms that we can check, which are all that we offer.
    pub fn signature_algorithms(&self) -> SignatureAndHashAlgorithmVec {
        SignatureAndHashAlgorithm::supported_by(self.provider())
    }

    /// Get the key exchange group info (curve type and named group).
    pub fn get_key_exchange_group_info(&self) -> Option<(CurveType, NamedGroup)> {
        // Use stored group if available (after key exchange is consumed)
        if let Some(group) = self.key_exchange_group {
            return Some((CurveType::NamedCurve, group));
        }

        // Otherwise get it from the active key exchange
        let Some(ke) = &self.key_exchange else {
            return None;
        };
        Some((CurveType::NamedCurve, ke.group()))
    }

    /// Check if what we have to authenticate with is compatible with a given cipher suite.
    pub fn is_cipher_suite_compatible(&self, cipher_suite: Dtls12CipherSuite) -> bool {
        match &self.auth {
            AuthMode::Certificate(auth) => auth.is_cipher_suite_compatible(cipher_suite),
            AuthMode::Psk => cipher_suite.signature_algorithm().is_none(),
        }
    }

    /// Verify a DigitallySigned structure against the public key of the peer, which is in its
    /// certificate, or is all that it sent (RFC 7250).
    pub fn verify_signature(
        &self,
        data: &[u8],
        signature: &DigitallySigned,
        signature_buf: &[u8],
        peer: &[u8],
    ) -> Result<(), CryptoError> {
        let verifier = self.provider().signature_verification;
        let sig = signature.signature(signature_buf);
        let algorithm = signature.algorithm;
        let digest = &self.provider().digest(algorithm.hash, data)?;
        if self.peer_has_raw_public_key() {
            verifier.verify_signature_with_public_key(peer, digest, sig, algorithm.signature)
        } else {
            verifier.verify_signature(peer, digest, sig, algorithm.signature)
        }
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use super::*;
    use crate::Config;

    #[cfg(feature = "rcgen")]
    fn cert_auth_mode(config: &Config) -> AuthMode {
        let cert = crate::certificate::generate_self_signed_certificate().expect("generate cert");
        AuthMode::Certificate(Box::new(CertificateAuth::new(cert, config, "Client")))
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
