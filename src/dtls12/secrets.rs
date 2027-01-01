//! What the master secret is made of. Each secret is in the state that needs it, and is wiped when that goes.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::buffer::{Buf, Secret};
use crate::crypto::ActiveKeyExchange;
use crate::dtls12::engine::Engine;
use crate::dtls12::message::{NamedGroup, SessionId};
use crate::{Config, CryptoError};

/// The longest secret that a group gives, which is that of secp521r1 (RFC 8422, section 5.10).
const MAX_SHARED_LEN: usize = 66;

/// See [`PreSharedKey::tag`].
pub type KeyTag = [u8; 32];

/// A pre-shared key, which has at least one byte.
pub struct PreSharedKey(Secret);

impl PreSharedKey {
    /// `None` if it is empty.
    pub fn new(key: Vec<u8>) -> Option<Self> {
        (!key.is_empty()).then(|| PreSharedKey(key.into()))
    }

    /// What tells whether the key of a session is still the same, without the key itself.
    pub fn tag(&self, session: &SessionId, config: &Config) -> Result<KeyTag, CryptoError> {
        let hmac = config.crypto_provider().hmac_provider;
        hmac.hmac_sha256(&self.0, session)
    }
}

impl From<[u8; 32]> for PreSharedKey {
    fn from(key: [u8; 32]) -> Self {
        PreSharedKey(key.to_vec().into())
    }
}

/// Make our own key for this handshake, with ECDHE.
pub fn start_exchange(
    group: NamedGroup,
    engine: &mut Engine,
) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let provider = engine.config().crypto_provider();
    let group = provider
        .supported_kx_groups()
        .find(|g| g.name().is_supported() && g.name() == group)
        .ok_or(CryptoError::UnsupportedEcdheNamedGroup(group))?;
    let rng = &mut engine.rng;
    group.start_exchange_with_rng(Buf::new(), &mut |bytes| rng.fill_secret(bytes))
}

/// The secret that an ECDHE exchange gives both sides.
pub struct SharedSecret(Secret);

impl SharedSecret {
    pub fn new(
        ours: Box<dyn ActiveKeyExchange>,
        their_public_key: &[u8],
    ) -> Result<Self, CryptoError> {
        let secret = Secret::new(MAX_SHARED_LEN, |out| ours.complete(their_public_key, out));
        secret.map(SharedSecret)
    }
}

/// Only the master secret is made of it, and then it goes (RFC 5246, section 8.1).
pub struct PreMaster(Secret);

impl PreMaster {
    /// It is the secret itself (RFC 8422, section 5.10).
    pub fn of_ecdhe(SharedSecret(secret): SharedSecret) -> Self {
        PreMaster(secret)
    }

    /// The lengths and values of two secrets. The first is that of ECDHE (RFC 5489, section 2), or as many zeros
    /// as the key has bytes (RFC 4279, section 2).
    pub fn of_psk(
        PreSharedKey(key): PreSharedKey,
        shared: Option<SharedSecret>,
    ) -> Result<Self, CryptoError> {
        let first = shared.as_ref().map(|SharedSecret(secret)| &secret[..]);
        let first_len = first.map_or(key.len(), <[u8]>::len);
        let secret = Secret::new(2 + first_len + 2 + key.len(), |out| {
            out.extend_from_slice(&(first_len as u16).to_be_bytes());
            match first {
                Some(first) => out.extend_from_slice(first),
                None => out.resize(2 + first_len, 0),
            }
            out.extend_from_slice(&(key.len() as u16).to_be_bytes());
            out.extend_from_slice(&key);
            Ok(())
        });
        secret.map(PreMaster)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
