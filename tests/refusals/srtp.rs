//! A provider that cannot make the keys for SRTP.

use dtls::crypto::{CryptoProvider, HashAlgorithm, HmacProvider};
use dtls::{Config, CryptoError};

/// `SRTP_AEAD_AES_128_GCM`
pub const AES_128_GCM: u16 = 7;

/// HMAC as in the default provider, but not for these keys.
#[derive(Debug)]
struct WithoutSrtp(&'static dyn HmacProvider);

/// RFC 5764, section 4.2.
const LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

pub const ERROR: CryptoError = CryptoError::HkdfOutputTooLong;

impl HmacProvider for WithoutSrtp {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if data.windows(LABEL.len()).any(|bytes| bytes == LABEL) {
            return Err(ERROR);
        }
        self.0.hmac(hash, key, data, out)
    }
}

pub fn provider_without_srtp_keys() -> CryptoProvider {
    let provider = Config::default().crypto_provider().clone();
    CryptoProvider {
        hmac_provider: Box::leak(Box::new(WithoutSrtp(provider.hmac_provider))),
        ..provider
    }
}
