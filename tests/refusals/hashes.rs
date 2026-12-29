//! How often an endpoint hashes something, and providers that do not have each hash.

use std::sync::atomic::{AtomicUsize, Ordering};

use dtls::crypto::{Buf, CryptoProvider, Digest, HashAlgorithm, HashContext, HashProvider};
use dtls::{Config, ConfigError, CryptoProviderValidationError, Error};

const SHA256: HashAlgorithm = HashAlgorithm::SHA256;
const SHA384: HashAlgorithm = HashAlgorithm::SHA384;

/// Hashes as the default provider does, and counts how often something needs the result, and how many
/// hashes there are at a time.
#[derive(Debug)]
pub struct CountingHashes {
    count: AtomicUsize,
    running: AtomicUsize,
    most_running: AtomicUsize,
}

impl CountingHashes {
    /// A provider is for as long as the program runs.
    pub fn new() -> &'static Self {
        Box::leak(Box::new(CountingHashes {
            count: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            most_running: AtomicUsize::new(0),
        }))
    }

    /// The default provider, but for this.
    pub fn provider(&'static self) -> CryptoProvider {
        CryptoProvider {
            hash_provider: Box::leak(Box::new(self)),
            ..Config::default().crypto_provider().clone()
        }
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn running(&self) -> usize {
        self.running.load(Ordering::Relaxed)
    }

    /// The most since this was called last.
    pub fn most_running(&self) -> usize {
        self.most_running.swap(self.running(), Ordering::Relaxed)
    }
}

#[derive(Debug)]
struct Counted {
    hash: Box<dyn HashContext>,
    counting: &'static CountingHashes,
}

impl HashContext for Counted {
    fn update(&mut self, data: &[u8]) {
        self.hash.update(data);
    }

    fn clone_and_finalize(&self, out: &mut Buf) {
        self.counting.count.fetch_add(1, Ordering::Relaxed);
        self.hash.clone_and_finalize(out);
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.counting.running.fetch_sub(1, Ordering::Relaxed);
    }
}

impl HashProvider for &'static CountingHashes {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Option<Box<dyn HashContext>> {
        let provider = Config::default().crypto_provider().hash_provider;
        let hash = provider.create_hash(algorithm)?;
        let running = self.running.fetch_add(1, Ordering::Relaxed) + 1;
        self.most_running.fetch_max(running, Ordering::Relaxed);
        Some(Box::new(Counted {
            hash,
            counting: self,
        }))
    }
}

/// Has one hash of those of the default provider.
#[derive(Debug)]
struct Only(HashAlgorithm);

impl HashProvider for Only {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Option<Box<dyn HashContext>> {
        let provider = Config::default().crypto_provider().hash_provider;
        (algorithm == self.0).then(|| provider.create_hash(algorithm))?
    }
}

/// The default provider with one hash, and with the suites whose hash is in `suites_of_12` or
/// `suites_of_13`.
fn provider_with(
    hash: HashAlgorithm,
    suites_of_12: &[HashAlgorithm],
    suites_of_13: &[HashAlgorithm],
) -> CryptoProvider {
    let mut provider = Config::default().crypto_provider().clone();
    let mut of_12 = provider.cipher_suites.to_vec();
    of_12.retain(|suite| suites_of_12.contains(&suite.hash_algorithm()));
    let mut of_13 = provider.dtls13_cipher_suites.to_vec();
    of_13.retain(|suite| suites_of_13.contains(&suite.hash_algorithm()));
    provider.hash_provider = Box::leak(Box::new(Only(hash)));
    provider.cipher_suites = of_12.leak();
    provider.dtls13_cipher_suites = of_13.leak();
    provider
}

/// A provider without SHA-384, and without the suites that need it.
pub fn provider_without_sha384() -> CryptoProvider {
    provider_with(SHA256, &[SHA256], &[SHA256])
}

fn missing(hash: HashAlgorithm) -> Error {
    ConfigError::CryptoProvider(CryptoProviderValidationError::MissingHash(hash)).into()
}

#[test]
fn a_provider_has_the_hash_of_each_of_its_suites() {
    let build = |provider| Config::builder().with_crypto_provider(provider).build();
    assert!(build(provider_without_sha384()).is_ok());
    let both = [SHA256, SHA384];
    for (of_12, of_13) in [(&both[..], &both[..1]), (&both[..1], &both[..])] {
        let error = build(provider_with(SHA256, of_12, of_13)).expect_err("no SHA-384");
        assert_eq!(error, missing(SHA384));
    }
}

/// The suites with CBC are not in the list of the provider.
#[cfg(feature = "cbc")]
#[test]
fn a_provider_has_the_hash_of_the_suites_with_cbc() {
    use dtls::crypto::Dtls12CipherSuite as Suite;

    let build = |suites: &[Suite]| {
        let provider = provider_with(SHA384, &[SHA384], &[SHA384]);
        let builder = Config::builder().with_crypto_provider(provider);
        builder.dtls12_cipher_suites(suites).build()
    };
    let with_sha384 = Suite::ECDHE_ECDSA_AES256_GCM_SHA384;
    assert!(build(&[with_sha384]).is_ok());
    let error = build(&[with_sha384, Suite::ECDHE_ECDSA_AES128_CBC_SHA256]);
    assert_eq!(error.expect_err("no SHA-256"), missing(SHA256));
}

#[test]
fn a_digest_is_as_long_as_its_algorithm_says() {
    let digest = Digest::new(SHA256, &[1; 32]).expect("a digest");
    assert_eq!(
        (digest.algorithm(), digest.as_ref()),
        (SHA256, &[1; 32][..])
    );
    assert!(Digest::new(SHA384, &[1; 48]).is_some());
    for (algorithm, len) in [(SHA256, 0), (SHA256, 31), (SHA256, 48), (SHA384, 32)] {
        assert_eq!(Digest::new(algorithm, &vec![1; len]), None);
    }
    for len in [0, 1, 65] {
        assert_eq!(Digest::new(HashAlgorithm::from_u8(9), &vec![1; len]), None);
    }
}
