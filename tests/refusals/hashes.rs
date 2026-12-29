//! How often an endpoint hashes something.

use std::sync::atomic::{AtomicUsize, Ordering};

use dtls::Config;
use dtls::crypto::{CryptoProvider, HashAlgorithm, HashContext, HashProvider};

/// Hashes as the default provider does, and counts how often.
#[derive(Debug)]
pub struct CountingHashes {
    count: AtomicUsize,
}

impl CountingHashes {
    /// A provider is for as long as the program runs.
    pub fn new() -> &'static Self {
        Box::leak(Box::new(CountingHashes {
            count: AtomicUsize::new(0),
        }))
    }

    /// The default provider, but for this.
    pub fn provider(&'static self) -> CryptoProvider {
        CryptoProvider {
            hash_provider: self,
            ..Config::default().crypto_provider().clone()
        }
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
}

impl HashProvider for CountingHashes {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Box<dyn HashContext> {
        self.count.fetch_add(1, Ordering::Relaxed);
        let provider = Config::default().crypto_provider().hash_provider;
        provider.create_hash(algorithm)
    }
}
