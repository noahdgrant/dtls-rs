//! The engine's random source.
//!
//! Every random value dtls-rs draws (handshake randoms, cookie secrets, DTLS 1.2
//! IVs for CBC, dummy PSKs, retransmit timer jitter and the AEAD KeyUpdate
//! threshold jitter) comes from the configured crypto provider's
//! [`SecureRandom`], the same source the provider uses for its own keys.
//!
//! A session can have a secret seed of its own instead, for a device whose
//! source cannot be a `static`. Then all of them come from a generator with
//! that seed, and its key exchange too.
//!
//! When a seed is provided via [`Config::rng_seed`], those values come from a
//! deterministic generator instead. This is useful for testing and debugging.

use alloc::boxed::Box;
use core::fmt;

use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::crypto::SecureRandom;

#[cfg(test)]
use self::tests::Unused;

/// The engine's random source: the crypto provider's [`SecureRandom`], or a
/// deterministic generator when seeded.
pub struct SeededRng {
    source: &'static dyn SecureRandom,
    /// It is large, and few sessions have one. It stays in one place, where it is wiped when it goes.
    seeded: Option<Box<StdRng>>,
    /// Whether nobody can guess what `seeded` gives.
    is_secret: bool,
}

impl SeededRng {
    /// Create a random source drawing from `source`.
    ///
    /// If `seed` is `Some`, values come from a deterministic generator and
    /// `source` is not used.
    pub fn new(seed: Option<u64>, source: &'static dyn SecureRandom) -> Self {
        let seeded = seed.map(|seed| Box::new(StdRng::seed_from_u64(seed)));
        Self {
            source,
            seeded,
            is_secret: false,
        }
    }

    /// Create a random source of one session, which draws nothing from `source`.
    ///
    /// The generator is ChaCha12, so it is as good as the seed.
    pub fn with_secret_seed(seed: [u8; 32], source: &'static dyn SecureRandom) -> Self {
        Self {
            source,
            seeded: Some(Box::new(StdRng::from_seed(seed))),
            is_secret: true,
        }
    }

    /// Random bytes for a private key, and for what else has to differ each time: never from a seed that is for tests.
    pub fn fill_secret(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        match &mut self.seeded {
            Some(rng) if self.is_secret => {
                rng.fill_bytes(bytes);
                Ok(())
            }
            _ => self.source.fill(bytes),
        }
    }

    /// `N` random bytes that nobody can guess and that never come again, as [`Self::fill_secret`] gives them.
    pub fn secret<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let mut out = [0; N];
        self.fill_secret(&mut out)?;
        Ok(out)
    }

    /// Take a new seed from its own output. What it holds then says nothing about what it gave before.
    ///
    /// A source without a secret seed has nothing to hide, and goes on as it is.
    pub fn renew(&mut self) {
        if let Some(rng) = self.seeded.as_mut().filter(|_| self.is_secret) {
            let mut seed = Zeroizing::new([0; 32]);
            rng.fill_bytes(&mut *seed);
            **rng = StdRng::from_seed(*seed);
        }
    }

    /// `N` random bytes. A failure of the provider's source is returned.
    pub fn random<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        if let Some(bytes) = self.seeded_bytes() {
            return Ok(bytes);
        }
        let mut out = [0; N];
        self.source.fill(&mut out)?;
        Ok(out)
    }

    /// Draw only from the deterministic generator, when configured.
    pub fn seeded_bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.seeded.as_mut().map(|rng| rng.random())
    }

    /// A random `u64` for jitter.
    ///
    /// Jitter is not secret, so a failure of the provider's source yields 0
    /// (no jitter) instead of an error.
    pub fn jitter_u64(&mut self) -> u64 {
        if let Some(rng) = self.seeded.as_mut() {
            return rng.random();
        }
        self.random::<8>().map(u64::from_be_bytes).unwrap_or(0)
    }

    /// A random `f32` in `[0, 1)` for jitter.
    ///
    /// Jitter is not secret, so a failure of the provider's source yields 0.5
    /// (the midpoint, no jitter) instead of an error.
    pub fn jitter_unit_f32(&mut self) -> f32 {
        if let Some(rng) = self.seeded.as_mut() {
            return rng.random();
        }
        match self.random::<4>() {
            // 24 random bits, the precision of an f32 mantissa.
            Ok(b) => (u32::from_be_bytes(b) >> 8) as f32 / (1u32 << 24) as f32,
            Err(_) => 0.5,
        }
    }

    /// A seeded source for tests that must never touch the provider.
    #[cfg(test)]
    pub fn seeded(seed: u64) -> Self {
        Self::new(Some(seed), &Unused)
    }
}

impl fmt::Debug for SeededRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_seeded = self.seeded.is_some();
        f.debug_struct("SeededRng")
            .field("seeded", &is_seeded)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::CryptoOperation;

    /// A source that must not be drawn from.
    #[derive(Debug)]
    pub struct Unused;

    impl SecureRandom for Unused {
        fn fill(&self, _buf: &mut [u8]) -> Result<(), CryptoError> {
            panic!("a seeded source drew from the provider");
        }
    }

    /// Counts the bytes drawn and fills them with a fixed value.
    #[derive(Debug)]
    struct Counting(AtomicUsize);

    impl SecureRandom for Counting {
        fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
            self.0.fetch_add(buf.len(), Ordering::Relaxed);
            buf.fill(0xA5);
            Ok(())
        }
    }

    /// Always fails.
    #[derive(Debug)]
    struct Failing;

    impl SecureRandom for Failing {
        fn fill(&self, _buf: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::OperationFailed(CryptoOperation::FillRandom))
        }
    }

    #[test]
    fn unseeded_draws_come_from_the_provider() {
        static SOURCE: Counting = Counting(AtomicUsize::new(0));
        let mut rng = SeededRng::new(None, &SOURCE);

        assert_eq!(rng.random::<16>().unwrap(), [0xA5; 16]);
        let _ = rng.jitter_u64();
        let _ = rng.jitter_unit_f32();

        assert_eq!(SOURCE.0.load(Ordering::Relaxed), 16 + 8 + 4);
    }

    #[test]
    fn provider_failure_is_returned_for_values_and_ignored_for_jitter() {
        let mut rng = SeededRng::new(None, &Failing);

        assert!(rng.random::<32>().is_err());
        assert_eq!(rng.jitter_u64(), 0);
        assert_eq!(rng.jitter_unit_f32(), 0.5);
    }

    #[test]
    fn unit_jitter_is_below_one() {
        #[derive(Debug)]
        struct Max;
        impl SecureRandom for Max {
            fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
                buf.fill(0xFF);
                Ok(())
            }
        }
        let mut rng = SeededRng::new(None, &Max);
        assert!(rng.jitter_unit_f32() < 1.0);
    }

    #[test]
    fn seeded_rng_is_deterministic() {
        let mut rng1 = SeededRng::seeded(12345);
        let mut rng2 = SeededRng::seeded(12345);

        assert_eq!(
            rng1.random::<32>().unwrap(),
            rng2.random::<32>().unwrap(),
            "Same seed should produce same values"
        );
        assert_eq!(rng1.jitter_u64(), rng2.jitter_u64());
    }

    #[test]
    fn a_secret_seed_is_all_that_a_session_draws_from() {
        let draw = |seed| {
            let mut rng = SeededRng::with_secret_seed(seed, &Unused);
            let mut key = [0; 32];
            rng.fill_secret(&mut key).unwrap();
            (key, rng.random::<32>().unwrap(), rng.jitter_u64())
        };
        let (key, random, _) = draw([1; 32]);
        assert_ne!(key, random);
        assert_eq!(draw([1; 32]), draw([1; 32]));
        assert_ne!(draw([1; 32]), draw([2; 32]));
    }

    #[test]
    fn a_new_seed_is_of_the_old_one() {
        let draw = |seed, is_renewed: bool| {
            let mut rng = SeededRng::with_secret_seed(seed, &Unused);
            if is_renewed {
                rng.renew();
            }
            rng.random::<32>().unwrap()
        };
        assert_eq!(draw([1; 32], true), draw([1; 32], true));
        assert_ne!(draw([1; 32], true), draw([1; 32], false));
        assert_ne!(draw([1; 32], true), draw([2; 32], true));
    }

    #[test]
    fn a_seed_for_tests_stays() {
        let (mut renewed, mut other) = (SeededRng::seeded(1), SeededRng::seeded(1));
        renewed.renew();
        assert_eq!(renewed.jitter_u64(), other.jitter_u64());
    }

    #[test]
    fn a_seed_for_tests_makes_no_keys() {
        static SOURCE: Counting = Counting(AtomicUsize::new(0));
        let mut rng = SeededRng::new(Some(1), &SOURCE);
        let mut key = [0; 32];
        rng.fill_secret(&mut key).unwrap();
        assert_eq!(key, [0xA5; 32]);
    }

    #[test]
    fn different_seeds_produce_different_values() {
        let mut rng1 = SeededRng::seeded(12345);
        let mut rng2 = SeededRng::seeded(54321);

        assert_ne!(
            rng1.random::<8>().unwrap(),
            rng2.random::<8>().unwrap(),
            "Different seeds should produce different values"
        );
    }
}
