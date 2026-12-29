//! What Finished and CertificateVerify are of: every handshake message so far (RFC 5246, sections 7.4.8
//! and 7.4.9, and RFC 8446, section 4.4.1).
//!
//! The messages are kept until the two ends agree on a cipher suite, which says how to hash them. That is
//! one ClientHello, and ServerHello for a client. From then on only the state of each hash is kept.

use alloc::boxed::Box;
use core::mem;

use arrayvec::ArrayVec;

use crate::CryptoError;
use crate::buffer::Buf;
use crate::crypto::{Digest, HashAlgorithm, HashContext, HashProvider};

/// That of the cipher suite, and another one for signatures.
const MAX_HASHES: usize = 2;

#[derive(Debug)]
pub struct Hash {
    algorithm: HashAlgorithm,
    context: Box<dyn HashContext>,
}

impl Hash {
    fn digest(&self) -> Option<Digest> {
        Digest::of(self.algorithm, &*self.context)
    }
}

#[derive(Debug)]
pub enum Transcript {
    /// The messages. Nobody knows yet how to hash them.
    Text(Buf),
    /// The hashes that somebody still needs.
    Running(ArrayVec<Hash, MAX_HASHES>),
}

impl Transcript {
    pub fn new() -> Self {
        Transcript::Text(Buf::new())
    }

    /// Add a message, or a part of one.
    pub fn add(&mut self, bytes: &[u8]) {
        match self {
            Transcript::Text(text) => {
                text.extend_from_slice(bytes);
            }
            Transcript::Running(hashes) => {
                hashes.iter_mut().for_each(|h| h.context.update(bytes));
            }
        }
    }

    /// Hash the messages so far and those to come in each of these ways, and keep them no longer. This
    /// only counts once. One that the provider does not have is left out.
    pub fn run(
        &mut self,
        algorithms: impl IntoIterator<Item = HashAlgorithm>,
        provider: &dyn HashProvider,
    ) {
        let Transcript::Text(text) = self else {
            return;
        };
        let text = mem::take(text);
        let mut hashes = ArrayVec::<Hash, MAX_HASHES>::new();
        for algorithm in algorithms {
            if hashes.is_full() || hashes.iter().any(|h| h.algorithm == algorithm) {
                continue;
            }
            if let Some(mut context) = provider.create_hash(algorithm) {
                context.update(&text);
                hashes.push(Hash { algorithm, context });
            }
        }
        *self = Transcript::Running(hashes);
    }

    /// The hash of the first ClientHello takes its place once there is a HelloRetryRequest: `message_hash`
    /// (RFC 8446, section 4.4.1).
    pub fn replace_with_hash(
        &mut self,
        algorithm: HashAlgorithm,
        provider: &dyn HashProvider,
    ) -> Result<(), CryptoError> {
        self.run([algorithm], provider);
        let hello = self.digest(algorithm);
        let hello = hello.ok_or(CryptoError::UnsupportedHash(algorithm))?;
        *self = Transcript::new();
        self.add(&[254, 0, 0, hello.as_ref().len() as u8]);
        self.add(hello.as_ref());
        self.run([algorithm], provider);
        Ok(())
    }

    /// Nobody needs the other hashes any more.
    pub fn keep(&mut self, algorithms: &[HashAlgorithm]) {
        if let Transcript::Running(hashes) = self {
            hashes.retain(|h| algorithms.contains(&h.algorithm));
        }
    }

    /// The hash of the messages so far. `None` if this one does not run.
    pub fn digest(&self, algorithm: HashAlgorithm) -> Option<Digest> {
        self.digests()
            .find(|digest| digest.algorithm() == algorithm)
    }

    /// Each hash of the messages so far.
    pub fn digests(&self) -> impl Iterator<Item = Digest> {
        let hashes = match self {
            Transcript::Text(_) => &[][..],
            Transcript::Running(hashes) => &hashes[..],
        };
        hashes.iter().filter_map(Hash::digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Nothing;

    impl HashProvider for Nothing {
        fn create_hash(&self, _: HashAlgorithm) -> Option<Box<dyn HashContext>> {
            None
        }
    }

    #[test]
    fn a_hash_that_the_provider_does_not_have_takes_no_place() {
        let mut transcript = Transcript::new();
        transcript.add(b"a hello");
        let replaced = transcript.replace_with_hash(HashAlgorithm::SHA256, &Nothing);
        let error = CryptoError::UnsupportedHash(HashAlgorithm::SHA256);
        assert_eq!(replaced, Err(error));
    }
}
