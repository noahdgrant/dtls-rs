//! What the peer has proved so far. All types here but [`Claim`] are only made by the step that proves them, as
//! their fields are private to this module. A claim is no proof: it counts for nothing until it is settled.

use alloc::string::String;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use crate::buffer::Buf;
use crate::dtls12::auth::proof_alert;
use crate::dtls12::engine::Engine;
use crate::dtls12::message::SignatureAndHashAlgorithmVec;
use crate::dtls12::message::{CertificateVerify, DigitallySigned, Finished};
use crate::dtls12::step::{Failure, Hs};
use crate::{CryptoError, Error, SecurityError};

/// The peer has shown a certificate or a raw public key that was accepted. Whether it has the private key
/// is not known yet.
pub struct Accepted {
    /// What the verifier calls the peer
    name: Option<String>,
    /// The signature algorithms that we listed
    requested: SignatureAndHashAlgorithmVec,
}

impl Accepted {
    /// Ask whether to trust what the peer has shown, which is what its signature is then checked with.
    pub fn verify(
        requested: SignatureAndHashAlgorithmVec,
        certificates: &[Buf],
        engine: &Engine,
    ) -> Result<Self, Failure> {
        let auth = engine.crypto_context().certificate_auth();
        let auth = auth.ok_or(CryptoError::NoPrivateKeyConfigured)?;
        match auth.verify_peer(certificates) {
            Ok(name) => Ok(Accepted { name, requested }),
            Err(refusal) => Err(Failure::with_alert(refusal.alert, refusal.error)),
        }
    }

    /// It is trusted once it has shown that it has the private key.
    pub fn trust(self, _: HasKey) -> Trusted {
        Trusted { name: self.name }
    }

    /// Read the CertificateVerify of a client. `None` if it has not come yet.
    pub fn check(
        &self,
        certificates: &[Buf],
        engine: &mut Engine,
        body: &mut Buf,
    ) -> Result<Option<HasKey>, Failure> {
        if !engine.has_awaited_handshake() {
            return Ok(None);
        }

        // The signature is over all handshake messages before this one (RFC 5246, section 7.4.8). Only
        // the message itself says which hash it is with.
        let digests: ArrayVec<_, 2> = engine.transcript_digests().collect();

        let Some(verify) = engine.next_handshake::<CertificateVerify>(body)? else {
            return Ok(None);
        };
        let signature = &body[verify.signed.signature_range];
        let algorithm = verify.signed.algorithm;

        let crypto = engine.crypto_context();
        let verified = if !self.requested.contains(&algorithm) {
            Err(CryptoError::SignatureAlgorithmNotRequested)
        } else if let Some(digest) = digests.iter().find(|d| d.algorithm() == algorithm.hash) {
            crypto.verify_signature(digest, signature, algorithm.signature, &certificates[0])
        } else {
            Err(CryptoError::UnsupportedHash(algorithm.hash))
        };
        HasKey::of(verified, engine).map(Some)
    }

    /// Check the signature of a server over its share, which `params` has as it came (RFC 8422, section
    /// 5.4). `body` is of the message that the signature is in.
    pub fn check_key_share(
        &self,
        hs: &Hs,
        params: &[u8],
        signed: &DigitallySigned,
        certificates: &[Buf],
        engine: &Engine,
        body: &[u8],
    ) -> Result<HasKey, Failure> {
        let algorithm = signed.algorithm;
        let expected = hs.suite.signature_algorithm();
        let verified = if !self.requested.contains(&algorithm) {
            Err(CryptoError::SignatureAlgorithmNotOfferedByClient)
        } else if let Some(expected) = expected.filter(|e| *e != algorithm.signature) {
            Err(CryptoError::SignatureAlgorithmMismatch {
                expected,
                actual: algorithm.signature,
            })
        } else {
            let mut signed_data = Buf::new();
            hs.client_random.serialize(&mut signed_data);
            hs.server_random.serialize(&mut signed_data);
            signed_data.extend_from_slice(params);
            let signature = &body[signed.signature_range.clone()];
            let provider = engine.config().crypto_provider();
            let digest = provider.digest(algorithm.hash, &signed_data);
            digest.and_then(|digest| {
                let crypto = engine.crypto_context();
                crypto.verify_signature(&digest, signature, algorithm.signature, &certificates[0])
            })
        };
        HasKey::of(verified, engine)
    }
}

/// The peer has signed this handshake with the private key of what it has shown. Only [`Accepted::check`] and
/// [`Accepted::check_key_share`] make one.
pub struct HasKey(());

impl HasKey {
    fn of(verified: Result<(), CryptoError>, engine: &Engine) -> Result<Self, Failure> {
        match verified {
            Ok(()) => Ok(HasKey(())),
            Err(error) => {
                let is_raw = engine.crypto_context().peer_has_raw_public_key();
                Err(Failure::with_alert(proof_alert(&error, is_raw), error))
            }
        }
    }
}

/// The peer that has shown what was accepted, and has the private key of it.
pub struct Trusted {
    name: Option<String>,
}

/// The master secret is there, and the keys are made of it. The secret itself is with the
/// cryptography of the engine. Only [`Master::derive`] makes one.
pub struct Master(());

impl Master {
    /// Make the keys, once the secret of the key exchange is there.
    pub fn derive(hs: &Hs, engine: &mut Engine) -> Result<Self, Error> {
        // The session hash is of all messages up to and including ClientKeyExchange (RFC 7627, section 3).
        let suite_hash = hs.suite.hash_algorithm();
        let session_hash = engine.transcript_digest(suite_hash);
        let session_hash = session_hash.map_err(Error::CryptoError)?;

        // Derive master secret and keys
        let client_random_buf = {
            let mut b = Buf::new();
            hs.client_random.serialize(&mut b);
            b
        };
        let server_random_buf = {
            let mut b = Buf::new();
            hs.server_random.serialize(&mut b);
            b
        };

        let mut out = engine.pop_buffer();
        let mut scratch = engine.pop_buffer();
        engine
            .crypto_context_mut()
            .derive_extended_master_secret(
                session_hash.as_ref(),
                suite_hash,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        let keys = engine
            .crypto_context_mut()
            .derive_keys(
                hs.suite,
                &client_random_buf,
                &server_random_buf,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        engine.set_keys(keys)?;

        engine.push_buffer(out);
        engine.push_buffer(scratch);

        trace!("Derived session keys (EMS)");
        Ok(Master(()))
    }

    /// Read the Finished of the peer. `None` if it has not come yet.
    pub fn check_finished(
        &self,
        engine: &mut Engine,
        body: &mut Buf,
    ) -> Result<Option<RightFinished>, Failure> {
        if !engine.has_awaited_handshake() {
            return Ok(None);
        }

        let is_client = engine.is_client();
        // It is over the messages before it, so this comes first (RFC 5246, section 7.4.9).
        let expected = engine.generate_verify_data(!is_client)?;
        let Some(finished) = engine.next_handshake::<Finished>(body)? else {
            return Ok(None);
        };

        let verify_data = &body[finished.verify_data_range];
        // Use constant-time comparison to prevent timing attacks
        let is_eq: bool = verify_data.ct_eq(expected.as_slice()).into();
        if !is_eq {
            return Err(match is_client {
                true => SecurityError::ServerFinishedVerificationFailed.into(),
                false => SecurityError::ClientFinishedVerificationFailed.into(),
            });
        }
        trace!("Finished verified successfully");
        Ok(Some(RightFinished(())))
    }
}

/// Who the peer says it is. It counts for nothing without [`RightFinished`].
pub enum Claim {
    /// The client has named a key that we know.
    Psk(Vec<u8>),
    /// The client has named one that we do not know.
    UnknownPsk,
    /// It has a certificate or a raw public key that was accepted.
    Certificate(Trusted),
    /// We have not asked the client.
    NotAsked,
    /// The server has nothing but the key that we have too.
    SharedKey,
}

impl Claim {
    /// The claim holds once the Finished of the peer is right, and only if there is something to it.
    pub fn settle(self, _: RightFinished) -> Result<Authenticated, Failure> {
        let (psk_identity, name) = match self {
            Claim::Psk(identity) => (Some(identity), None),
            Claim::Certificate(peer) => (None, peer.name),
            Claim::NotAsked | Claim::SharedKey => (None, None),
            // As if its Finished was wrong, which it is with a random key.
            Claim::UnknownPsk => {
                return Err(SecurityError::ClientFinishedVerificationFailed.into());
            }
        };
        Ok(Authenticated { psk_identity, name })
    }
}

/// The Finished of the peer is over the same handshake and by the same master secret as ours. Only
/// [`Master::check_finished`] makes one.
pub struct RightFinished(());

/// Who the peer is. Only [`Claim::settle`] makes one.
pub struct Authenticated {
    psk_identity: Option<Vec<u8>>,
    name: Option<String>,
}

impl Authenticated {
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.psk_identity.as_deref()
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}
