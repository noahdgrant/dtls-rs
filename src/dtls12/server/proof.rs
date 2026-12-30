//! What a client has proved so far. All types here but [`Claim`] are only made by the step that proves them, as
//! their fields are private to this module. A claim is no proof: it counts for nothing until it is settled.

use alloc::string::String;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use super::{Failure, Hs, Server};
use crate::buffer::Buf;
use crate::dtls12::auth::proof_alert;
use crate::dtls12::message::{Body, MessageType, SignatureAndHashAlgorithmVec};
use crate::{CryptoError, Error};

/// The client has shown a certificate or a raw public key that was accepted. Whether it has the private key
/// is not known yet.
pub struct Accepted {
    /// What the verifier calls the client
    name: Option<String>,
    /// The signature algorithms that we listed
    requested: SignatureAndHashAlgorithmVec,
}

impl Accepted {
    /// Ask whether to trust what the client has shown, which is what [`Self::check`] then takes the key from.
    pub fn verify(
        requested: SignatureAndHashAlgorithmVec,
        server: &Server,
    ) -> Result<Self, Failure> {
        let auth = server.engine.crypto_context().certificate_auth();
        let auth = auth.ok_or(CryptoError::NoPrivateKeyConfigured)?;
        match auth.verify_peer(&server.client_certificates) {
            Ok(name) => Ok(Accepted { name, requested }),
            Err(refusal) => Err(Failure::with_alert(refusal.alert, refusal.error)),
        }
    }

    /// It is trusted once it has shown that it has the private key.
    pub fn trust(self, _: HasKey) -> Trusted {
        Trusted { name: self.name }
    }

    /// Read the CertificateVerify of the client. `None` if it has not come yet.
    pub fn check(&self, server: &mut Server) -> Result<Option<HasKey>, Failure> {
        if !server.engine.has_awaited_handshake() {
            return Ok(None);
        }

        // The signature is over all handshake messages before this one (RFC 5246, section 7.4.8). Only
        // the message itself says which hash it is with.
        let digests: ArrayVec<_, 2> = server.engine.transcript_digests().collect();

        let maybe = server.engine.next_handshake(
            MessageType::CertificateVerify,
            &mut server.defragment_buffer,
        )?;
        let Some(handshake) = maybe else {
            return Ok(None);
        };
        let Body::CertificateVerify(verify) = handshake.body else {
            unreachable!()
        };
        let signature = &server.defragment_buffer[verify.signed.signature_range];
        let algorithm = verify.signed.algorithm;

        let crypto = server.engine.crypto_context();
        let verified = if !self.requested.contains(&algorithm) {
            Err(CryptoError::SignatureAlgorithmNotRequested)
        } else if let Some(digest) = digests.iter().find(|d| d.algorithm() == algorithm.hash) {
            let certificate = &server.client_certificates[0];
            crypto.verify_signature(digest, signature, algorithm.signature, certificate)
        } else {
            Err(CryptoError::UnsupportedHash(algorithm.hash))
        };
        match verified {
            Ok(()) => Ok(Some(HasKey(()))),
            Err(error) => {
                let alert = proof_alert(&error, crypto.peer_has_raw_public_key());
                Err(Failure::with_alert(alert, error))
            }
        }
    }
}

/// The client has signed the handshake with the private key of what it has shown. Only
/// [`Accepted::check`] makes one.
pub struct HasKey(());

/// The client that has shown what was accepted, and has the private key of it.
pub struct Trusted {
    name: Option<String>,
}

/// The master secret is there, and the keys are made of it. The secret itself is with the cryptography that
/// a client has too. Only [`Master::derive`] makes one.
pub struct Master(());

impl Master {
    /// Make the keys, once the secret of the key exchange is there.
    pub fn derive(hs: &Hs, server: &mut Server) -> Result<Self, Error> {
        // The session hash is of all messages up to and including ClientKeyExchange (RFC 7627, section 3).
        let suite_hash = hs.suite.hash_algorithm();
        let session_hash = server.engine.transcript_digest(suite_hash);
        let session_hash = session_hash.map_err(Error::CryptoError)?;

        // Derive master secret and keys (needed to decrypt client's Finished)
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

        let mut out = server.engine.pop_buffer();
        let mut scratch = server.engine.pop_buffer();
        server
            .engine
            .crypto_context_mut()
            .derive_extended_master_secret(
                session_hash.as_ref(),
                suite_hash,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        let keys = server
            .engine
            .crypto_context_mut()
            .derive_keys(
                hs.suite,
                &client_random_buf,
                &server_random_buf,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        server.engine.set_keys(keys)?;

        server.engine.push_buffer(out);
        server.engine.push_buffer(scratch);

        trace!("Derived session keys (EMS) and ready to verify Finished");
        Ok(Master(()))
    }

    /// Read the Finished of the client. `None` if it has not come yet.
    pub fn check_finished(&self, server: &mut Server) -> Result<Option<RightFinished>, Failure> {
        if !server.engine.has_awaited_handshake() {
            return Ok(None);
        }

        // It is over the messages before it, so this comes first (RFC 5246, section 7.4.9).
        let expected = server.engine.generate_verify_data(true /* client */)?;
        let maybe = server
            .engine
            .next_handshake(MessageType::Finished, &mut server.defragment_buffer)?;
        let Some(handshake) = maybe else {
            return Ok(None);
        };
        let Body::Finished(finished) = handshake.body else {
            unreachable!()
        };

        let verify_data = &server.defragment_buffer[finished.verify_data_range];
        // Use constant-time comparison to prevent timing attacks
        let is_eq: bool = verify_data.ct_eq(expected.as_slice()).into();
        if !is_eq {
            return Err(crate::SecurityError::ClientFinishedVerificationFailed.into());
        }
        trace!("Client Finished verified successfully");
        Ok(Some(RightFinished(())))
    }
}

/// Who the client says it is. It counts for nothing without [`RightFinished`].
pub enum Claim {
    /// It has named a key that we know.
    Psk(Vec<u8>),
    /// It has named one that we do not know.
    UnknownPsk,
    /// It has a certificate or a raw public key that was accepted.
    Certificate(Trusted),
    /// We have not asked.
    NotAsked,
}

impl Claim {
    /// The claim holds once the Finished of the client is right, and only if there is something to it.
    pub fn settle(self, _: RightFinished) -> Result<Authenticated, Failure> {
        let (psk_identity, name) = match self {
            Claim::Psk(identity) => (Some(identity), None),
            Claim::Certificate(client) => (None, client.name),
            Claim::NotAsked => (None, None),
            // As if its Finished was wrong, which it is with a random key.
            Claim::UnknownPsk => {
                return Err(crate::SecurityError::ClientFinishedVerificationFailed.into());
            }
        };
        Ok(Authenticated { psk_identity, name })
    }
}

/// The Finished of the client is over the same handshake and by the same master secret as ours. Only
/// [`Master::check_finished`] makes one.
pub struct RightFinished(());

/// Who the client is. Only [`Claim::settle`] makes one.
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
