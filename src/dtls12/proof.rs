//! What the peer has proved so far. All types here but [`Claim`] are only made by the step that proves them, as
//! their fields are private to this module. A claim is no proof: it counts for nothing until it is settled.

use alloc::string::String;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use crate::buffer::{Buf, Secret};
use crate::crypto::prf_hkdf::prf_tls12;
use crate::crypto::{KeyingMaterial, SrtpProfile};
use crate::dtls12::auth::{CertificateAuth, proof_alert};
use crate::dtls12::engine::Engine;
use crate::dtls12::message::SignatureAndHashAlgorithmVec;
use crate::dtls12::message::{CertificateVerify, DigitallySigned, Finished};
use crate::dtls12::secrets::{KeyTag, PreMaster};
use crate::dtls12::step::{Failure, Hs};
use crate::session::{Peer, Session};
use crate::{CryptoError, Error, SecurityError};

/// RFC 5246, section 8.1.
const MASTER_LEN: usize = 48;

/// RFC 5246, section 7.4.9.
const VERIFY_DATA_LEN: usize = 12;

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

impl Trusted {
    /// The peer of a session has shown that it has the private key when that began. Ask again whether to trust
    /// it.
    pub fn again(is_raw: bool, chain: &[&[u8]], auth: &CertificateAuth) -> Option<Self> {
        let name = auth.verify_again(is_raw, chain).ok()?;
        Some(Trusted { name })
    }
}

/// The master secret (RFC 5246, section 8.1). The keys are made of it. Only [`Master::derive`] makes one,
/// and [`Master::resume`] has that of a session.
pub struct Master(Secret);

impl Master {
    /// Make it, and the keys, once the secret of the key exchange is there.
    pub fn derive(hs: &Hs, pre_master: PreMaster, engine: &mut Engine) -> Result<Self, Error> {
        // The session hash is of all messages up to and including ClientKeyExchange (RFC 7627, section 3).
        let session_hash = engine.transcript_digest(hs.suite.hash_algorithm())?;
        let label = "extended master secret";
        let secret = prf(
            pre_master.as_bytes(),
            label,
            session_hash.as_ref(),
            MASTER_LEN,
            hs,
            engine,
        )?;
        trace!("Derived session keys (EMS)");
        Master(secret).expand(hs, engine)
    }

    /// That of a session, with new keys for this connection (RFC 5246, section 7.3, and RFC 7627, section 5.3).
    pub fn resume(session: &Session, hs: &Hs, engine: &mut Engine) -> Result<Self, Error> {
        Master(copy(&session.0.master)?).expand(hs, engine)
    }

    /// For a session that is kept.
    pub fn copy(&self) -> Result<Secret, CryptoError> {
        copy(&self.0)
    }

    /// Make the keys (RFC 5246, section 6.3).
    fn expand(self, hs: &Hs, engine: &mut Engine) -> Result<Self, Error> {
        let suite = engine.config().find_dtls12_cipher_suite(hs.suite);
        let suite = suite.ok_or(CryptoError::UnsupportedCipherSuite(hs.suite))?;
        let (mac_key_len, enc_key_len, fixed_iv_len) = suite.key_lengths();
        let len = 2 * (mac_key_len + enc_key_len + fixed_iv_len);
        let seed = [hs.server_random.bytes, hs.client_random.bytes].concat();
        let key_block = prf(&self.0, "key expansion", &seed, len, hs, engine)?;
        let keys = engine.crypto_context().protections(suite, &key_block)?;
        engine.set_keys(keys)?;
        Ok(self)
    }

    /// What our Finished has in it, or that of the peer (RFC 5246, section 7.4.9).
    pub fn verify_data(
        &self,
        of_client: bool,
        hs: &Hs,
        engine: &mut Engine,
    ) -> Result<Secret, Error> {
        let label = match of_client {
            true => "client finished",
            false => "server finished",
        };
        let handshake_hash = engine.transcript_digest(hs.suite.hash_algorithm())?;
        let hash = handshake_hash.as_ref();
        prf(&self.0, label, hash, VERIFY_DATA_LEN, hs, engine)
    }

    /// The keys for SRTP, if a profile was agreed on (RFC 5764, section 4.2). They are exported as RFC 5705,
    /// section 4, says.
    #[inline(never)]
    pub fn srtp_keys(
        &self,
        hs: &Hs,
        engine: &mut Engine,
    ) -> Result<Option<(KeyingMaterial, SrtpProfile)>, Error> {
        let Some(profile) = hs.srtp_profile else {
            return Ok(None);
        };
        engine.use_srtp();
        let seed = [hs.client_random.bytes, hs.server_random.bytes].concat();
        let len = profile.keying_material_len();
        let keys = prf(&self.0, "EXTRACTOR-dtls_srtp", &seed, len, hs, engine)?;
        debug!("Extracted {} bytes of keys for {profile:?}", keys.len());
        Ok(Some((KeyingMaterial::new(&keys), profile)))
    }

    /// Read the Finished of the peer. `None` if it has not come yet.
    pub fn check_finished(
        &self,
        hs: &Hs,
        engine: &mut Engine,
        body: &mut Buf,
    ) -> Result<Option<RightFinished>, Failure> {
        if !engine.has_awaited_handshake() {
            return Ok(None);
        }

        let is_client = engine.is_client();
        // It is over the messages before it, so this comes first (RFC 5246, section 7.4.9).
        let expected = self.verify_data(!is_client, hs, engine)?;
        let Some(finished) = engine.next_handshake::<Finished>(body)? else {
            return Ok(None);
        };

        let verify_data = &body[finished.verify_data_range];
        // Use constant-time comparison to prevent timing attacks
        let is_eq: bool = verify_data.ct_eq(&expected).into();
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

fn copy(secret: &Secret) -> Result<Secret, CryptoError> {
    Secret::new(secret.len(), |out| {
        out.extend_from_slice(secret);
        Ok(())
    })
}

/// The pseudorandom function (RFC 5246, section 5). What it writes elsewhere tells nothing without the secret.
#[inline(never)]
fn prf(
    secret: &[u8],
    label: &str,
    seed: &[u8],
    len: usize,
    hs: &Hs,
    engine: &mut Engine,
) -> Result<Secret, Error> {
    let mut scratch = engine.pop_buffer();
    let hmac = engine.config().crypto_provider().hmac_provider;
    let hash = hs.suite.hash_algorithm();
    let output = Secret::new(len, |out| {
        prf_tls12(hmac, secret, label, seed, out, len, &mut scratch, hash)
    })?;
    engine.push_buffer(scratch);
    Ok(output)
}

/// Who the peer says it is. It counts for nothing without [`RightFinished`].
pub enum Claim {
    /// The client has named a key that we know. What the key is for a session that is kept comes with it.
    Psk(Vec<u8>, Option<KeyTag>),
    /// The client has named one that we do not know.
    UnknownPsk,
    /// It has a certificate or a raw public key that was accepted.
    Certificate(Trusted),
    /// We have not asked the client.
    NotAsked,
    /// The server has nothing but the key that we have too.
    SharedKey(Option<KeyTag>),
}

impl Claim {
    /// What a session keeps of the peer. `None` if it is not kept.
    pub fn peer(&self, certificates: &[Buf], engine: &Engine) -> Option<Peer> {
        let of_key = |identity: &[u8], tag: KeyTag| Peer::Psk {
            identity: identity.to_vec(),
            tag,
        };
        match self {
            Claim::Psk(identity, tag) => Some(of_key(identity, (*tag)?)),
            Claim::SharedKey(tag) => Some(of_key(engine.config().psk_identity()?, (*tag)?)),
            Claim::Certificate(_) => Some(Peer::Shown {
                is_raw: engine.crypto_context().peer_has_raw_public_key(),
                chain: certificates.iter().map(|der| der.to_vec()).collect(),
            }),
            Claim::NotAsked => Some(Peer::Unknown),
            Claim::UnknownPsk => None,
        }
    }

    /// The claim holds once the Finished of the peer is right, and only if there is something to it.
    pub fn settle(self, _: RightFinished) -> Result<Authenticated, Failure> {
        let (psk_identity, name) = match self {
            Claim::Psk(identity, _) => (Some(identity), None),
            Claim::Certificate(peer) => (None, peer.name),
            Claim::NotAsked | Claim::SharedKey(_) => (None, None),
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
