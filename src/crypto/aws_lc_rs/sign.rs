//! Signing and key loading implementations using aws-lc-rs.

use core::str;

use aws_lc_rs::digest::{SHA256, SHA384};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, UnparsedPublicKey};
use aws_lc_rs::signature::{ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1};
use aws_lc_rs::signature::{EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm};
use aws_lc_rs::signature::{KeyPair, ParsedPublicKey};
use der::{Decode, Encode};
use spki::{ObjectIdentifier, SubjectPublicKeyInfoOwned};
use x509_cert::Certificate as X509Certificate;
use zeroize::Zeroizing;

use super::super::{Digest, check_verify_scheme};
use super::super::{GeneratedSigningKey, KeyProvider, SignatureVerifier, SigningKey};
use super::super::{OID_P256, OID_P384};
use crate::buffer::Buf;
use crate::types::{HashAlgorithm, NamedGroup, SignatureAlgorithm, SignatureScheme};
use crate::{CryptoError, CryptoOperation};

/// ECDSA signing key implementation.
struct EcdsaSigningKey {
    key_pair: EcdsaKeyPair,
    signing_algorithm: &'static EcdsaSigningAlgorithm,
}

impl core::fmt::Debug for EcdsaSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdsaSigningKey")
            .field("signing_algorithm", &self.signing_algorithm)
            .finish()
    }
}

impl SigningKey for EcdsaSigningKey {
    fn sign_digest(&mut self, digest: &Digest, buf: &mut Buf) -> Result<(), CryptoError> {
        let key_hash = self.hash_algorithm();
        if digest.algorithm() != key_hash {
            return Err(CryptoError::SigningKeyHashMismatch {
                key_hash,
                requested: digest.algorithm(),
            });
        }
        let signature = self
            .key_pair
            .sign_digest(&import(digest)?)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Sign))?;
        buf.clear();
        buf.extend_from_slice(signature.as_ref());
        Ok(())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        if self.signing_algorithm == &ECDSA_P256_SHA256_ASN1_SIGNING {
            HashAlgorithm::SHA256
        } else if self.signing_algorithm == &ECDSA_P384_SHA384_ASN1_SIGNING {
            HashAlgorithm::SHA384
        } else {
            panic!("Unsupported signing algorithm")
        }
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        // aws-lc-rs locks the hash at key-load time; only one is supported.
        if self.signing_algorithm == &ECDSA_P256_SHA256_ASN1_SIGNING {
            &[HashAlgorithm::SHA256]
        } else if self.signing_algorithm == &ECDSA_P384_SHA384_ASN1_SIGNING {
            &[HashAlgorithm::SHA384]
        } else {
            panic!("Unsupported signing algorithm")
        }
    }

    fn public_key(&self) -> Option<Vec<u8>> {
        let der: PublicKeyX509Der = self.key_pair.public_key().as_der().ok()?;
        Some(der.as_ref().to_vec())
    }
}

/// Key provider implementation.
#[derive(Debug)]
pub(super) struct AwsLcKeyProvider;

impl KeyProvider for AwsLcKeyProvider {
    fn generate_signing_key(
        &self,
        scheme: SignatureScheme,
    ) -> Result<GeneratedSigningKey, CryptoError> {
        let algorithm = match scheme {
            SignatureScheme::ECDSA_SECP256R1_SHA256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
            SignatureScheme::ECDSA_SECP384R1_SHA384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
            _ => return Err(CryptoError::UnsupportedSigningKeyScheme(scheme)),
        };
        let failed = |_| CryptoError::OperationFailed(CryptoOperation::GenerateSigningKey);
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).map_err(failed)?;
        let key_pair = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateSigningKey))?;
        Ok(GeneratedSigningKey {
            private_key: pkcs8.as_ref().to_vec(),
            public_key: key_pair.public_key().as_ref().to_vec(),
        })
    }

    fn load_private_key(&self, key_der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        // Try PKCS#8 DER format first (most common)
        if let Ok(key_pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_der) {
            return Ok(Box::new(EcdsaSigningKey {
                key_pair,
                signing_algorithm: &ECDSA_P256_SHA256_ASN1_SIGNING,
            }));
        }
        if let Ok(key_pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, key_der) {
            return Ok(Box::new(EcdsaSigningKey {
                key_pair,
                signing_algorithm: &ECDSA_P384_SHA384_ASN1_SIGNING,
            }));
        }

        // Try parsing as SEC1 DER format (OpenSSL EC private key format)
        if let Ok(ec_key) = sec1::EcPrivateKey::try_from(key_der) {
            let private_key_len = ec_key.private_key.len();

            let curve_oid = if let Some(params) = &ec_key.parameters {
                match params {
                    sec1::EcParameters::NamedCurve(oid) => Some(*oid),
                }
            } else if private_key_len == 32 {
                Some(ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")) // P-256
            } else if private_key_len == 48 {
                Some(ObjectIdentifier::new_unwrap("1.3.132.0.34")) // P-384
            } else {
                None
            };

            if let Some(curve_oid) = curve_oid {
                let ec_alg_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
                let curve_params_der = curve_oid
                    .to_der()
                    .map_err(|_| CryptoError::OperationFailed(CryptoOperation::EncodeKey))?;
                let curve_params_any = der::asn1::AnyRef::try_from(curve_params_der.as_slice())
                    .map_err(|_| CryptoError::OperationFailed(CryptoOperation::EncodeKey))?;

                let algorithm = spki::AlgorithmIdentifierRef {
                    oid: ec_alg_oid,
                    parameters: Some(curve_params_any),
                };

                let private_key = der::asn1::OctetStringRef::new(key_der)
                    .map_err(|_| CryptoError::OperationFailed(CryptoOperation::EncodeKey))?;
                let pkcs8 = pkcs8::PrivateKeyInfoRef {
                    algorithm,
                    private_key,
                    public_key: None,
                };

                let pkcs8_der = pkcs8
                    .to_der()
                    .map(Zeroizing::new)
                    .map_err(|_| CryptoError::OperationFailed(CryptoOperation::EncodeKey))?;

                let p256_curve = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
                if curve_oid == p256_curve
                    && let Ok(key_pair) =
                        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der)
                {
                    return Ok(Box::new(EcdsaSigningKey {
                        key_pair,
                        signing_algorithm: &ECDSA_P256_SHA256_ASN1_SIGNING,
                    }));
                }

                let p384_curve = ObjectIdentifier::new_unwrap("1.3.132.0.34");
                if curve_oid == p384_curve
                    && let Ok(key_pair) =
                        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &pkcs8_der)
                {
                    return Ok(Box::new(EcdsaSigningKey {
                        key_pair,
                        signing_algorithm: &ECDSA_P384_SHA384_ASN1_SIGNING,
                    }));
                }
            }
        }

        // Check if it's a PEM encoded key
        if let Ok(pem_str) = str::from_utf8(key_der)
            && pem_str.contains("-----BEGIN")
            && let Ok((_label, doc)) = pkcs8::SecretDocument::from_pem(pem_str)
        {
            return self.load_private_key(doc.as_bytes());
        }

        Err(CryptoError::InvalidPrivateKey)
    }
}

/// Signature verifier implementation.
#[derive(Debug)]
pub(super) struct AwsLcSignatureVerifier;

impl SignatureVerifier for AwsLcSignatureVerifier {
    fn verify_signature(
        &self,
        cert_der: &[u8],
        digest: &Digest,
        signature: &[u8],
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        let cert =
            X509Certificate::from_der(cert_der).map_err(|_| CryptoError::CertificateParseFailed)?;
        let spki = cert.tbs_certificate().subject_public_key_info();
        verify_with_key(spki, digest, signature, sig_alg)
    }

    fn verify_signature_with_public_key(
        &self,
        public_key: &[u8],
        digest: &Digest,
        signature: &[u8],
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        let spki = SubjectPublicKeyInfoOwned::from_der(public_key)
            .map_err(|_| CryptoError::InvalidSubjectPublicKey)?;
        verify_with_key(&spki, digest, signature, sig_alg)
    }

    fn check_public_key(&self, public_key: &[u8]) -> Result<(), CryptoError> {
        let spki = SubjectPublicKeyInfoOwned::from_der(public_key)
            .map_err(|_| CryptoError::InvalidSubjectPublicKey)?;
        let (group, point) = read_key(&spki)?;
        // Which hash goes with the curve makes no difference to the key.
        let algorithm: &EcdsaVerificationAlgorithm = match group {
            NamedGroup::Secp256r1 => &ECDSA_P256_SHA256_ASN1,
            _ => &ECDSA_P384_SHA384_ASN1,
        };
        ParsedPublicKey::new(algorithm, point)
            .map(drop)
            .map_err(|_| CryptoError::InvalidPublicKey(group))
    }
}

/// The curve of a public key, P-256 or P-384, and its point, which may still not be on the curve.
fn read_key(spki: &SubjectPublicKeyInfoOwned) -> Result<(NamedGroup, &[u8]), CryptoError> {
    const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

    if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Err(CryptoError::UnsupportedPublicKeyAlgorithm);
    }

    let pubkey_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(CryptoError::InvalidSubjectPublicKey)?;

    let curve_oid: ObjectIdentifier = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or(CryptoError::MissingEcCurveParameter)?
        .decode_as()
        .map_err(|_| CryptoError::InvalidEcCurveParameter)?;

    let group = match curve_oid {
        OID_P256 => NamedGroup::Secp256r1,
        OID_P384 => NamedGroup::Secp384r1,
        _ => return Err(CryptoError::UnsupportedEcCurve),
    };

    // aws-lc-rs also takes another SubjectPublicKeyInfo in the place of the point (RFC 5480,
    // section 2.2), which is compressed (2 or 3) or not (4).
    if !matches!(pubkey_bytes.first(), Some(2..=4)) {
        return Err(CryptoError::InvalidPublicKey(group));
    }
    Ok((group, pubkey_bytes))
}

/// The same digest as aws-lc-rs has it.
fn import(digest: &Digest) -> Result<aws_lc_rs::digest::Digest, CryptoError> {
    let algorithm = match digest.algorithm() {
        HashAlgorithm::SHA256 => &SHA256,
        HashAlgorithm::SHA384 => &SHA384,
        other => return Err(CryptoError::UnsupportedHash(other)),
    };
    aws_lc_rs::digest::Digest::import_less_safe(digest.as_ref(), algorithm)
        .map_err(|_| CryptoError::UnsupportedHash(digest.algorithm()))
}

fn verify_with_key(
    spki: &SubjectPublicKeyInfoOwned,
    digest: &Digest,
    signature: &[u8],
    sig_alg: SignatureAlgorithm,
) -> Result<(), CryptoError> {
    if sig_alg != SignatureAlgorithm::ECDSA {
        return Err(CryptoError::UnsupportedSignatureAlgorithm(sig_alg));
    }

    let (group, pubkey_bytes) = read_key(spki)?;
    let hash_alg = digest.algorithm();
    check_verify_scheme(sig_alg, hash_alg, group)?;

    let algorithm: &EcdsaVerificationAlgorithm = match (group, hash_alg) {
        (NamedGroup::Secp256r1, HashAlgorithm::SHA256) => &ECDSA_P256_SHA256_ASN1,
        (NamedGroup::Secp256r1, HashAlgorithm::SHA384) => &ECDSA_P256_SHA384_ASN1,
        (NamedGroup::Secp384r1, HashAlgorithm::SHA256) => &ECDSA_P384_SHA256_ASN1,
        (NamedGroup::Secp384r1, HashAlgorithm::SHA384) => &ECDSA_P384_SHA384_ASN1,
        // unreachable: check_verify_scheme already validated
        _ => unreachable!(),
    };

    let public_key = UnparsedPublicKey::new(algorithm, pubkey_bytes);
    public_key
        .verify_digest(&import(digest)?, signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed {
            signature: sig_alg,
            hash: hash_alg,
            group,
        })
}

/// Static instance of the key provider.
pub(super) static KEY_PROVIDER: AwsLcKeyProvider = AwsLcKeyProvider;

/// Static instance of the signature verifier.
pub(super) static SIGNATURE_VERIFIER: AwsLcSignatureVerifier = AwsLcSignatureVerifier;

#[cfg(all(test, feature = "rcgen"))]
mod tests {
    use super::*;
    use crate::certificate::generate_self_signed_certificate;

    #[test]
    fn invalid_signature_returns_structured_verification_error() {
        let cert = generate_self_signed_certificate().expect("generate cert");
        let mut key = KEY_PROVIDER
            .load_private_key(&cert.private_key)
            .expect("load private key");
        let digest = Digest::new(HashAlgorithm::SHA256, &[7; 32]).expect("a digest");
        let mut signature = Buf::new();
        key.sign_digest(&digest, &mut signature)
            .expect("sign digest");

        let last = signature.len() - 1;
        signature[last] ^= 0x01;

        let err = SIGNATURE_VERIFIER
            .verify_signature(
                &cert.certificate,
                &digest,
                &signature,
                SignatureAlgorithm::ECDSA,
            )
            .expect_err("corrupt signature should fail");

        assert_eq!(
            err,
            CryptoError::SignatureVerificationFailed {
                signature: SignatureAlgorithm::ECDSA,
                hash: HashAlgorithm::SHA256,
                group: NamedGroup::Secp256r1,
            }
        );
    }
}

#[cfg(test)]
mod generation_tests {
    use super::*;

    #[test]
    fn generated_keys_load_and_sign_for_their_public_key() {
        for (scheme, verification, hash, point_len) in [
            (
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                &ECDSA_P256_SHA256_ASN1,
                HashAlgorithm::SHA256,
                65,
            ),
            (
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                &ECDSA_P384_SHA384_ASN1,
                HashAlgorithm::SHA384,
                97,
            ),
        ] {
            let generated = AwsLcKeyProvider
                .generate_signing_key(scheme)
                .expect("generate key");
            assert_eq!(generated.public_key.len(), point_len);
            assert_eq!(generated.public_key[0], 0x04, "uncompressed point");

            let mut key = AwsLcKeyProvider
                .load_private_key(&generated.private_key)
                .expect("load generated key");
            assert_eq!(key.hash_algorithm(), hash);
            let mut signature = Buf::new();
            let provider = super::super::default_provider();
            let digest = provider.digest(hash, b"message").expect("hash");
            key.sign_digest(&digest, &mut signature).expect("sign");
            UnparsedPublicKey::new(verification, &generated.public_key)
                .verify(b"message", &signature)
                .expect("signature verifies");
        }
    }

    #[test]
    fn generated_keys_differ() {
        let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
        let a = AwsLcKeyProvider
            .generate_signing_key(scheme)
            .expect("generate key");
        let b = AwsLcKeyProvider
            .generate_signing_key(scheme)
            .expect("generate key");
        assert_ne!(a.public_key, b.public_key);
    }

    #[test]
    fn other_schemes_are_unsupported() {
        let scheme = SignatureScheme::ED25519;
        assert_eq!(
            AwsLcKeyProvider
                .generate_signing_key(scheme)
                .expect_err("unsupported scheme"),
            CryptoError::UnsupportedSigningKeyScheme(scheme)
        );
    }
}
