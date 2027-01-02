//! What a cryptographic provider has to refuse, for each of its cipher suites, curves and groups.

use std::sync::atomic::{AtomicUsize, Ordering};

use dtls::CryptoProviderValidationError::{self, KeyExchangeMismatchedSharedSecret};
use dtls::CryptoProviderValidationError::{KeyExchangeStartFailed, SignatureVerificationFailed};
use dtls::crypto::{
    Aad, ActiveKeyExchange, Buf, Cipher, CryptoProvider, Digest, FillRandom, HashAlgorithm,
    NamedGroup, Nonce, SignatureAlgorithm, SignatureVerifier, SupportedKxGroup, TmpBuf,
};
use dtls::{Config, ConfigError, CryptoError, CryptoOperation, Error};
use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::sign::Signer;

use crate::peer::{DAMAGE, Identity};

fn provider() -> CryptoProvider {
    Config::default().crypto_provider().clone()
}

/// For both curves, both hashes, certificates and raw public keys.
#[test]
fn a_wrong_signature_is_refused() {
    let provider = provider();
    let verifier = provider.signature_verification;
    let content = b"what was signed".to_vec();
    for make in [Identity::new, Identity::with_p384] {
        let (signer, somebody_else) = (make(), make());
        for (hash, with) in [
            (HashAlgorithm::SHA256, MessageDigest::sha256()),
            (HashAlgorithm::SHA384, MessageDigest::sha384()),
        ] {
            let is_right = |by: &Identity, content: &[u8], signature: &[u8]| {
                let ecdsa = SignatureAlgorithm::ECDSA;
                let key = PKey::private_key_from_pkcs8(&by.private_key).expect("a key");
                let key = key.public_key_to_der().expect("a public key");
                let certificate = &by.certificate;
                let digest = &provider.digest(hash, content).expect("a hash");
                let of_certificate =
                    verifier.verify_signature(certificate, digest, signature, ecdsa);
                let of_key =
                    verifier.verify_signature_with_public_key(&key, digest, signature, ecdsa);
                assert_eq!(of_certificate.is_ok(), of_key.is_ok());
                of_key.is_ok()
            };
            let key = PKey::private_key_from_pkcs8(&signer.private_key).expect("a key");
            let mut sign = Signer::new(with, &key).expect("signer");
            let signature = sign.sign_oneshot_to_vec(&content).expect("sign");
            assert!(is_right(&signer, &content, &signature));
            assert!(!is_right(&somebody_else, &content, &signature));
            assert!(!is_right(&signer, &content, &[]));
            for damage in DAMAGE {
                let (mut other_content, mut other_signature) = (content.clone(), signature.clone());
                damage(&mut other_content);
                damage(&mut other_signature);
                assert!(!is_right(&signer, &other_content, &signature));
                assert!(!is_right(&signer, &content, &other_signature));
            }
        }
    }
}

/// Also when it is right. dtls-rs offers SHA-256 and SHA-384, and no other (RFC 5246, section 7.4.8).
#[test]
fn a_signature_with_a_hash_that_is_never_offered_is_refused() {
    let verifier = provider().signature_verification;
    let ecdsa = SignatureAlgorithm::ECDSA;
    for signer in [Identity::new(), Identity::with_p384()] {
        let key = PKey::private_key_from_pkcs8(&signer.private_key).expect("a key");
        let public_key = key.public_key_to_der().expect("a public key");
        for (hash, with) in [
            (HashAlgorithm::SHA1, MessageDigest::sha1()),
            (HashAlgorithm::SHA512, MessageDigest::sha512()),
        ] {
            let content = b"what was signed";
            let mut sign = Signer::new(with, &key).expect("signer");
            let signature = sign.sign_oneshot_to_vec(content).expect("sign");
            let digest = openssl::hash::hash(with, content).expect("a hash");
            let digest = &Digest::new(hash, &digest).expect("a digest");
            let of_certificate =
                verifier.verify_signature(&signer.certificate, digest, &signature, ecdsa);
            let of_key =
                verifier.verify_signature_with_public_key(&public_key, digest, &signature, ecdsa);
            assert!(of_certificate.is_err() && of_key.is_err());
        }
    }
}

#[test]
fn a_changed_ciphertext_is_refused() {
    let provider = provider();
    let mut ciphers: Vec<Box<dyn Cipher>> = Vec::new();
    for suite in provider.cipher_suites {
        let (_, key_len, _) = suite.key_lengths();
        ciphers.push(suite.create_cipher(&vec![1; key_len]).expect("a cipher"));
    }
    for suite in provider.dtls13_cipher_suites {
        ciphers.push(
            suite
                .create_cipher(&vec![1; suite.key_len()])
                .expect("a cipher"),
        );
    }
    for cipher in &mut ciphers {
        let header = [2; 13];
        let nonce = [3; 12];
        let mut sealed = Buf::new();
        sealed.extend_from_slice(b"content");
        let aad = |header: &[u8]| Aad(header.try_into().expect("13 bytes"));
        cipher
            .encrypt(&mut sealed, aad(&header), Nonce(nonce))
            .expect("encrypt");
        let mut open = |header: &[u8], nonce: [u8; 12], sealed: &[u8]| {
            let mut sealed = sealed.to_vec();
            let mut content = TmpBuf::new(&mut sealed);
            cipher
                .decrypt(&mut content, aad(header), Nonce(nonce))
                .is_ok()
        };
        assert!(open(&header, nonce, &sealed));
        for at in 0..sealed.len() {
            let mut changed = sealed.to_vec();
            changed[at] ^= 1;
            assert!(!open(&header, nonce, &changed), "byte {at}");
            assert!(!open(&header, nonce, &sealed[..at]), "{at} bytes");
        }
        for at in 0..header.len() {
            let mut changed = header;
            changed[at] ^= 1;
            assert!(!open(&changed, nonce, &sealed));
        }
        for at in 0..nonce.len() {
            let mut changed = nonce;
            changed[at] ^= 1;
            assert!(!open(&header, changed, &sealed));
        }
    }
}

/// A point that is not on the curve or not uncompressed, or a shared secret of zeros (RFC 8422, section 5.11), would
/// tell something of our key, or be known to everybody.
#[test]
fn a_public_key_that_is_not_one_is_refused() {
    for group in provider().kx_groups {
        let ours = || group.start_exchange(Buf::new()).expect("a key");
        let right = ours().pub_key().to_vec();
        let agree = |theirs: &[u8]| ours().complete(theirs, &mut Buf::new()).is_ok();
        let mut wrong = vec![vec![], vec![0; right.len()], right[1..].to_vec()];
        if right[0] == 4 && right.len() % 2 == 1 {
            assert!(agree(&right));
            // The point is of two coordinates.
            let mut not_on_the_curve = right.clone();
            *not_on_the_curve.last_mut().expect("a coordinate") ^= 1;
            wrong.push(not_on_the_curve);
            // The same point, compressed and as a hybrid of both forms (RFC 8422, sections 5.1.2 and 5.4.1, and
            // RFC 8446, section 4.2.8.2)
            let y_is_odd = right.last().expect("a coordinate") & 1;
            let x = &right[1..=right.len() / 2];
            wrong.push([&[2 + y_is_odd], x].concat());
            wrong.push([&[6 + y_is_odd], &right[1..]].concat());
        }
        for wrong in wrong {
            assert!(!agree(&wrong), "{:?}: {wrong:?}", group.name());
        }
    }
}

/// RFC 8422, sections 5.4 and 5.10: for a NIST curve the x-coordinate, and for X25519 what comes out. Neither
/// loses the zeros at its start.
#[test]
fn the_shared_secret_is_that_of_openssl_with_all_its_bytes() {
    let mut count = 0;
    for group in provider().kx_groups {
        let (curve, len) = match group.name() {
            NamedGroup::X25519 => (None, 32),
            NamedGroup::Secp256r1 => (Some(Nid::X9_62_PRIME256V1), 32),
            NamedGroup::Secp384r1 => (Some(Nid::SECP384R1), 48),
            _ => continue,
        };
        let ours = group.start_exchange(Buf::new()).expect("a key");
        let ours_for_openssl = public_key(curve, ours.pub_key());
        // One of 256 begins with a zero.
        let (theirs, expected) = std::iter::repeat_with(|| {
            let theirs = new_key(curve);
            let secret = {
                let mut deriver = Deriver::new(&theirs).expect("deriver");
                deriver.set_peer(&ours_for_openssl).expect("our key");
                deriver.derive_to_vec().expect("a secret")
            };
            (theirs, secret)
        })
        .find(|(_, secret)| secret[0] == 0)
        .expect("one of them");
        let mut secret = Buf::new();
        ours.complete(&bytes_of(curve, &theirs), &mut secret)
            .expect("a secret");
        assert_eq!(expected.len(), len);
        assert_eq!(secret[..], expected, "{:?}", group.name());
        count += 1;
    }
    assert_eq!(count, 3);
}

fn new_key(curve: Option<Nid>) -> PKey<Private> {
    let Some(curve) = curve else {
        return PKey::generate_x25519().expect("a key");
    };
    let group = EcGroup::from_curve_name(curve).expect("a curve");
    PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a key")
}

fn public_key(curve: Option<Nid>, bytes: &[u8]) -> PKey<Public> {
    let Some(curve) = curve else {
        return PKey::public_key_from_raw_bytes(bytes, Id::X25519).expect("a key");
    };
    let group = EcGroup::from_curve_name(curve).expect("a curve");
    let mut context = BigNumContext::new().expect("context");
    let point = EcPoint::from_bytes(&group, bytes, &mut context).expect("a point");
    PKey::from_ec_key(EcKey::from_public_key(&group, &point).expect("a key")).expect("a key")
}

fn bytes_of(curve: Option<Nid>, key: &PKey<Private>) -> Vec<u8> {
    if curve.is_none() {
        return key.raw_public_key().expect("a key");
    }
    let key = key.ec_key().expect("a key");
    let mut context = BigNumContext::new().expect("context");
    let form = PointConversionForm::UNCOMPRESSED;
    let point = key.public_key().to_bytes(key.group(), form, &mut context);
    point.expect("a point")
}

fn build_with(provider: CryptoProvider) -> Result<(), CryptoProviderValidationError> {
    match Config::builder().with_crypto_provider(provider).build() {
        Ok(_) => Ok(()),
        Err(Error::ConfigError(ConfigError::CryptoProvider(error))) => Err(error),
        Err(other) => panic!("not for its provider: {other:?}"),
    }
}

type Verified = Result<(), CryptoError>;

/// What it says of a certificate and of a raw public key, where it does not look.
#[derive(Debug)]
struct Says(Option<Verified>, Option<Verified>);

impl SignatureVerifier for Says {
    fn verify_signature(
        &self,
        certificate: &[u8],
        digest: &Digest,
        signature: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> Verified {
        let looks = || {
            let verifier = provider().signature_verification;
            verifier.verify_signature(certificate, digest, signature, algorithm)
        };
        self.0.clone().unwrap_or_else(looks)
    }

    fn verify_signature_with_public_key(
        &self,
        key: &[u8],
        digest: &Digest,
        signature: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> Verified {
        let looks = || {
            let verifier = provider().signature_verification;
            verifier.verify_signature_with_public_key(key, digest, signature, algorithm)
        };
        self.1.clone().unwrap_or_else(looks)
    }

    fn check_public_key(&self, key: &[u8]) -> Verified {
        provider().signature_verification.check_public_key(key)
    }
}

/// A provider without certificates has to verify with raw public keys, of both curves, and only that one may.
#[test]
fn a_provider_that_verifies_no_signature_is_refused() {
    const NOT_THERE: CryptoError = CryptoError::UnsupportedPublicKeyAlgorithm;
    const WRONG: CryptoError = CryptoError::InvalidSignatureFormat;
    for (certificate, public_key, expected) in [
        (None, None, None),
        (None, Some(Err(NOT_THERE)), None),
        (Some(Err(NOT_THERE)), None, None),
        (Some(Err(NOT_THERE)), Some(Err(NOT_THERE)), Some(NOT_THERE)),
        (Some(Err(NOT_THERE)), Some(Err(WRONG)), Some(WRONG)),
        (Some(Err(WRONG)), None, Some(WRONG)),
    ] {
        let says = Says(certificate, public_key);
        let text = format!("{says:?}");
        let result = build_with(CryptoProvider {
            signature_verification: Box::leak(Box::new(says)),
            ..provider()
        });
        let refused = match result {
            Ok(()) => None,
            Err(SignatureVerificationFailed { source, .. }) => Some(source),
            Err(other) => panic!("{text}: {other:?}"),
        };
        assert_eq!(refused, expected, "{text}");
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    /// No exchange starts.
    Start,
    /// The two do not get the same secret.
    Secret,
}

/// A group of the default provider that has no random numbers but those it is given.
#[derive(Debug)]
struct Group(&'static dyn SupportedKxGroup, Fault);

#[derive(Debug)]
struct Exchange(Box<dyn ActiveKeyExchange>, Fault);

const NO_RANDOM: CryptoError = CryptoError::OperationFailed(CryptoOperation::FillRandom);

impl SupportedKxGroup for Group {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn start_exchange(&self, _: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Err(NO_RANDOM)
    }

    fn start_exchange_with_rng(
        &self,
        buffer: Buf,
        rng: &mut FillRandom<'_>,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        if self.1 == Fault::Start {
            return Err(NO_RANDOM);
        }
        let exchange = self.0.start_exchange_with_rng(buffer, rng)?;
        Ok(Box::new(Exchange(exchange, self.1)))
    }
}

impl ActiveKeyExchange for Exchange {
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn complete(self: Box<Self>, peer: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let ours = self.0.pub_key().to_vec();
        self.0.complete(peer, out)?;
        if self.1 == Fault::Secret {
            out.extend_from_slice(&ours);
        }
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

#[test]
fn a_provider_whose_key_exchange_does_not_work_is_refused() {
    for group in provider().kx_groups {
        let name = group.name();
        // Its server makes a key in another way.
        if name == NamedGroup::X25519MLKEM768 {
            continue;
        }
        for (fault, expected) in [
            (Fault::None, Ok(())),
            (
                Fault::Start,
                Err(KeyExchangeStartFailed {
                    group: name,
                    source: NO_RANDOM,
                }),
            ),
            (Fault::Secret, Err(KeyExchangeMismatchedSharedSecret(name))),
        ] {
            let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(Group(*group, fault)));
            let result = build_with(CryptoProvider {
                kx_groups: Box::leak(Box::new([group])),
                ..provider()
            });
            assert_eq!(result, expected, "{name:?}");
        }
    }
}

/// A group that counts how often it starts an exchange.
#[derive(Debug)]
struct Counted(&'static dyn SupportedKxGroup, AtomicUsize);

impl SupportedKxGroup for Counted {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn start_exchange(&self, buffer: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.start_exchange(buffer)
    }
}

fn secp256r1() -> &'static dyn SupportedKxGroup {
    let mut groups = provider().kx_groups.iter();
    *(groups.find(|group| group.name() == NamedGroup::Secp256r1)).expect("each provider has it")
}

/// With a group that has this fault.
fn provider_with(fault: Fault) -> CryptoProvider {
    let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(Group(secp256r1(), fault)));
    CryptoProvider {
        kx_groups: Box::leak(Box::new([group])),
        ..provider()
    }
}

#[test]
fn a_validated_provider_is_tried_out_once() {
    let counted: &'static Counted = Box::leak(Box::new(Counted(secp256r1(), AtomicUsize::new(0))));
    let provider = CryptoProvider {
        kx_groups: Box::leak(Box::new([counted as &dyn SupportedKxGroup])),
        ..provider()
    };
    let count = || counted.1.load(Ordering::Relaxed);
    let validated = provider.clone().validated().expect("a provider that works");
    let once = count();
    assert!(once > 0);
    for _ in 0..3 {
        let config = Config::builder().with_validated_crypto_provider(validated.clone());
        config.build().expect("a valid configuration");
    }
    assert_eq!(count(), once);
    build_with(provider).expect("a provider that works");
    assert_eq!(count(), 2 * once);
}

/// Nothing but the trial makes a provider a validated one, and one that takes its place is tried out.
#[test]
fn a_provider_that_does_not_work_is_never_a_validated_one() {
    let mismatched = |error| {
        let expected = KeyExchangeMismatchedSharedSecret(NamedGroup::Secp256r1);
        assert_eq!(
            error,
            Error::ConfigError(ConfigError::CryptoProvider(expected))
        );
    };
    let result = provider_with(Fault::Secret).validated();
    mismatched(result.expect_err("it does not work"));
    let works = provider().validated().expect("a provider that works");
    let config = Config::builder()
        .with_validated_crypto_provider(works)
        .with_crypto_provider(provider_with(Fault::Secret));
    mismatched(config.build().expect_err("the other one does not work"));
}
