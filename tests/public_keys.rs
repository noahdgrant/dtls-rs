//! Every provider reads the same raw public keys (RFC 7250).

#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

use dtls::CryptoError;
use dtls::crypto::{CryptoProvider, NamedGroup};
use openssl::bn::BigNumContext;
use openssl::ec::{Asn1Flag, EcGroup, EcKey, PointConversionForm};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};

const CURVES: [(Nid, NamedGroup); 2] = [
    (Nid::X9_62_PRIME256V1, NamedGroup::Secp256r1),
    (Nid::SECP384R1, NamedGroup::Secp384r1),
];

fn providers() -> Vec<CryptoProvider> {
    vec![
        #[cfg(feature = "aws-lc-rs")]
        dtls::crypto::aws_lc_rs::default_provider(),
        #[cfg(feature = "rust-crypto")]
        dtls::crypto::rust_crypto::default_provider(),
    ]
}

/// What each provider says of this key.
fn check(public_key: &[u8]) -> Vec<Result<(), CryptoError>> {
    let providers = providers().into_iter();
    providers
        .map(|provider| provider.signature_verification.check_public_key(public_key))
        .collect()
}

fn assert_refused(public_key: &[u8], error: CryptoError) {
    for result in check(public_key) {
        assert_eq!(result, Err(error.clone()), "{public_key:02x?}");
    }
}

fn assert_taken(public_key: &[u8]) {
    for result in check(public_key) {
        assert_eq!(result, Ok(()), "{public_key:02x?}");
    }
}

fn new_key(curve: Nid) -> EcKey<Private> {
    let mut group = EcGroup::from_curve_name(curve).expect("curve");
    group.set_asn1_flag(Asn1Flag::NAMED_CURVE);
    EcKey::generate(&group).expect("key")
}

fn der(key: &EcKey<Private>) -> Vec<u8> {
    key.public_key_to_der().expect("SubjectPublicKeyInfo")
}

/// The same with this in the place of the point, which is what comes last. All stays below the 128
/// bytes from which on a length takes more than one.
fn with_point(key: &EcKey<Private>, point: &[u8]) -> Vec<u8> {
    let whole = der(key);
    let old = key.public_key();
    let mut context = BigNumContext::new().expect("context");
    let old = old.to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut context);
    let mut new = whole[..whole.len() - old.expect("point").len()].to_vec();
    let start = new.len();
    // The number of bits that are not used comes before the point, and its length before that.
    new[start - 2] = u8::try_from(1 + point.len()).expect("a short point");
    new.extend_from_slice(point);
    new[1] = u8::try_from(new.len() - 2).expect("a short key");
    assert!(new[1] < 128);
    new
}

#[test]
fn a_key_of_each_curve_is_taken() {
    for (curve, _) in CURVES {
        assert_taken(&der(&new_key(curve)));
    }
}

/// RFC 5480, section 2.2. That DTLS 1.2 does not have it is not for the provider to know.
#[test]
fn a_compressed_point_is_taken() {
    for (curve, _) in CURVES {
        let key = new_key(curve);
        let mut context = BigNumContext::new().expect("context");
        let form = PointConversionForm::COMPRESSED;
        let point = key.public_key().to_bytes(key.group(), form, &mut context);
        assert_taken(&with_point(&key, &point.expect("point")));
    }
}

#[test]
fn a_point_that_is_not_on_the_curve_is_refused() {
    for (curve, group) in CURVES {
        let mut elsewhere = der(&new_key(curve));
        *elsewhere.last_mut().unwrap() ^= 1;
        assert_refused(&elsewhere, CryptoError::InvalidPublicKey(group));
    }
}

#[test]
fn what_is_no_point_is_refused() {
    let key = new_key(Nid::X9_62_PRIME256V1);
    let refused = CryptoError::InvalidPublicKey(NamedGroup::Secp256r1);
    // Nothing, the point at infinity, and a whole public key.
    for point in [&[][..], &[0], &der(&key)] {
        assert_refused(&with_point(&key, point), refused.clone());
    }
}

#[test]
fn a_key_of_another_curve_or_kind_is_refused() {
    for curve in [Nid::SECP521R1, Nid::SECP256K1] {
        assert_refused(&der(&new_key(curve)), CryptoError::UnsupportedEcCurve);
    }
    let ed25519 = PKey::generate_ed25519().expect("key");
    let ed25519 = ed25519.public_key_to_der().expect("SubjectPublicKeyInfo");
    assert_refused(&ed25519, CryptoError::UnsupportedPublicKeyAlgorithm);
}

#[test]
fn a_key_with_too_much_or_too_little_is_refused() {
    let malformed = CryptoError::InvalidSubjectPublicKey;
    for (curve, _) in CURVES {
        let public_key = der(&new_key(curve));
        assert_refused(&[&public_key[..], &[0]].concat(), malformed.clone());
        for length in 0..public_key.len() {
            assert_refused(&public_key[..length], malformed.clone());
        }
    }
}
