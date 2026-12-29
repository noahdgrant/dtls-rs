//! What a cryptographic provider has to refuse, for each of its cipher suites, curves and groups.

use dtls::Config;
use dtls::crypto::{
    Aad, Buf, Cipher, CryptoProvider, HashAlgorithm, Nonce, SignatureAlgorithm, TmpBuf,
};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

use crate::peer::{DAMAGE, Identity};

fn provider() -> CryptoProvider {
    Config::default().crypto_provider().clone()
}

/// For both curves, both hashes, certificates and raw public keys.
#[test]
fn a_wrong_signature_is_refused() {
    let verifier = provider().signature_verification;
    let content = b"what was signed".to_vec();
    for make in [Identity::new, Identity::with_p384] {
        let (signer, somebody_else) = (make(), make());
        for (hash, digest) in [
            (HashAlgorithm::SHA256, MessageDigest::sha256()),
            (HashAlgorithm::SHA384, MessageDigest::sha384()),
        ] {
            let is_right = |by: &Identity, content: &[u8], signature: &[u8]| {
                let ecdsa = SignatureAlgorithm::ECDSA;
                let key = PKey::private_key_from_pkcs8(&by.private_key).expect("a key");
                let key = key.public_key_to_der().expect("a public key");
                let certificate = &by.certificate;
                let of_certificate =
                    verifier.verify_signature(certificate, content, signature, hash, ecdsa);
                let of_key = verifier
                    .verify_signature_with_public_key(&key, content, signature, hash, ecdsa);
                assert_eq!(of_certificate.is_ok(), of_key.is_ok());
                of_key.is_ok()
            };
            let key = PKey::private_key_from_pkcs8(&signer.private_key).expect("a key");
            let mut sign = Signer::new(digest, &key).expect("signer");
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

/// A point that is not on the curve, or a shared secret of zeros (RFC 8422, section 5.11), would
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
        }
        for wrong in wrong {
            assert!(!agree(&wrong), "{:?}: {wrong:?}", group.name());
        }
    }
}
