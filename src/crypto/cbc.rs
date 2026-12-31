//! AES-128-CBC with HMAC-SHA256: the records of the DTLS 1.2 suites with CBC.
//!
//! These suites are not AEADs, so they do not go through [`Cipher`]. The crypto provider has no part
//! in them either: they use the RustCrypto crates `aes` and `sha2` with every provider.
//!
//! Without encrypt-then-MAC (RFC 7366) the padding is not authenticated, so neither it nor its
//! length may show in how long it takes to refuse a record (RFC 5246, section 6.2.3.2, and the
//! attacks of RFC 7457, section 2.4). What depends on them here is only computed with masks:
//!
//! - no branch, no memory address and no loop count depends on the padding or on the MAC;
//! - the number of SHA-256 blocks only depends on the length of the record;
//! - whether the padding was wrong, or the MAC, is the same error, at the same point.
//!
//! That is how it is written. A compiler does not guarantee that it stays so.

use alloc::boxed::Box;

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
#[cfg(not(test))]
use sha2::block_api::compress256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
#[cfg(test)]
use tests::compress256;
use zeroize::{Zeroize, Zeroizing};

use super::{Aad, Buf, Cipher, Dtls12CipherSuite, HashAlgorithm, SupportedDtls12CipherSuite};
use crate::types::{ContentType, Sequence};
use crate::{CryptoError, CryptoOperation};

const KEY_LEN: usize = 16;
const BLOCK_LEN: usize = 16;
/// The IV in front of each record (RFC 5246, section 6.2.3.2).
pub(crate) const IV_LEN: usize = BLOCK_LEN;
const MAC_LEN: usize = 32;
/// Type, version, epoch, sequence number and length, which the MAC covers.
const HEADER_LEN: usize = 13;
const HASH_BLOCK_LEN: usize = 64;
/// Padding is up to 255 bytes, and one more that says how many.
const MAX_PADDING: usize = 255;

/// Every record is at least this long. It is also the most that a record adds to its content:
/// the IV, the MAC, and 1 to 16 bytes of padding.
pub(crate) const MIN_FRAGMENT_LEN: usize = IV_LEN + MAC_LEN + BLOCK_LEN;

/// The state that SHA-256 starts from (FIPS 180-4, section 5.3.3).
const SHA256_START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A suite with AES-128-CBC and HMAC-SHA256.
#[derive(Debug)]
struct CbcSuite(Dtls12CipherSuite);

impl SupportedDtls12CipherSuite for CbcSuite {
    fn suite(&self) -> Dtls12CipherSuite {
        self.0
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        (MAC_LEN, KEY_LEN, 0) // (mac_key_len, enc_key_len, fixed_iv_len)
    }

    fn explicit_nonce_len(&self) -> usize {
        IV_LEN
    }

    fn tag_len(&self) -> usize {
        MAC_LEN
    }

    /// The engine uses [`CbcCipher`] for these suites, as they have no AEAD.
    fn create_cipher(&self, _key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Err(CryptoError::OperationFailed(CryptoOperation::CreateCipher))
    }
}

/// The suites, which a config only has when it names them.
pub(crate) static CIPHER_SUITES: &[&dyn SupportedDtls12CipherSuite] = &[
    &CbcSuite(Dtls12CipherSuite::ECDHE_ECDSA_AES128_CBC_SHA256),
    &CbcSuite(Dtls12CipherSuite::PSK_AES128_CBC_SHA256),
];

/// Protects the records of one direction.
pub(crate) struct CbcCipher {
    aes: Aes128,
    /// SHA-256 after the inner and the outer key of HMAC (RFC 2104).
    inner: [u32; 8],
    outer: [u32; 8],
    encrypt_then_mac: bool,
}

impl Drop for CbcCipher {
    fn drop(&mut self) {
        // Whoever has these can make every MAC. The key schedule of AES is wiped by its own crate.
        self.inner.zeroize();
        self.outer.zeroize();
    }
}

impl CbcCipher {
    pub fn new(mac_key: &[u8], key: &[u8], encrypt_then_mac: bool) -> Result<Self, CryptoError> {
        let aes = Aes128::new_from_slice(key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CreateCipher))?;
        let after_key = |pad: u8| {
            let mut block = Zeroizing::new([pad; HASH_BLOCK_LEN]);
            for (byte, key) in block.iter_mut().zip(mac_key) {
                *byte ^= key;
            }
            let mut state = SHA256_START;
            compress256(&mut state, core::slice::from_ref(&*block));
            state
        };
        Ok(CbcCipher {
            aes,
            inner: after_key(0x36),
            outer: after_key(0x5c),
            encrypt_then_mac,
        })
    }

    /// Turn the content of a record into its fragment. `iv` must be random, and new each time.
    pub fn encrypt(
        &self,
        content_type: ContentType,
        sequence: Sequence,
        iv: [u8; IV_LEN],
        content: &mut Buf,
    ) {
        if !self.encrypt_then_mac {
            let mac = self.mac(content_type, sequence, content, content.len() as u32);
            content.extend_from_slice(&mac);
        }
        let padding = BLOCK_LEN - 1 - content.len() % BLOCK_LEN;
        content.resize(content.len() + padding + 1, padding as u8);

        let len = content.len();
        content.resize(IV_LEN + len, 0);
        content.copy_within(..len, IV_LEN);
        content[..IV_LEN].copy_from_slice(&iv);

        let mut previous = iv;
        for block in content[IV_LEN..].as_chunks_mut::<BLOCK_LEN>().0 {
            for (byte, previous) in block.iter_mut().zip(previous) {
                *byte ^= previous;
            }
            self.aes.encrypt_block(block.into());
            previous = *block;
        }

        if self.encrypt_then_mac {
            let mac = self.mac(content_type, sequence, content, content.len() as u32);
            content.extend_from_slice(&mac);
        }
    }

    /// Check and decrypt a fragment in place. The content follows the IV, and is as long as this
    /// returns. Whatever is wrong with a fragment gives the same error.
    pub fn decrypt(
        &self,
        content_type: ContentType,
        sequence: Sequence,
        fragment: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let refused = CryptoError::OperationFailed(CryptoOperation::Decrypt);
        // Both ways, all but a multiple of the block length is wrong. This length is public.
        if fragment.len() < MIN_FRAGMENT_LEN || !fragment.len().is_multiple_of(BLOCK_LEN) {
            return Err(refused);
        }

        let (len, good) = if self.encrypt_then_mac {
            let (ciphertext, received) = fragment.split_at_mut(fragment.len() - MAC_LEN);
            // RFC 7366, section 3: the MAC is checked before anything else is done.
            let mac = self.mac(content_type, sequence, ciphertext, ciphertext.len() as u32);
            if !bool::from(mac[..].ct_eq(received)) {
                return Err(refused);
            }
            self.decrypt_blocks(ciphertext);
            check_padding(&ciphertext[IV_LEN..], 0)
        } else {
            self.decrypt_blocks(fragment);
            let plaintext = &fragment[IV_LEN..];
            // With wrong padding, go on as if there was none (RFC 5246, section 6.2.3.2).
            let (len, good_padding) = check_padding(plaintext, MAC_LEN);
            let longest = &plaintext[..plaintext.len() - MAC_LEN - 1];
            let mac = self.mac(content_type, sequence, longest, len);
            (len, good_padding & mac.ct_eq(&mac_at(plaintext, len)))
        };

        if !bool::from(good) {
            return Err(refused);
        }
        Ok(len as usize)
    }

    /// CBC decryption of all but the IV, which is in front.
    fn decrypt_blocks(&self, data: &mut [u8]) {
        let mut previous = [0; BLOCK_LEN];
        for (i, block) in data.as_chunks_mut::<BLOCK_LEN>().0.iter_mut().enumerate() {
            let ciphertext = *block;
            if i > 0 {
                self.aes.decrypt_block(block.into());
                for (byte, previous) in block.iter_mut().zip(previous) {
                    *byte ^= previous;
                }
            }
            previous = ciphertext;
        }
    }

    /// The MAC of a record with the first `len` bytes of `data`.
    ///
    /// `len` is a secret, which is at most [`MAX_PADDING`] less than the length of `data`. The time
    /// this takes only depends on the latter.
    fn mac(
        &self,
        content_type: ContentType,
        sequence: Sequence,
        data: &[u8],
        len: u32,
    ) -> [u8; MAC_LEN] {
        let header = Aad::new_dtls12(content_type, sequence, len as u16);
        let end = HEADER_LEN as u32 + len;
        // What was hashed before is the inner key. After the message come a byte and the length.
        let bits = u64::from(HASH_BLOCK_LEN as u32 + end) * 8;
        let last_block = (end + 8) / HASH_BLOCK_LEN as u32;
        let blocks = (HEADER_LEN + data.len() + 8) / HASH_BLOCK_LEN + 1;
        // The bytes before this are in the message, however long the padding is.
        let certain = HEADER_LEN + data.len().saturating_sub(MAX_PADDING);

        let mut state = self.inner;
        let mut digest = [0; 8];
        for i in 0..blocks {
            let mut block = [0; HASH_BLOCK_LEN];
            for (j, out) in block.iter_mut().enumerate() {
                let position = i * HASH_BLOCK_LEN + j;
                let byte = match position.checked_sub(HEADER_LEN) {
                    None => header[position],
                    Some(at) => data.get(at).copied().unwrap_or(0),
                };
                if position < certain {
                    *out = byte;
                } else {
                    let position = position as u32;
                    out.conditional_assign(&byte, position.ct_lt(&end));
                    out.conditional_assign(&0x80, position.ct_eq(&end));
                }
            }
            let is_last = (i as u32).ct_eq(&last_block);
            for (out, byte) in block[HASH_BLOCK_LEN - 8..]
                .iter_mut()
                .zip(bits.to_be_bytes())
            {
                *out |= u8::conditional_select(&0, &byte, is_last);
            }
            compress256(&mut state, &[block]);
            for (digest, state) in digest.iter_mut().zip(state) {
                digest.conditional_assign(&state, is_last);
            }
        }

        let mut block = [0; HASH_BLOCK_LEN];
        block[..MAC_LEN].copy_from_slice(&to_bytes(digest));
        block[MAC_LEN] = 0x80;
        let bits = (HASH_BLOCK_LEN as u64 + MAC_LEN as u64) * 8;
        block[HASH_BLOCK_LEN - 8..].copy_from_slice(&bits.to_be_bytes());
        let mut state = self.outer;
        compress256(&mut state, &[block]);
        to_bytes(state)
    }
}

fn to_bytes(state: [u32; 8]) -> [u8; MAC_LEN] {
    let mut out = [0; MAC_LEN];
    for (out, word) in out.as_chunks_mut().0.iter_mut().zip(state) {
        *out = word.to_be_bytes();
    }
    out
}

/// Check the padding at the end of `plaintext`, with `mac_len` bytes of MAC before it.
///
/// Gives the length of what comes before both, and whether the padding is right. If it is not, the
/// length is that without padding. The time this takes only depends on the length of `plaintext`,
/// which must have room for the MAC and a byte of padding.
fn check_padding(plaintext: &[u8], mac_len: usize) -> (u32, Choice) {
    let last = plaintext.len() - 1;
    let longest = (last - mac_len) as u32;
    let padding = plaintext[last];

    let mut good = !longest.ct_lt(&u32::from(padding));
    for (i, byte) in plaintext.iter().rev().take(MAX_PADDING + 1).enumerate() {
        let is_padding = !u32::from(padding).ct_lt(&(i as u32));
        good &= !is_padding | byte.ct_eq(&padding);
    }
    let len = longest.wrapping_sub(u32::conditional_select(&0, &padding.into(), good));
    (len, good)
}

/// The MAC in `plaintext` at `start`.
///
/// `start` is a secret, which is at most [`MAX_PADDING`] less than the last place there is for it
/// before a byte of padding. The time this takes only depends on the length of `plaintext`.
fn mac_at(plaintext: &[u8], start: u32) -> [u8; MAC_LEN] {
    let first = (plaintext.len() - 1 - MAC_LEN).saturating_sub(MAX_PADDING);
    let end = start + MAC_LEN as u32;

    // Collect the bytes in a ring, which then begins somewhere in the middle.
    let mut ring = [0; MAC_LEN];
    for (i, byte) in plaintext[first..].iter().enumerate() {
        let position = (first + i) as u32;
        let is_mac = !position.ct_lt(&start) & position.ct_lt(&end);
        ring[i % MAC_LEN] |= u8::conditional_select(&0, byte, is_mac);
    }

    // Turn it by each bit of the distance, as an index would show in the cache.
    let distance = start.wrapping_sub(first as u32);
    for bit in 0..MAC_LEN.trailing_zeros() {
        let turn = Choice::from((distance >> bit) as u8 & 1);
        let before = ring;
        for (i, byte) in ring.iter_mut().enumerate() {
            byte.conditional_assign(&before[(i + (1 << bit)) % MAC_LEN], turn);
        }
    }
    ring
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::sign::Signer;

    use super::*;

    std::thread_local! {
        static HASHED_BLOCKS: Cell<usize> = const { Cell::new(0) };
    }

    /// That of `sha2`, which also counts.
    pub(super) fn compress256(state: &mut [u32; 8], blocks: &[[u8; HASH_BLOCK_LEN]]) {
        HASHED_BLOCKS.set(HASHED_BLOCKS.get() + blocks.len());
        sha2::block_api::compress256(state, blocks);
    }

    const TYPE: ContentType = ContentType::ApplicationData;
    const SEQUENCE: Sequence = Sequence {
        epoch: 1,
        sequence_number: 5,
    };
    const IV: [u8; IV_LEN] = *b"0123456789:;<=>?";

    fn keys() -> ([u8; MAC_LEN], [u8; KEY_LEN]) {
        (
            core::array::from_fn(|i| i as u8),
            core::array::from_fn(|i| (MAC_LEN + i) as u8),
        )
    }

    fn cipher(encrypt_then_mac: bool) -> CbcCipher {
        let (mac_key, key) = keys();
        CbcCipher::new(&mac_key, &key, encrypt_then_mac).expect("cipher")
    }

    /// The MAC by OpenSSL.
    fn reference_mac(data: &[u8]) -> Vec<u8> {
        let key = PKey::hmac(&keys().0).expect("key");
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("signer");
        let header = Aad::new_dtls12(TYPE, SEQUENCE, data.len() as u16);
        signer.update(&header).expect("header");
        signer.update(data).expect("data");
        signer.sign_to_vec().expect("MAC")
    }

    /// Encrypt whole blocks as they are, padding and all.
    fn encrypt_blocks(plaintext: &[u8]) -> Vec<u8> {
        let aes = &cipher(true).aes;
        let mut out = IV.to_vec();
        for (i, block) in plaintext.as_chunks::<BLOCK_LEN>().0.iter().enumerate() {
            let mut next: [u8; BLOCK_LEN] = core::array::from_fn(|j| block[j] ^ out[i * 16 + j]);
            aes.encrypt_block((&mut next).into());
            out.extend(next);
        }
        out
    }

    fn padded(mut plaintext: Vec<u8>, padding: usize) -> Vec<u8> {
        plaintext.resize(plaintext.len() + padding + 1, padding as u8);
        assert!(plaintext.len().is_multiple_of(BLOCK_LEN));
        plaintext
    }

    /// MAC-then-encrypt, or encrypt-then-MAC, of a plaintext with its padding.
    fn fragment(plaintext: &[u8], encrypt_then_mac: bool) -> Vec<u8> {
        let mut out = encrypt_blocks(plaintext);
        if encrypt_then_mac {
            out.extend(reference_mac(&out));
        }
        out
    }

    fn refused() -> Result<usize, CryptoError> {
        Err(CryptoError::OperationFailed(CryptoOperation::Decrypt))
    }

    fn decrypt(fragment: &[u8], encrypt_then_mac: bool) -> Result<usize, CryptoError> {
        cipher(encrypt_then_mac).decrypt(TYPE, SEQUENCE, &mut fragment.to_vec())
    }

    /// Made with Python's `hmac` and the `openssl` program.
    #[test]
    fn known_answers() {
        let mac_then_encrypt = "303132333435363738393a3b3c3d3e3ffc9e44c94b002fced40b0485b8a194d8\
                                bd8aa74b1ab465ffbf219deea5b8c776a806242e3352727b51e31efe208614ec";
        let encrypt_then_mac = "303132333435363738393a3b3c3d3e3f8e9a9112a35095ee70c5285664893a51\
                                e8be613ce7b4513295690b77df4f508be320e9b3405918089279b45140cabe0b";
        for (etm, expected) in [(false, mac_then_encrypt), (true, encrypt_then_mac)] {
            let mut record = Buf::new();
            record.extend_from_slice(b"a known answer");
            cipher(etm).encrypt(TYPE, SEQUENCE, IV, &mut record);
            let hex: String = record.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hex, expected);

            let len = cipher(etm).decrypt(TYPE, SEQUENCE, &mut record);
            assert_eq!(len, Ok(14));
            assert_eq!(&record[IV_LEN..][..14], b"a known answer");
        }
    }

    #[test]
    fn the_mac_is_that_of_openssl_for_each_length_and_padding() {
        let data: Vec<u8> = (0..700).map(|i| (i * 7) as u8).collect();
        let cipher = cipher(false);
        for longest in (0..=data.len()).step_by(3) {
            for hidden in (0..=MAX_PADDING.min(longest)).step_by(5) {
                let len = longest - hidden;
                let mac = cipher.mac(TYPE, SEQUENCE, &data[..longest], len as u32);
                assert_eq!(mac[..], reference_mac(&data[..len]), "{len} of {longest}");
            }
        }
    }

    #[test]
    fn every_length_comes_back_and_adds_what_it_should() {
        for etm in [false, true] {
            for len in (0..300).chain(1190..1210) {
                let content: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let mut record = Buf::new();
                record.extend_from_slice(&content);
                cipher(etm).encrypt(TYPE, SEQUENCE, IV, &mut record);
                assert_eq!(record.len(), IV_LEN + MAC_LEN + (len / 16 + 1) * 16);
                assert!(record.len() <= len + MIN_FRAGMENT_LEN);
                assert!(record.len() >= MIN_FRAGMENT_LEN);

                let decrypted = cipher(etm).decrypt(TYPE, SEQUENCE, &mut record);
                assert_eq!(decrypted, Ok(len));
                assert_eq!(record[IV_LEN..][..len], content);
            }
        }
    }

    /// The least and the most content that goes with a padding, for both ways.
    fn plaintexts(etm: bool, padding: usize) -> impl Iterator<Item = (usize, Vec<u8>)> {
        let shortest = (2 * BLOCK_LEN - 1 - padding % BLOCK_LEN) % BLOCK_LEN;
        [0, 1, 7, 40].into_iter().map(move |blocks| {
            let len = shortest + blocks * BLOCK_LEN;
            let mut plaintext = vec![0x5a; len];
            if !etm {
                plaintext.extend(reference_mac(&plaintext));
            }
            (len, padded(plaintext, padding))
        })
    }

    #[test]
    fn every_length_of_padding_is_taken() {
        for etm in [false, true] {
            for padding in 0..=MAX_PADDING {
                for (len, plaintext) in plaintexts(etm, padding) {
                    let record = fragment(&plaintext, etm);
                    if record.len() < MIN_FRAGMENT_LEN {
                        continue;
                    }
                    assert_eq!(decrypt(&record, etm), Ok(len), "{padding} after {len}");
                }
            }
        }
    }

    #[test]
    fn each_wrong_byte_of_padding_is_refused() {
        for etm in [false, true] {
            for padding in [1, 2, 15, 16, 100, 254, 255] {
                for (_, plaintext) in plaintexts(etm, padding) {
                    for back in 2..=padding + 1 {
                        for wrong in [1, 0x80, 0xff] {
                            let mut plaintext = plaintext.clone();
                            let at = plaintext.len() - back;
                            plaintext[at] ^= wrong;
                            assert_eq!(decrypt(&fragment(&plaintext, etm), etm), refused());
                        }
                    }
                }
            }
        }
    }

    /// With wrong padding, the check goes on as if there was a byte of it. The MAC is right then.
    #[test]
    fn a_wrong_length_of_padding_is_refused_even_if_the_mac_is_right() {
        for (len, plaintext) in plaintexts(false, 0) {
            assert_eq!(decrypt(&fragment(&plaintext, false), false), Ok(len));
            for wrong in 1..=255 {
                let mut plaintext = plaintext.clone();
                *plaintext.last_mut().expect("padding") = wrong;
                assert_eq!(decrypt(&fragment(&plaintext, false), false), refused());
            }
        }
    }

    /// Without encrypt-then-MAC, a refusal may not come earlier for one reason than for another. A
    /// return before the MAC, or fewer blocks for a shorter content, shows in this count. Branches
    /// that hash as much do not: only a trace of the instructions, or timing, can show those.
    #[test]
    fn every_record_of_one_length_hashes_the_same_number_of_blocks() {
        let hashed = |plaintext: &[u8]| {
            let mut record = fragment(plaintext, false);
            let cipher = cipher(false);
            HASHED_BLOCKS.set(0);
            let result = cipher.decrypt(TYPE, SEQUENCE, &mut record);
            (HASHED_BLOCKS.get(), result)
        };
        for len in (48..=512).step_by(BLOCK_LEN) {
            // The header, the longest content, 0x80 and the length. Then the outer hash.
            let expected = (HEADER_LEN + len - MAC_LEN - 1 + 9).div_ceil(HASH_BLOCK_LEN) + 1;
            for padding in 0..=MAX_PADDING.min(len - MAC_LEN - 1) {
                let content = len - MAC_LEN - 1 - padding;
                let mut good = vec![0x5a; content];
                good.extend(reference_mac(&good));
                let good = padded(good, padding);
                assert_eq!(hashed(&good), (expected, Ok(content)));

                let last = len - 1;
                for wrong_at in [content, last - padding, last] {
                    let mut wrong = good.clone();
                    wrong[wrong_at] ^= 0x80;
                    assert_eq!(hashed(&wrong), (expected, refused()), "{wrong_at} of {len}");
                }
            }
            assert_eq!(hashed(&vec![0xff; len]), (expected, refused()));
        }
    }

    /// The MAC is checked before anything is decrypted (RFC 7366, section 3).
    #[test]
    fn with_encrypt_then_mac_a_refused_record_stays_as_it_was() {
        let good = fragment(&padded(vec![1; 20], 11), true);
        for at in 0..good.len() {
            let mut wrong = good.clone();
            wrong[at] ^= 1;
            let before = wrong.clone();
            let result = cipher(true).decrypt(TYPE, SEQUENCE, &mut wrong);
            assert_eq!(result, refused());
            assert_eq!(wrong, before, "byte {at}");
        }
    }

    #[test]
    fn padding_longer_than_the_record_is_refused() {
        for etm in [false, true] {
            let mac_len = if etm { 0 } else { MAC_LEN };
            for blocks in [3, 4, 10] {
                let len = blocks * BLOCK_LEN;
                for padding in len - mac_len..=MAX_PADDING {
                    let plaintext = vec![padding as u8; len];
                    assert_eq!(decrypt(&fragment(&plaintext, etm), etm), refused());
                }
            }
        }
    }

    #[test]
    fn each_wrong_byte_of_the_mac_is_refused() {
        for padding in [0, 1, 15, 31, 32, 100, 255] {
            for (len, plaintext) in plaintexts(false, padding) {
                for at in 0..MAC_LEN {
                    let mut plaintext = plaintext.clone();
                    plaintext[len + at] ^= 1;
                    assert_eq!(decrypt(&fragment(&plaintext, false), false), refused());
                }
            }
        }
        let good = fragment(&padded(vec![1; 20], 11), true);
        for at in good.len() - MAC_LEN..good.len() {
            let mut record = good.clone();
            record[at] ^= 1;
            assert_eq!(decrypt(&record, true), refused());
        }
    }

    #[test]
    fn each_changed_byte_is_refused() {
        for etm in [false, true] {
            let mut record = Buf::new();
            record.extend_from_slice(&[7; 100]);
            cipher(etm).encrypt(TYPE, SEQUENCE, IV, &mut record);
            for at in 0..record.len() {
                let mut record = record.to_vec();
                record[at] ^= 0x40;
                assert_eq!(decrypt(&record, etm), refused(), "byte {at}");
            }
            let other = Sequence {
                sequence_number: 6,
                ..SEQUENCE
            };
            let mut copy = record.to_vec();
            assert_eq!(cipher(etm).decrypt(TYPE, other, &mut copy), refused());
            let mut copy = record.to_vec();
            let alert = ContentType::Alert;
            assert_eq!(cipher(etm).decrypt(alert, SEQUENCE, &mut copy), refused());
            assert_eq!(decrypt(&record, !etm), refused());
        }
    }

    #[test]
    fn a_ciphertext_without_whole_blocks_is_refused_even_if_the_mac_is_right() {
        for more in 1..BLOCK_LEN {
            // A zero, as padding is, if nothing decrypts it
            let mut record = encrypt_blocks(&padded(vec![1; 20], 11));
            record.resize(record.len() + more, 0);
            record.extend(reference_mac(&record));
            assert_eq!(decrypt(&record, true), refused(), "{more} more");
        }
    }

    #[test]
    fn each_truncated_record_is_refused() {
        for etm in [false, true] {
            let mut record = Buf::new();
            // Content that is itself good padding, so that the end is always one
            record.extend_from_slice(&[0; 200]);
            cipher(etm).encrypt(TYPE, SEQUENCE, IV, &mut record);
            for len in 0..record.len() {
                assert_eq!(decrypt(&record[..len], etm), refused(), "{len} bytes");
            }
            assert_eq!(decrypt(&record, etm), Ok(200));
        }
    }
}
