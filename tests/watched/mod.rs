//! Which blocks of the heap have a secret in them, the freed ones too.
//!
//! A block that is freed while somebody watches is kept as it is, and looked at in the end. So a secret is
//! also found in what was freed before anybody could know it.
//!
//! Not seen is:
//!
//! - what C allocates;
//! - what is on the stack. It can come to the heap, in a part of a value that nobody has written, and whether it
//!   does depends on the build. The library does not wipe what a provider leaves there. So the stack is filled
//!   with zeros after each step of the provider.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::fmt;

use dtls::CryptoError;
use dtls::crypto::{Aad, ActiveKeyExchange, Buf, Cipher, CryptoProvider, Dtls12CipherSuite};
use dtls::crypto::{FillRandom, HashAlgorithm, HmacProvider, NamedGroup, Nonce};
use dtls::crypto::{SupportedDtls12CipherSuite, SupportedKxGroup, TmpBuf};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::EcGroup;
use openssl::error::ErrorStack;
use openssl::nid::Nid;

/// How much of the end of a secret is looked for. That of a pre-master secret is the pre-shared key.
const PART: usize = 16;

struct Block {
    ptr: *mut u8,
    layout: Layout,
    is_freed: bool,
}

thread_local! {
    static IS_WATCHED: Cell<bool> = const { Cell::new(false) };
    static BLOCKS: RefCell<Vec<Block>> = const { RefCell::new(Vec::new()) };
    static SECRETS: RefCell<Vec<(String, [u8; PART])>> = const { RefCell::new(Vec::new()) };
    static LEFT_OUT: RefCell<Vec<(&'static str, usize)>> = const { RefCell::new(Vec::new()) };
}

/// Run this, and watch what it allocates and frees.
pub fn watch<T>(run: impl FnOnce() -> T) -> T {
    let before = IS_WATCHED.replace(true);
    let result = run();
    IS_WATCHED.set(before);
    result
}

fn unwatched<T>(run: impl FnOnce() -> T) -> T {
    let before = IS_WATCHED.replace(false);
    let result = run();
    IS_WATCHED.set(before);
    result
}

struct Watcher;

// SAFETY: every call goes to the system allocator. Only a block that is watched is freed later, in `forget`.
unsafe impl GlobalAlloc for Watcher {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if IS_WATCHED.try_with(Cell::get) != Ok(true) {
            return unsafe { System.alloc(layout) };
        }
        // Zeros, as what somebody else left there would be found too.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let block = Block {
                ptr,
                layout,
                is_freed: false,
            };
            unwatched(|| BLOCKS.with_borrow_mut(|blocks| blocks.push(block)));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // The table frees memory of its own while it grows.
        let is_kept = BLOCKS.try_with(|blocks| {
            let Ok(mut blocks) = blocks.try_borrow_mut() else {
                return false;
            };
            let block = blocks
                .iter_mut()
                .rev()
                .find(|b| b.ptr == ptr && !b.is_freed);
            block.map(|block| block.is_freed = true).is_some()
        });
        if is_kept != Ok(true) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }
}

#[global_allocator]
static ALLOCATOR: Watcher = Watcher;

/// A block with a secret in it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    pub secret: String,
    pub is_freed: bool,
    pub size: usize,
}

impl fmt::Debug for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.is_freed { "freed" } else { "in use" };
        write!(f, "{} in {} bytes, {state}", self.secret, self.size)
    }
}

/// All blocks with a secret in them so far.
pub fn found() -> Vec<Found> {
    unwatched(|| {
        let mut found = Vec::new();
        BLOCKS.with_borrow(|blocks| {
            for block in blocks {
                // SAFETY: the block is not given back to the system before `forget`.
                let bytes: Vec<u8> = (0..block.layout.size())
                    .map(|i| unsafe { block.ptr.add(i).read_volatile() })
                    .collect();
                SECRETS.with_borrow(|secrets| {
                    for (name, secret) in secrets {
                        if bytes.windows(PART).any(|part| part == secret) {
                            found.push(Found {
                                secret: name.clone(),
                                is_freed: block.is_freed,
                                size: block.layout.size(),
                            });
                        }
                    }
                });
            }
        });
        LEFT_OUT.with_borrow(|all| {
            found.retain(|one: &Found| !all.contains(&(&one.secret, one.size)));
        });
        found.sort();
        found
    })
}

/// The size of the largest block that is in use.
pub fn largest() -> usize {
    BLOCKS.with_borrow(|blocks| {
        let used = blocks.iter().filter(|block| !block.is_freed);
        used.map(|block| block.layout.size()).max().unwrap_or(0)
    })
}

/// Until the next [`forget`], do not look for this secret in blocks of this size.
pub fn leave_out(secret: &'static str, size: usize) {
    unwatched(|| LEFT_OUT.with_borrow_mut(|all| all.push((secret, size))));
}

/// Give back what was freed, and forget all blocks and secrets.
pub fn forget() {
    unwatched(|| {
        SECRETS.with_borrow_mut(Vec::clear);
        LEFT_OUT.with_borrow_mut(Vec::clear);
        for block in BLOCKS.take() {
            if block.is_freed {
                // SAFETY: `dealloc` has not done it.
                unsafe { System.dealloc(block.ptr, block.layout) }
            }
        }
    });
}

/// Look for this from now on.
pub fn note(name: &str, secret: &[u8]) {
    unwatched(|| {
        let Some(end) = secret.last_chunk::<PART>() else {
            return;
        };
        SECRETS.with_borrow_mut(|secrets| {
            if !secrets.iter().any(|(_, known)| known == end) {
                secrets.push((name.to_owned(), *end));
            }
        });
    });
}

/// With ECDHE and a pre-shared key, both parts of it are noted.
const PRE_MASTER: &str = "pre-master secret";

/// What the key of an HMAC is, by the label of what is made with it.
const LABELS: &[(&[u8], &str)] = &[
    (b"extended master secret", PRE_MASTER),
    (b"key expansion", "master secret"),
    (b"EXTRACTOR-dtls_srtp", "master secret"),
    (b"dtls-rs session ticket", TICKET_KEY),
];

/// The outputs that are secret, by their label.
const OUTPUTS: &[(&[u8], &str)] = &[
    (b"key expansion", RECORD_KEYS),
    (b"EXTRACTOR-dtls_srtp", "keys for SRTP"),
];

/// Only these are still needed once the handshake is over.
pub const RECORD_KEYS: &str = "keys of the records";

/// What the keys of session tickets are made of.
pub const TICKET_KEY: &str = "key for tickets";

/// Our own, for one key exchange.
pub const PRIVATE_KEY: &str = "private key";

/// Fill what is below the caller with zeros, which is more than any call uses.
#[inline(never)]
fn clear_stack() {
    std::hint::black_box(&mut [0; 100_000]);
}

fn has(data: &[u8], label: &[u8]) -> bool {
    data.windows(label.len()).any(|part| part == label)
}

/// With CBC the keys of the MAC come first, and each is as long as the output of HMAC-SHA256. Only what
/// SHA-256 makes of them is kept (RFC 2104, section 4).
#[cfg(feature = "cbc")]
fn note_mac_states(output: &[u8]) {
    let Ok(key) = <[u8; 32]>::try_from(output) else {
        return;
    };
    for pad in [0x36, 0x5c] {
        let mut block = [pad; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        // The first state of SHA-256 (FIPS 180-4, section 5.3.3).
        let mut state = [
            0x6a09_e667_u32,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        sha2::block_api::compress256(&mut state, &[block]);
        let state: Vec<u8> = state.iter().flat_map(|word| word.to_ne_bytes()).collect();
        note(RECORD_KEYS, &state);
    }
}

/// A provider that notes each secret it is given.
pub fn noting(provider: &CryptoProvider) -> CryptoProvider {
    let suites_12 = provider.cipher_suites.iter().map(|suite| {
        let suite: &dyn SupportedDtls12CipherSuite = Box::leak(Box::new(Noting(*suite)));
        suite
    });
    let groups = provider.kx_groups.iter().map(|group| {
        let group: &dyn SupportedKxGroup = Box::leak(Box::new(Noting(*group)));
        group
    });
    CryptoProvider {
        kx_groups: Vec::leak(groups.collect()),
        hmac_provider: Box::leak(Box::new(Noting(provider.hmac_provider))),
        cipher_suites: Vec::leak(suites_12.collect()),
        ..provider.clone()
    }
}

#[derive(Debug)]
struct Noting<T: ?Sized>(T);

impl HmacProvider for Noting<&'static dyn HmacProvider> {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let label = LABELS.iter().find(|(label, _)| has(data, label));
        note(label.map_or("another key of HMAC", |(_, name)| name), key);
        let len = self.0.hmac(hash, key, data, out)?;
        clear_stack();
        // What starts with the label makes a value that is no secret itself (RFC 5246, section 5: `A(1)`).
        let output = OUTPUTS.iter().find(|(label, _)| {
            let is_first = data.starts_with(label);
            has(data, label) && !is_first
        });
        if let Some((_, name)) = output {
            for part in out[..len].chunks(PART) {
                note(name, part);
            }
            #[cfg(feature = "cbc")]
            if *name == RECORD_KEYS {
                unwatched(|| note_mac_states(&out[..len]));
            }
        }
        Ok(len)
    }
}

impl SupportedDtls12CipherSuite for Noting<&'static dyn SupportedDtls12CipherSuite> {
    fn suite(&self) -> Dtls12CipherSuite {
        self.0.suite()
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        self.0.hash_algorithm()
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        self.0.key_lengths()
    }

    fn explicit_nonce_len(&self) -> usize {
        self.0.explicit_nonce_len()
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        note(RECORD_KEYS, key);
        let cipher = self.0.create_cipher(key)?;
        clear_stack();
        Ok(Box::new(Noting(cipher)))
    }
}

/// And that of secp384r1: times 2^384, modulo the order of the curve, and also from the lowest byte on
fn montgomery(key: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let mut context = BigNumContext::new()?;
    let mut order = BigNum::new()?;
    EcGroup::from_curve_name(Nid::SECP384R1)?.order(&mut order, &mut context)?;
    let mut shifted = BigNum::new()?;
    shifted.lshift(&*BigNum::from_slice(key)?, 384)?;
    let mut scalar = BigNum::new()?;
    scalar.nnmod(&shifted, &order, &mut context)?;
    let mut scalar = scalar.to_vec_padded(48)?;
    scalar.reverse();
    Ok(scalar)
}

impl SupportedKxGroup for Noting<&'static dyn SupportedKxGroup> {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        self.0.start_exchange(buf)
    }

    fn complete_exchange(
        &self,
        peer_pub: &[u8],
        public_key: &mut Buf,
        shared_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        self.0
            .complete_exchange(peer_pub, public_key, shared_secret)
    }

    fn start_exchange_with_rng(
        &self,
        buf: Buf,
        rng: &mut FillRandom<'_>,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let exchange = self.0.start_exchange_with_rng(buf, &mut |bytes| {
            rng(bytes)?;
            note(PRIVATE_KEY, bytes);
            unwatched(|| {
                // As RustCrypto has it in memory: that of secp256r1 from the lowest byte on
                let turned: Vec<u8> = bytes.iter().rev().copied().collect();
                note(PRIVATE_KEY, &turned);
                if self.name() == NamedGroup::Secp384r1 {
                    note(PRIVATE_KEY, &montgomery(bytes).expect("a number"));
                }
            });
            Ok(())
        })?;
        clear_stack();
        Ok(Box::new(Noting(exchange)))
    }
}

impl ActiveKeyExchange for Noting<Box<dyn ActiveKeyExchange>> {
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        self.0.complete(peer_pub, out)?;
        clear_stack();
        note(PRE_MASTER, out);
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

impl Cipher for Noting<Box<dyn Cipher>> {
    fn encrypt(&mut self, data: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        self.0.encrypt(data, aad, nonce)?;
        clear_stack();
        Ok(())
    }

    fn decrypt(&mut self, data: &mut TmpBuf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        let result = self.0.decrypt(data, aad, nonce);
        clear_stack();
        result
    }
}
