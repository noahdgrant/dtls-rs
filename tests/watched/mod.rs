//! Which blocks of the heap have a secret in them, the freed ones too.
//!
//! A block that is freed while somebody watches is kept as it is, and looked at in the end. So a secret is
//! also found in what was freed before anybody could know it. What is on the stack is not seen, and neither is
//! what C allocates.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::fmt;

use dtls::CryptoError;
use dtls::crypto::{Cipher, CryptoProvider, Dtls12CipherSuite, HashAlgorithm};
use dtls::crypto::{HmacProvider, SupportedDtls12CipherSuite};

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
        found.sort();
        found
    })
}

/// Give back what was freed, and forget all blocks and secrets.
pub fn forget() {
    unwatched(|| {
        SECRETS.with_borrow_mut(Vec::clear);
        for block in BLOCKS.take() {
            if block.is_freed {
                // SAFETY: `dealloc` has not done it.
                unsafe { System.dealloc(block.ptr, block.layout) }
            }
        }
    });
}

fn note(name: &str, secret: &[u8]) {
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

/// What the key of an HMAC is, by the label of what is made with it.
const LABELS: &[(&[u8], &str)] = &[
    (b"extended master secret", "pre-master secret"),
    (b"key expansion", "master secret"),
    (b"EXTRACTOR-dtls_srtp", "master secret"),
];

/// The outputs that are secret, by their label.
const OUTPUTS: &[(&[u8], &str)] = &[
    (b"key expansion", RECORD_KEYS),
    (b"EXTRACTOR-dtls_srtp", "keys for SRTP"),
];

/// Only these are still needed once the handshake is over.
pub const RECORD_KEYS: &str = "keys of the records";

fn has(data: &[u8], label: &[u8]) -> bool {
    data.windows(label.len()).any(|part| part == label)
}

/// A provider that notes each secret it is given.
pub fn noting(provider: &CryptoProvider) -> CryptoProvider {
    let suites_12 = provider.cipher_suites.iter().map(|suite| {
        let suite: &dyn SupportedDtls12CipherSuite = Box::leak(Box::new(Noting(*suite)));
        suite
    });
    CryptoProvider {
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
        // What starts with the label makes a value that is no secret itself (RFC 5246, section 5: `A(1)`).
        let output = OUTPUTS.iter().find(|(label, _)| {
            let is_first = data.starts_with(label);
            has(data, label) && !is_first
        });
        if let Some((_, name)) = output {
            for part in out[..len].chunks(PART) {
                note(name, part);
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
        self.0.create_cipher(key)
    }
}
