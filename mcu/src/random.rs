//! NOT RANDOM: always the same numbers, so that each measurement is of the same handshake. A
//! device has to take them from its hardware, by way of the same trait.

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

static STATE: AtomicU32 = AtomicU32::new(0x9e37_79b9);

pub fn fill(bytes: &mut [u8]) {
    let mut x = STATE.load(Relaxed);
    for byte in bytes {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *byte = x as u8;
    }
    STATE.store(x, Relaxed);
}

#[cfg(feature = "psk-only")]
#[derive(Debug)]
pub struct Source;

#[cfg(feature = "psk-only")]
impl dtls_rs::crypto::SecureRandom for Source {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), dtls_rs::CryptoError> {
        fill(bytes);
        Ok(())
    }
}

/// What the `getrandom` crate calls, for the parts of `dtls-rs` that do not use its trait.
#[cfg(feature = "all-crypto")]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(to: *mut u8, length: usize) -> Result<(), u32> {
    // SAFETY: getrandom gives memory of this length, which is written here before it is read.
    let bytes = unsafe {
        to.write_bytes(0, length);
        core::slice::from_raw_parts_mut(to, length)
    };
    fill(bytes);
    Ok(())
}
