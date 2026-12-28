//! What dtls-rs has to refuse, from a peer that does all else right. tests/checks.toml has the check
//! that each of these is for, and scripts/break-checks.py shows that they notice when it is gone.

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod dtls12;
mod dtls13;
#[path = "../peer/mod.rs"]
mod peer;

/// How a server selects SRTP with AEAD_AES_128_GCM (RFC 5764, section 4.1.1, and RFC 7714).
const SRTP_WITH_AES_128_GCM: [u8; 5] = [0, 2, 0, 7, 0];
