//! What dtls-rs has to refuse, from a peer that does all else right. tests/checks.toml has the check
//! that each of these is for, and scripts/break-checks.py shows that they notice when it is gone.

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod both_versions;
mod chain_algorithms;
mod dtls12;
mod dtls13;
mod hashes;
mod own_chain;
#[path = "../peer/mod.rs"]
mod peer;
mod provider;
mod srtp;
mod version_unknown;

/// How a server selects SRTP with AEAD_AES_128_GCM (RFC 5764, section 4.1.1, and RFC 7714).
const SRTP_WITH_AES_128_GCM: [u8; 5] = [0, 2, 0, 7, 0];

/// Whether each record is taken once, wherever it is in the replay window (RFC 6347, section
/// 4.1.2.6, and RFC 9147, section 4.5.1). `give` says if the data of the record with a number came
/// out, and has given none from `first` on yet.
fn assert_each_record_is_taken_once(first: u64, mut give: impl FnMut(u64) -> bool) {
    let mut newest = first;
    for ahead in [1, 2, 31, 32, 33, 62, 63, 64, 65, 200] {
        let before = newest;
        assert!(give(before), "a new record");
        assert!(!give(before), "the newest again");
        newest += ahead;
        assert!(give(newest), "one that is {ahead} ahead");
        assert!(!give(before), "one from {ahead} before the newest, again");
        newest += 1;
    }
    newest += 200;
    assert!(give(newest));
    for behind in (1..=70).chain([127, 128, 150]) {
        // The window has at least 32, and what is older may be new or not, so it is not taken.
        let is_taken = give(newest - behind);
        assert!(is_taken || behind >= 32, "a late one, {behind} behind");
        assert!(!give(newest - behind), "a late one, {behind} behind, again");
    }
    assert!(!give(first), "one that is long gone");
}
