#![no_main]

//! Any bytes as one of our certificates, which the application gives, and any list of the peer. And any bytes as
//! the certificate or raw public key of the peer.

extern crate alloc;

use dtls::{CertificateError, ConfigError, CryptoError};
use libfuzzer_sys::fuzz_target;
use own_chain::{Rule, check, check_format, check_format_of_peer};

// Before the module, which has it from the crate otherwise.
macro_rules! warn {
    ($($argument:tt)*) => {
        let _ = format!($($argument)*);
    };
}

/// That of the crate, with what is private there.
mod crypto {
    pub use dtls::crypto::*;

    pub fn is_uncompressed(point: &[u8]) -> bool {
        point.first() == Some(&4)
    }
}

// The modules are private, so this has them as its own.
#[allow(dead_code)]
#[path = "../../src/chain.rs"]
mod chain;
#[allow(dead_code)]
#[path = "../../src/own_chain.rs"]
mod own_chain;

/// What the module takes of the config.
pub struct Config {
    intermediates: Vec<Vec<u8>>,
}

impl Config {
    fn intermediates(&self) -> &[Vec<u8>] {
        &self.intermediates
    }

    fn sends_chain_not_listed(&self) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let [high, low, count, data @ ..] = data else {
        return;
    };
    let Some((listed, data)) = data.split_at_checked(usize::from(count % 8) * 2) else {
        return;
    };
    let len = usize::from(u16::from_be_bytes([*high, *low]));
    let (own, issuer) = data.split_at(len.min(data.len()));
    let config = Config {
        intermediates: vec![issuer.to_vec()],
    };
    let listed = listed.as_chunks().0;
    let [in_12, _, server_of_13] = [Rule::Dtls12, Rule::Client13, Rule::Server13]
        .map(|rule| check(rule, own, &config, listed));
    // What DTLS 1.2 lets through is all listed, so a server of DTLS 1.3 may send it.
    if in_12.is_ok() {
        assert!(!listed.is_empty() && server_of_13.is_ok());
    }
    if let Err(CertificateError::OwnCertificateNotRead(_)) = server_of_13 {
        panic!("a server of DTLS 1.3 goes on with it");
    }
    for is_raw in [false, true] {
        // What the peer may have is right for us too.
        if check_format_of_peer(own, is_raw).is_ok() {
            assert_eq!(check_format(own, is_raw), Ok(()));
        }
    }
});
