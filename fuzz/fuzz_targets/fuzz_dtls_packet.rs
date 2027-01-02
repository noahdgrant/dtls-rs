#![no_main]

//! Fuzz target for DTLS packet handling.
//!
//! This target exercises the main packet processing path in the DTLS engine.
//! It creates a DTLS instance and feeds it arbitrary byte sequences to find
//! parsing bugs, panics, or other issues in packet handling.

use libfuzzer_sys::fuzz_target;
use std::sync::Arc;
use std::time::Instant;

use dtls::{CachedCertificate, certificate};
use dtls::{Config, Dtls, MaxFragmentLength, MemorySessionStore, Output, SessionTicketKey};

fuzz_target!(|data: &[u8]| {
    // Generate a certificate once for the test instance
    let cert = match certificate::generate_self_signed_certificate() {
        Ok(c) => c,
        Err(_) => return, // Skip if certificate generation fails
    };

    let now = Instant::now();
    // With all extensions that are off by default
    let key = SessionTicketKey::new(Config::default().crypto_provider(), now).expect("a key");
    let config = Config::builder()
        .with_server_name("a.example")
        .alpn_protocols(&[b"coap", b"co"])
        .max_fragment_length(MaxFragmentLength::Bytes512)
        .cached_certificates(&[CachedCertificate::x509(&[&cert.certificate])])
        .keep_session(true)
        .session_store(Arc::new(MemorySessionStore::new(2)))
        .session_ticket_keys(std::slice::from_ref(&key));
    let config = Arc::new(config.build().expect("config"));

    // Test as server (default mode)
    // Servers can receive packets immediately
    {
        let mut dtls = Dtls::new_12(Arc::clone(&config), cert.clone(), now).expect("a certificate");
        // Ignore errors - we're looking for panics, not handling errors
        let _ = dtls.handle_packet(data);
    }

    // Test as client
    // Clients need handle_timeout called first to initialize
    {
        let mut dtls = Dtls::new_12(Arc::clone(&config), cert, now).expect("a certificate");
        dtls.set_active(true); // Switch to client mode

        // Initialize the client by calling handle_timeout to set up the random and other state
        let mut buf = vec![0u8; 2048];
        let _ = dtls.handle_timeout(now);

        // Drain any initial packets (ClientHello) with a limit to prevent infinite loops
        for _ in 0..10 {
            match dtls.poll_output(&mut buf) {
                Output::Timeout(_) => break,
                Output::Packet(_) => continue,
                _ => break,
            }
        }

        let _ = dtls.handle_packet(data);
    }
});
