//! DTLS 1.2 and 1.3 for small devices and the servers they talk to.
//!
//! dtls-rs is a Sans‑IO state machine you embed into your own event loop: you feed incoming
//! datagrams, poll for outgoing records or timers, and wire up certificate
//! verification yourself. It does no I/O and gets the time from you.
//!
//! **It is not ready for production, and has not been audited.** DTLS 1.3 is experimental.
//! dtls-rs comes from dimpl, by Martin Algesten and contributors.
//!
//! # Goals
//! - **DTLS 1.2**: The handshake and record layer that LwM2M and CoAP need. DTLS 1.3 and the
//!   SRTP keys of WebRTC are there too.
//! - **Safety**: `forbid(unsafe_code)` throughout the crate.
//! - **Rust alone**: The `rust-crypto` provider has no C in it. The `aws-lc-rs` provider, which
//!   is still the default, compiles C.
//! - **Low overhead**: Tight control over allocations and buffers; Sans‑IO integration.
//!
//! ## Non‑goals
//! - **DTLS 1.0**
//! - **Async** (the crate is Sans‑IO and event‑loop agnostic)
//! - **no_std** without `alloc` (with `alloc`, see [no_std](#no_std))
//! - **RSA**
//! - **DHE**
//!
//! ## Version selection
//!
//! Four constructors control which DTLS version is used:
//! - [`Dtls::new_12`] — explicit DTLS 1.2 (certificate‑based)
//! - [`Dtls::new_12_psk`] — explicit DTLS 1.2 (PSK, no certificates)
//! - [`Dtls::new_13`] — explicit DTLS 1.3
//! - [`Dtls::new_auto`] — auto‑sense: the first
//!   incoming ClientHello determines the version (based on the
//!   `supported_versions` extension)
//!
//! [`Dtls12Client`] is only a DTLS 1.2 client, for devices with little flash: a program that
//! uses it instead of `Dtls` leaves out the servers and DTLS 1.3.
//!
//! # Cryptography surface
//! - **Cipher suites (TLS 1.2 over DTLS)**
//!   - `ECDHE_ECDSA_AES256_GCM_SHA384`
//!   - `ECDHE_ECDSA_AES128_GCM_SHA256`
//!   - `ECDHE_ECDSA_CHACHA20_POLY1305_SHA256`
//!   - `ECDHE_ECDSA_AES128_CCM_8` (`rust-crypto` provider only)
//! - **PSK cipher suites (TLS 1.2 over DTLS)**
//!   - `PSK_AES128_CCM_8` (`rust-crypto` provider only)
//!   - `ECDHE_PSK_CHACHA20_POLY1305_SHA256`
//! - **CBC cipher suites (TLS 1.2 over DTLS)**: with the `cbc` feature, off by default
//!   - `ECDHE_ECDSA_AES128_CBC_SHA256`
//!   - `PSK_AES128_CBC_SHA256`
//! - **Cipher suites (TLS 1.3 over DTLS)**
//!   - `TLS_AES_128_GCM_SHA256`
//!   - `TLS_AES_256_GCM_SHA384`
//!   - `TLS_CHACHA20_POLY1305_SHA256`
//! - **AEAD**: AES‑GCM 128/256, ChaCha20‑Poly1305, AES‑128‑CCM‑8.
//! - **Key exchange**: ECDHE (P‑256/P‑384), X25519
//! - **Post-quantum key exchange**: Both built-in providers support
//!   X25519MLKEM768 for DTLS 1.3. Explicit DTLS 1.3 clients send their
//!   preferred share immediately, fragmenting the ClientHello as needed. Auto
//!   clients send a classical share and offer the hybrid group for
//!   HelloRetryRequest. Servers first look for a mutually supported
//!   post-quantum group in server preference order. They use its share
//!   immediately when present or request it even if a classical share is ready.
//!   With no shared post-quantum group, servers accept the first usable
//!   classical share in client order, requesting their first shared classical
//!   group only if needed. An explicit `ConfigBuilder::kx_groups` list sets
//!   preference order within these rules; omitting the hybrid group disables
//!   it. Certificate signatures remain ECDSA.
//! - **Signatures**: ECDSA P‑256/SHA‑256, ECDSA P‑384/SHA‑384
//! - **DTLS‑SRTP**: Exports keying material for `SRTP_AEAD_AES_256_GCM`,
//!   `SRTP_AEAD_AES_128_GCM`, and `SRTP_AES128_CM_SHA1_80` ([RFC 5764], [RFC 7714]),
//!   if the application asks for them with [`ConfigBuilder::srtp_profiles`].
//! - **Extended Master Secret** ([RFC 7627]) is negotiated and enforced (DTLS 1.2).
//!
//! ## Certificate model
//! Use `ConfigBuilder::intermediates` to send a chain in issuer order after the leaf.
//! The peer receives one `Output::Intermediate` per intermediate in reverse wire
//! order, followed by
//! [`Output::PeerCert`] with the peer's leaf
//! certificate (DER). They come once the peer has proven that it has the private key of
//! that certificate, and before `Output::Connected`: none come if its signature is wrong, or
//! if the session ends before. The crate uses that certificate to verify DTLS
//! handshake messages, but it does not perform any PKI validation. Your
//! application is responsible for validating the peer certificate according to
//! your policy (fingerprint, chain building, name/EKU checks, pinning, etc.).
//!
//! The peer is told that its certificates can be signed with the two ECDSA algorithms of the handshake. If your
//! application can check others, such as those of an authority with an RSA key, it says so with
//! `ConfigBuilder::with_chain_signature_algorithms` or `PeerVerifier::chain_signature_algorithms`.
//!
//! ## Raw public keys
//! `Dtls::new_12_with_credentials` is a DTLS 1.2 endpoint with a raw
//! public key ([RFC 7250]), a certificate, or both. The two ends agree on what each of them shows.
//! Your `PeerVerifier` decides whether to trust the peer, during the handshake:
//! it only ends as connected if the verifier trusts the peer, and the peer proved that it has the
//! private key. The default verifier methods trust nobody.
//!
//! A client can say which server it wants, by its DNS name (Server Name Indication, [RFC 6066]):
//! `ConfigBuilder::with_server_name`, or `Credentials::with_server_name` for one of these endpoints.
//! The server gets it from `Dtls::server_name`, and `PskResolver::resolve_for_server` gets it to look up a key.
//!
//! A client with little memory can ask for smaller records: `ConfigBuilder::max_fragment_length`, of the same RFC.
//! In DTLS 1.2 a server agrees to it.
//!
//! The two can agree on the protocol that they speak (ALPN, [RFC 7301]): `ConfigBuilder::alpn_protocols` and
//! `Dtls::alpn_protocol`. A server ends the handshake with a client that has none of its protocols.
//!
//! A client that knows the certificate or key of its server already can say so, and the server then sends only a hash
//! of it ([RFC 7924]): `ConfigBuilder::cached_certificates`. A server does this by itself, in DTLS 1.2.
//!
//! A client of DTLS 1.2 can send a server the URL of its certificate in place of the certificate, if the server takes
//! that (RFC 6066, section 5): `ConfigBuilder::client_certificate_url`. A server of dtls-rs does not, as it has no way
//! to get anything from there.
//!
//! `ConfigBuilder::intermediates` go with the certificate, and not with a raw public key.
//! The `PeerVerifier` gets the whole chain of the peer. dtls-rs does not check that it leads anywhere.
//!
//! ## Session resumption
//! In DTLS 1.2 a client can go on with the session of an earlier connection ([RFC 5246], section 7.3). That takes
//! fewer and smaller messages, and no public-key cryptography. Both ends have to turn it on: a client with
//! `ConfigBuilder::keep_session`, `Dtls::session` and `Dtls::resume`, and a server with
//! `ConfigBuilder::session_store`, which keeps the sessions itself, or `ConfigBuilder::session_ticket_keys`, with
//! which each client keeps its own as a ticket ([RFC 5077]). Sessions are in memory only, and for a day at most.
//!
//! ## CBC cipher suites
//! Some endpoints must have a suite with CBC for old peers, as the servers of LwM2M do. The `cbc` feature adds
//! two, with AES-128 and HMAC-SHA256. They stay off until `ConfigBuilder::dtls12_cipher_suites` names them.
//! A server takes any other suite that it has in common with the client first. A client offers them last, and
//! cannot tell a server that picks one in place of a better one from a server that has nothing else.
//!
//! Encrypt-then-MAC ([RFC 7366]) is used if both sides have it. Without it, padding and MAC are checked
//! by code that is written with no branch and no memory access that depends on them, against attacks such as
//! Lucky Thirteen ([RFC 7457], section 2.4). A compiler does not guarantee that it stays so: the
//! documentation of `dtls12_cipher_suites` says what is not promised.
//!
//! ## Sans‑IO integration model
//! Drive the engine with three calls:
//! - [`Dtls::handle_packet`] — feed an entire
//!   received UDP datagram.
//! - [`Dtls::poll_output`] — drain pending output:
//!   DTLS records, timers, events.
//! - [`Dtls::handle_timeout`] — trigger
//!   retransmissions/time‑based progress.
//!
//! The output is an [`Output`] enum with borrowed
//! references into your provided buffer:
//! - `Packet(&[u8])`: send on your UDP socket
//! - `BufferTooSmall { needed }`: resize the poll buffer and retry
//! - `Timeout(Instant)`: schedule a timer and call `handle_timeout` at/after it
//! - `Connected`: handshake complete
//! - `Intermediate(&[u8])`: peer intermediates (DER), in reverse wire order
//! - `PeerCert(&[u8])`: peer leaf certificate (DER) — validate in your app
//! - `PeerRawPublicKey(&[u8])`: raw public key of the peer (DER), which your `PeerVerifier` trusts
//! - `KeyingMaterial(KeyingMaterial, SrtpProfile)`: DTLS‑SRTP export
//! - `ApplicationData(&[u8])`: plaintext received from peer
//! - `CloseNotify`: peer sent a `close_notify` alert (graceful shutdown)
//! - `HelloRefused(SecurityError)`: a ClientHello was refused, and the server waits for another
//!
//! `Dtls::poll_alert` gives the alerts of the peer, also those that end nothing. Those that anyone can
//! forge end no handshake, unless `ConfigBuilder::ignore_unprotected_alerts` is false.
//!
//! A server for many clients can look at their hellos before it makes a `Dtls`: `verify_client_hello`
//! checks the cookie, or refuses the client, and keeps nothing. `Dtls::handle_client_hello` starts a
//! session with a hello that has a good cookie.
//!
//! # Error handling
//!
//! Every `Error` returned by the public API
//! ([`handle_packet`][handle_packet], [`handle_timeout`][handle_timeout],
//! `send_application_data`, and `close`) but two is **fatal**: the connection
//! is no longer usable. There may still be an alert that tells the peer, so poll
//! until [`Output::Timeout`] and send what comes. Then drop the `Dtls` instance,
//! and start a fresh handshake if you still need a connection.
//!
//! In DTLS 1.2, nothing protects the messages of a handshake before the keys are
//! in use. So whoever can send with the address of the peer can end a handshake
//! with a message that is wrong. The application then begins a new one.
//!
//! A server that asks for cookies ([`ConfigBuilder::use_server_cookie`]) has no handshake until a client
//! has shown its cookie. So a ClientHello that it refuses before that is no error. The client gets an
//! alert, the application gets [`Output::HelloRefused`], and the server waits for another.
//!
//! The session goes on after these:
//!
//! - [`Error::RecordTooLarge`] of `send_application_data`: nothing was sent.
//! - [`Error::TransmitQueueFull`]: poll until [`Output::Timeout`], and there is
//!   room again. Then call [`handle_timeout`][handle_timeout] at the time it
//!   gives, which sends what is left of a handshake. Application data that did
//!   not fit was not sent.
//!
//! Transient, non‑fatal conditions inherent to running over an unreliable
//! transport — malformed datagrams, replayed or out‑of‑window records, and
//! other parser noise — are handled internally and never surface as an
//! `Error`. Such packets are discarded (logged at `debug!`) while the
//! connection keeps running. You therefore never need to distinguish
//! "retry" from "give up": any `Error` but those two means give up on this
//! connection.
//!
//! # Example (Sans‑IO loop)
//!
//! ```rust,no_run
//! # #[cfg(feature = "rcgen")]
//! # {
//! use std::sync::Arc;
//! use std::time::Instant;
//!
//! use dtls::{certificate, Config, Dtls, Output};
//!
//! // Stub I/O to keep the example focused on the state machine
//! enum Event { Udp(Vec<u8>, Instant), Timer(Instant) }
//! fn wait_next_event(_next_wake: Option<Instant>) -> Event {
//!     Event::Udp(Vec::new(), Instant::now())
//! }
//! fn send_udp(_bytes: &[u8]) {}
//!
//! fn example_event_loop(mut dtls: Dtls) -> Result<(), dtls::Error> {
//!     let mut next_wake: Option<Instant> = None;
//!     let mut received_packet: Option<Vec<u8>> = None;
//!     loop {
//!         // Drain engine output until we have to wait for I/O or a timer
//!         let mut out_buf = vec![0u8; 2048];
//!         loop {
//!             match dtls.poll_output(&mut out_buf) {
//!                 Output::Packet(p) => send_udp(p),
//!                 Output::BufferTooSmall { needed } => {
//!                     out_buf.resize(needed, 0);
//!                 }
//!                 Output::Timeout(t) => { next_wake = Some(t.into()); break; }
//!                 Output::Connected => {
//!                     // DTLS established — application may start sending
//!                 }
//!                 Output::Intermediate(_der) => {
//!                     // Save this intermediate for validation at PeerCert.
//!                 }
//!                 Output::PeerCert(_der) => {
//!                     // Inspect peer leaf certificate if desired
//!                 }
//!                 Output::KeyingMaterial(_km, _profile) => {
//!                     // Provide to SRTP stack
//!                 }
//!                 Output::ApplicationData(_data) => {
//!                     // Deliver plaintext to application
//!                 }
//!                 Output::CloseNotify => {
//!                     // Peer initiated graceful shutdown — leave the event loop
//!                     return Ok(());
//!                 }
//!                 Output::NewHandshakeDue => {
//!                     // Make a new session with the peer, then close this one
//!                 }
//!                 _ => {}
//!             }
//!         }
//!
//!         if let Some(packet) = received_packet.take() {
//!             dtls.handle_packet(&packet)?;
//!             continue;
//!         }
//!
//!         // Block waiting for either UDP input or the scheduled timeout
//!         match wait_next_event(next_wake) {
//!             Event::Udp(pkt, now) => {
//!                 dtls.handle_timeout(now)?;
//!                 received_packet = Some(pkt);
//!             }
//!             Event::Timer(now) => dtls.handle_timeout(now)?,
//!         }
//!     }
//! }
//!
//! fn mk_dtls_client() -> Dtls {
//!     let cert = certificate::generate_self_signed_certificate().unwrap();
//!     let cfg = Arc::new(Config::default());
//!     let mut dtls = Dtls::new_12(cfg, cert, Instant::now()).expect("a certificate");
//!     dtls.set_active(true); // client role
//!     dtls
//! }
//!
//! // Putting it together
//! let dtls = mk_dtls_client();
//! let _ = example_event_loop(dtls);
//! # }
//! ```
//!
//! # Example (PSK client)
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use std::time::Instant;
//!
//! use dtls::{Config, Dtls, PskResolver};
//!
//! struct MyPsk;
//!
//! impl PskResolver for MyPsk {
//!     fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
//!         if identity == b"device-01" {
//!             Some(b"shared-secret-key".to_vec())
//!         } else {
//!             None
//!         }
//!     }
//! }
//!
//! let config = Arc::new(
//!     Config::builder()
//!         .with_psk_client(b"device-01".to_vec(), Arc::new(MyPsk))
//!         .build()
//!         .unwrap(),
//! );
//!
//! let mut dtls = Dtls::new_12_psk(config, Instant::now());
//! dtls.set_active(true); // client role
//! ```
//!
//! ### no_std
//! Without the default `std` feature, dtls-rs is `no_std` with `alloc`. It builds for bare-metal targets
//! such as `thumbv7em-none-eabi` and `riscv32imc-unknown-none-elf` with the `rust-crypto` provider
//! (`aws-lc-rs` and `rcgen` need `std`).
//! So `default-features = false` is a `no_std` build: add the `std` feature to keep the standard
//! library (e.g. `features = ["std", "rust-crypto"]`).
//! - **Time**: make [`Instant`] values from your own monotonic clock with `Instant::from_micros`. With
//!   `std`, they convert to and from `std::time::Instant`.
//! - **Randomness**: the `rust-crypto` provider gets random bytes through `getrandom`. On bare metal,
//!   the program supplies getrandom's custom backend (e.g. a hardware RNG).
//! - **`Arc`**: [`Arc`] is the standard `Arc` wherever the target has atomic compare-and-swap. On
//!   targets without it (e.g. riscv32imc, thumbv6m) it is `portable-atomic-util`'s, and the program
//!   picks how `portable-atomic` gets its atomics. That `Arc` doesn't coerce to `Arc<dyn Trait>` by
//!   itself: make a PSK resolver with `Arc::from(Box::new(r) as Box<dyn PskResolver>)`.
//! - **Default provider**: `CryptoProvider::install_default` needs the `critical-section` feature
//!   (and an implementation from the program). Otherwise, pass the provider to
//!   `ConfigBuilder::with_crypto_provider`, or rely on the compiled-in `rust-crypto` one.
//! - **DTLS 1.2**: without a wall clock, the `gmt_unix_time` bytes of the hello random are random.
//!
//! ### MSRV
//! Rust 1.89.0
//!
//! ### Status
//! - Session resumption is only for DTLS 1.2.
//! - Connection ID ([RFC 9146]) is not implemented.
//! - Renegotiation is not implemented. A DTLS 1.2 peer that asks for one is told so, and the session goes on.
//!
//! [handle_packet]: Dtls::handle_packet
//! [handle_timeout]: Dtls::handle_timeout
//! [RFC 5077]: https://www.rfc-editor.org/rfc/rfc5077
//! [RFC 5246]: https://www.rfc-editor.org/rfc/rfc5246
//! [RFC 5764]: https://www.rfc-editor.org/rfc/rfc5764
//! [RFC 7714]: https://www.rfc-editor.org/rfc/rfc7714
//! [RFC 6066]: https://www.rfc-editor.org/rfc/rfc6066
//! [RFC 7301]: https://www.rfc-editor.org/rfc/rfc7301
//! [RFC 7924]: https://www.rfc-editor.org/rfc/rfc7924
//! [RFC 7250]: https://www.rfc-editor.org/rfc/rfc7250
//! [RFC 7627]: https://www.rfc-editor.org/rfc/rfc7627
//! [RFC 7366]: https://www.rfc-editor.org/rfc/rfc7366
//! [RFC 7457]: https://www.rfc-editor.org/rfc/rfc7457
//! [RFC 9146]: https://www.rfc-editor.org/rfc/rfc9146
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(clippy::all)]
#![allow(unknown_lints)]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

extern crate alloc;
#[macro_use]
extern crate log;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::buffer::Buf;

// Shared types used by both DTLS versions
mod types;
pub use types::{
    CompressionMethod, ContentType, HashAlgorithm, MaxFragmentLength, NamedGroup, ProtocolVersion,
    Sequence, SignatureAlgorithm,
};

// DTLS version-specific modules
mod dtls12;
mod dtls13;
mod failure;

use dtls12::{Client as Client12, Server as Server12};
use dtls13::{Client as Client13, Server as Server13};

use alert::AlertQueue;
use auto::ClientPending;

mod dtls12_client;
pub use dtls12_client::{Dtls12Client, PskClient};

mod auto;
#[cfg(feature = "std")]
mod time_tricks;

mod instant;
pub use instant::Instant;
mod sync;
pub use sync::Arc;

pub(crate) mod buffer;
mod window;

mod util;

mod error;
pub(crate) use error::InternalError;
pub use error::{
    CertificateError, ConfigError, CryptoError, CryptoOperation, CryptoProviderValidationError,
    Error, InvalidStateError, PskError, SecurityError, TimeoutError, UnexpectedMessageError,
};

mod config;
pub use config::{Config, ConfigBuilder, Psk, PskResolver};

mod alert;
mod alpn;
mod cached_info;
mod certificate_url;
pub use alert::ReceivedAlert;
pub use cached_info::CachedCertificate;
pub use certificate_url::ClientCertificateUrl;

mod chain;
mod client_hello;
mod own_chain;
pub use client_hello::{HelloVerdict, VerifiedClientHello, verify_client_hello};

mod credentials;
pub use credentials::{CertificateType, Credentials, PeerRejected, PeerVerifier};

mod session;
mod ticket;
#[cfg(feature = "std")]
pub use session::MemorySessionStore;
pub use session::{Session, SessionStore};
pub use ticket::SessionTicketKey;

#[cfg(feature = "rcgen")]
pub mod certificate;

pub mod crypto;

pub use crypto::{KeyingMaterial, SrtpProfile};

mod timer;

mod flight;
mod queue;
mod reassembly;
mod records;
mod transcript;

// Parts of messages that both versions have
mod id;
mod wrapped;

mod rng;
pub(crate) use rng::SeededRng;

/// Certificate and private key pair.
#[derive(Clone)]
pub struct DtlsCertificate {
    /// Certificate in DER format.
    pub certificate: Vec<u8>,
    /// Private key in DER format.
    pub private_key: Vec<u8>,
}

impl fmt::Debug for DtlsCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsCertificate")
            .field("certificate", &self.certificate.len())
            .field("private_key", &self.private_key.len())
            .finish()
    }
}

/// Sans-IO DTLS endpoint (client or server).
///
/// New instances start in the **server role**. Call
/// [`set_active(true)`](Self::set_active) to switch to client before
/// the handshake begins.
///
/// Drive the state machine with [`handle_packet`](Self::handle_packet),
/// [`poll_output`](Self::poll_output), and
/// [`handle_timeout`](Self::handle_timeout).
pub struct Dtls {
    inner: Option<Inner>,
    /// What came before a session of [`Dtls::new_auto`] knew the version.
    early_alerts: AlertQueue,
}

/// Each in a box, so that a session takes no more than its own version and role need, and only the pointer
/// moves when it turns into another one.
enum Inner {
    Client12(Box<Client12>),
    Server12(Box<Server12>),
    Client13(Box<Client13>),
    Server13(Box<Server13>),
    ClientPending(Box<ClientPending>),
}

/// Why there can be a session of one version from that of both.
const READ: &str = "`Dtls::new_auto` has read the key";

/// A version only counts with a cipher suite of it (RFC 8446, section 4.2.1).
fn has_dtls13(config: &Config) -> bool {
    config.dtls13_cipher_suites().next().is_some()
}

fn is_dtls12_psk_only(config: &Config) -> bool {
    if has_dtls13(config) {
        return false;
    }

    let mut suites = config.dtls12_cipher_suites().map(|cs| cs.suite());
    suites
        .next()
        .is_some_and(|first| first.is_psk() && suites.all(|s| s.is_psk()))
}

impl Dtls {
    fn with(inner: Inner) -> Self {
        Self {
            inner: Some(inner),
            early_alerts: AlertQueue::default(),
        }
    }

    /// Create a new DTLS 1.2 instance in the server role.
    ///
    /// Call [`set_active(true)`](Self::set_active) to switch to client
    /// before the handshake begins. The `now` parameter seeds the internal
    /// time tracking for timeouts and retransmissions.
    ///
    /// During the handshake, the peer's leaf certificate is surfaced via
    /// [`Output::PeerCert`], once the peer has proven that it has the private key.
    /// It is up to the application to validate that certificate according to its
    /// security policy.
    ///
    /// Only for an application that has DTLS 1.2 and nothing else. One that takes both versions at
    /// one address uses [`new_auto`](Self::new_auto): only then does each side notice if both have
    /// DTLS 1.3 and somebody between them made them take 1.2 (RFC 8446, section 4.1.3).
    ///
    /// # Errors
    ///
    /// If the private key cannot be read, or if the certificate has a key usage without digitalSignature: its key
    /// must not sign the handshake then (RFC 5280, section 4.2.1.3). Also if the point of its key is compressed, as
    /// DTLS 1.2 has only uncompressed ones (RFC 8422, sections 5.1.2 and 5.6).
    ///
    /// And if the [`intermediates`](ConfigBuilder::intermediates) are not in order, or a certificate is not of version 3
    /// (RFC 5246, section 7.4.2).
    pub fn new_12(
        config: Arc<Config>,
        certificate: DtlsCertificate,
        now: impl Into<Instant>,
    ) -> Result<Self, Error> {
        own_chain::check_for_12(&certificate.certificate, &config)?;
        let server = Server12::new(config, certificate, now.into())?;
        Ok(Self::with(Inner::Server12(Box::new(server))))
    }

    /// Create a new DTLS 1.2 instance with [`Credentials`], in the server role.
    ///
    /// Call [`set_active(true)`](Self::set_active) to switch to client
    /// before the handshake begins.
    ///
    /// The credentials say whom to trust, so [`Output::Connected`] means that the peer is
    /// trusted and has proved that it has the private key. What it showed of itself comes
    /// before, in [`Output::PeerCert`] or [`Output::PeerRawPublicKey`]. A server with
    /// [`require_client_certificate`](ConfigBuilder::require_client_certificate) set to
    /// `false` does not ask, and then neither comes.
    ///
    /// If the peer is refused, or its signature is wrong, the call that found out returns an
    /// error. The alert that tells the peer is then still to be sent: poll once more until
    /// [`Output::Timeout`].
    ///
    /// Fails if a private key cannot be read, if a raw public key is not one or not that of its
    /// private key, if the certificate has a key usage without digitalSignature, if the point of a public key is
    /// compressed (RFC 8422, sections 5.1.2 and 5.6), if the certificates are not in order or not of version 3 (RFC
    /// 5246, section 7.4.2), and if there is no key and no certificate.
    pub fn new_12_with_credentials(
        config: Arc<Config>,
        credentials: Credentials,
        now: impl Into<Instant>,
    ) -> Result<Self, Error> {
        let server = Server12::with_credentials(config, credentials, now.into())?;
        Ok(Self::with(Inner::Server12(Box::new(server))))
    }

    /// Create a new DTLS 1.2 PSK-only instance (no certificate).
    ///
    /// Call [`set_active(true)`](Self::set_active) to switch to client
    /// before the handshake begins. The `config` must have a
    /// [`PskResolver`] configured, and for clients a PSK identity
    /// via [`ConfigBuilder::with_psk_client`](ConfigBuilder).
    ///
    /// Panics if `config` has no PSK configured. Without PSK data the
    /// PSK suite filter would leave zero negotiable suites, so failing
    /// fast at construction is preferable to a late handshake error.
    pub fn new_12_psk(config: Arc<Config>, now: impl Into<Instant>) -> Self {
        let now = now.into();
        assert!(
            config.psk().is_some(),
            "Dtls::new_12_psk requires a PSK configuration; \
             set one via ConfigBuilder::with_psk_client or with_psk_server"
        );
        let inner = Inner::Server12(Box::new(Server12::new_psk(config, now)));
        Self::with(inner)
    }

    /// Create a new DTLS 1.3 instance in the server role.
    ///
    /// Call [`set_active(true)`](Self::set_active) to switch to client
    /// before the handshake begins.
    ///
    /// During the handshake, the peer's leaf certificate is surfaced via
    /// [`Output::PeerCert`], once the peer has proven that it has the private key.
    /// It is up to the application to validate that certificate according to its
    /// security policy.
    ///
    /// # Errors
    ///
    /// If the private key cannot be read, or if the certificate has a key usage without digitalSignature: its key
    /// must not sign the handshake then (RFC 5280, section 4.2.1.3).
    pub fn new_13(
        config: Arc<Config>,
        certificate: DtlsCertificate,
        now: impl Into<Instant>,
    ) -> Result<Self, Error> {
        let server = Server13::new(config, certificate, now.into())?;
        Ok(Self::with(Inner::Server13(Box::new(server))))
    }

    /// Create a new DTLS instance that auto‑senses the version.
    ///
    /// **Server role** (default): starts as a DTLS 1.3 server. If the
    /// peer's ClientHello does not offer DTLS 1.3 in `supported_versions`,
    /// the server automatically falls back to DTLS 1.2, once the hello has
    /// its cookie ([`ConfigBuilder::use_server_cookie`]).  In DTLS 1.2 it
    /// also takes the pre-shared keys of its configuration.  This handles
    /// fragmented ClientHellos (e.g. with post-quantum key shares)
    /// correctly because the DTLS 1.3 engine performs full reassembly
    /// before inspecting extensions.
    ///
    /// **Client role** ([`set_active(true)`](Self::set_active)): the
    /// instance sends a hybrid ClientHello compatible with both DTLS 1.2
    /// and 1.3 servers and forks into the correct handshake once the
    /// server responds. Its key share is of a classical group.
    /// If there can be no such ClientHello, the next [`handle_timeout`](Self::handle_timeout) gives the
    /// error, and the session is over.
    /// If the configuration only enables PSK DTLS 1.2
    /// suites, `new_auto` delegates to the DTLS 1.2 PSK state machine.
    ///
    /// A version only counts with a cipher suite of it (RFC 8446, section 4.2.1). Without one of DTLS 1.3
    /// ([`ConfigBuilder::dtls13_cipher_suites`]), a client is one of DTLS 1.2, as [`new_12`](Self::new_12)
    /// makes it, and a server takes 1.2 from a client that offers both. Without one of DTLS 1.2
    /// ([`ConfigBuilder::dtls12_cipher_suites`]), a client is one of DTLS 1.3, as [`new_13`](Self::new_13)
    /// makes it. Then its first key share is of the first group, which can be the large X25519MLKEM768. Suites
    /// with a pre-shared key or CBC do not count for that, as a client that offers both versions has none.
    ///
    /// Two sides that both have DTLS 1.3 do not connect with 1.2. A server that takes 1.2 says in its
    /// random that it has 1.3, and a client then ends the handshake with [`SecurityError::Downgrade`]
    /// (RFC 8446, section 4.1.3).
    ///
    /// # Errors
    ///
    /// If the private key cannot be read, or if the certificate has a key usage without digitalSignature: its key
    /// must not sign the handshake then (RFC 5280, section 4.2.1.3).
    ///
    /// With a suite of DTLS 1.2 that has a certificate, also if the point of the key is compressed (RFC 8422, sections
    /// 5.1.2 and 5.6), if the [`intermediates`](ConfigBuilder::intermediates) are not in order, or if a certificate is
    /// not of version 3 (RFC 5246, section 7.4.2).
    pub fn new_auto(
        config: Arc<Config>,
        certificate: DtlsCertificate,
        now: impl Into<Instant>,
    ) -> Result<Self, Error> {
        let now = now.into();
        let inner = if is_dtls12_psk_only(config.as_ref()) {
            Inner::Server12(Box::new(Server12::new_psk(config, now)))
        } else {
            if certificate.certificate.is_empty() {
                return Err(CertificateError::NoCredentials.into());
            }
            // Only a session of DTLS 1.2 needs that.
            let has_12 = config.dtls12_cipher_suites().any(|cs| !cs.suite().is_psk());
            if has_12 {
                own_chain::check_for_12(&certificate.certificate, &config)?;
            }
            Inner::Server13(Box::new(Server13::new_auto(config, certificate, now)?))
        };
        Ok(Self::with(inner))
    }

    /// Returns the negotiated DTLS protocol version.
    ///
    /// Returns `None` for auto-sense instances that have not yet completed
    /// version negotiation (i.e. still in a `Pending` state). For a server that is
    /// so until a hello has its cookie, or until the first one if
    /// [`ConfigBuilder::use_server_cookie`] is false.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        match self.inner.as_ref()? {
            Inner::Client12(_) | Inner::Server12(_) => Some(ProtocolVersion::DTLS1_2),
            Inner::Client13(_) => Some(ProtocolVersion::DTLS1_3),
            Inner::Server13(s) => {
                // Still waiting for a complete ClientHello
                if s.is_auto_mode() {
                    None
                } else {
                    Some(ProtocolVersion::DTLS1_3)
                }
            }
            Inner::ClientPending(_) => None,
        }
    }

    /// The DNS name of the server that the client asked for, for a server.
    ///
    /// It is there once the client's hello was taken, if the client sent a name (RFC 6066,
    /// section 3). Nothing is known of the client then, so it can be any name.
    /// [`ConfigBuilder::with_server_name`] is how a client sends it, or
    /// [`Credentials::with_server_name`].
    ///
    /// A name that is malformed ends the handshake. An IP address is not allowed as a name, but
    /// some clients send one: it counts as no name.
    ///
    /// Always `None` for a client.
    pub fn server_name(&self) -> Option<&str> {
        match self.inner.as_ref()? {
            Inner::Server12(server) => server.server_name(),
            Inner::Server13(server) => server.server_name(),
            _ => None,
        }
    }

    /// The most content that a record has in this session, if the two have agreed on a size (RFC 6066, section 4).
    ///
    /// It is there once the hello of the peer was taken, and holds for both directions. It is then the most that
    /// [`send_application_data`](Self::send_application_data) takes too. A client asks for it with
    /// [`ConfigBuilder::max_fragment_length`]. A server of DTLS 1.3 never agrees to one.
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        match self.inner.as_ref()? {
            Inner::Client12(client) => client.max_fragment_length(),
            Inner::Server12(server) => server.max_fragment_length(),
            Inner::Client13(client) => client.max_fragment_length(),
            _ => None,
        }
    }

    /// The protocol that the two have agreed to speak over this session, by its name (RFC 7301).
    ///
    /// It is there once the hello of the peer was taken, if both ends have
    /// [`ConfigBuilder::alpn_protocols`]. It is only sure at [`Output::Connected`]. It is `None` if the peer does
    /// not have the extension: whether to go on then is up to the application.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self.inner.as_ref()? {
            Inner::Client12(client) => client.alpn_protocol(),
            Inner::Server12(server) => server.alpn_protocol(),
            Inner::Client13(client) => client.alpn_protocol(),
            Inner::Server13(server) => server.alpn_protocol(),
            Inner::ClientPending(_) => None,
        }
    }

    /// The session of a DTLS 1.2 client, for [`resume`](Self::resume) of the next one.
    ///
    /// It is there from [`Output::Connected`] on, if [`ConfigBuilder::keep_session`] is set and the server keeps
    /// it too. It stays after the connection has ended, unless that has failed: then the session is not good for
    /// another one any more, and neither is a clone of it (RFC 5246, section 7.2.2). Nor is it there once it is too
    /// old. Drop a clone of it at [`Session::ends_at`].
    ///
    /// Without a [`PeerVerifier`], take it only if the certificates of [`Output::PeerCert`] are right.
    pub fn session(&self) -> Option<Session> {
        match self.inner.as_ref()? {
            Inner::Client12(client) => client.session(),
            _ => None,
        }
    }

    /// Ask the server to go on with this session, in place of a full handshake (RFC 5246, section 7.3).
    ///
    /// It is for a client that has DTLS 1.2 only, after [`set_active`](Self::set_active) and before the first
    /// [`handle_timeout`](Self::handle_timeout). Gives whether the server will be asked. If not, or if the
    /// server does not go on with it, the handshake is a full one: [`is_resumed`](Self::is_resumed) says which
    /// it was.
    ///
    /// The server is only asked if all is as it was. The session is not older than
    /// [`ConfigBuilder::session_lifetime`], and none of its connections has failed. The configuration still has
    /// its cipher suite, and the same own identity, server name and
    /// [`max_fragment_length`](ConfigBuilder::max_fragment_length). The [`PskResolver`] has the same key, or
    /// the [`PeerVerifier`] still trusts the server. Without a verifier the certificates come again as
    /// [`Output::PeerCert`], for the application to look at.
    ///
    /// A session with a ticket is left out, and the handshake is a full one, if the ClientHello does not fit in one
    /// datagram of the [`mtu`](ConfigBuilder::mtu) with it.
    ///
    /// If the handshake fails, begin the next one without a session.
    pub fn resume(&mut self, session: &Session) -> bool {
        match self.inner.as_mut() {
            Some(Inner::Client12(client)) => client.resume(session),
            _ => false,
        }
    }

    /// Whether this connection goes on with a session of an earlier one.
    ///
    /// It is there from [`Output::Connected`] on, for both ends of DTLS 1.2.
    pub fn is_resumed(&self) -> bool {
        match self.inner.as_ref() {
            Some(Inner::Client12(client)) => client.is_resumed(),
            Some(Inner::Server12(server)) => server.is_resumed(),
            _ => false,
        }
    }

    /// The name that the [`PeerVerifier`] gave the peer, of a DTLS 1.2 session with [`Credentials`].
    ///
    /// It is there from [`Output::Connected`] on, when the peer has proved who it is.
    pub fn peer_name(&self) -> Option<&str> {
        match self.inner.as_ref()? {
            Inner::Client12(client) => client.peer_name(),
            Inner::Server12(server) => server.peer_name(),
            _ => None,
        }
    }

    /// The identity of the pre-shared key that the client of a DTLS 1.2 server has.
    ///
    /// It is there from [`Output::Connected`] on, when the client has proved that it has the key.
    /// `None` for a client that has shown a certificate or a raw public key, and if we are the client.
    pub fn peer_psk_identity(&self) -> Option<&[u8]> {
        match self.inner.as_ref()? {
            Inner::Server12(server) => server.peer_psk_identity(),
            _ => None,
        }
    }

    /// The random of the client in a DTLS 1.2 handshake: our own if we are the client.
    ///
    /// A client has it after the first [`handle_timeout`](Self::handle_timeout), and a server once it has
    /// taken the client's hello. Always `None` with DTLS 1.3, and until the version is known.
    pub fn client_random(&self) -> Option<[u8; 32]> {
        let random = match self.inner.as_ref()? {
            Inner::Client12(client) => client.client_random(),
            Inner::Server12(server) => server.client_random(),
            _ => None,
        };
        random.map(|random| random.bytes)
    }

    /// Return true while DTLS shutdown is in progress.
    ///
    /// This becomes true after local shutdown starts, or while a received
    /// `close_notify` still needs to be reported by
    /// [`poll_output`](Self::poll_output). Callers should continue polling
    /// until this returns false or [`is_closed`](Self::is_closed) returns true.
    ///
    /// Pending auto-sense handshakes close immediately when `close()` is called.
    pub fn is_closing(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return false;
        };

        match inner {
            Inner::Client12(client) => client.is_closing(),
            Inner::Server12(server) => server.is_closing(),
            Inner::Client13(client) => client.is_closing(),
            Inner::Server13(server) => {
                if server.is_auto_mode() {
                    false
                } else {
                    server.is_closing()
                }
            }
            Inner::ClientPending(client) => client.has_ended() && !client.is_closed(),
        }
    }

    /// Return true once DTLS shutdown is terminal for the embedder.
    ///
    /// This only becomes true after no application data can be sent and no
    /// close-related packets or events remain to be drained through
    /// [`poll_output`](Self::poll_output). In particular, DTLS 1.2 can enter
    /// its internal closed state before the queued `close_notify` packet has
    /// been polled out; this method remains false until that output is drained.
    ///
    /// Pending auto-sense handshakes close immediately when `close()` is called.
    pub fn is_closed(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return false;
        };

        match inner {
            Inner::Client12(client) => client.is_closed(),
            Inner::Server12(server) => server.is_closed(),
            Inner::Client13(client) => client.is_closed(),
            Inner::Server13(server) => server.is_closed(),
            Inner::ClientPending(client) => client.is_closed(),
        }
    }

    /// Return true if the instance is operating in the client role.
    pub fn is_active(&self) -> bool {
        matches!(
            self.inner,
            Some(Inner::Client12(_) | Inner::Client13(_) | Inner::ClientPending(_))
        )
    }

    /// Switch between server and client roles.
    ///
    /// Set `active` to true for client role, false for server role.
    ///
    /// When called on an auto‑sense instance ([`Dtls::new_auto`]) the
    /// client sends a hybrid ClientHello compatible with both DTLS 1.2
    /// and 1.3. The version is determined from the server's first
    /// response. If there can be no such ClientHello, for example without random bytes, the next
    /// [`Self::handle_timeout`] gives the error, and the session is over.
    pub fn set_active(&mut self, active: bool) {
        if active != self.is_active() {
            self.turn(|inner| inner.into_other_role());
        }
    }

    /// Turn the session into another one. `turn` always gives one back, whatever it finds out, so there is
    /// one again when this returns.
    fn turn(&mut self, turn: impl FnOnce(Inner) -> Inner) {
        // unwrap: nothing else takes it.
        let inner = turn(self.inner.take().unwrap());
        // It replaces `None`. The compiler does not see that, and would add the code to drop a session.
        core::mem::forget(self.inner.replace(inner));
    }

    /// Start the handshake of a new DTLS 1.2 server with a hello that [`verify_client_hello`] has
    /// verified.
    ///
    /// There is no other HelloVerifyRequest, whatever [`ConfigBuilder::use_server_cookie`] is. Afterwards
    /// the ServerHello is to be sent, so poll until [`Output::Timeout`].
    ///
    /// Fails if there can be no handshake with this client, for example without a cipher suite in common.
    /// As after any error, there may be an alert to send. Also fails if this is not a DTLS 1.2 server, or
    /// one that has received something before.
    pub fn handle_client_hello(
        &mut self,
        hello: &VerifiedClientHello,
        now: impl Into<Instant>,
    ) -> Result<(), Error> {
        match self.inner.as_mut() {
            Some(Inner::Server12(server)) => server.handle_client_hello(hello, now.into()),
            _ => Err(Error::InvalidState(InvalidStateError::ClientHelloNotTaken)),
        }
    }

    /// Process an incoming DTLS datagram.
    ///
    /// Refresh the logical clock with [`Self::handle_timeout`] before receiving
    /// packets at a new instant, even if no advertised timer is due. A server's
    /// overall handshake deadline starts at that time when the first structurally
    /// valid ClientHello fragment is accepted. For a server that asks for cookies it
    /// starts again until a client has shown its cookie, see
    /// [`ConfigBuilder::handshake_timeout`]. After that, or without cookies, nothing
    /// resets it. Unrelated input does not start the deadline.
    ///
    /// A client of one version drops everything that comes before its first [`Self::handle_timeout`], as
    /// that is what starts the handshake. One of [`Self::new_auto`] that offers both versions has its
    /// ClientHello from the start.
    ///
    /// Poll until [`Output::Timeout`] after each mutation.
    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        // unwrap is ok. The inner is only Option to work around borrowing
        // issues when doing auto-sensing of DTLS version.
        let inner = self.inner.as_mut().unwrap();

        // Auto-sense pending states handle the packet themselves
        // (including replay to the newly created inner), so we
        // must not fall through to the regular dispatch below.
        if inner.is_pending() {
            return self.handle_pending_auto(packet);
        }

        match self.inner.as_mut().unwrap() {
            Inner::Client12(client) => client.handle_packet(packet),
            Inner::Server12(server) => server.handle_packet(packet),
            Inner::Client13(client) => client.handle_packet(packet),
            Inner::Server13(server) => server.handle_packet(packet),
            Inner::ClientPending(_) => Ok(()),
        }
    }

    fn handle_pending_auto(&mut self, packet: &[u8]) -> Result<(), Error> {
        match self.inner.as_mut().unwrap() {
            Inner::ClientPending(client) => {
                let told = client.handle_packet(packet, &mut self.early_alerts)?;
                let Some(auto::Told {
                    version,
                    kept,
                    rest,
                }) = told
                else {
                    return Ok(());
                };
                self.become_client(version);
                self.handle_packet(&kept)?;
                self.handle_packet(rest)
            }
            Inner::Server13(server) if server.is_auto_mode() => {
                match server.handle_packet(packet) {
                    Ok(()) => Ok(()),
                    Err(Error::Dtls12Fallback) => {
                        // The 1.3 engine cleanly rejected a ClientHello
                        // that did not offer DTLS 1.3 in supported_versions.
                        while let Some(alert) = server.poll_alert() {
                            self.early_alerts.push(alert);
                        }
                        for datagram in self.become_server_12()? {
                            self.handle_packet(&datagram)?;
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            _ => unreachable!(),
        }
    }

    /// Not inlined, for the same reason as [`Self::become_server_12`].
    #[inline(never)]
    fn become_client(&mut self, version: ProtocolVersion) {
        self.turn(|inner| match inner {
            Inner::ClientPending(mut client) => {
                // No version is told before there is a ClientHello.
                let Some(hybrid) = client.take_hello() else {
                    return Inner::ClientPending(client);
                };
                let begun = client.into_begun(hybrid);
                if version == ProtocolVersion::DTLS1_3 {
                    Inner::Client13(Box::new(Client13::new_from_hybrid(begun)))
                } else {
                    Inner::Client12(Box::new(Client12::new_from_hybrid(begun)))
                }
            }
            other => other,
        });
    }

    /// Fall back from DTLS 1.3 auto-sense to a DTLS 1.2 server, which
    /// has to be given the datagrams that this returns: the ClientHello that is not of DTLS 1.3, and what
    /// came behind it. If its cookie was checked, the new server asks for no other.
    ///
    /// Not inlined: the parts of a session take kilobytes of stack while they are moved, and
    /// [`Self::handle_packet`] would need them for every datagram.
    #[inline(never)]
    fn become_server_12(&mut self) -> Result<Vec<Buf>, Error> {
        let mut result = Ok(Vec::new());
        self.turn(|inner| {
            let Inner::Server13(server) = inner else {
                return inner;
            };
            let (config, cert, now, hello, deadline) = server.into_parts();

            let has_dtls13 = has_dtls13(&config);
            let mut server12 = Server12::new(config, cert, now).expect(READ);
            server12.allow_psk();
            server12.set_handshake_deadline(deadline);
            server12.set_has_dtls13(has_dtls13);
            result = server12.handle_timeout(now).map(|()| hello.datagrams);
            if let Some(message_seq) = hello.verified {
                server12.await_verified(message_seq);
            }
            Inner::Server12(Box::new(server12))
        });
        result
    }

    /// Poll for pending output from the DTLS engine.
    ///
    /// Emitting the first ClientHello fragment starts the client's handshake
    /// deadline; queuing output or returning [`Output::BufferTooSmall`] does not.
    /// Uses the logical time from [`Self::handle_timeout`]; refresh it first if
    /// time has advanced. Caller-side transport delays are outside dtls-rs.
    /// Continue polling until [`Output::Timeout`].
    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        match self.inner.as_mut().unwrap() {
            Inner::Client12(client) => client.poll_output(buf),
            Inner::Server12(server) => server.poll_output(buf),
            Inner::Client13(client) => client.poll_output(buf),
            Inner::Server13(server) => server.poll_output(buf),
            Inner::ClientPending(cp) => cp.poll_output(buf),
        }
    }

    /// Take the oldest alert of the peer that nobody has taken, if there is one.
    ///
    /// Every alert that arrives is here, also one that ends nothing: a warning, or one that is not
    /// protected although it should be, which is otherwise ignored. One that ends the connection
    /// is here too, after the error or [`Output::CloseNotify`] that says so. Calling this is
    /// optional. It changes nothing else. The alerts that are not protected end nothing, unless
    /// [`ConfigBuilder::ignore_unprotected_alerts`] is false, and the application decides on them here.
    ///
    /// Anyone can send alerts that are not protected, so only the last 8 alerts are kept. Protected
    /// ones do not make way for others. [`ReceivedAlert::is_protected`] tells them apart.
    ///
    /// With [`Dtls::new_auto`], those that come before the version is known count on their own.
    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        if let Some(alert) = self.early_alerts.pop() {
            return Some(alert);
        }
        match self.inner.as_mut()? {
            Inner::Client12(client) => client.poll_alert(),
            Inner::Server12(server) => server.poll_alert(),
            Inner::Client13(client) => client.poll_alert(),
            Inner::Server13(server) => server.poll_alert(),
            Inner::ClientPending(_) => None,
        }
    }

    /// Handle time-based events such as retransmission timers.
    ///
    /// Advances the logical clock for subsequent operations, even when no timer
    /// is due. Time alone does not start handshake or unsent-flight timers.
    /// Supply monotonically increasing instants and poll until [`Output::Timeout`]
    /// after each mutation. See [`ConfigBuilder::handshake_timeout`] for the
    /// overall deadline and retry policy.
    pub fn handle_timeout(&mut self, now: impl Into<Instant>) -> Result<(), Error> {
        let now = now.into();
        match self.inner.as_mut().unwrap() {
            Inner::Client12(client) => client.handle_timeout(now),
            Inner::Server12(server) => server.handle_timeout(now),
            Inner::Client13(client) => client.handle_timeout(now),
            Inner::Server13(server) => server.handle_timeout(now),
            Inner::ClientPending(cp) => cp.handle_timeout(now),
        }
    }

    /// Send application data over the established DTLS session.
    ///
    /// Returns the number of bytes accepted for buffering or transmission, not
    /// delivery. Currently accepts the entire slice or none of it.
    ///
    /// Returns `Ok(0)` while an auto-sense instance has not resolved its DTLS
    /// version. Retain unaccepted data and retry after the handshake progresses.
    /// Once the version is selected, data sent before handshake completion is
    /// buffered internally and returns `Ok(data.len())`. An empty slice also
    /// returns `Ok(0)` on success; this does not indicate handshake readiness.
    ///
    /// `data` goes in one record, which can have 2^14 bytes (RFC 5246, section 6.2.1, and RFC 8446,
    /// section 5.1). For more the error is [`Error::RecordTooLarge`]: nothing was sent, and the session goes on.
    /// With a [size that a client asks for](ConfigBuilder::max_fragment_length) it is no more than that (RFC
    /// 6066, section 4). A server knows that size once it has taken the hello of the client: what it was
    /// given before, and is larger, is not sent.
    /// [`Error::TransmitQueueFull`] says that too: take the output until [`Output::Timeout`], and then try again.
    /// After any other error there may be an alert for the peer, so poll until [`Output::Timeout`]
    /// before you drop this.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<usize, Error> {
        // unwrap is ok, we only have an Option to deal with pending auto.
        let inner = self.inner.as_mut().unwrap();

        if inner.is_pending() {
            return Ok(0);
        }

        match inner {
            Inner::Client12(client) => client.send_application_data(data),
            Inner::Server12(server) => server.send_application_data(data),
            Inner::Client13(client) => client.send_application_data(data),
            Inner::Server13(server) => server.send_application_data(data),
            Inner::ClientPending(_) => return Err(Error::ConnectionClosed),
        }
        .map(|()| data.len())
    }

    /// The most application data that goes in one datagram of this size, which is that of the payload of UDP.
    ///
    /// It tells by how much a record is longer than its data (RFC 6347, section 4.1.1.1, and RFC 9147, section 4.4):
    /// by 29 bytes with AES-CCM-8 in DTLS 1.2, for example. With more data the datagram is larger, as one record has
    /// it all. `None` until the handshake has keys, after the session, and if the size has no room for any record.
    pub fn max_data_in(&self, datagram: usize) -> Option<usize> {
        match self.inner.as_ref()? {
            Inner::Client12(client) => client.max_data_in(datagram),
            Inner::Server12(server) => server.max_data_in(datagram),
            Inner::Client13(client) => client.max_data_in(datagram),
            Inner::Server13(server) => server.max_data_in(datagram),
            Inner::ClientPending(_) => None,
        }
    }

    /// Change the [`mtu`](ConfigBuilder::mtu) of this session, as when the path turns out to take less.
    ///
    /// It is for all datagrams from now on, but for data: what does not fit with its record has a larger datagram, so
    /// see [`max_data_in`](Self::max_data_in). If the value is less than before, a handshake of DTLS 1.2 sends its
    /// flight again at once, cut to this size (RFC 6347, section 4.1.1.1). Only a ClientHello is not cut again.
    ///
    /// The error is [`ConfigError::MtuTooSmall`], as for the configuration, and then nothing changes. The session gets
    /// a configuration of its own, which takes memory.
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        match self.inner.as_mut().unwrap() {
            Inner::Client12(client) => client.set_mtu(mtu),
            Inner::Server12(server) => server.set_mtu(mtu),
            Inner::Client13(client) => client.set_mtu(mtu),
            Inner::Server13(server) => server.set_mtu(mtu),
            Inner::ClientPending(client) => client.set_mtu(mtu),
        }
    }

    /// End the session with a fatal alert that has this description (RFC 5246, section 7.2.2, or RFC 8446, section
    /// 6.2), for what only the application can judge.
    ///
    /// A server that does not know the [name](Self::server_name) that the client wants says `unrecognized_name`, 112
    /// (RFC 6066, section 3), before it takes the next output: nothing of its answer has gone then, and the alert goes
    /// in its place. One that gets a warning it does not want to go on after can also end the session so (see
    /// [`poll_alert`](Self::poll_alert)), or one without a [profile for SRTP](ConfigBuilder::srtp_profiles) in common
    /// (RFC 5764, section 4.1.1).
    ///
    /// What waits to be sent is lost. The next [`poll_output`](Self::poll_output) has the alert. There is none if no
    /// handshake has begun, as a server has not seen the cookie of a client yet, if the session has ended, or if the
    /// version is not known yet.
    ///
    /// A client goes on with this session no more, and neither does one that has a clone of it. Nor does a server, once
    /// the client has shown that it has the keys: a session that a client has only named stays. A server cannot take
    /// a [ticket](ConfigBuilder::session_ticket_keys) back.
    ///
    /// 0 is close_notify, which is no error: it is as [`close`](Self::close). So is an alert of RFC 6066, 111 to 114, of
    /// a client of DTLS 1.2 that has no ServerHello yet (section 9 there). The error is
    /// [`Error::AlertNotToSend`], and the session goes on, for what is no fatal alert:
    ///
    /// - decryption_failed (21), no_certificate (41) and export_restriction (60), which must not be sent (RFC 5246,
    ///   section 7.2.2), and decompression_failure (30), as there is no compression
    /// - user_canceled (90) and no_renegotiation (100), which are warnings. To cancel a handshake, use `close`
    /// - certificate_unobtainable (111) and bad_certificate_hash_value (114) in DTLS 1.3 (RFC 8446, appendix B.2)
    pub fn close_with_alert(&mut self, description: u8) -> Result<(), Error> {
        match self.inner.as_mut().unwrap() {
            Inner::Client12(client) => client.close_with_alert(description),
            Inner::Server12(server) => server.close_with_alert(description),
            Inner::Client13(client) => client.close_with_alert(description),
            Inner::Server13(server) => server.close_with_alert(description),
            Inner::ClientPending(client) => {
                if description != 0 {
                    alert::check_own(description, ProtocolVersion::DTLS1_2)?;
                }
                client.close();
                Ok(())
            }
        }
    }

    /// Initiate graceful shutdown by sending a `close_notify` alert.
    ///
    /// **Connected** (`AwaitApplicationData`): queues a `close_notify` alert;
    /// the next [`poll_output`](Self::poll_output) cycle yields it as
    /// [`Output::Packet`].
    ///
    /// **Handshake in progress**: ends it at once. In DTLS 1.2 the next
    /// [`poll_output`](Self::poll_output) has a `close_notify` alert too (RFC 5246, section 7.2.1),
    /// which nothing protects before there are keys. None goes if no handshake
    /// has begun, as a server has not seen the cookie of a client yet, and
    /// none in DTLS 1.3. Subsequent calls to
    /// [`send_application_data`](Self::send_application_data) will return
    /// an error.
    ///
    /// **Pending** (version not yet resolved): aborts immediately without
    /// sending an alert. Repeated calls to `close()` succeed.
    ///
    /// The alert is not retransmitted (per RFC 6347 §4.2.7 / RFC 9147 §5.10). Only in DTLS 1.3, if the
    /// peer has not acknowledged the last flight of the handshake, the two go again together: call
    /// [`handle_timeout`](Self::handle_timeout) until [`is_closed`](Self::is_closed).
    ///
    /// In DTLS 1.2 a session forgets its keys once both sides have closed. Only the side that has sent the last
    /// flight of the handshake keeps them, as that flight may have to go again: the server, or the client if the two
    /// went on with an earlier session. It forgets them at the first
    /// [`handle_timeout`](Self::handle_timeout) after 4 minutes, for which [`poll_output`](Self::poll_output)
    /// does not ask, or when it is dropped.
    pub fn close(&mut self) -> Result<(), Error> {
        let inner = self.inner.as_mut().unwrap();

        match inner {
            Inner::Client12(client) => client.close(),
            Inner::Server12(server) => server.close(),
            Inner::Client13(client) => client.close(),
            Inner::Server13(server) => server.close(),
            Inner::ClientPending(client) => {
                client.close();
                Ok(())
            }
        }
    }
}

impl Inner {
    fn into_other_role(self) -> Self {
        match self {
            Inner::Client12(client) => Inner::Server12(Box::new(client.into_server())),
            Inner::Client13(client) => Inner::Server13(Box::new(client.into_server())),
            Inner::ClientPending(_) => {
                panic!("cannot switch auto-sense client back to server: version unknown");
            }
            Inner::Server12(server) => Inner::Client12(Box::new(server.into_client())),
            Inner::Server13(server) if server.is_auto_mode() => {
                let (config, certificate, now, _, _) = server.into_parts();
                if !has_dtls13(&config) {
                    let server = Server12::new(config, certificate, now).expect(READ);
                    return Inner::Client12(Box::new(server.into_client()));
                }
                if auto::dtls12_suites(&config).next().is_none() {
                    let server = Server13::new(config, certificate, now).expect(READ);
                    return Inner::Client13(Box::new(server.into_client()));
                }
                Inner::ClientPending(Box::new(ClientPending::new(config, certificate, now)))
            }
            // Not auto mode, or already consumed — just convert
            Inner::Server13(server) => Inner::Client13(Box::new(server.into_client())),
        }
    }

    fn is_pending(&self) -> bool {
        match self {
            Inner::Server13(v) => v.is_auto_mode() && !v.is_closed(),
            Inner::ClientPending(client) => !client.has_ended(),
            _ => false,
        }
    }
}

impl fmt::Debug for Dtls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (role, state) = match &self.inner {
            Some(Inner::Client12(c)) => ("Client12", c.state_name()),
            Some(Inner::Server12(s)) => ("Server12", s.state_name()),
            Some(Inner::Client13(c)) => ("Client13", c.state_name()),
            Some(Inner::Server13(s)) => ("Server13", s.state_name()),
            Some(Inner::ClientPending(_)) => ("ClientPending", ""),
            None => ("None", ""),
        };
        f.debug_struct("Dtls")
            .field("role", &role)
            .field("state", &state)
            .finish()
    }
}

/// Output events produced by the DTLS engine when polled.
#[non_exhaustive]
pub enum Output<'a> {
    /// A DTLS record to transmit on the wire.
    Packet(&'a [u8]),
    /// The provided output buffer is too small for the next pending output.
    ///
    /// Retry [`Dtls::poll_output`] with a buffer of at least `needed` bytes.
    /// The pending output is retained until it can be emitted.
    BufferTooSmall {
        /// Minimum buffer length required to emit the pending output.
        needed: usize,
    },
    /// Schedule a timer and call [`Dtls::handle_timeout`] at this instant.
    ///
    /// This is always the last variant returned by a poll cycle.
    /// Internal state is only consistent after reaching `Timeout`.
    ///
    /// With DTLS 1.2 it is later than the time that [`Dtls::handle_timeout`] was last given, so
    /// there is no need to wait longer than this says. Only a client that was not given any yet
    /// says the time it was made at, as it is to start.
    Timeout(Instant),
    /// The handshake completed and the connection is established.
    Connected,
    /// An intermediate certificate sent by the peer, in DER encoding.
    ///
    /// These events arrive in reverse wire order, ending with the issuer
    /// of the leaf, followed by [`Output::PeerCert`], and when that does. The application must
    /// validate the chain against its own trust anchors.
    Intermediate(&'a [u8]),
    /// The peer's leaf certificate in DER encoding.
    ///
    /// It comes once the peer has proven, with a signature, that it has the private key
    /// (RFC 5246, sections 7.4.3 and 7.4.8; RFC 8446, section 4.4.3).
    ///
    /// Applications must validate this certificate independently (chain,
    /// name/EKU checks, pinning, etc.).
    PeerCert(&'a [u8]),
    /// The peer's raw public key (RFC 7250), which is a SubjectPublicKeyInfo in DER.
    ///
    /// Only [`Dtls::new_12_with_credentials`] and [`Dtls12Client::with_credentials`] have these. The
    /// [`PeerVerifier`] trusts this key, and the peer has its private key.
    PeerRawPublicKey(&'a [u8]),
    /// Extracted DTLS-SRTP keying material and selected SRTP profile.
    KeyingMaterial(KeyingMaterial, SrtpProfile),
    /// Received application data plaintext.
    ApplicationData(&'a [u8]),
    /// The peer sent a `close_notify` alert, indicating graceful connection closure.
    CloseNotify,
    /// This side has sent as many records with its key as it should, so a new handshake is due
    /// (RFC 9325, section 4.4).
    ///
    /// Only DTLS 1.2 has this, as DTLS 1.3 changes its keys by itself. It comes once in a session, after
    /// [`ConfigBuilder::aead_encryption_limit`] records or fewer. The session goes on as before. There
    /// is no renegotiation, so the application makes a new session with the peer, and then closes this
    /// one with [`Dtls::close`].
    ///
    /// Only the records that this side has sent count. What the peer has sent is for the peer to count.
    NewHandshakeDue,
    /// A ClientHello was refused, and the server waits for another. Anyone can send one.
    ///
    /// Only a server that asks for cookies ([`ConfigBuilder::use_server_cookie`]) has these, and only
    /// until a client has shown its cookie. The client gets an alert. Nobody has checked its address
    /// yet, so this says nothing about whoever has that. An application that logs these should limit
    /// how often.
    ///
    /// Only the last one is kept until it is polled. A server of both versions that goes on with DTLS 1.2
    /// drops it, with the alerts that wait. So poll until [`Output::Timeout`] after each datagram.
    HelloRefused(SecurityError),
}

impl fmt::Debug for Output<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(v) => write!(f, "Packet({})", v.len()),
            Self::BufferTooSmall { needed } => write!(f, "BufferTooSmall({needed})"),
            Self::Timeout(v) => write!(f, "Timeout({:?})", v),
            Self::Connected => write!(f, "Connected"),
            Self::Intermediate(v) => write!(f, "Intermediate({})", v.len()),
            Self::PeerCert(v) => write!(f, "PeerCert({})", v.len()),
            Self::PeerRawPublicKey(v) => write!(f, "PeerRawPublicKey({})", v.len()),
            Self::KeyingMaterial(v, p) => write!(f, "KeyingMaterial({}, {:?})", v.len(), p),
            Self::ApplicationData(v) => write!(f, "ApplicationData({})", v.len()),
            Self::CloseNotify => write!(f, "CloseNotify"),
            Self::NewHandshakeDue => write!(f, "NewHandshakeDue"),
            Self::HelloRefused(error) => write!(f, "HelloRefused({error:?})"),
        }
    }
}

#[cfg(all(
    test,
    feature = "rcgen",
    any(feature = "aws-lc-rs", feature = "rust-crypto")
))]
mod test {
    use std::panic::UnwindSafe;

    use crate::certificate::generate_self_signed_certificate;
    use crate::crypto::Dtls12CipherSuite;

    use super::*;

    struct FixedPsk;

    impl PskResolver for FixedPsk {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(b"0123456789abcdef".to_vec())
        }
    }

    /// Whatever the version and the role, only a pointer moves with it.
    #[test]
    fn a_session_is_in_a_box() {
        assert!(size_of::<Inner>() <= 2 * size_of::<usize>());
    }

    fn new_instance() -> Dtls {
        let client_cert =
            generate_self_signed_certificate().expect("Failed to generate client cert");
        let config = Arc::new(Config::default());
        Dtls::new_12(config, client_cert, Instant::now()).expect("a certificate")
    }

    fn new_instance_12_no_cookie() -> Dtls {
        let cert = generate_self_signed_certificate().expect("Failed to generate cert");
        let config = Arc::new(
            Config::builder()
                .use_server_cookie(false)
                .build()
                .expect("config"),
        );
        Dtls::new_12(config, cert, Instant::now()).expect("a certificate")
    }

    fn new_instance_13() -> Dtls {
        let cert = generate_self_signed_certificate().expect("Failed to generate cert");
        let config = Arc::new(Config::default());
        Dtls::new_13(config, cert, Instant::now()).expect("a certificate")
    }

    fn new_instance_auto() -> Dtls {
        let cert = generate_self_signed_certificate().expect("Failed to generate cert");
        let config = Arc::new(Config::default());
        Dtls::new_auto(config, cert, Instant::now()).expect("a certificate")
    }

    #[test]
    fn test_dtls_default() {
        let mut dtls = new_instance();
        assert!(!dtls.is_active());
        dtls.set_active(true);
        assert!(dtls.is_active());
        dtls.set_active(false);
    }

    #[test]
    fn test_dtls13_default() {
        let mut dtls = new_instance_13();
        assert!(!dtls.is_active());
        dtls.set_active(true);
        assert!(dtls.is_active());
        dtls.set_active(false);
    }

    #[test]
    fn test_auto_sense_set_active_creates_client_pending() {
        let mut dtls = new_instance_auto();
        assert!(!dtls.is_active());
        dtls.set_active(true);
        assert!(dtls.is_active());
        assert!(matches!(dtls.inner, Some(Inner::ClientPending(_))));
    }

    #[test]
    fn client_hello_preserves_configured_srtp_order() {
        type Constructor = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, Error>;

        for profiles in [
            &[
                SrtpProfile::AES128_CM_SHA1_80,
                SrtpProfile::AEAD_AES_256_GCM,
            ][..],
            &[SrtpProfile::AEAD_AES_128_GCM][..],
        ] {
            for (constructor, dtls12) in [
                (Dtls::new_12 as Constructor, true),
                (Dtls::new_13 as Constructor, false),
                (Dtls::new_auto as Constructor, false),
            ] {
                let config = Config::builder()
                    .mtu(1800)
                    .srtp_profiles(profiles)
                    .build()
                    .expect("client config");
                let cert = generate_self_signed_certificate().expect("client certificate");
                let now = Instant::now();
                let mut client = constructor(Arc::new(config), cert, now).expect("a certificate");
                client.set_active(true);
                client.handle_timeout(now).expect("start handshake");
                let mut buffer = [0; 2048];
                let mut packets = 0;
                loop {
                    match client.poll_output(&mut buffer) {
                        Output::Packet(packet) => {
                            assert_eq!(packet[13], 1, "expected ClientHello");
                            let body = &packet[25..];
                            let offered: Vec<SrtpProfile> = if dtls12 {
                                dtls12::message::ClientHello::parse(body, 0)
                                    .expect("parse DTLS 1.2 ClientHello")
                                    .1
                                    .srtp_profiles()
                                    .expect("use_srtp extension")
                                    .iter()
                                    .map(|id| (*id).into())
                                    .collect()
                            } else {
                                dtls13::message::ClientHello::parse(body, 0)
                                    .expect("parse DTLS 1.3 or hybrid ClientHello")
                                    .1
                                    .srtp_profiles()
                                    .expect("use_srtp extension")
                                    .iter()
                                    .map(|id| (*id).into())
                                    .collect()
                            };
                            assert_eq!(offered, profiles);
                            packets += 1;
                        }
                        Output::Timeout(_) => break,
                        output => panic!("unexpected initial client output: {output:?}"),
                    }
                }
                assert_eq!(packets, 1, "expected one unfragmented ClientHello");
            }
        }
    }

    #[test]
    fn test_auto_sense_client_sends_hybrid_ch() {
        let mut dtls = new_instance_auto();
        dtls.set_active(true);
        let now = Instant::now();
        dtls.handle_timeout(now).unwrap();
        let output = &mut [0u8; 2048];
        // First poll returns the hybrid ClientHello packet
        let result = dtls.poll_output(output);
        assert!(matches!(result, Output::Packet(_)));
        // Second poll returns Timeout
        let result = dtls.poll_output(output);
        assert!(matches!(result, Output::Timeout(_)));
    }

    #[test]
    fn test_auto_client_unknown_version_no_panic() {
        let mut dtls = new_instance_auto();
        dtls.set_active(true);
        let now = Instant::now();
        dtls.handle_timeout(now).unwrap();

        // Drain the hybrid ClientHello
        let mut buf = [0u8; 2048];
        loop {
            if matches!(dtls.poll_output(&mut buf), Output::Timeout(_)) {
                break;
            }
        }

        // Garbage is dropped (RFC 6347, section 4.1.2.7).
        let garbage = [0xFF; 64];
        dtls.handle_packet(&garbage).unwrap();

        dtls.handle_timeout(now).unwrap();
        let _ = dtls.poll_output(&mut buf);
    }

    #[test]
    fn test_auto_psk_only_dtls12_uses_dtls12_path() {
        let cert = generate_self_signed_certificate().expect("Failed to generate cert");
        let config = Arc::new(
            Config::builder()
                .with_psk_client(b"identity".to_vec(), Arc::new(FixedPsk))
                .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256])
                .dtls13_cipher_suites(&[])
                .build()
                .expect("PSK-only DTLS 1.2 config should build"),
        );

        let mut dtls = Dtls::new_auto(config, cert, Instant::now()).expect("a certificate");
        dtls.set_active(true);

        assert!(dtls.is_active(), "client should become active");
        assert!(
            matches!(dtls.inner, Some(Inner::Client12(_))),
            "PSK-only DTLS 1.2 auto config should reuse the DTLS 1.2 client path"
        );
    }

    #[test]
    fn is_send() {
        fn is_send<T: Send>(_t: T) {}
        fn is_sync<T: Sync>(_t: T) {}
        is_send(new_instance());
        is_sync(new_instance());
        is_send(new_instance_13());
        is_sync(new_instance_13());
        is_send(new_instance_auto());
        is_sync(new_instance_auto());
    }

    #[test]
    fn is_unwind_safe() {
        fn is_unwind_safe<T: UnwindSafe>(_t: T) {}
        is_unwind_safe(new_instance());
        is_unwind_safe(new_instance_13());
        is_unwind_safe(new_instance_auto());
    }

    #[test]
    fn test_protocol_version_12() {
        let dtls = new_instance();
        assert_eq!(dtls.protocol_version(), Some(ProtocolVersion::DTLS1_2));
    }

    #[test]
    fn test_protocol_version_13() {
        let dtls = new_instance_13();
        assert_eq!(dtls.protocol_version(), Some(ProtocolVersion::DTLS1_3));
    }

    #[test]
    fn test_protocol_version_auto_pending() {
        let dtls = new_instance_auto();
        assert_eq!(dtls.protocol_version(), None);
    }

    #[test]
    #[should_panic(expected = "requires a PSK configuration")]
    fn new_12_psk_panics_without_psk_config() {
        let config = Arc::new(Config::default());
        let _ = Dtls::new_12_psk(config, Instant::now());
    }

    #[test]
    fn an_empty_certificate_is_an_error() {
        let cert = generate_self_signed_certificate().expect("Failed to generate cert");
        let config = Arc::new(Config::default());
        let empty = DtlsCertificate {
            certificate: vec![],
            private_key: cert.private_key,
        };
        let now = Instant::now();
        for made in [
            Dtls::new_12(Arc::clone(&config), empty.clone(), now),
            Dtls::new_auto(config, empty, now),
        ] {
            assert_eq!(made.err(), Some(CertificateError::NoCredentials.into()));
        }
    }

    #[test]
    fn test_auto_server_send_application_data_pending() {
        let mut dtls = new_instance_auto();
        assert_eq!(dtls.send_application_data(b"early data"), Ok(0));
    }

    #[test]
    fn test_auto_close_pending() {
        let mut dtls = new_instance_auto();
        dtls.close().expect("close pending Auto server");
        assert!(dtls.is_closed());
    }

    fn make_record(content_type: u8, body: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(13 + body.len());
        pkt.push(content_type);
        pkt.extend_from_slice(&[0xFE, 0xFD]); // version
        pkt.extend_from_slice(&[0x00, 0x00]); // epoch
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // seq
        pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
        pkt.extend_from_slice(body);
        pkt
    }

    /// Build a handshake message: 12-byte header + body bytes.
    fn make_handshake(
        msg_type: u8,
        length: u32,
        frag_off: u32,
        frag_len: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let mut hs = Vec::with_capacity(12 + body.len());
        hs.push(msg_type);
        hs.extend_from_slice(&length.to_be_bytes()[1..]); // 3-byte length
        hs.extend_from_slice(&[0x00, 0x00]); // message_seq
        hs.extend_from_slice(&frag_off.to_be_bytes()[1..]); // 3-byte fragment_offset
        hs.extend_from_slice(&frag_len.to_be_bytes()[1..]); // 3-byte fragment_length
        hs.extend_from_slice(body);
        hs
    }

    fn dtls13_ch_body_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0xFE, 0xFD]); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // legacy_session_id length
        body.push(0); // legacy_cookie length
        body.extend_from_slice(&[0x00, 0x02]); // cipher_suites length
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods length
        body.push(0); // null compression

        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        body
    }

    fn dtls12_ch_body_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0xFE, 0xFD]); // client_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id length
        body.push(0); // cookie length
        body.extend_from_slice(&[0x00, 0x02]); // cipher_suites length
        body.extend_from_slice(&[0xC0, 0x2B]); // ECDHE_ECDSA_AES128_GCM_SHA256
        body.push(1); // compression_methods length
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        body
    }

    /// CH-shaped body whose `cipher_suites_length` exceeds the bytes that
    /// follow it. The parser must reject it
    /// without forcing auto-sense fallback.
    fn ch_shaped_malformed_body() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0xFE, 0xFD]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_length = 0
        body.push(0); // cookie_length = 0
        body.extend_from_slice(&[0x00, 0x04]); // cipher_suites_length exceeds available suites
        body.extend_from_slice(&[0xC0, 0x2B]); // 2 bytes that pretend to be a suite
        body.push(1); // compression_methods_length = 1
        body.push(0); // null compression
        body
    }

    #[test]
    fn auto_server_discards_ch_shaped_malformed_packet_without_fallback() {
        let body = ch_shaped_malformed_body();
        let len = body.len() as u32;
        let hs = make_handshake(0x01, len, 0, len, &body);
        let pkt = make_record(0x16, &hs);

        let mut dtls = new_instance_auto();
        dtls.handle_packet(&pkt)
            .expect("malformed ClientHello-shaped packet should be discarded");
        assert!(matches!(
            dtls.inner,
            Some(Inner::Server13(ref server)) if server.is_auto_mode()
        ));
    }

    const SIGNATURE_ALGORITHMS: [u8; 8] = [0, 0x0D, 0, 4, 0, 2, 4, 3];

    #[test]
    fn dtls13_server_accepts_distinct_supported_key_shares_before_cookie_hrr() {
        let supported_versions = [
            0x02, // One protocol version.
            0xFE, 0xFC, // DTLS 1.3.
        ];

        let mut supported_groups = Vec::new();
        supported_groups
            .extend_from_slice(&(NamedGroup::supported().len() as u16 * 2).to_be_bytes());
        for group in NamedGroup::supported() {
            supported_groups.extend_from_slice(&group.as_u16().to_be_bytes());
        }

        let mut key_share = Vec::new();
        key_share.extend_from_slice(&(NamedGroup::supported().len() as u16 * 5).to_be_bytes());
        for group in NamedGroup::supported() {
            key_share.extend_from_slice(&group.as_u16().to_be_bytes());
            key_share.extend_from_slice(&1u16.to_be_bytes());
            key_share.push(0x42);
        }

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x002Bu16.to_be_bytes()); // supported_versions
        extensions.extend_from_slice(&(supported_versions.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&supported_versions);
        extensions.extend_from_slice(&0x000Au16.to_be_bytes()); // supported_groups
        extensions.extend_from_slice(&(supported_groups.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&supported_groups);
        extensions.extend_from_slice(&0x0033u16.to_be_bytes()); // key_share
        extensions.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&key_share);
        extensions.extend_from_slice(&SIGNATURE_ALGORITHMS);

        let body = dtls13_ch_body_with_extensions(&extensions);
        let len = body.len() as u32;
        let hs = make_handshake(0x01, len, 0, len, &body);
        let pkt = make_record(0x16, &hs);

        let mut dtls = new_instance_13();
        dtls.handle_packet(&pkt).expect(
            "all distinct supported key shares should fit server-side parsing before cookie HRR",
        );
    }

    #[test]
    fn dtls13_server_accepts_unknown_supported_versions_before_cookie_hrr() {
        let supported_versions = [
            0x08, // Four protocol versions.
            0xFE, 0xFE, // Unknown/GREASE-like value.
            0xFE, 0xFC, // DTLS 1.3.
            0xFE, 0xFD, // DTLS 1.2.
            0xFE, 0xFF, // DTLS 1.0.
        ];
        let mut extensions = vec![0, 0x2B, 0, supported_versions.len() as u8];
        extensions.extend_from_slice(&supported_versions);
        extensions.extend_from_slice(&[0, 0x0A, 0, 4, 0, 2, 0, 23]); // supported_groups: secp256r1
        extensions.extend_from_slice(&[0, 0x33, 0, 2, 0, 0]); // key_share: none yet
        extensions.extend_from_slice(&SIGNATURE_ALGORITHMS);
        let body = dtls13_ch_body_with_extensions(&extensions);
        let len = body.len() as u32;
        let hs = make_handshake(0x01, len, 0, len, &body);
        let pkt = make_record(0x16, &hs);

        let mut dtls = new_instance_13();
        dtls.handle_packet(&pkt)
            .expect("unknown supported_versions values should not overflow server-side parsing");
    }

    #[test]
    fn dtls12_server_takes_an_ec_point_format_that_comes_again() {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x0B]); // ec_point_formats
        extensions.extend_from_slice(&[0x00, 0x05]); // extension body length
        extensions.extend_from_slice(&[
            0x04, // Four point formats.
            0x00, // Uncompressed.
            0x00, // Uncompressed.
            0x00, // Uncompressed.
            0x00, // Uncompressed.
        ]);
        extensions.extend_from_slice(&[0x00, 0x0D]); // signature_algorithms, which the suite needs
        extensions.extend_from_slice(&[0x00, 0x04]); // extension body length
        extensions.extend_from_slice(&[0x00, 0x02, 0x04, 0x03]); // ecdsa_secp256r1_sha256
        extensions.extend_from_slice(&[0x00, 0x17]); // extended_master_secret
        extensions.extend_from_slice(&[0x00, 0x00]); // empty extension body

        let body = dtls12_ch_body_with_extensions(&extensions);
        let len = body.len() as u32;
        let hs = make_handshake(0x01, len, 0, len, &body);
        let pkt = make_record(0x16, &hs);

        let mut dtls = new_instance_12_no_cookie();
        dtls.handle_timeout(Instant::now()).unwrap();
        dtls.handle_packet(&pkt)
            .expect("the uncompressed format is in the list");
    }

    #[test]
    fn dtls12_server_discards_trailing_ec_point_formats_extension() {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x0B]); // ec_point_formats
        extensions.extend_from_slice(&[0x00, 0x03]); // extension body length
        extensions.extend_from_slice(&[
            0x01, // One point format.
            0x00, // Uncompressed.
            0xFF, // Trailing extension body byte beyond the inner vector.
        ]);
        extensions.extend_from_slice(&[0x00, 0x17]); // extended_master_secret
        extensions.extend_from_slice(&[0x00, 0x00]); // empty extension body

        let body = dtls12_ch_body_with_extensions(&extensions);
        let len = body.len() as u32;
        let hs = make_handshake(0x01, len, 0, len, &body);
        let pkt = make_record(0x16, &hs);

        let mut dtls = new_instance_12_no_cookie();
        dtls.handle_packet(&pkt)
            .expect("malformed extension should be discarded");
    }

    #[test]
    fn dtls12_server_accepts_unknown_ec_point_formats_extension() {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x0B]); // ec_point_formats
        extensions.extend_from_slice(&[0x00, 0x04]); // extension body length
        extensions.extend_from_slice(&[
            0x03, // Three point formats.
            0x02, // ANSI X9.62 compressed char2.
            0x00, // Uncompressed.
            0xFF, // Unknown/private point format.
        ]);
        extensions.extend_from_slice(&[0x00, 0x0D]); // signature_algorithms, which the suite needs
        extensions.extend_from_slice(&[0x00, 0x04]); // extension body length
        extensions.extend_from_slice(&[0x00, 0x02, 0x04, 0x03]); // ecdsa_secp256r1_sha256
        extensions.extend_from_slice(&[0x00, 0x17]); // extended_master_secret
        extensions.extend_from_slice(&[0x00, 0x00]); // empty extension body

        let body = dtls12_ch_body_with_extensions(&extensions);
        let len = body.len() as u32;
        let hs = make_handshake(0x01, len, 0, len, &body);
        let pkt = make_record(0x16, &hs);

        let mut dtls = new_instance_12_no_cookie();
        dtls.handle_timeout(Instant::now()).unwrap();
        dtls.handle_packet(&pkt)
            .expect("unknown ec_point_formats values should not fail server-side parsing");
    }

    #[test]
    fn auto_server_drops_garbage_without_falling_back() {
        let mut dtls = new_instance_auto();
        // Random non-handshake bytes — the 1.3 engine will error, but the
        // auto-sense path must not downgrade to 1.2.
        let garbage = [0xFF; 64];
        let _ = dtls.handle_packet(&garbage);
        // Inner must remain Server13 in auto-sense mode.
        let still_pending = match &dtls.inner {
            Some(Inner::Server13(s)) => s.is_auto_mode(),
            _ => false,
        };
        assert!(
            still_pending,
            "auto-sense server must not fall back to DTLS 1.2 on garbage input"
        );
    }
}
