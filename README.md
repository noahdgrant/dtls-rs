# dimpl

dimpl — DTLS 1.2 and 1.3 implementation (Sans‑IO, Sync)

dimpl is a DTLS 1.2 and 1.3 implementation aimed at WebRTC. It is a Sans‑IO
state machine you embed into your own UDP/RTC event loop: you feed incoming
datagrams, poll for outgoing records or timers, and wire up certificate
verification and SRTP key export yourself.

## Goals
- **DTLS 1.2 and 1.3**: Implements the DTLS handshake and record layer used by WebRTC.
- **Safety**: `forbid(unsafe_code)` throughout the crate.
- **Minimal Rust‑only deps**: Uses small, well‑maintained Rust crypto crates.
- **Low overhead**: Tight control over allocations and buffers; Sans‑IO integration.

### Non‑goals
- **DTLS 1.0**
- **Async** (the crate is Sans‑IO and event‑loop agnostic)
- **no_std** without `alloc` (with `alloc`, see [no_std](#no_std))
- **RSA**
- **DHE**

### Version selection

Four constructors control which DTLS version is used:
- [`Dtls::new_12`][new_12] — explicit DTLS 1.2 (certificate‑based)
- [`Dtls::new_12_psk`][new_12_psk] — explicit DTLS 1.2 (PSK, no certificates)
- [`Dtls::new_13`][new_13] — explicit DTLS 1.3
- [`Dtls::new_auto`][new_auto] — auto‑sense: the first
  incoming ClientHello determines the version (based on the
  `supported_versions` extension)

[`PskClient`][psk_client] is a DTLS 1.2 client with only pre-shared keys, for devices with little
flash: a program that uses it instead of `Dtls` leaves out the servers and DTLS 1.3.

## Cryptography surface
- **Cipher suites (TLS 1.2 over DTLS)**
  - `ECDHE_ECDSA_AES256_GCM_SHA384`
  - `ECDHE_ECDSA_AES128_GCM_SHA256`
  - `ECDHE_ECDSA_CHACHA20_POLY1305_SHA256`
  - `ECDHE_ECDSA_AES128_CCM_8` (`rust-crypto` provider only)
- **PSK cipher suites (TLS 1.2 over DTLS)**
  - `PSK_AES128_CCM_8` (`rust-crypto` provider only)
  - `ECDHE_PSK_CHACHA20_POLY1305_SHA256`
- **CBC cipher suites (TLS 1.2 over DTLS)**: with the `cbc` feature, off by default
  - `ECDHE_ECDSA_AES128_CBC_SHA256`
  - `PSK_AES128_CBC_SHA256`
- **Cipher suites (TLS 1.3 over DTLS)**
  - `TLS_AES_128_GCM_SHA256`
  - `TLS_AES_256_GCM_SHA384`
  - `TLS_CHACHA20_POLY1305_SHA256`
- **AEAD**: AES‑GCM 128/256, ChaCha20‑Poly1305, AES‑128‑CCM‑8.
- **Key exchange**: ECDHE (P‑256/P‑384), X25519
- **Post-quantum key exchange**: Both built-in providers support
  X25519MLKEM768 for DTLS 1.3. Explicit DTLS 1.3 clients send their
  preferred share immediately, fragmenting the ClientHello as needed. Auto
  clients send a classical share and offer the hybrid group for
  HelloRetryRequest. Servers first look for a mutually supported
  post-quantum group in server preference order. They use its share
  immediately when present or request it even if a classical share is ready.
  With no shared post-quantum group, servers accept the first usable
  classical share in client order, requesting their first shared classical
  group only if needed. An explicit `ConfigBuilder::kx_groups` list sets
  preference order within these rules; omitting the hybrid group disables
  it. Certificate signatures remain ECDSA.
- **Signatures**: ECDSA P‑256/SHA‑256, ECDSA P‑384/SHA‑384
- **DTLS‑SRTP**: Exports keying material for `SRTP_AEAD_AES_256_GCM`,
  `SRTP_AEAD_AES_128_GCM`, and `SRTP_AES128_CM_SHA1_80` ([RFC 5764], [RFC 7714]).
- **Extended Master Secret** ([RFC 7627]) is negotiated and enforced (DTLS 1.2).

### Certificate model
Use `ConfigBuilder::intermediates` to send a chain in issuer order after the leaf.
The peer receives one `Output::Intermediate` per intermediate in reverse wire
order, followed by
[`Output::PeerCert`][peer_cert] with the peer's leaf
certificate (DER). The crate uses that certificate to verify DTLS
handshake messages, but it does not perform any PKI validation. Your
application is responsible for validating the peer certificate according to
your policy (fingerprint, chain building, name/EKU checks, pinning, etc.).

### Raw public keys
`Dtls::new_12_with_credentials` is a DTLS 1.2 endpoint with a raw
public key ([RFC 7250]), a certificate, or both. The two ends agree on what each of them shows.
Your `PeerVerifier` decides whether to trust the peer, during the handshake:
it only ends as connected if the verifier trusts the peer, and the peer proved that it has the
private key. The default verifier methods trust nobody.

A client can say which server it wants, by its DNS name (Server Name Indication, [RFC 6066]):
`Credentials::with_server_name`, or `ConfigBuilder::with_psk_server_name` with only pre-shared keys.
The server gets it from `Dtls::server_name`.

`ConfigBuilder::intermediates` go with the certificate, and not with a raw public key.
The `PeerVerifier` gets the whole chain of the peer. dimpl does not check that it leads anywhere.

### CBC cipher suites
Some endpoints must have a suite with CBC for old peers, as the servers of LwM2M do. The `cbc` feature adds
two, with AES-128 and HMAC-SHA256. They stay off until `ConfigBuilder::dtls12_cipher_suites` names them.
A server takes any other suite that it has in common with the client first. A client offers them last, and
cannot tell a server that picks one in place of a better one from a server that has nothing else.

Encrypt-then-MAC ([RFC 7366]) is used if both sides have it. Without it, padding and MAC are checked
by code that is written with no branch and no memory access that depends on them, against attacks such as
Lucky Thirteen ([RFC 7457], section 2.4). A compiler does not guarantee that it stays so: the
documentation of `dtls12_cipher_suites` says what is not promised.

### Sans‑IO integration model
Drive the engine with three calls:
- [`Dtls::handle_packet`][handle_packet] — feed an entire
  received UDP datagram.
- [`Dtls::poll_output`][poll_output] — drain pending output:
  DTLS records, timers, events.
- [`Dtls::handle_timeout`][handle_timeout] — trigger
  retransmissions/time‑based progress.

The output is an [`Output`][output] enum with borrowed
references into your provided buffer:
- `Packet(&[u8])`: send on your UDP socket
- `BufferTooSmall { needed }`: resize the poll buffer and retry
- `Timeout(Instant)`: schedule a timer and call `handle_timeout` at/after it
- `Connected`: handshake complete
- `Intermediate(&[u8])`: peer intermediates (DER), in reverse wire order
- `PeerCert(&[u8])`: peer leaf certificate (DER) — validate in your app
- `PeerRawPublicKey(&[u8])`: raw public key of the peer (DER), which your `PeerVerifier` trusts
- `KeyingMaterial(KeyingMaterial, SrtpProfile)`: DTLS‑SRTP export
- `ApplicationData(&[u8])`: plaintext received from peer
- `CloseNotify`: peer sent a `close_notify` alert (graceful shutdown)

`Dtls::poll_alert` gives the alerts of the peer, also those that end nothing. With
`ConfigBuilder::ignore_unprotected_alerts` those that anyone can forge end no handshake.

A server for many clients can look at their hellos before it makes a `Dtls`: `verify_client_hello`
checks the cookie, or refuses the client, and keeps nothing. `Dtls::handle_client_hello` starts a
session with a hello that has a good cookie.

## Error handling

Every `Error` returned by the public API
([`handle_packet`][handle_packet], [`handle_timeout`][handle_timeout],
`send_application_data`, and `close`) is **fatal**: the connection is no
longer usable and must be thrown away. The engine has no recoverable
error states, so the correct response is always to drop the `Dtls`
instance — and start a fresh handshake if you still need a connection.

Transient, non‑fatal conditions inherent to running over an unreliable
transport — malformed datagrams, replayed or out‑of‑window records, and
other parser noise — are handled internally and never surface as an
`Error`. Such packets are discarded (logged at `debug!`) while the
connection keeps running. You therefore never need to distinguish
"retry" from "give up": a returned `Error` always means give up on this
connection.

## Example (Sans‑IO loop)

```rust
use std::sync::Arc;
use std::time::Instant;

use dimpl::{certificate, Config, Dtls, Output};

// Stub I/O to keep the example focused on the state machine
enum Event { Udp(Vec<u8>, Instant), Timer(Instant) }
fn wait_next_event(_next_wake: Option<Instant>) -> Event {
    Event::Udp(Vec::new(), Instant::now())
}
fn send_udp(_bytes: &[u8]) {}

fn example_event_loop(mut dtls: Dtls) -> Result<(), dimpl::Error> {
    let mut next_wake: Option<Instant> = None;
    let mut received_packet: Option<Vec<u8>> = None;
    loop {
        // Drain engine output until we have to wait for I/O or a timer
        let mut out_buf = vec![0u8; 2048];
        loop {
            match dtls.poll_output(&mut out_buf) {
                Output::Packet(p) => send_udp(p),
                Output::BufferTooSmall { needed } => {
                    out_buf.resize(needed, 0);
                }
                Output::Timeout(t) => { next_wake = Some(t.into()); break; }
                Output::Connected => {
                    // DTLS established — application may start sending
                }
                Output::Intermediate(_der) => {
                    // Save this intermediate for validation at PeerCert.
                }
                Output::PeerCert(_der) => {
                    // Inspect peer leaf certificate if desired
                }
                Output::KeyingMaterial(_km, _profile) => {
                    // Provide to SRTP stack
                }
                Output::ApplicationData(_data) => {
                    // Deliver plaintext to application
                }
                Output::CloseNotify => {
                    // Peer initiated graceful shutdown — leave the event loop
                    return Ok(());
                }
                _ => {}
            }
        }

        if let Some(packet) = received_packet.take() {
            dtls.handle_packet(&packet)?;
            continue;
        }

        // Block waiting for either UDP input or the scheduled timeout
        match wait_next_event(next_wake) {
            Event::Udp(pkt, now) => {
                dtls.handle_timeout(now)?;
                received_packet = Some(pkt);
            }
            Event::Timer(now) => dtls.handle_timeout(now)?,
        }
    }
}

fn mk_dtls_client() -> Dtls {
    let cert = certificate::generate_self_signed_certificate().unwrap();
    let cfg = Arc::new(Config::default());
    let mut dtls = Dtls::new_12(cfg, cert, Instant::now());
    dtls.set_active(true); // client role
    dtls
}

// Putting it together
let dtls = mk_dtls_client();
let _ = example_event_loop(dtls);
```

## Example (PSK client)

```rust
use std::sync::Arc;
use std::time::Instant;

use dimpl::{Config, Dtls, PskResolver};

struct MyPsk;

impl PskResolver for MyPsk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        if identity == b"device-01" {
            Some(b"shared-secret-key".to_vec())
        } else {
            None
        }
    }
}

let config = Arc::new(
    Config::builder()
        .with_psk_client(b"device-01".to_vec(), Arc::new(MyPsk))
        .build()
        .unwrap(),
);

let mut dtls = Dtls::new_12_psk(config, Instant::now());
dtls.set_active(true); // client role
```

#### no_std
Without the default `std` feature, dimpl is `no_std` with `alloc`. It builds for bare-metal targets
such as `thumbv7em-none-eabi` and `riscv32imc-unknown-none-elf` with the `rust-crypto` provider
(`aws-lc-rs` and `rcgen` need `std`).
So `default-features = false` is a `no_std` build: add the `std` feature to keep the standard
library (e.g. `features = ["std", "rust-crypto"]`).
- **Time**: make `Instant` values from your own monotonic clock with `Instant::from_micros`. With
  `std`, they convert to and from `std::time::Instant`.
- **Randomness**: the `rust-crypto` provider gets random bytes through `getrandom`. On bare metal,
  the program supplies getrandom's custom backend (e.g. a hardware RNG).
- **`Arc`**: `Arc` is the standard `Arc` wherever the target has atomic compare-and-swap. On
  targets without it (e.g. riscv32imc, thumbv6m) it is `portable-atomic-util`'s, and the program
  picks how `portable-atomic` gets its atomics. That `Arc` doesn't coerce to `Arc<dyn Trait>` by
  itself: make a PSK resolver with `Arc::from(Box::new(r) as Box<dyn PskResolver>)`.
- **Default provider**: `CryptoProvider::install_default` needs the `critical-section` feature
  (and an implementation from the program). Otherwise, pass the provider to
  `ConfigBuilder::with_crypto_provider`, or rely on the compiled-in `rust-crypto` one.
- **DTLS 1.2**: without a wall clock, the `gmt_unix_time` bytes of the hello random are random.

#### MSRV
Rust 1.89.0

#### Status
- Session resumption is not implemented (WebRTC does a full handshake on ICE restart).
- Renegotiation is not implemented (WebRTC does full restart).

[new_12]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.new_12
[psk_client]: https://docs.rs/dimpl/latest/dimpl/struct.PskClient.html
[new_12_psk]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.new_12_psk
[new_13]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.new_13
[new_auto]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.new_auto
[peer_cert]: https://docs.rs/dimpl/latest/dimpl/enum.Output.html#variant.PeerCert
[handle_packet]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.handle_packet
[poll_output]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.poll_output
[handle_timeout]: https://docs.rs/dimpl/latest/dimpl/struct.Dtls.html#method.handle_timeout
[output]: https://docs.rs/dimpl/latest/dimpl/enum.Output.html
[RFC 5764]: https://www.rfc-editor.org/rfc/rfc5764
[RFC 7714]: https://www.rfc-editor.org/rfc/rfc7714
[RFC 6066]: https://www.rfc-editor.org/rfc/rfc6066
[RFC 7250]: https://www.rfc-editor.org/rfc/rfc7250
[RFC 7627]: https://www.rfc-editor.org/rfc/rfc7627
[RFC 7366]: https://www.rfc-editor.org/rfc/rfc7366
[RFC 7457]: https://www.rfc-editor.org/rfc/rfc7457


License: MIT OR Apache-2.0
