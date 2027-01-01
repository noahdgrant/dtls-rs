# dtls-rs

DTLS is TLS for datagrams: it protects protocols on UDP, such as CoAP and LwM2M. This is a client and a server for it in Rust, for small devices and the servers they talk to.

It does no I/O and reads no clock: you give it the datagrams that arrive and the time, and it gives you those to send. It needs no operating system (`no_std` with `alloc`), and has no `unsafe` code.

**It is not ready for production.** Nobody has audited it, it is not on crates.io, and the API will change.

## Where it comes from

This crate comes from **dimpl, by Martin Algesten and contributors**. It started as a copy of a version of dimpl that we had extended, and most of the code is theirs. What we do with it is our own responsibility: please do not take problems with this crate to them.

## What works

| DTLS 1.2 | |
|---|---|
| Who the peers are | Pre-shared keys, raw public keys (RFC 7250), certificates |
| Cipher suites with pre-shared keys | `PSK_AES128_CCM_8`, `ECDHE_PSK_CHACHA20_POLY1305_SHA256` |
| Cipher suites with ECDHE and ECDSA | `AES128_CCM_8`, `AES128_GCM_SHA256`, `AES256_GCM_SHA384`, `CHACHA20_POLY1305_SHA256` |
| With the `cbc` feature, for old peers | `ECDHE_ECDSA_AES128_CBC_SHA256`, `PSK_AES128_CBC_SHA256`, with encrypt-then-MAC (RFC 7366) if the peer has it |
| Key exchange | P-256, P-384, X25519. A server takes a cipher suite with ECDHE before one without it |
| For servers | The cookie of a client is checked before anything is kept for it. Until then a server waits on after a ClientHello that it refuses, and tells the application. What a peer can make a session keep has limits |
| Also | Extended master secret (RFC 7627), Server Name Indication and a maximum fragment length (RFC 6066), ALPN (RFC 7301), a hash in place of a server certificate that the client knows (RFC 7924), a URL in place of the certificate of a client (RFC 6066, clients only), keys for SRTP (RFC 5764) for who asks for them. Session resumption by session ID or by ticket (RFC 5077), if both ends turn it on |

`Dtls12Client` is only a client of DTLS 1.2, for devices with little flash. It has pre-shared keys, raw public keys or certificates, and can take its random numbers from a seed of the application.

Your application decides whether to trust a certificate or a raw public key. This crate only checks that the peer has its private key.

**DTLS 1.3 is experimental.** It has certificates, AES-GCM and ChaCha20-Poly1305, Server Name Indication, and the post-quantum key exchange X25519MLKEM768.

The tests run it against OpenSSL and wolfSSL, both ways round, and DTLS 1.2 against mbedTLS too. They do so over a link that loses, repeats, delays and reorders datagrams as well.

Peers made for the tests send wrong messages, which it has to refuse, and a script breaks each security check in turn to see that a test fails.

[Conformance](CONFORMANCE.md) goes through the RFCs rule by rule, and says which we follow and which tests show it. RFC 6347, 5246, 5746, 5764, 7627, 7925, 8422 and 9325 are there, and what has changed DTLS 1.2 since. DTLS 1.3 has no pages yet.

## What does not

- Connection ID (RFC 9146) and renegotiation. A peer that asks for a renegotiation is told no_renegotiation, once if it asks several times in a row. A question that is not protected can be of anybody, and gets no answer.
- SRTP itself: your application takes the keys. A profile needs a certificate or a raw public key of both sides (RFC 5764, section 4.1), so a server agrees on none if it does not ask the client for one. Without a profile in common there is a session, but no `Output::KeyingMaterial` comes after `Output::Connected`: an application that needs SRTP ends the session then (`close_with_alert`).
- In DTLS 1.3: pre-shared keys, raw public keys and CCM.
- RSA signatures. All signatures in the handshake are ECDSA, with P-256 or P-384, so a peer whose certificate has an RSA key cannot connect with it. RFC 8446, section 9.1, wants RSA from every implementation that has no profile of its own, so in this point DTLS 1.3 is not complete here. RFC 7925, the profile of DTLS 1.2 for small devices, uses ECDSA. The signatures in the chain of a certificate are for your application to check, and it can take other algorithms there, as those of an authority with an RSA key. Your own chain can have them too: a peer gets it if it lists them, or if you set `send_chain_not_listed`.
- DTLS 1.0, and `no_std` without `alloc`.
- Keys that answer later, such as those in a hardware module or a database: signing and looking up a key happen at once.

## Use it

With a clone of the repository beside your crate:

```toml
[dependencies]
dtls-rs = { path = "../dtls-rs", default-features = false, features = ["std", "rust-crypto"] }
```

The package is `dtls-rs`, and in code it is `dtls`. If you also depend on the crate `dtls` itself, rename one of the two in your `Cargo.toml`.

| Feature | |
|---|---|
| `rust-crypto` | The cryptography in Rust. The CCM suites need it |
| `aws-lc-rs` | The cryptography of AWS-LC, which is C. It is still the default, and will be removed |
| `rcgen` | Makes self-signed certificates. Also a default |
| `std` | The standard library. Also a default |
| `cbc` | The two suites with CBC |
| `critical-section` | `CryptoProvider::install_default` without `std` |

A client with a pre-shared key:

```rust
use std::sync::Arc;
use std::time::Instant;

use dtls::{Config, Dtls, Output, PskResolver};

struct Keys;

impl PskResolver for Keys {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == b"device-01").then(|| b"shared-secret-key".to_vec())
    }
}

let config = Config::builder()
    .with_psk_client(b"device-01".to_vec(), Arc::new(Keys))
    .build()?;
let mut dtls = Dtls::new_12_psk(Arc::new(config), Instant::now());
dtls.set_active(true); // The client, which starts.

// Do this at the start, after each datagram that you gave to `handle_packet`, and when the time of
// the last `Timeout` has come.
dtls.handle_timeout(Instant::now())?;
let mut buffer = vec![0; 2048];
loop {
    match dtls.poll_output(&mut buffer) {
        Output::Packet(datagram) => { /* Send it to the server. */ }
        Output::Connected => { /* Now `send_application_data` works. */ }
        Output::ApplicationData(data) => { /* The server sent this. */ }
        Output::Timeout(when) => break, // Wait for a datagram until then.
        _ => {}
    }
}
```

`cargo doc --open` has the rest: whole examples, certificates, errors, and what a program without `std` supplies.

The oldest Rust that it builds with is 1.89.

## Work on it

`scripts/check.sh` runs what CI runs on a pull request. It needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). On main, CI also runs the tests with both crypto providers built in. [AGENTS.md](AGENTS.md) has the rules for the code, [mcu](mcu/README.md) measures what a session takes on a microcontroller, and [fuzz](fuzz/README.md) has the targets for random input.

Report a weakness in private: [SECURITY.md](SECURITY.md) says how.

## License

[MIT](LICENSE-MIT.txt) or [Apache-2.0](LICENSE-APACHE.txt), as you prefer, the same as dimpl.
