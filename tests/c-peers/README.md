# Peers in C

mbedTLS and wolfSSL, for the tests in `tests/interop_mbedtls.rs` and `tests/interop_wolfssl.rs`. Only the tests of dtls-rs depend on this package. It is never published, and nothing of it is in what ships.

| Peer | Version | From | License |
|---|---|---|---|
| mbedTLS | 3.6.8, long-term support | The release archive of its project | Apache-2.0 or GPL-2.0-or-later: used as Apache-2.0 |
| wolfSSL | 5.9.4 | The archive of the release tag of its project | GPL-3.0 |

`build.rs` downloads each archive, checks it against the SHA-256 written there, and builds the library with the C compiler. It needs `curl`, `tar` and `bzip2`, and a network the first time. To build without a network, put the two archives into a directory and set `C_PEERS_ARCHIVES` to it. The SHA-256 is checked just the same.

GitHub makes the archive of wolfSSL from its tag, and does not promise that its bytes stay the same. If they change, the build says so, and `C_PEERS_ARCHIVES` with an archive that fits is the way out.

A test binary that links wolfSSL falls under the GPL, so do not hand one out. The archives are not in this repository.

OpenSSL, the third peer, comes with the `openssl` crate (Apache-2.0), which `Cargo.lock` pins.

wolfSSL is here a second time, beside the `wolfssl` crate that the older tests use, because that crate builds it without the pre-shared key suites of DTLS 1.2 and without raw public keys. What this one has is in `c/user_settings.h`.
