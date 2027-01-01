# dtls-rs

- **What it is**: the [README](README.md) says what works and what does not. The code started as a copy of dimpl.
- **Checks**: `scripts/check.sh` runs what CI runs on a pull request. The fuzz targets are in `fuzz`: run them on your own machine, never in CI. `.github/workflows/interop.yml` runs many seeds of the bad link in `tests/interop` when started by hand.
- **Conformance**: [CONFORMANCE.md](CONFORMANCE.md) and `conformance/` say which rules of the RFCs we follow, and name the tests. `scripts/conformance.sh` runs only those, all or of one section. A change to what a rule is about changes its row too.
- **Known failures**: a test named `known_failure_…` passes while a handshake hangs that should complete. Repair the cause, and it fails: then turn it into `completes`.
- **Changed messages**: `tests/changed_messages.rs` has a peer that sends random changes under its own keys. `MESSAGE_SEEDS=1000` tries more sessions than CI does.
- **Security checks**: `tests/checks.toml` lists each one with its tests, and under `NAME/WEAKER` the ways to leave it but weaken it, such as comparing only the last byte. `scripts/break-checks.py` breaks them in turn, and fails if a test does not notice. `.github/workflows/break-checks.yml` does that weekly, and for a pull request that touches the code or these tests. With `NAME...` it only breaks those, and with `--find NAME...` it says which tests notice.
- **Small devices**: `mcu` is a firmware that measures the flash, memory and time of a session ([README](mcu/README.md)).
- **Commits and PRs**: Conventional Commits titles. Every PR needs an issue first, which the PR closes.

## Rules

- No I/O and no clock: the caller gives datagrams and the time. Only `src/instant.rs` reads a clock, with `std`, to convert `std::time::Instant` and for the wall clock in a hello.
- The crate builds with `no_std` and `alloc`.
- No C in what ships. The `aws-lc-rs` provider is on its way out, and will stay only as a peer in the tests: build nothing new on it. OpenSSL, wolfSSL and mbedTLS are peers in the tests too ([tests/c-peers](tests/c-peers/README.md)).
- No `unsafe`.
- Bytes from the network never panic, and never make memory grow without a limit.
- Behaviour the specification sets cites its section, such as `RFC 6347, section 4.2.3`.
- Each security check has a test that fails when the check is broken. Both are in `tests/checks.toml`, with the weaker checks that somebody could write by mistake.
- A test waits for the event it needs, not for time. The time a session is given is the test's own.
- No committed file, issue, pull request or commit message describes a weakness that is still open. Tell the owner in private.
- Never log a private key, a pre-shared key, a secret, a traffic key or decrypted data. What a handshake sends in plain text may be logged.
- A committed file never names an issue or a pull request by number: say what it was about. Nothing links to an issue, a pull request or a person of dimpl's project.

## Layout of the code

- **A file**: imports (std, other crates, then our own), constants, the type the module is named after, the types it uses in the order it names them, its `impl`, helpers, impls of standard traits, tests.
- **`client.rs` and `server.rs`** follow the handshake: a module comment that shows the flights, the struct, `enum State` in the order of the protocol, the public methods, the handlers of the states in that same order, free functions.
- **Modules** are private, and their parent re-exports what is public. Inside a private module write `pub`, and `pub(crate)` only to keep something out of the public API.
- **Fields** are private, with methods to read them.
- **`unwrap`** has a comment that says why it cannot fail.
- **Examples in the docs** compile, so never `ignore`. `no_run` only for what needs a network or hardware.

## Calling it

After each `handle_packet` or `handle_timeout`, call `poll_output` until it gives `Output::Timeout`. Until then the state is not consistent, in tests too:

```rust
client.handle_timeout(now)?;
loop {
    match client.poll_output(&mut buf) {
        Output::Packet(data) => { /* send it to the peer */ }
        Output::Connected => { /* the handshake is complete */ }
        Output::Timeout(when) => break,
        _ => {}
    }
}
```

## Memory

- A datagram is copied once, into a buffer from the pool, and parsed and decrypted there.
- Buffers go back to the pool: clear them, and keep what they have allocated.
- A small collection with a known limit is an `ArrayVec`, and going over the limit is an error.
- Large inner data is boxed, so that moving the outer struct is cheap.
