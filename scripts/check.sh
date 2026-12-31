#!/usr/bin/env bash
# The checks of the repository, the same locally and in CI. Needs cargo-deny.
set -euo pipefail
cd "$(dirname "$0")/.."

run() {
  echo "==> $*"
  "$@"
}

# aws-lc-rs users do not get these crates.
aws_lc_rs_without_rustcrypto() {
  local tree
  tree=$(cargo tree --locked --no-default-features --features aws-lc-rs,rcgen -e normal,build --prefix none)
  if grep -E '^(aes|ccm) v' <<<"$tree"; then
    echo "The features aws-lc-rs,rcgen include aes or ccm" >&2
    return 1
  fi
}

run cargo fmt --all --check
# Breaking them takes longer: .github/workflows/break-checks.yml does that.
run scripts/break-checks.py --applies
# The tests that the pages of CONFORMANCE.md name are there, and the totals are right.
run scripts/conformance.sh --check
run cargo clippy --locked --all-targets -- -D warnings
run cargo clippy --locked --all-targets --features cbc -- -D warnings
# Without rcgen, and without a provider but the application's own.
for features in std,rust-crypto rcgen; do
  run cargo clippy --locked --all-targets --no-default-features --features "$features" -- -D warnings
done
# Each provider has every test that it can run. One run is without cbc, as some code is only for that.
run cargo test --locked --no-default-features --features rust-crypto,rcgen,cbc
run cargo test --locked --no-default-features --features aws-lc-rs,rcgen
# That each test of tests/checks.toml is one of those. The two runs have built what this needs.
run scripts/break-checks.py --tests
RUSTDOCFLAGS="-D warnings" run cargo doc --locked --no-deps --features cbc
run aws_lc_rs_without_rustcrypto

# Without std. A program, not a library, picks getrandom's backend and how portable-atomic gets its
# atomics: these stand in for it.
for target in thumbv7em-none-eabi riscv32imc-unknown-none-elf; do
  for features in rust-crypto,cbc,critical-section rust-crypto ""; do
    RUSTFLAGS='--cfg getrandom_backend="custom" --cfg portable_atomic_unsafe_assume_single_core' \
      run cargo clippy --locked --target "$target" --no-default-features --features "$features" -- -D warnings
  done
done

# The firmware that measures a session, for each place it runs and with each cryptography.
cd mcu
run cargo fmt --check
for features in default forged lwm2m qemu,all-crypto nrf52833,psk-only; do
  only=--no-default-features
  [[ "$features" == *,* ]] || only=
  run cargo clippy --release --locked ${only:+"$only"} --features "$features" -- -D warnings
  run cargo build --release --locked ${only:+"$only"} --features "$features"
done
cd ..

# The fuzz targets, so that they go on building. .github/workflows/fuzz.yml runs them.
run cargo fmt --manifest-path fuzz/Cargo.toml --check
run cargo clippy --locked --manifest-path fuzz/Cargo.toml -- -D warnings

oldest=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)
rustup run "$oldest" rustc --version >/dev/null 2>&1 || run rustup toolchain install "$oldest" --profile minimal
run cargo "+$oldest" check --locked --no-default-features --features std,rust-crypto,rcgen,cbc

run cargo deny --all-features check
