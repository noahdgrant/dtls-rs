# Fuzz targets

Random input to what reads the network. Each target says in its first lines what it does.

Run them on your own machine, and not in CI, where anybody can read the logs and the files of a run. An input that ends a target in an error can be of use against a program that is in use. So do not put it in an issue or a pull request. Ask in an issue for a private way to report it, and say there only that you have something to report.

It takes [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and a nightly toolchain:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run fuzz_credentials -- -max_total_time=600 -max_len=2048 -fork=4
```

That is ten minutes with four processes. What a run learns stays in `fuzz/corpus`, for the next one. An input that fails is in `fuzz/artifacts`. Git ignores both. To run one again:

```sh
cargo +nightly fuzz run fuzz_credentials fuzz/artifacts/fuzz_credentials/crash-...
```

`scripts/check.sh` only checks that the targets build.
