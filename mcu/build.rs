use std::{env, fs, path::PathBuf};

fn main() {
    let board = env::var_os("CARGO_FEATURE_NRF52833").is_some();
    let memory = if board {
        "memory/nrf52833.x"
    } else {
        "memory/qemu.x"
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::copy(memory, out.join("memory.x")).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory");
    println!("cargo:rerun-if-env-changed=HEAP_KIB");
}
