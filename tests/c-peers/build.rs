//! Downloads mbedTLS and wolfSSL, checks that they are what we expect, and builds them.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use sha2::{Digest, Sha256};

struct Archive {
    file: &'static str,
    url: &'static str,
    sha256: &'static str,
    /// The directory that is in it.
    root: &'static str,
}

const MBEDTLS: Archive = Archive {
    file: "mbedtls-3.6.8.tar.bz2",
    url: "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2",
    sha256: "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b",
    root: "mbedtls-3.6.8",
};

const WOLFSSL: Archive = Archive {
    file: "wolfssl-5.9.4-stable.tar.gz",
    url: "https://github.com/wolfSSL/wolfssl/archive/refs/tags/v5.9.4-stable.tar.gz",
    sha256: "7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57",
    root: "wolfssl-5.9.4-stable",
};

/// The files of `src` that are not included by another.
const WOLFSSL_TLS: &[&str] = &[
    "dtls", "dtls13", "internal", "keys", "ssl", "tls", "tls13", "wolfio",
];

/// The cryptography that `c/user_settings.h` turns on.
const WOLFSSL_CRYPTO: &[&str] = &[
    "aes",
    "asn",
    "chacha",
    "chacha20_poly1305",
    "coding",
    "curve25519",
    "ecc",
    "error",
    "fe_operations",
    "hash",
    "hmac",
    "kdf",
    "logging",
    "memory",
    "poly1305",
    "random",
    "sha256",
    "sha512",
    "signature",
    "sp_int",
    "wc_encrypt",
    "wc_port",
    "wolfmath",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=c");
    println!("cargo:rerun-if-env-changed=C_PEERS_ARCHIVES");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));

    let mbedtls = MBEDTLS.unpack(&out);
    let sources = fs::read_dir(mbedtls.join("library")).expect("mbedTLS sources");
    let sources = sources.map(|entry| entry.expect("mbedTLS source").path());
    library()
        .define("MBEDTLS_USER_CONFIG_FILE", "\"mbedtls_user_config.h\"")
        .include("c")
        .include(mbedtls.join("include"))
        .include(mbedtls.join("library"))
        .files(sources.filter(|path| path.extension().is_some_and(|extension| extension == "c")))
        .file("c/mbedtls.c")
        .compile("mbedtls_peer");

    let wolfssl = WOLFSSL.unpack(&out);
    let source = |dir: &str, name: &&str| wolfssl.join(dir).join(name).with_extension("c");
    library()
        .define("WOLFSSL_USER_SETTINGS", None)
        .include("c")
        .include(&wolfssl)
        .files(WOLFSSL_TLS.iter().map(|name| source("src", name)))
        .files(
            WOLFSSL_CRYPTO
                .iter()
                .map(|name| source("wolfcrypt/src", name)),
        )
        .file("c/wolfssl.c")
        .compile("wolfssl_peer");
}

fn library() -> cc::Build {
    let mut build = cc::Build::new();
    // Elliptic curves without it take most of the time of a test.
    build.opt_level(1).debug(false).warnings(false);
    build
}

impl Archive {
    /// The directory with the sources.
    fn unpack(&self, out: &Path) -> PathBuf {
        let archive = match env::var_os("C_PEERS_ARCHIVES") {
            Some(dir) => Path::new(&dir).join(self.file),
            None => self.download(out),
        };
        let content = fs::read(&archive).unwrap_or_else(|e| panic!("{}: {e}", archive.display()));
        assert_eq!(sha256(&content), self.sha256, "{}", archive.display());

        let root = out.join(self.root);
        let _ = fs::remove_dir_all(&root);
        run(Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(out));
        root
    }

    fn download(&self, out: &Path) -> PathBuf {
        let archive = out.join(self.file);
        let is_there = fs::read(&archive).is_ok_and(|content| sha256(&content) == self.sha256);
        if !is_there {
            let mut curl = Command::new("curl");
            curl.args(["--fail", "--silent", "--show-error", "--location"]);
            curl.args(["--connect-timeout", "20", "--max-time", "300"]);
            curl.args(["--retry", "5", "--output"]);
            run(curl.arg(&archive).arg(self.url));
        }
        archive
    }
}

fn sha256(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").expect("write to a string");
            hex
        })
}

fn run(command: &mut Command) {
    let status = command.status();
    let status = status.unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(status.success(), "{command:?}: {status}");
}
