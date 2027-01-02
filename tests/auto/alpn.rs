//! The protocol that both ends speak (RFC 7301), in every version.

#![cfg(feature = "rcgen")]

use std::time::Instant;

use std::sync::Arc;

use dtls::crypto::SignatureScheme;
use dtls::{
    CachedCertificate, CertificateType, ClientCertificateUrl, Config, Credentials, Dtls,
    DtlsCertificate, Error,
};
use dtls::{MaxFragmentLength, PeerRejected, PeerVerifier, ProtocolVersion, SrtpProfile};

use crate::server_name::{New, connect, endpoint};

const V12: ProtocolVersion = ProtocolVersion::DTLS1_2;
const V13: ProtocolVersion = ProtocolVersion::DTLS1_3;

#[test]
fn the_two_agree_on_a_protocol_in_every_version() {
    let pairs: [(New, New, ProtocolVersion); 7] = [
        (Dtls::new_12, Dtls::new_12, V12),
        (Dtls::new_12, Dtls::new_auto, V12),
        (Dtls::new_13, Dtls::new_13, V13),
        (Dtls::new_13, Dtls::new_auto, V13),
        (Dtls::new_auto, Dtls::new_12, V12),
        (Dtls::new_auto, Dtls::new_13, V13),
        (Dtls::new_auto, Dtls::new_auto, V13),
    ];
    for (i, (new_client, new_server, version)) in pairs.into_iter().enumerate() {
        for (ours, theirs, agreed) in [
            (
                &[&b"a"[..], b"b", b"c"][..],
                &[&b"c"[..], b"b"][..],
                Some(b"c"),
            ),
            (&[], &[b"c"], None),
            (&[b"c"], &[], None),
        ] {
            for has_cookie in [false, true] {
                let now = Instant::now();
                let ours = Config::builder().alpn_protocols(ours);
                let theirs = Config::builder().alpn_protocols(theirs);
                let theirs = theirs.use_server_cookie(has_cookie);
                let mut client = endpoint(new_client, ours, true, now);
                let mut server = endpoint(new_server, theirs, false, now);
                assert_eq!(client.alpn_protocol(), None);
                connect(&mut client, &mut server, now);

                let why = format!("pair {i}, cookie {has_cookie}, {agreed:?}");
                assert_eq!(server.protocol_version(), Some(version), "{why}");
                let agreed = agreed.map(|name| &name[..]);
                assert_eq!(client.alpn_protocol(), agreed, "{why}");
                assert_eq!(server.alpn_protocol(), agreed, "{why}");
            }
        }
    }
}

/// Trusts each certificate.
struct Everybody;

impl PeerVerifier for Everybody {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// A client that can show a certificate and a raw public key, and takes both.
fn with_both_types(
    config: Arc<Config>,
    certificate: DtlsCertificate,
    now: Instant,
) -> Result<Dtls, Error> {
    let key = certificate.private_key.clone();
    let signing = config.crypto_provider().key_provider.load_private_key(&key);
    let public_key = signing
        .expect("a key")
        .public_key()
        .expect("its public key");
    let credentials = Credentials::new(Arc::new(Everybody)).with_certificate(certificate);
    let credentials = credentials.with_raw_public_key(public_key, key);
    let both = [CertificateType::X509, CertificateType::RawPublicKey];
    let credentials = credentials.accept(&both);
    Dtls::new_12_with_credentials(config, credentials, now)
}

/// Each extension that the application can ask for has room in the hello, with the cookie of the server too.
#[test]
fn a_client_can_ask_for_everything_at_once() {
    let listed = [
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
    ];
    let with_all = || {
        let config = Config::builder().alpn_protocols(&[b"coap"]);
        let config = config.max_fragment_length(MaxFragmentLength::Bytes1024);
        let config = config.srtp_profiles(&[SrtpProfile::AEAD_AES_128_GCM]);
        config
            .with_chain_signature_algorithms(&listed)
            .keep_session(true)
    };
    let pairs: [(New, New); 5] = [
        (Dtls::new_12, Dtls::new_12),
        (with_both_types, Dtls::new_12),
        (Dtls::new_13, Dtls::new_13),
        (Dtls::new_auto, Dtls::new_12),
        (Dtls::new_auto, Dtls::new_13),
    ];
    for (i, (new_client, new_server)) in pairs.into_iter().enumerate() {
        for has_cookie in [false, true] {
            let now = Instant::now();
            let known = CachedCertificate::x509(&[b"a certificate"]);
            let ours = with_all().cached_certificates(&vec![known; 4]);
            let url = ClientCertificateUrl::pki_path("http://example.com", [0; 20]);
            let ours = ours.client_certificate_url(url);
            let ours = ours.with_server_name("example.com");
            let theirs = with_all().use_server_cookie(has_cookie);
            let mut client = endpoint(new_client, ours, true, now);
            let mut server = endpoint(new_server, theirs, false, now);
            connect(&mut client, &mut server, now);

            let why = format!("pair {i}, cookie {has_cookie}");
            assert_eq!(client.alpn_protocol(), Some(&b"coap"[..]), "{why}");
            assert_eq!(server.server_name(), Some("example.com"), "{why}");
        }
    }
}
