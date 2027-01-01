//! What a client knows of its server, so that the server need not send it again (RFC 7924).

use alloc::vec;
use alloc::vec::Vec;

use crate::ConfigError;
use crate::SecurityError::{self, MalformedCachedInfo, WrongCachedInfo};
use crate::buffer::Buf;
use crate::credentials::CertificateType;
use crate::crypto::{CryptoProvider, Digest, HashAlgorithm};
use crate::dtls12::message::{Certificate, MessageType};

/// The most that a client can have, so that they leave its ClientHello short.
const MAX_CACHED: usize = 4;
/// The most certificates that are read from a peer.
const MAX_CHAIN: usize = 32;
/// The length of a handshake message has three bytes.
const MAX_BODY_LEN: usize = 0xFF_FFFF;

/// The CachedInformationType of a Certificate message. That of a CertificateRequest is 2.
const CERT: u8 = 1;

/// What a client knows of the server already: the certificate that the server shows, or its raw public key.
///
/// See [`ConfigBuilder::cached_certificates`](crate::ConfigBuilder::cached_certificates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedCertificate {
    certificate_type: CertificateType,
    /// All that the Certificate message of the server has, in that order
    shown: Vec<Vec<u8>>,
}

impl CachedCertificate {
    /// A certificate and those that the server sends with it, each in DER and in the order of the server: its own
    /// comes first.
    ///
    /// That is the order of [`PeerVerifier::verify_certificate`](crate::PeerVerifier::verify_certificate). The
    /// events come the other way round: first each [`Output::Intermediate`](crate::Output::Intermediate), with the
    /// last one of the server at the front, and then [`Output::PeerCert`](crate::Output::PeerCert).
    pub fn x509(chain: &[&[u8]]) -> Self {
        CachedCertificate {
            certificate_type: CertificateType::X509,
            shown: chain.iter().map(|der| der.to_vec()).collect(),
        }
    }

    /// A raw public key, which is a SubjectPublicKeyInfo in DER (RFC 7250).
    pub fn raw_public_key(public_key: &[u8]) -> Self {
        CachedCertificate {
            certificate_type: CertificateType::RawPublicKey,
            shown: vec![public_key.to_vec()],
        }
    }

    pub(crate) fn shown(&self) -> &[Vec<u8>] {
        &self.shown
    }

    /// The fingerprint of the Certificate message of a server that shows this. `None` if the provider has no
    /// SHA-256.
    fn fingerprint(&self, provider: &CryptoProvider) -> Option<Digest> {
        let mut body = Buf::new();
        let no_other = Certificate::new(Default::default());
        no_other.serialize_with_intermediates(&[], &self.shown, &mut body);
        // RFC 7250, section 3: a key is not in a list, so that only its own length is there.
        let start = match self.certificate_type {
            CertificateType::X509 => 0,
            CertificateType::RawPublicKey => 3,
        };
        fingerprint(&body[start..], provider)
    }
}

/// Check what an application gives.
pub fn check(cached: &[CachedCertificate]) -> Result<(), ConfigError> {
    let is_right = |cached: &CachedCertificate| {
        let shown = &cached.shown;
        let len: usize = shown.iter().map(|der| 3 + der.len()).sum();
        (1..=MAX_CHAIN).contains(&shown.len())
            && shown.iter().all(|der| !der.is_empty())
            && 3 + len <= MAX_BODY_LEN
    };
    (cached.len() <= MAX_CACHED && cached.iter().all(is_right))
        .then_some(())
        .ok_or(ConfigError::InvalidCachedCertificates)
}

/// The SHA-256 hash of a Certificate message with this body (RFC 7924, section 5). What comes before the body is as in
/// TLS: the type and the length, and not what only DTLS has (appendix A).
pub fn fingerprint(body: &[u8], provider: &CryptoProvider) -> Option<Digest> {
    let mut message = (body.len() as u32).to_be_bytes().to_vec();
    message[0] = MessageType::Certificate.as_u8();
    message.extend_from_slice(body);
    provider.digest(HashAlgorithm::SHA256, &message).ok()
}

/// The data of the extension of a client that takes these types. `None` if it knows nothing of them.
pub fn offer(
    cached: &[CachedCertificate],
    accepted: &[CertificateType],
    provider: &CryptoProvider,
) -> Option<Vec<u8>> {
    let mut out = vec![0; 2];
    let usable = cached
        .iter()
        .filter(|cached| accepted.contains(&cached.certificate_type));
    for hash in usable.filter_map(|cached| cached.fingerprint(provider)) {
        let hash = hash.as_ref();
        out.extend_from_slice(&[CERT, hash.len() as u8]);
        out.extend_from_slice(hash);
    }
    let len = (out.len() - 2) as u16;
    out[..2].copy_from_slice(&len.to_be_bytes());
    (len > 0).then_some(out)
}

/// Which of these the server shows, by the fingerprint in its Certificate message. It is one that we have sent, for
/// the type that the two have agreed on.
pub fn find<'a>(
    cached: &'a [CachedCertificate],
    shown: CertificateType,
    hash: &[u8],
    provider: &CryptoProvider,
) -> Result<&'a CachedCertificate, SecurityError> {
    let is_it = |cached: &&CachedCertificate| {
        let own = cached.fingerprint(provider);
        cached.certificate_type == shown && own.is_some_and(|own| own.as_ref() == hash)
    };
    cached.iter().find(is_it).ok_or(WrongCachedInfo)
}

/// Whether a client has the Certificate message with this fingerprint, by the data of its extension. Types that we do
/// not know are passed over.
pub fn has(data: &[u8], fingerprint: &[u8]) -> Result<bool, SecurityError> {
    let mut rest = list(data)?;
    let mut has = false;
    while let [kind, len, tail @ ..] = rest {
        let hash = tail.split_at_checked(usize::from(*len));
        let (hash, tail) = hash.ok_or(MalformedCachedInfo)?;
        if hash.is_empty() {
            return Err(MalformedCachedInfo);
        }
        has |= *kind == CERT && hash == fingerprint;
        rest = tail;
    }
    rest.is_empty().then_some(has).ok_or(MalformedCachedInfo)
}

/// The data of the extension of a server whose Certificate message has only the fingerprint.
pub const ANSWER: [u8; 3] = [0, 1, CERT];

/// Check the answer of a server. It only has types that we have sent (RFC 7924, section 4).
pub fn check_answer(data: &[u8]) -> Result<(), SecurityError> {
    let types = list(data)?;
    (types == [CERT]).then_some(()).ok_or(WrongCachedInfo)
}

/// CachedInformation, which has one object at least.
fn list(data: &[u8]) -> Result<&[u8], SecurityError> {
    let (len, list) = data.split_first_chunk().ok_or(MalformedCachedInfo)?;
    let is_whole = usize::from(u16::from_be_bytes(*len)) == list.len();
    let list = Some(list).filter(|list| is_whole && !list.is_empty());
    list.ok_or(MalformedCachedInfo)
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use super::*;
    use crate::Config;

    /// The certificate of RFC 7924, appendix A, figure 6.
    const CERTIFICATE: &str = "\
        3082022c308201b2a00302010202010d300a06082a8648ce3d040302303e310b\
        3009060355040613024e4c3111300f060355040a1308506f6c617253534c311c\
        301a06035504031313506f6c617273736c2054657374204543204341301e170d\
        3133303932343135353230345a170d3233303932323135353230345a3041310b\
        3009060355040613024e4c3111300f060355040a1308506f6c617253534c311f\
        301d06035504031316506f6c617253534c205465737420436c69656e74203230\
        59301306072a8648ce3d020106082a8648ce3d0301070342000457e5aeb173df\
        d3acbb93b881ff12aeeee653acce5553f6340ecc2ee363250bdf98e2f35c6036\
        96c0d5181470e57f9fd54b4518e5b06cd55cf8968f8770a3e4c7a3819d30819a\
        30090603551d1304023000301d0603551d0e041604147a005f8664fce05de511\
        103bb2e63bc4263fcfe2306e0603551d230467306580149d6d202449013f2bcb\
        78b519bc7e24c9dbfb367ca142a440303e310b3009060355040613024e4c3111\
        300f060355040a1308506f6c617253534c311c301a06035504031313506f6c61\
        7273736c2054657374204543204341820900c143e27e6243cce8300a06082a86\
        48ce3d040302036800306502304a650d7b2083a299b9a80ffc8dee8f3dbb704c\
        9603ac8e7870ddf20ea0b216cb658e1ac93f2c617ef83cefad1cee3620023100\
        9df227a6d574b824aee16a3f31a1ca542f08d08dee4f0c61df77787db4fdfc42\
        49eee5b26ac2cd2677628e287c9e5745";

    fn bytes(hex: &str) -> Vec<u8> {
        let digits = hex.as_bytes().chunks(2);
        let byte = |pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap();
        digits.map(byte).collect()
    }

    /// RFC 7924, appendix A. The header there has two bytes that its list of fields does not, and that the hash is
    /// made without.
    #[test]
    fn the_fingerprint_is_that_of_the_example() {
        let certificate = bytes(CERTIFICATE);
        assert_eq!(certificate.len(), 560);
        let cached = CachedCertificate::x509(&[&certificate]);
        let config = Config::default();
        let hash = cached
            .fingerprint(config.crypto_provider())
            .expect("a hash");
        let expected = "086eefb4859adfe977defac494fff6b73033b4ce1f86b8f2a9fc0c6bf98605af";
        assert_eq!(hash.as_ref(), bytes(expected));
    }

    #[test]
    fn what_no_server_can_show_is_refused() {
        let is_right = |cached: &[CachedCertificate]| check(cached).is_ok();
        let one = CachedCertificate::raw_public_key(&[1]);
        assert!(is_right(&[]));
        assert!(is_right(&vec![one.clone(); 4]));
        assert!(!is_right(&vec![one; 5]));
        assert!(is_right(&[CachedCertificate::x509(&[&[1][..]; 32])]));
        assert!(!is_right(&[CachedCertificate::x509(&[&[1][..]; 33])]));
        assert!(!is_right(&[CachedCertificate::x509(&[])]));
        assert!(!is_right(&[CachedCertificate::x509(&[&[1], &[]])]));
        assert!(!is_right(&[CachedCertificate::raw_public_key(&[])]));
        // With the length of the list and that of the certificate
        let longest = vec![1; MAX_BODY_LEN - 6];
        assert!(is_right(&[CachedCertificate::x509(&[&longest])]));
        assert!(!is_right(&[CachedCertificate::x509(&[&longest, &[1]])]));
    }
}
