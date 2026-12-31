use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::panic::{RefUnwindSafe, UnwindSafe};

use arrayvec::ArrayVec;
use zeroize::Zeroizing;

use crate::DtlsCertificate;
use crate::crypto::SignatureScheme;
use crate::sync::Arc;

/// At most one identity of each [`CertificateType`].
pub(crate) const MAX_TYPES: usize = 2;

/// What a DTLS 1.2 endpoint proves who it is with, and whom it trusts.
///
/// An endpoint has a raw public key ([RFC 7250]), a certificate, or both. The two ends agree on
/// one type for each direction from what both can do. If both have both, the client's order
/// decides, which is the order in which it added them.
///
/// Whether the peer is trusted is up to the [`PeerVerifier`], during the handshake. The handshake
/// ends if it refuses, or if the peer does not prove that it has the private key.
///
/// A configuration with a [`PskResolver`](crate::PskResolver) also allows its pre-shared keys, so
/// a server can take both on one port. The verifier has no part in a session with a pre-shared key.
///
/// The private keys are wiped from memory when this is dropped, and so are those of each clone.
///
/// ```no_run
/// use std::sync::Arc;
/// use std::time::Instant;
///
/// use dtls::{Config, Credentials, Dtls, PeerRejected, PeerVerifier};
///
/// /// Trusts one key, in the form of a SubjectPublicKeyInfo.
/// struct Pinned(Vec<u8>);
///
/// impl PeerVerifier for Pinned {
///     fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
///         if public_key == self.0 {
///             Ok(None)
///         } else {
///             Err(PeerRejected::CertificateUnknown)
///         }
///     }
/// }
///
/// # fn main() -> Result<(), dtls::Error> {
/// # let (server_key, my_public_key, my_private_key) = (vec![], vec![], vec![]);
/// let credentials = Credentials::new(Arc::new(Pinned(server_key)))
///     .with_raw_public_key(my_public_key, my_private_key);
/// let config = Arc::new(Config::default());
/// let mut dtls = Dtls::new_12_with_credentials(config, credentials, Instant::now())?;
/// dtls.set_active(true); // client role
/// # Ok(())
/// # }
/// ```
///
/// [RFC 7250]: https://www.rfc-editor.org/rfc/rfc7250
#[derive(Clone)]
pub struct Credentials {
    pub(crate) identities: ArrayVec<Identity, MAX_TYPES>,
    accepted: Option<CertificateTypes>,
    pub(crate) verifier: Arc<dyn PeerVerifier>,
    pub(crate) server_name: Option<String>,
}

/// One way in which an endpoint proves who it is.
#[derive(Clone)]
pub(crate) struct Identity {
    pub(crate) certificate_type: CertificateType,
    /// The certificate or the public key, in DER.
    pub(crate) shown: Vec<u8>,
    pub(crate) private_key: Zeroizing<Vec<u8>>,
}

/// Types in order of preference, without duplicates.
pub(crate) type CertificateTypes = ArrayVec<CertificateType, MAX_TYPES>;

/// What a peer shows of itself in the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateType {
    /// A certificate of X.509, with those that lead to one the other end may know.
    X509,
    /// Only a public key, as in RFC 7250.
    RawPublicKey,
}

/// Decides whether to trust a peer. The default trusts none.
///
/// `Ok` can have a name that the application knows the peer by, which
/// [`Dtls::peer_name`](crate::Dtls::peer_name) then gives. So what decides on the peer need not be
/// asked again who it is.
///
/// It is called during the handshake, before the peer has proved that it has the private key. So
/// `Ok` is not yet a peer that is connected: that is [`Output::Connected`](crate::Output::Connected).
pub trait PeerVerifier: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// Whether to trust a raw public key, which is a SubjectPublicKeyInfo in DER.
    ///
    /// Compare all of it with the key that is known for the peer.
    fn verify_raw_public_key(&self, _public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        Err(PeerRejected::CertificateUnknown)
    }

    /// Whether to trust a certificate.
    ///
    /// `chain` is what the peer sent: its own certificate first, and at least that one. dtls-rs has
    /// not looked at any of them. That each is signed by the next, the time, the names and the
    /// usages are for this function to check. The peer's certificate can also be compared with
    /// one that is known.
    fn verify_certificate(&self, _chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Err(PeerRejected::UnknownCa)
    }

    /// The signature algorithms that [`verify_certificate`](Self::verify_certificate) can check in a chain, the
    /// preferred one first. The peer is told these, so that it shows a chain that can be checked.
    ///
    /// **To list an algorithm verifies nothing.** `verify_certificate` has to be able to check each of them.
    ///
    /// With `None`, the default, the list is that of
    /// [`ConfigBuilder::with_chain_signature_algorithms`](crate::ConfigBuilder::with_chain_signature_algorithms),
    /// which also says what can be in it, what the peer sees of it, and what it is if that has none. It is
    /// asked for once, when the session is made.
    fn chain_signature_algorithms(&self) -> Option<&[SignatureScheme]> {
        None
    }
}

/// Why a peer is not trusted. One with a certificate is told so with the alert of the same name, of
/// RFC 5246, section 7.2.2. One with a raw public key gets `handshake_failure`, as those alerts are
/// only for certificates (RFC 7925, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerRejected {
    /// The certificate or key is damaged, or a signature in it is wrong.
    BadCertificate,
    /// A type of certificate or key that is not supported.
    UnsupportedCertificate,
    /// The certificate was revoked.
    CertificateRevoked,
    /// The certificate is not valid at this time.
    CertificateExpired,
    /// Any other reason, such as a key or a name that is not the expected one.
    CertificateUnknown,
    /// No trusted authority signed the certificate.
    UnknownCa,
    /// The peer is known, and has no access.
    AccessDenied,
}

impl Credentials {
    /// Credentials that have no key or certificate yet, with what decides whom to trust.
    pub fn new(verifier: Arc<dyn PeerVerifier>) -> Self {
        Credentials {
            identities: ArrayVec::new(),
            accepted: None,
            verifier,
            server_name: None,
        }
    }

    /// Have a raw public key: a SubjectPublicKeyInfo in DER, and its private key as in
    /// [`DtlsCertificate`]. This replaces one that was set before.
    ///
    /// [`Dtls::new_12_with_credentials`](crate::Dtls::new_12_with_credentials) fails if the public
    /// key is not one, not that of the private key, or a compressed point.
    pub fn with_raw_public_key(self, public_key: Vec<u8>, private_key: Vec<u8>) -> Self {
        self.with_identity(Identity {
            certificate_type: CertificateType::RawPublicKey,
            shown: public_key,
            private_key: Zeroizing::new(private_key),
        })
    }

    /// Have a certificate. This replaces one that was set before.
    ///
    /// Those that lead from it to an authority are in
    /// [`ConfigBuilder::intermediates`](crate::ConfigBuilder::intermediates).
    pub fn with_certificate(self, certificate: DtlsCertificate) -> Self {
        self.with_identity(Identity {
            certificate_type: CertificateType::X509,
            shown: certificate.certificate,
            private_key: Zeroizing::new(certificate.private_key),
        })
    }

    fn with_identity(mut self, identity: Identity) -> Self {
        self.identities
            .retain(|known| known.certificate_type != identity.certificate_type);
        self.identities.push(identity);
        self
    }

    /// The types to take from the peer, the preferred one first.
    ///
    /// Unless this is set, they are the types that this endpoint has itself.
    pub fn accept(mut self, types: &[CertificateType]) -> Self {
        self.accepted = Some(distinct(types.iter().copied()));
        self
    }

    /// The DNS name of the server that a client wants, which it tells the server at the start of
    /// the handshake (RFC 6066, section 3). It is sent in place of that of
    /// [`ConfigBuilder::with_server_name`](crate::ConfigBuilder::with_server_name), if there are both. A
    /// server ignores its own.
    ///
    /// It is a full name, without a dot at its end. An IP address is not allowed, and one with
    /// characters outside ASCII is written in its form that starts with `xn--`.
    ///
    /// Anybody on the way can read it. It is only sent: that the server has this name is up to the
    /// [`PeerVerifier`] to check, with the certificate that it gets.
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    pub(crate) fn accepted(&self) -> CertificateTypes {
        let own = || distinct(self.identities.iter().map(|own| own.certificate_type));
        self.accepted.clone().unwrap_or_else(own)
    }
}

impl CertificateType {
    /// The value in the TLS Certificate Types registry.
    pub(crate) const fn as_u8(self) -> u8 {
        match self {
            CertificateType::X509 => 0,
            CertificateType::RawPublicKey => 2,
        }
    }

    pub(crate) const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(CertificateType::X509),
            2 => Some(CertificateType::RawPublicKey),
            _ => None,
        }
    }
}

impl PeerRejected {
    /// The description of the alert for a certificate, of RFC 5246, section 7.2.
    pub(crate) const fn alert(self) -> u8 {
        match self {
            PeerRejected::BadCertificate => 42,
            PeerRejected::UnsupportedCertificate => 43,
            PeerRejected::CertificateRevoked => 44,
            PeerRejected::CertificateExpired => 45,
            PeerRejected::CertificateUnknown => 46,
            PeerRejected::UnknownCa => 48,
            PeerRejected::AccessDenied => 49,
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("identities", &self.identities)
            .field("accepted", &self.accepted())
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("certificate_type", &self.certificate_type)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for PeerRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PeerRejected::BadCertificate => "bad certificate",
            PeerRejected::UnsupportedCertificate => "unsupported certificate",
            PeerRejected::CertificateRevoked => "certificate revoked",
            PeerRejected::CertificateExpired => "certificate expired",
            PeerRejected::CertificateUnknown => "certificate unknown",
            PeerRejected::UnknownCa => "unknown certificate authority",
            PeerRejected::AccessDenied => "access denied",
        })
    }
}

pub(crate) fn distinct(types: impl Iterator<Item = CertificateType>) -> CertificateTypes {
    let mut out = CertificateTypes::new();
    for certificate_type in types {
        if !out.contains(&certificate_type) {
            out.push(certificate_type);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TrustNobody;

    impl PeerVerifier for TrustNobody {}

    #[test]
    fn a_verifier_trusts_nobody_unless_it_says_so() {
        assert!(TrustNobody.verify_raw_public_key(&[1]).is_err());
        assert!(TrustNobody.verify_certificate(&[&[1]]).is_err());
    }

    #[test]
    fn what_is_accepted_is_what_the_endpoint_has_unless_set() {
        use CertificateType::{RawPublicKey, X509};

        let credentials = Credentials::new(Arc::new(TrustNobody));
        assert!(credentials.accepted().is_empty());
        let credentials = credentials.with_raw_public_key(vec![1], vec![2]);
        assert_eq!(credentials.accepted()[..], [RawPublicKey]);
        let credentials = credentials.with_certificate(DtlsCertificate {
            certificate: vec![3],
            private_key: vec![4],
        });
        assert_eq!(credentials.accepted()[..], [RawPublicKey, X509]);
        let credentials = credentials.with_raw_public_key(vec![5], vec![6]);
        assert_eq!(credentials.identities.len(), 2);
        assert_eq!(credentials.accepted()[..], [X509, RawPublicKey]);
        let credentials = credentials.accept(&[X509, X509]);
        assert_eq!(credentials.accepted()[..], [X509]);
    }

    #[test]
    fn private_keys_are_wiped_on_drop() {
        fn is_wiped(_: &impl zeroize::ZeroizeOnDrop) {}
        let credentials = Credentials::new(Arc::new(TrustNobody));
        let credentials = credentials.with_raw_public_key(vec![1], vec![2]);
        is_wiped(&credentials.identities[0].private_key);
    }

    #[test]
    fn debug_shows_no_private_key() {
        let credentials = Credentials::new(Arc::new(TrustNobody));
        let credentials = credentials.with_raw_public_key(vec![17], vec![251, 252]);
        assert!(!format!("{credentials:?}").contains("251"));
    }
}
