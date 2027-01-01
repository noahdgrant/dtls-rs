//! The certificates and raw public keys of a DTLS 1.2 session: ours, and what we take of the peer.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use zeroize::Zeroizing;

use crate::buffer::Buf;
use crate::cached_info;
use crate::certificate_url::ClientCertificateUrl;
use crate::chain::ChainAlgorithms;
use crate::credentials::{CertificateType, CertificateTypes, Credentials, MAX_TYPES};
use crate::credentials::{PeerRejected, PeerVerifier};
use crate::crypto::{Digest, HashAlgorithm, SignatureScheme, SigningKey};
use crate::dtls12::client::{CertificateStates, certificate_states};
use crate::dtls12::message::{Asn1Cert, Certificate, Dtls12CipherSuite, ExtensionType};
use crate::dtls12::message::{OfferedTypes, SelectedTypes, is_host_name, serialize_host_name};
use crate::failure::HANDSHAKE_FAILURE;
use crate::own_chain::{self, Listed, Rule};
use crate::sync::Arc;
use crate::types::{NamedGroup, NamedGroupVec};
use crate::{CertificateError, Config, ConfigError, CryptoError, DtlsCertificate, Error};

/// Alerts of RFC 5246, section 7.2.
const BAD_CERTIFICATE: u8 = 42;
const UNSUPPORTED_CERTIFICATE: u8 = 43;
const ILLEGAL_PARAMETER: u8 = 47;
const DECRYPT_ERROR: u8 = 51;

/// An extension that a client adds to its hello.
pub type ExtraExtension = (ExtensionType, Vec<u8>);

/// Our certificates and raw public keys, and which type each end shows.
pub struct CertificateAuth {
    identities: ArrayVec<LoadedIdentity, MAX_TYPES>,
    /// The types we take from the peer, the preferred one first.
    accepted: CertificateTypes,
    /// `None` if the application looks at the certificate after the handshake, as with
    /// [`Dtls::new_12`](crate::Dtls::new_12).
    verifier: Option<Arc<dyn PeerVerifier>>,
    /// Whether the pre-shared keys of the configuration are allowed beside the certificates.
    takes_psk: bool,
    /// The identity in use, once the two ends agreed.
    selected: Option<usize>,
    /// The type that the peer shows, once the two ends agreed.
    peer_type: Option<CertificateType>,
    /// Whether the server takes a URL in place of our certificate
    takes_url: bool,
    /// What only a client with certificates does. It is only reached from here, so that a program
    /// that never makes a `CertificateAuth` does not contain it.
    pub(super) client_states: CertificateStates,
    client_hello_extensions: Vec<ExtraExtension>,
    /// The name in them, of the server that a client wants
    server_name: Option<String>,
    /// What we take in the certificates of the peer.
    chain_algorithms: ChainAlgorithms,
}

struct LoadedIdentity {
    certificate_type: CertificateType,
    shown: Vec<u8>,
    private_key: Box<dyn SigningKey>,
    /// The curve of the key, if it is one that a client can list.
    curve: Option<NamedGroup>,
}

/// Why a handshake ends, and the alert that tells the peer.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub alert: u8,
    pub error: CertificateError,
}

/// The alert for a peer whose proof of its private key is not one.
pub fn proof_alert(error: &CryptoError, has_raw_public_key: bool) -> u8 {
    let alert = match error {
        // The certificate or public key of the peer is damaged.
        CryptoError::CertificateParseFailed
        | CryptoError::InvalidSubjectPublicKey
        | CryptoError::MissingEcCurveParameter
        | CryptoError::InvalidEcCurveParameter
        | CryptoError::InvalidPublicKey(_) => BAD_CERTIFICATE,
        CryptoError::UnsupportedPublicKeyAlgorithm | CryptoError::UnsupportedEcCurve => {
            UNSUPPORTED_CERTIFICATE
        }
        // The peer signed in a way that we did not offer.
        CryptoError::SignatureAlgorithmNotOfferedByClient
        | CryptoError::SignatureAlgorithmNotRequested
        | CryptoError::SignatureAlgorithmMismatch { .. }
        | CryptoError::UnsupportedHash(_)
        | CryptoError::UnsupportedSignatureAlgorithm(_)
        | CryptoError::UnsupportedSignaturePair { .. }
        | CryptoError::UnsupportedSignatureVerification { .. } => ILLEGAL_PARAMETER,
        // RFC 5246, section 7.2.2: it was not possible to verify a signature.
        _ => DECRYPT_ERROR,
    };
    match has_raw_public_key {
        true => raw_public_key_alert(alert),
        false => alert,
    }
}

/// The alert for a peer with a raw public key, in place of this one. Those about certificates must
/// not be used with these keys (RFC 7925, section 6).
fn raw_public_key_alert(alert: u8) -> u8 {
    match alert {
        // From bad_certificate to certificate_unknown, unknown_ca and access_denied.
        42..=46 | 48 | 49 => HANDSHAKE_FAILURE,
        alert => alert,
    }
}

impl CertificateAuth {
    /// One certificate, and an application that looks at that of the peer itself.
    ///
    /// Panics if the certificate is empty or the private key cannot be read: `DtlsCertificate`
    /// then has a mistake of the program that made it.
    pub fn new(certificate: DtlsCertificate, config: &Config, role: &str) -> Self {
        assert!(
            !certificate.certificate.is_empty(),
            "{role} certificate cannot be empty"
        );
        let key_der = Zeroizing::new(certificate.private_key);
        let private_key = config
            .crypto_provider()
            .key_provider
            .load_private_key(&key_der)
            .unwrap_or_else(|e| panic!("Failed to parse {role} private key: {e:?}"));
        own_chain::check_key_usage(&certificate.certificate)
            .and_then(|()| own_chain::check_format(&certificate.certificate, false))
            .unwrap_or_else(|e| panic!("{role} certificate: {e}"));
        let identity = LoadedIdentity {
            curve: own_chain::curve_of_certificate(&certificate.certificate),
            certificate_type: CertificateType::X509,
            shown: certificate.certificate,
            private_key,
        };
        let identities = ArrayVec::from_iter([identity]);
        let accepted = CertificateTypes::from_iter([CertificateType::X509]);
        let chain_algorithms = config.chain_algorithms().clone();
        let mut client_hello_extensions = chain_extensions(&chain_algorithms, &accepted, config);
        client_hello_extensions.extend(cached_info(&accepted, config));
        client_hello_extensions.extend(certificate_url(&identities, config));
        CertificateAuth {
            client_hello_extensions,
            server_name: None,
            chain_algorithms,
            identities,
            accepted,
            verifier: None,
            takes_psk: false,
            selected: None,
            peer_type: None,
            takes_url: false,
            client_states: certificate_states,
        }
    }

    pub fn with_credentials(credentials: Credentials, config: &Config) -> Result<Self, Error> {
        let accepted = credentials.accepted();
        let mut identities = ArrayVec::new();
        for identity in credentials.identities {
            if identity.shown.is_empty() {
                return Err(Error::CertificateError(CertificateError::NoCredentials));
            }
            let mut private_key = config
                .crypto_provider()
                .key_provider
                .load_private_key(&identity.private_key)
                .map_err(Error::CryptoError)?;
            let curve = match identity.certificate_type {
                CertificateType::RawPublicKey => {
                    check_key_pair(&identity.shown, &mut *private_key, config)?;
                    own_chain::curve_of_public_key(&identity.shown)
                }
                CertificateType::X509 => {
                    own_chain::check_key_usage(&identity.shown)?;
                    own_chain::curve_of_certificate(&identity.shown)
                }
            };
            let is_raw = identity.certificate_type == CertificateType::RawPublicKey;
            own_chain::check_format(&identity.shown, is_raw)?;
            identities.push(LoadedIdentity {
                certificate_type: identity.certificate_type,
                shown: identity.shown,
                private_key,
                curve,
            });
        }
        if identities.is_empty() || accepted.is_empty() {
            return Err(Error::CertificateError(CertificateError::NoCredentials));
        }
        let own = own_types(&identities);
        let mut client_hello_extensions = certificate_type_extensions(&own, &accepted);
        let chain_algorithms = match credentials.verifier.chain_signature_algorithms() {
            Some(listed) => ChainAlgorithms::new(listed)?,
            None => config.chain_algorithms().clone(),
        };
        client_hello_extensions.extend(chain_extensions(&chain_algorithms, &accepted, config));
        client_hello_extensions.extend(cached_info(&accepted, config));
        client_hello_extensions.extend(certificate_url(&identities, config));
        if let Some(name) = &credentials.server_name {
            if !is_host_name(name) {
                return Err(ConfigError::InvalidServerName.into());
            }
            client_hello_extensions.push((ExtensionType::ServerName, serialize_host_name(name)));
        }
        Ok(CertificateAuth {
            client_hello_extensions,
            server_name: credentials.server_name,
            chain_algorithms,
            identities,
            accepted,
            verifier: Some(credentials.verifier),
            takes_psk: true,
            selected: None,
            peer_type: None,
            takes_url: false,
            client_states: certificate_states,
        })
    }

    /// Allow the pre-shared keys of the configuration too.
    pub fn allow_psk(&mut self) {
        self.takes_psk = true;
    }

    /// A certificate suite needs a key of ours that can sign for it. Pre-shared keys are only allowed beside
    /// credentials, and for a server of both versions: `Dtls::new_12` is documented to have certificates only.
    pub fn is_cipher_suite_compatible(&self, suite: Dtls12CipherSuite) -> bool {
        match suite.signature_algorithm() {
            Some(algorithm) => self
                .identities
                .iter()
                .any(|own| own.private_key.algorithm() == algorithm),
            None => self.takes_psk,
        }
    }

    /// What a client adds to its hello. It is made in advance, so that this is all that a client
    /// without certificates contains of it.
    pub fn client_hello_extensions(&self) -> &[ExtraExtension] {
        &self.client_hello_extensions
    }

    /// How many bytes that takes in its hello
    pub fn cached_info_len(&self) -> usize {
        let mut extensions = self.client_hello_extensions.iter();
        let cached = extensions.find(|(kind, _)| *kind == ExtensionType::CachedInfo);
        cached.map_or(0, |(_, data)| 4 + data.len())
    }

    /// Say nothing of what a client knows of its server (RFC 7924). Gives whether it has said anything.
    pub fn leave_out_cached_info(&mut self) -> bool {
        let extensions = &mut self.client_hello_extensions;
        let before = extensions.len();
        extensions.retain(|(kind, _)| *kind != ExtensionType::CachedInfo);
        extensions.len() < before
    }

    /// The name in them, of the server that a client wants.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// For a server: what its CertificateRequest lists for the chain, beside what the client can sign with. A
    /// raw public key has no chain.
    pub fn requested_for_chain(&self) -> Vec<SignatureScheme> {
        match self.peer_type {
            Some(CertificateType::X509) => self.chain_algorithms.for_12(),
            _ => Vec::new(),
        }
    }

    /// For a client: take what the server chose, which must be what we offered.
    pub fn take_server_choice(&mut self, chosen: SelectedTypes) -> Result<(), Refusal> {
        self.peer_type = Some(server_choice(&self.accepted, chosen.server)?);
        // A server that does not know RFC 7250 asks for a certificate, which we may not have.
        // Without the extension, the type only matters if the server asks for one.
        let own = own_types(&self.identities);
        let client_type = match chosen.client {
            Some(_) => server_choice(&own, chosen.client)?,
            None => CertificateType::X509,
        };
        self.selected = self.identity(client_type);
        Ok(())
    }

    /// Whether the peer can get our certificate and its intermediates, by what it has listed. A raw public key
    /// has no chain.
    pub fn check_chain(&self, listed: Listed<'_>, config: &Config) -> Result<(), CertificateError> {
        match self.identity(CertificateType::X509) {
            Some(own) => {
                own_chain::check(Rule::Dtls12, &self.identities[own].shown, config, listed)
            }
            None => Ok(()),
        }
    }

    /// Whether the certificate is what the two ends agreed on for us.
    pub fn shows_certificate(&self) -> bool {
        self.selected.is_some() && self.selected == self.identity(CertificateType::X509)
    }

    /// For a client: whether the server has answered that it takes a URL in place of our certificate.
    pub fn set_takes_url(&mut self, takes_url: bool) {
        self.takes_url = takes_url;
    }

    /// What goes in place of our certificate, if that is what we show and the server takes a URL.
    pub fn certificate_url<'a>(&self, config: &'a Config) -> Option<&'a ClientCertificateUrl> {
        let url = config.client_certificate_url();
        url.filter(|_| self.takes_url && self.shows_certificate())
    }

    /// For a server: choose the types, in the client's order. The answer has the types that
    /// belong in the ServerHello, by RFC 7250, section 4.2. `chain` is what [`Self::check_chain`] says, and
    /// `groups` what the client has in supported_groups, if it has that.
    pub fn choose_types(
        &mut self,
        offered: &OfferedTypes,
        ask_client: bool,
        chain: Result<(), CertificateError>,
        groups: Option<&NamedGroupVec>,
    ) -> Result<SelectedTypes, Refusal> {
        const DEFAULT: &[CertificateType] = &[CertificateType::X509];

        let nothing_in_common = Refusal {
            alert: UNSUPPORTED_CERTIFICATE,
            error: CertificateError::NoCommonCertificateType,
        };
        let own = own_types(&self.identities);
        let ours = offered.server.as_deref().unwrap_or(DEFAULT);
        let mut common = ours.iter().filter(|t| own.contains(t)).peekable();
        let has_common = common.peek().is_some();
        // The key has to be on a curve of the client (RFC 8422, section 5.3).
        let is_on_listed_curve = |kind: CertificateType| {
            let own = self
                .identities
                .iter()
                .find(|own| own.certificate_type == kind);
            match (own.and_then(|own| own.curve), groups) {
                (Some(curve), Some(groups)) => groups.contains(&curve),
                _ => true,
            }
        };
        let fits = |t: &&CertificateType| {
            (**t != CertificateType::X509 || chain.is_ok()) && is_on_listed_curve(**t)
        };
        let Some(ours) = common.find(fits) else {
            if !has_common {
                return Err(nothing_in_common);
            }
            // RFC 5246, section 7.4.2
            return Err(Refusal {
                alert: HANDSHAKE_FAILURE,
                error: chain
                    .err()
                    .unwrap_or(CertificateError::CurveNotListedByPeer),
            });
        };
        self.selected = self.identity(*ours);
        let mut answer = SelectedTypes {
            server: offered.server.is_some().then_some(ours.as_u8()),
            client: None,
        };
        self.peer_type = None;
        if ask_client {
            let theirs = offered.client.as_deref().unwrap_or(DEFAULT);
            let Some(theirs) = theirs.iter().find(|t| self.accepted.contains(t)) else {
                return Err(nothing_in_common);
            };
            self.peer_type = Some(*theirs);
            answer.client = offered.client.is_some().then_some(theirs.as_u8());
        }
        Ok(answer)
    }

    pub fn peer_type(&self) -> Option<CertificateType> {
        self.peer_type
    }

    pub fn private_key(&self) -> Option<&dyn SigningKey> {
        Some(&*self.identities[self.selected?].private_key)
    }

    pub fn private_key_mut(&mut self) -> Option<&mut dyn SigningKey> {
        Some(&mut *self.identities[self.selected?].private_key)
    }

    /// The body of our Certificate message. The intermediates come after an X.509 certificate.
    pub fn serialize_certificate(&self, intermediates: &[Vec<u8>], out: &mut Buf) {
        let identity = self.selected.map(|index| &self.identities[index]);
        // RFC 5246, section 7.4.6: a client without a suitable certificate sends an empty list.
        let Some(identity) = identity else {
            return out.extend_from_slice(&[0; 3]);
        };
        let der = &identity.shown;
        match identity.certificate_type {
            CertificateType::X509 => {
                let list = ArrayVec::from_iter([Asn1Cert(0..der.len())]);
                Certificate::new(list).serialize_with_intermediates(der, intermediates, out);
            }
            // RFC 7250, section 3: it has only its own length, and is not in a list.
            CertificateType::RawPublicKey => {
                out.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
                out.extend_from_slice(der);
            }
        }
    }

    pub fn has_verifier(&self) -> bool {
        self.verifier.is_some()
    }

    /// Ask the verifier about what the peer sent. An application without one looks at the
    /// certificate itself, and gets no raw public key, as those are not accepted then.
    ///
    /// Gives the name that the verifier has for the peer.
    pub fn verify_peer(&self, chain: &[Buf]) -> Result<Option<String>, Refusal> {
        let chain: Vec<&[u8]> = chain.iter().map(|der| &der[..]).collect();
        self.verify(self.peer_type, &chain)
    }

    /// The same for what the peer has shown in an earlier handshake, if we still take that type.
    pub fn verify_again(&self, is_raw: bool, chain: &[&[u8]]) -> Result<Option<String>, Refusal> {
        let kind = match is_raw {
            true => CertificateType::RawPublicKey,
            false => CertificateType::X509,
        };
        let kind = Some(kind).filter(|kind| self.accepted.contains(kind));
        self.verify(kind, chain)
    }

    fn verify(
        &self,
        peer_type: Option<CertificateType>,
        chain: &[&[u8]],
    ) -> Result<Option<String>, Refusal> {
        let verified = match (&self.verifier, peer_type, chain) {
            (_, None, _) | (_, _, []) => Err(PeerRejected::CertificateUnknown),
            (Some(verifier), Some(CertificateType::RawPublicKey), [public_key]) => {
                verifier.verify_raw_public_key(public_key)
            }
            (Some(verifier), Some(CertificateType::X509), _) => verifier.verify_certificate(chain),
            (None, Some(CertificateType::X509), _) => Ok(None),
            (_, Some(CertificateType::RawPublicKey), _) => Err(PeerRejected::BadCertificate),
        };
        verified.map_err(|rejected| Refusal {
            alert: match peer_type {
                Some(CertificateType::RawPublicKey) => raw_public_key_alert(rejected.alert()),
                _ => rejected.alert(),
            },
            error: CertificateError::PeerRejected(rejected),
        })
    }

    /// The hash of what we show, once the two ends agreed on that.
    pub fn own_digest(&self, config: &Config) -> Result<Option<Digest>, CryptoError> {
        let own = self.selected.map(|index| &self.identities[index].shown);
        own.map(|own| digest(own, config)).transpose()
    }

    /// Whether we still have what this is the hash of, or there was nothing.
    pub fn has_own(&self, own: Option<&Digest>, config: &Config) -> bool {
        let is_it = |it: &LoadedIdentity| digest(&it.shown, config).ok().as_ref() == own;
        own.is_none() || self.identities.iter().any(is_it)
    }

    fn identity(&self, certificate_type: CertificateType) -> Option<usize> {
        self.identities
            .iter()
            .position(|own| own.certificate_type == certificate_type)
    }
}

fn digest(shown: &[u8], config: &Config) -> Result<Digest, CryptoError> {
    config
        .crypto_provider()
        .digest(HashAlgorithm::SHA256, shown)
}

/// Whether a raw public key is one, and that of the private key.
fn check_key_pair(
    public_key: &[u8],
    private_key: &mut dyn SigningKey,
    config: &Config,
) -> Result<(), Error> {
    // Only signed and checked here. The text is as old as the crate, and has its first name.
    const DATA: &[u8] = b"dimpl raw public key";

    if private_key.public_key().as_deref() == Some(public_key) {
        return Ok(());
    }
    // There can be another form of the same key, or a backend that does not say. So do what the
    // peer will do.
    let hash = private_key.hash_algorithm();
    let mut signature = Buf::new();
    let provider = config.crypto_provider();
    let digest = provider.digest(hash, DATA).map_err(Error::CryptoError)?;
    private_key
        .sign_digest(&digest, &mut signature)
        .map_err(Error::CryptoError)?;
    let verified = provider
        .signature_verification
        .verify_signature_with_public_key(public_key, &digest, &signature, private_key.algorithm());
    verified.map_err(|error| match error {
        CryptoError::SignatureVerificationFailed { .. } | CryptoError::InvalidSignatureFormat => {
            Error::CertificateError(CertificateError::PrivateKeyMismatch)
        }
        error => Error::CryptoError(error),
    })
}

fn own_types(identities: &[LoadedIdentity]) -> CertificateTypes {
    identities.iter().map(|own| own.certificate_type).collect()
}

/// The extensions of RFC 7250, section 4.1, for a client. Without a type other than X.509 it must
/// leave them out.
fn certificate_type_extensions(
    own: &CertificateTypes,
    accepted: &CertificateTypes,
) -> Vec<ExtraExtension> {
    [
        (ExtensionType::ClientCertificateType, own),
        (ExtensionType::ServerCertificateType, accepted),
    ]
    .into_iter()
    .filter(|(_, types)| !is_only_x509(types))
    .map(|(extension, types)| {
        let mut data = vec![types.len() as u8];
        data.extend(types.iter().map(|t| t.as_u8()));
        (extension, data)
    })
    .collect()
}

/// The extensions of RFC 8446, section 4.2.3, for a client that takes other algorithms in a chain than in the
/// messages of the server. Without them its hello has the default `signature_algorithms`.
fn chain_extensions(
    chain: &ChainAlgorithms,
    accepted: &CertificateTypes,
    config: &Config,
) -> Vec<ExtraExtension> {
    let ours = SignatureScheme::supported_by(config.crypto_provider());
    match chain.signature_algorithms_cert(&ours) {
        Some(listed) if accepted.contains(&CertificateType::X509) => vec![
            (
                ExtensionType::SignatureAlgorithms,
                chain.signature_algorithms(&ours),
            ),
            (ExtensionType::SignatureAlgorithmsCert, listed),
        ],
        _ => Vec::new(),
    }
}

/// The extension of RFC 7924 for a client that knows what its server may show.
fn cached_info(accepted: &CertificateTypes, config: &Config) -> Option<ExtraExtension> {
    let cached = config.cached_certificates();
    let data = cached_info::offer(cached, accepted, config.crypto_provider())?;
    Some((ExtensionType::CachedInfo, data))
}

/// The extension of RFC 6066, section 5, for a client that has a certificate and a URL for it. It is empty.
fn certificate_url(identities: &[LoadedIdentity], config: &Config) -> Option<ExtraExtension> {
    let is_x509 = |own: &LoadedIdentity| own.certificate_type == CertificateType::X509;
    config.client_certificate_url()?;
    let has_certificate = identities.iter().any(is_x509);
    has_certificate.then(|| (ExtensionType::ClientCertificateUrl, Vec::new()))
}

/// The type a server chose, given what we offered it.
fn server_choice(
    offered: &CertificateTypes,
    chosen: Option<u8>,
) -> Result<CertificateType, Refusal> {
    let refuse = |alert, error| Err(Refusal { alert, error });
    let Some(chosen) = chosen else {
        // The server does not know RFC 7250, or chose no type.
        if offered.contains(&CertificateType::X509) {
            return Ok(CertificateType::X509);
        }
        let error = CertificateError::NoCommonCertificateType;
        return refuse(UNSUPPORTED_CERTIFICATE, error);
    };
    match CertificateType::from_u8(chosen) {
        Some(chosen) if offered.contains(&chosen) => Ok(chosen),
        _ => refuse(
            ILLEGAL_PARAMETER,
            CertificateError::CertificateTypeNotOffered,
        ),
    }
}

fn is_only_x509(types: &CertificateTypes) -> bool {
    types[..] == [CertificateType::X509]
}

#[cfg(test)]
mod tests {
    use super::*;
    use CertificateType::{RawPublicKey, X509};

    fn types(types: &[CertificateType]) -> CertificateTypes {
        types.iter().copied().collect()
    }

    #[test]
    fn a_server_without_rfc_7250_shows_a_certificate() {
        assert_eq!(server_choice(&types(&[X509]), None), Ok(X509));
        assert_eq!(server_choice(&types(&[RawPublicKey, X509]), None), Ok(X509));
        let refusal = Refusal {
            alert: UNSUPPORTED_CERTIFICATE,
            error: CertificateError::NoCommonCertificateType,
        };
        assert_eq!(server_choice(&types(&[RawPublicKey]), None), Err(refusal));
    }

    #[test]
    fn a_server_chooses_from_the_offer() {
        let both = types(&[X509, RawPublicKey]);
        assert_eq!(server_choice(&both, Some(0)), Ok(X509));
        assert_eq!(server_choice(&both, Some(2)), Ok(RawPublicKey));
        for (offered, chosen) in [(&both, 1), (&types(&[RawPublicKey]), 0)] {
            let refusal = Refusal {
                alert: ILLEGAL_PARAMETER,
                error: CertificateError::CertificateTypeNotOffered,
            };
            assert_eq!(server_choice(offered, Some(chosen)), Err(refusal));
        }
    }

    #[test]
    fn nothing_is_trusted_that_no_one_can_look_at() {
        let mut auth = CertificateAuth {
            identities: ArrayVec::new(),
            accepted: CertificateTypes::new(),
            verifier: None,
            takes_psk: false,
            selected: None,
            peer_type: None,
            takes_url: false,
            client_states: certificate_states,
            client_hello_extensions: Vec::new(),
            server_name: None,
            chain_algorithms: ChainAlgorithms::default(),
        };
        let mut shown = Buf::new();
        shown.push(1);
        let shown = [shown];
        // Before the two ends agreed on a type.
        assert!(auth.verify_peer(&shown).is_err());
        // Without a verifier, the application only gets to see certificates.
        auth.peer_type = Some(RawPublicKey);
        assert!(auth.verify_peer(&shown).is_err());
        auth.peer_type = Some(X509);
        assert!(auth.verify_peer(&shown).is_ok());
        assert!(auth.verify_peer(&[]).is_err());
    }
}
