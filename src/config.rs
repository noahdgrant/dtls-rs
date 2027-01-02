use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::panic::{RefUnwindSafe, UnwindSafe};
use core::time::Duration;

#[cfg(feature = "cbc")]
use crate::CryptoProviderValidationError;
use crate::alpn;
use crate::cached_info::{self, CachedCertificate};
use crate::certificate_url::ClientCertificateUrl;
use crate::chain::ChainAlgorithms;
use crate::crypto::{CryptoProvider, SignatureScheme, SupportedDtls12CipherSuite};
use crate::crypto::{SupportedDtls13CipherSuite, SupportedKxGroup, ValidatedCryptoProvider};
use crate::dtls12::message::{Dtls12CipherSuite, is_host_name};
use crate::session::{MAX_LIFETIME, SessionStore};
use crate::sync::Arc;
use crate::ticket::{SessionTicketKey, WeakKey};
use crate::types::{Dtls13CipherSuite, MaxFragmentLength, NamedGroup};
use crate::{ConfigError, Error, SecurityError, SrtpProfile};

const MAX_TIMING_DURATION: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

/// Room for the headers of a record and of a handshake message, and for some of it.
const MIN_MTU: usize = 64;

/// Room for a Finished in one record: the headers of the record (13) and of the message (12), its 12
/// bytes, and the most that a suite with CBC adds.
#[cfg(feature = "cbc")]
const CBC_MIN_MTU: usize = 13 + 12 + 12 + crate::crypto::cbc::MIN_FRAGMENT_LEN;

/// Callback for resolving PSK identities to shared secrets.
///
/// Implement this trait and provide it via [`ConfigBuilder::with_psk_client`]
/// or [`ConfigBuilder::with_psk_server`] to enable PSK cipher suites.
pub trait PskResolver: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// Look up a pre-shared key by the peer's identity.
    ///
    /// Returns the shared secret bytes, or `None` if the identity is unknown. An empty secret is none:
    /// it counts as `None`.
    ///
    /// Without a secret a client ends the handshake with
    /// [`ResolverReturnedNoKey`](crate::PskError::ResolverReturnedNoKey).
    ///
    /// The client of a server is not told which it was. With an unknown identity, as with a wrong key,
    /// its Finished does not authenticate. The server drops that in silence, and waits for the right one
    /// (RFC 6347, section 4.1.2.1). If none comes, the handshake runs out of time: see
    /// [`with_psk_server`](ConfigBuilder::with_psk_server).
    ///
    /// How long this function took does not change when that is. It should still take equally long for a
    /// known and an unknown identity: the caller does nothing else meanwhile, and how long it then takes
    /// to answer something else can show the difference.
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>>;

    /// Look up a pre-shared key for a server, by the identity of the client and the name of the server that it
    /// asks for (RFC 7925, section 4.2).
    ///
    /// Only a server calls this. Unless it is implemented, the name does not count, and
    /// [`resolve`](Self::resolve) gets the identity. A server with several names at one address implements it, so
    /// that a client can have another key for each of them.
    ///
    /// The name is the one of `server_name` (RFC 6066, section 3), and `None` if the client sent none. It is a DNS
    /// name as the client wrote it: compare it without regard to upper and lower case. Anybody can have sent it.
    /// All that [`resolve`](Self::resolve) says of an unknown identity goes for one that has no key with this
    /// server too.
    fn resolve_for_server(&self, identity: &[u8], server_name: Option<&str>) -> Option<Vec<u8>> {
        let _ = server_name;
        self.resolve(identity)
    }
}

/// PSK configuration for a DTLS endpoint.
///
/// Use [`Psk::Client`] for endpoints that initiate PSK handshakes (send identity),
/// and [`Psk::Server`] for endpoints that resolve incoming identities.
///
/// `#[non_exhaustive]` so new variants (e.g. DTLS 1.3 external PSKs) or new
/// fields can be added without a major version bump.
#[derive(Clone)]
#[non_exhaustive]
pub enum Psk {
    /// Client-side PSK: sends `identity` during handshake, uses `resolver`
    /// to look up the shared secret.
    #[non_exhaustive]
    Client {
        /// The identity to send to the server.
        identity: Vec<u8>,
        /// Resolver for looking up shared secrets.
        resolver: Arc<dyn PskResolver>,
    },
    /// Server-side PSK: optionally sends a `hint` to help the client choose
    /// an identity, uses `resolver` to look up secrets by client identity.
    #[non_exhaustive]
    Server {
        /// Optional hint sent to the client in ServerKeyExchange.
        hint: Option<Vec<u8>>,
        /// Resolver for looking up shared secrets.
        resolver: Arc<dyn PskResolver>,
    },
}

/// The suites with CBC that the list of the application names.
#[cfg(feature = "cbc")]
fn cbc_cipher_suites(
    named: Option<&Vec<Dtls12CipherSuite>>,
) -> impl Iterator<Item = &'static dyn SupportedDtls12CipherSuite> + use<> {
    let named = named.cloned();
    let suites = crate::crypto::cbc::CIPHER_SUITES.iter().copied();
    suites.filter(move |cs| {
        named
            .as_ref()
            .is_some_and(|list| list.contains(&cs.suite()))
    })
}

#[cfg(all(test, feature = "aws-lc-rs"))]
use crate::crypto::aws_lc_rs;

#[cfg(all(test, feature = "rust-crypto"))]
use crate::crypto::rust_crypto;

/// DTLS configuration shared by all connections.
///
/// Build with [`Config::builder()`] or use [`Config::default()`].
#[derive(Clone)]
pub struct Config {
    mtu: usize,
    max_queue_rx: usize,
    max_queue_rx_bytes: usize,
    max_handshake_bytes: usize,
    max_queue_tx: usize,
    require_client_certificate: bool,
    intermediates: Vec<Vec<u8>>,
    use_server_cookie: bool,
    ignore_unprotected_alerts: bool,
    require_renegotiation_info: bool,
    flight_start_rto: Duration,
    flight_retries: usize,
    handshake_timeout: Duration,
    crypto_provider: CryptoProvider,
    rng_seed: Option<u64>,
    aead_encryption_limit: u64,
    authentication_failure_limit: Option<u64>,
    dtls12_cipher_suites: Option<Vec<Dtls12CipherSuite>>,
    dtls13_cipher_suites: Option<Vec<Dtls13CipherSuite>>,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    srtp_profiles: Vec<SrtpProfile>,
    psk: Option<Psk>,
    server_name: Option<String>,
    max_fragment_length: Option<MaxFragmentLength>,
    alpn_protocols: Vec<Vec<u8>>,
    cached_certificates: Vec<CachedCertificate>,
    client_certificate_url: Option<ClientCertificateUrl>,
    keep_session: bool,
    session_store: Option<Arc<dyn SessionStore>>,
    session_ticket_keys: Vec<WeakKey>,
    session_lifetime: Duration,
    chain_algorithms: ChainAlgorithms,
    sends_chain_not_listed: bool,
}

impl Config {
    /// Create a new configuration builder.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder {
            mtu: 1150,
            max_queue_rx: 30,
            max_queue_rx_bytes: 64 * 1024,
            max_handshake_bytes: usize::MAX,
            max_queue_tx: 10,
            require_client_certificate: true,
            intermediates: Vec::new(),
            use_server_cookie: true,
            ignore_unprotected_alerts: true,
            require_renegotiation_info: true,
            flight_start_rto: Duration::from_secs(1),
            flight_retries: 4,
            handshake_timeout: Duration::from_secs(40),
            crypto_provider: None,
            is_provider_valid: false,
            rng_seed: None,
            aead_encryption_limit: 1 << 23,
            authentication_failure_limit: None,
            dtls12_cipher_suites: None,
            dtls13_cipher_suites: None,
            kx_groups: None,
            srtp_profiles: Vec::new(),
            psk: None,
            server_name: None,
            max_fragment_length: None,
            alpn_protocols: Vec::new(),
            cached_certificates: Vec::new(),
            client_certificate_url: None,
            keep_session: false,
            session_store: None,
            session_ticket_keys: Vec::new(),
            session_lifetime: MAX_LIFETIME,
            chain_algorithms: Ok(ChainAlgorithms::default()),
            sends_chain_not_listed: false,
        }
    }

    /// Max transmission unit.
    ///
    /// The largest size UDP packets we will produce.
    #[inline(always)]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// The same with another MTU, for a session that has learned it.
    pub(crate) fn with_mtu(&self, mtu: usize) -> Result<Config, ConfigError> {
        #[cfg(feature = "cbc")]
        let has_cbc = cbc_cipher_suites(self.dtls12_cipher_suites.as_ref())
            .next()
            .is_some();
        #[cfg(feature = "cbc")]
        let minimum = if has_cbc { CBC_MIN_MTU } else { MIN_MTU };
        #[cfg(not(feature = "cbc"))]
        let minimum = MIN_MTU;
        if mtu < minimum {
            return Err(ConfigError::MtuTooSmall {
                mtu: mtu as u16,
                minimum: minimum as u16,
            });
        }
        Ok(Config {
            mtu,
            ..self.clone()
        })
    }

    /// How many records with data are kept until the application takes them.
    #[inline(always)]
    pub fn max_queue_rx(&self) -> usize {
        self.max_queue_rx
    }

    /// Max memory for the handshake messages of the peer that wait, in bytes.
    ///
    /// See [`ConfigBuilder::max_queue_rx_bytes`].
    #[inline(always)]
    pub fn max_queue_rx_bytes(&self) -> usize {
        self.max_queue_rx_bytes
    }

    /// Max bytes to read from a peer for a DTLS 1.2 handshake.
    ///
    /// See [`ConfigBuilder::max_handshake_bytes`].
    #[inline(always)]
    pub fn max_handshake_bytes(&self) -> usize {
        self.max_handshake_bytes
    }

    /// Max amount of outgoing packets to buffer.
    #[inline(always)]
    pub fn max_queue_tx(&self) -> usize {
        self.max_queue_tx
    }

    /// For a server, require a client certificate.
    ///
    /// This will cause the server to send a CertificateRequest message.
    /// Makes the server fail if the client does not send a certificate.
    ///
    /// Applies only to certificate-authenticated cipher suites. For RFC 4279
    /// PSK suites the client never sends a certificate, so this flag has no
    /// effect on a negotiated PSK handshake.
    #[inline(always)]
    pub fn require_client_certificate(&self) -> bool {
        self.require_client_certificate
    }

    pub(crate) fn intermediates(&self) -> &[Vec<u8>] {
        &self.intermediates
    }

    /// Whether the server sends a cookie exchange before the handshake.
    ///
    /// When true (the default), the server requires a stateless cookie
    /// roundtrip for DoS protection: HelloVerifyRequest in DTLS 1.2,
    /// HelloRetryRequest with a cookie in DTLS 1.3.
    ///
    /// When false, the server skips the cookie exchange. A DTLS 1.3 server
    /// can still send a HelloRetryRequest to request a different key share.
    /// [`ConfigBuilder::use_server_cookie`] says when that is right.
    #[inline(always)]
    pub fn use_server_cookie(&self) -> bool {
        self.use_server_cookie
    }

    /// Whether the handshake goes on after an alert that is not protected.
    ///
    /// See [`ConfigBuilder::ignore_unprotected_alerts`].
    #[inline(always)]
    pub fn ignore_unprotected_alerts(&self) -> bool {
        self.ignore_unprotected_alerts
    }

    /// Whether a client ends the handshake with a DTLS 1.2 server that does not acknowledge
    /// `renegotiation_info`.
    ///
    /// See [`ConfigBuilder::require_renegotiation_info`].
    #[inline(always)]
    pub fn require_renegotiation_info(&self) -> bool {
        self.require_renegotiation_info
    }

    /// Time of first retry.
    ///
    /// Every flight restarts with this value.
    /// Doubled for every retry, with up to a quarter more at random.
    #[inline(always)]
    pub fn flight_start_rto(&self) -> Duration {
        self.flight_start_rto
    }

    /// Max number of retries per flight.
    #[inline(always)]
    pub fn flight_retries(&self) -> usize {
        self.flight_retries
    }

    /// Timeout for the entire handshake, regardless of flights.
    #[inline(always)]
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Cryptographic provider.
    ///
    /// Provides all cryptographic operations (ciphers, key exchange, signing, etc.).
    #[inline(always)]
    pub fn crypto_provider(&self) -> &CryptoProvider {
        &self.crypto_provider
    }

    /// Optional seed for deterministic random number generation.
    ///
    /// When set, most non-cryptographic randomness (backoff jitter, TLS random bytes,
    /// cookie secrets) will be deterministic based on this seed.
    /// This is useful for testing and reproducibility.
    /// Without a seed, these values come from the crypto provider's `secure_random`.
    ///
    /// Note: Cryptographic operations (key exchange, signatures) always use
    /// secure system randomness regardless of this setting.
    #[inline(always)]
    pub fn rng_seed(&self) -> Option<u64> {
        self.rng_seed
    }

    /// After how many records of ours at most a session needs new keys.
    ///
    /// See [`ConfigBuilder::aead_encryption_limit`].
    #[inline(always)]
    pub fn aead_encryption_limit(&self) -> u64 {
        self.aead_encryption_limit
    }

    /// How many records may fail authentication with one key.
    ///
    /// See [`ConfigBuilder::authentication_failure_limit`]. `None` if that was not set.
    pub fn authentication_failure_limit(&self) -> Option<u64> {
        self.authentication_failure_limit
    }

    /// PSK configuration, if any.
    pub fn psk(&self) -> Option<&Psk> {
        self.psk.as_ref()
    }

    /// PSK identity for the client to send during handshake.
    pub fn psk_identity(&self) -> Option<&[u8]> {
        match &self.psk {
            Some(Psk::Client { identity, .. }) => Some(identity),
            _ => None,
        }
    }

    /// The name of the server that a client asks for, if it has one.
    ///
    /// See [`ConfigBuilder::with_server_name`].
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The names of the protocols that the application speaks, the preferred one first.
    ///
    /// See [`ConfigBuilder::alpn_protocols`].
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn_protocols
    }

    /// What a client of DTLS 1.2 knows of its server.
    ///
    /// See [`ConfigBuilder::cached_certificates`].
    pub fn cached_certificates(&self) -> &[CachedCertificate] {
        &self.cached_certificates
    }

    /// Where a server can get the certificate of a DTLS 1.2 client, if the client says so.
    ///
    /// See [`ConfigBuilder::client_certificate_url`].
    pub fn client_certificate_url(&self) -> Option<&ClientCertificateUrl> {
        self.client_certificate_url.as_ref()
    }

    /// Whether a client of DTLS 1.2 keeps its session for another connection.
    ///
    /// See [`ConfigBuilder::keep_session`].
    pub fn keep_session(&self) -> bool {
        self.keep_session
    }

    /// Where a server of DTLS 1.2 keeps its sessions, if it does.
    ///
    /// See [`ConfigBuilder::session_store`].
    pub fn session_store(&self) -> Option<&dyn SessionStore> {
        self.session_store.as_deref()
    }

    /// What a server of DTLS 1.2 seals its session tickets with.
    ///
    /// Those that the application still has. See [`ConfigBuilder::session_ticket_keys`].
    pub(crate) fn session_ticket_keys(&self) -> impl Iterator<Item = SessionTicketKey> + '_ {
        self.session_ticket_keys.iter().filter_map(WeakKey::upgrade)
    }

    /// For how long another connection can go on with a session.
    ///
    /// See [`ConfigBuilder::session_lifetime`].
    pub fn session_lifetime(&self) -> Duration {
        self.session_lifetime
    }

    /// The size of records that a client asks for, if it does.
    ///
    /// See [`ConfigBuilder::max_fragment_length`].
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.max_fragment_length
    }

    /// The signature algorithms that the application can check in the chain of the peer, if it has listed them.
    ///
    /// See [`ConfigBuilder::with_chain_signature_algorithms`].
    pub fn chain_signature_algorithms(&self) -> Option<&[SignatureScheme]> {
        self.chain_algorithms.listed()
    }

    pub(crate) fn chain_algorithms(&self) -> &ChainAlgorithms {
        &self.chain_algorithms
    }

    /// Whether the peer gets our certificates whatever it can check.
    ///
    /// See [`ConfigBuilder::send_chain_not_listed`].
    pub fn sends_chain_not_listed(&self) -> bool {
        self.sends_chain_not_listed
    }

    /// PSK identity hint for the server to send during handshake.
    pub fn psk_identity_hint(&self) -> Option<&[u8]> {
        match &self.psk {
            Some(Psk::Server { hint, .. }) => hint.as_deref(),
            _ => None,
        }
    }

    /// PSK resolver for looking up shared secrets by identity.
    pub fn psk_resolver(&self) -> Option<&dyn PskResolver> {
        match &self.psk {
            Some(Psk::Client { resolver, .. } | Psk::Server { resolver, .. }) => {
                Some(resolver.as_ref())
            }
            None => None,
        }
    }

    /// Allowed DTLS 1.2 cipher suites, filtered by the config's allow-list.
    ///
    /// Returns all provider-supported DTLS 1.2 cipher suites when no filter
    /// is set. When a filter is set via the builder's `dtls12_cipher_suites`
    /// method, only suites in both the provider and the filter are returned.
    ///
    /// PSK cipher suites are excluded when no [`PskResolver`] is configured,
    /// preventing a certificate-mode endpoint from negotiating a PSK suite
    /// and inadvertently skipping certificate authentication.
    ///
    /// The suites with CBC of the `cbc` feature are only returned when the
    /// filter names them, and come last.
    pub fn dtls12_cipher_suites(
        &self,
    ) -> impl Iterator<Item = &'static dyn SupportedDtls12CipherSuite> + '_ {
        let filter = self.dtls12_cipher_suites.as_ref();
        let has_psk = self.psk.is_some();
        let suites =
            self.crypto_provider
                .supported_cipher_suites()
                .filter(move |cs| match filter {
                    Some(list) => list.contains(&cs.suite()),
                    None => true,
                });
        #[cfg(feature = "cbc")]
        let suites = suites.chain(cbc_cipher_suites(filter));
        suites.filter(move |cs| has_psk || !cs.suite().is_psk())
    }

    /// The suite of the provider, or that with CBC, whether it is allowed or not.
    pub(crate) fn find_dtls12_cipher_suite(
        &self,
        suite: Dtls12CipherSuite,
    ) -> Option<&'static dyn SupportedDtls12CipherSuite> {
        let suites = self.crypto_provider.cipher_suites.iter();
        #[cfg(feature = "cbc")]
        let suites = crate::crypto::cbc::CIPHER_SUITES.iter().chain(suites);
        suites.copied().find(|cs| cs.suite() == suite)
    }

    /// Allowed DTLS 1.3 cipher suites, filtered by the config's allow-list.
    ///
    /// Returns all provider DTLS 1.3 cipher suites when no filter is set.
    /// When a filter is set via the builder's `dtls13_cipher_suites` method,
    /// only suites in both the provider and the filter are returned.
    pub fn dtls13_cipher_suites(
        &self,
    ) -> impl Iterator<Item = &'static dyn SupportedDtls13CipherSuite> + '_ {
        let filter = self.dtls13_cipher_suites.as_ref();
        self.crypto_provider
            .dtls13_cipher_suites
            .iter()
            .copied()
            .filter(move |cs| match filter {
                Some(list) => list.contains(&cs.suite()),
                None => true,
            })
    }

    /// The SRTP profiles that the application asked for, in the supplied order. Without any there is no
    /// DTLS-SRTP.
    pub fn srtp_profiles(&self) -> &[SrtpProfile] {
        &self.srtp_profiles
    }

    pub(crate) fn validate_use_srtp(&self, present: bool) -> Result<(), Error> {
        if present && self.srtp_profiles().is_empty() {
            return Err(SecurityError::UnexpectedUseSrtpExtension.into());
        }
        Ok(())
    }

    pub(crate) fn validate_srtp_profile(&self, profile: SrtpProfile) -> Result<(), Error> {
        if !self.srtp_profiles().contains(&profile) {
            return Err(SecurityError::ServerSelectedDisallowedSrtpProfile(profile).into());
        }
        Ok(())
    }

    /// Allowed key exchange groups, filtered by the config's allow-list.
    ///
    /// Groups follow the explicit builder order, or provider order by default.
    pub fn kx_groups(&self) -> impl Iterator<Item = &'static dyn SupportedKxGroup> + '_ {
        self.kx_groups.iter().copied()
    }

    pub(crate) fn initial_auto_kx_group(&self) -> Option<&'static dyn SupportedKxGroup> {
        let mut groups = self.kx_groups();
        let first = groups.next()?;
        if first.name() == NamedGroup::X25519MLKEM768 {
            let x25519 = self
                .kx_groups()
                .find(|group| group.name() == NamedGroup::X25519);
            return x25519
                .or_else(|| groups.find(|group| group.name().is_supported()))
                .or(Some(first));
        }
        Some(first)
    }
}

/// Builder for [`Config`]. See each setter for defaults.
pub struct ConfigBuilder {
    mtu: usize,
    max_queue_rx: usize,
    max_queue_rx_bytes: usize,
    max_handshake_bytes: usize,
    max_queue_tx: usize,
    require_client_certificate: bool,
    intermediates: Vec<Vec<u8>>,
    use_server_cookie: bool,
    ignore_unprotected_alerts: bool,
    require_renegotiation_info: bool,
    flight_start_rto: Duration,
    flight_retries: usize,
    handshake_timeout: Duration,
    crypto_provider: Option<CryptoProvider>,
    /// Whether that was tried out before.
    is_provider_valid: bool,
    rng_seed: Option<u64>,
    aead_encryption_limit: u64,
    authentication_failure_limit: Option<u64>,
    dtls12_cipher_suites: Option<Vec<Dtls12CipherSuite>>,
    dtls13_cipher_suites: Option<Vec<Dtls13CipherSuite>>,
    kx_groups: Option<Vec<NamedGroup>>,
    srtp_profiles: Vec<SrtpProfile>,
    psk: Option<Psk>,
    server_name: Option<String>,
    max_fragment_length: Option<MaxFragmentLength>,
    alpn_protocols: Vec<Vec<u8>>,
    cached_certificates: Vec<CachedCertificate>,
    client_certificate_url: Option<ClientCertificateUrl>,
    keep_session: bool,
    session_store: Option<Arc<dyn SessionStore>>,
    session_ticket_keys: Vec<WeakKey>,
    session_lifetime: Duration,
    chain_algorithms: Result<ChainAlgorithms, ConfigError>,
    sends_chain_not_listed: bool,
}

impl ConfigBuilder {
    /// Set the max transmission unit (MTU).
    ///
    /// The largest size UDP packets we will produce.
    /// Defaults to 1150.
    ///
    /// A flight of the handshake that has gone again twice without an answer goes in datagrams of at most
    /// 508 bytes (RFC 6347, section 4.1.1.1, and RFC 9147, section 4.4). It does not if they would be more
    /// than [`max_queue_tx`](Self::max_queue_tx). The ClientHellos of a client of DTLS 1.2 never
    /// do, nor does the first one of a client of both versions.
    ///
    /// A ClientHello that does not fit goes in fragments, and some servers take none of those. So there
    /// should be room for it. The first one of a client of both versions takes a datagram of up to 171
    /// bytes by default, 198 with a [server name](Self::with_server_name) of 18 bytes, and 423 with one of
    /// 243.
    pub fn mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set how many records with data are kept until the application takes them. More are dropped.
    ///
    /// Defaults to 30.
    pub fn max_queue_rx(mut self, max_queue_rx: usize) -> Self {
        self.max_queue_rx = max_queue_rx;
        self
    }

    /// Set the max memory for the handshake messages of the peer that wait, whole or
    /// in parts, in bytes.
    ///
    /// Until there are keys, anyone who can forge the peer's address can send them.
    /// This limits what is kept, with what has to be known of each message. Beyond
    /// it they are dropped, like ones lost in transit, and none can be larger than
    /// this. Once there are keys they can hold half as much again. A message has one
    /// buffer, up to the last byte that has come: a single fragment from its end
    /// reserves all of it, within this limit.
    ///
    /// The newest packet with records that came before their keys waits for them, if
    /// what waits has room for it within this limit.
    ///
    /// The buffers that wait to be reused have the same limit. Whole messages of
    /// the peer are also put together, and kept for the hash of the handshake. So
    /// all that an endpoint holds can be more than this:
    ///
    /// * Packets that lead to nothing make it keep up to 2 times the limit. The
    ///   peak is 3 times the limit.
    /// * A forged flight of DTLS 1.2, with messages that each fill the limit,
    ///   makes it keep up to 4 times the limit with pre-shared keys. The peak is
    ///   5 times the limit. With certificates or raw public keys it keeps up to 6
    ///   times the limit, however long the chain is, and the peak is 8 times.
    ///
    /// These were measured, without the packet that is being handled, and with
    /// 1 KiB more at most for what does not grow with the limit. It is 4 KiB for
    /// a server that takes certificates or raw public keys.
    ///
    /// The largest flight of the peer must fit, with some hundred bytes more
    /// for each packet. A small device should set no more than that: 4 KiB is
    /// enough with only pre-shared keys. Certificates need more, and chains of
    /// them most. Defaults to 64 KiB.
    pub fn max_queue_rx_bytes(mut self, max_queue_rx_bytes: usize) -> Self {
        self.max_queue_rx_bytes = max_queue_rx_bytes;
        self
    }

    /// Set how many bytes to read from a peer for one DTLS 1.2 handshake.
    ///
    /// A packet beyond it is dropped, so the handshake then ends by its
    /// [`handshake_timeout`](Self::handshake_timeout). All packets count, also the repeated ones and
    /// what is dropped, but not the alerts that are not protected, which anyone can forge. For a server
    /// with [`use_server_cookie`](Self::use_server_cookie), the count begins with the hello that has the
    /// cookie. Each hello before that counts alone.
    ///
    /// Defaults to no limit.
    pub fn max_handshake_bytes(mut self, max_handshake_bytes: usize) -> Self {
        self.max_handshake_bytes = max_handshake_bytes;
        self
    }

    /// Set the max amount of outgoing packets to buffer.
    ///
    /// Defaults to 10.
    pub fn max_queue_tx(mut self, max_queue_tx: usize) -> Self {
        self.max_queue_tx = max_queue_tx;
        self
    }

    /// Set whether to require a client certificate (for servers).
    ///
    /// This will cause the server to send a CertificateRequest message.
    /// Makes the server fail if the client does not send a certificate.
    /// Defaults to true.
    ///
    /// Applies only to certificate-authenticated cipher suites. For RFC 4279
    /// PSK suites the client never sends a certificate, so this flag has no
    /// effect on a negotiated PSK handshake; no opt-out is required when
    /// combining this builder with [`with_psk_server`](Self::with_psk_server).
    pub fn require_client_certificate(mut self, require: bool) -> Self {
        self.require_client_certificate = require;
        self
    }

    /// Set the intermediate certificates to send after the local leaf.
    ///
    /// Supply one DER-encoded certificate per item in wire order, starting
    /// with the issuer of the leaf. The leaf and key stay in `DtlsCertificate`.
    /// Each call replaces the previous list. The default list is empty.
    ///
    /// At most 31 intermediates can accompany the leaf.
    ///
    /// Each has to be the certificate of who has issued the one before it, the first that of who has issued the leaf,
    /// and they have to be X.509 of version 3 (RFC 5246, section 7.4.2). If not, there is
    /// an error instead of an endpoint of DTLS 1.2, or of both versions:
    /// [`CertificateError::OwnChainNotInOrder`](crate::CertificateError::OwnChainNotInOrder).
    /// Large chains may also need a higher [`max_queue_tx`](Self::max_queue_tx)
    /// on the sender and [`max_queue_rx`](Self::max_queue_rx) on the receiver.
    pub fn intermediates(mut self, certs: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.intermediates = certs.into_iter().collect();
        self
    }

    /// Set whether the server sends a cookie exchange before the handshake.
    ///
    /// When true (the default), the server requires a stateless cookie
    /// roundtrip for DoS protection: HelloVerifyRequest in DTLS 1.2,
    /// HelloRetryRequest with a cookie in DTLS 1.3.
    ///
    /// When false, the server skips the cookie exchange. A DTLS 1.3 server
    /// can still send a HelloRetryRequest to request a different key share.
    /// A server of both versions ([`Dtls::new_auto`](crate::Dtls::new_auto))
    /// then takes the version of the first hello that comes. With the cookie, it
    /// takes that of the first hello that has its cookie.
    ///
    /// False is for a server that knows in another way that a client is where its
    /// address says, as with ICE, or where nobody can send with the address of
    /// another (RFC 6347, section 4.2.1, and RFC 9147, sections 5.1 and 11).
    /// The server then answers the first hello with its whole flight, which can be
    /// several times as long as the hello, and sends it again until the client
    /// answers. With the cookie, a server of DTLS 1.3 or of both versions sends at
    /// most three times what has come, until the client has shown it.
    ///
    /// Until a client has shown its cookie, the server keeps nothing of it (RFC
    /// 6347, section 4.2.1, and RFC 9147, section 5.1), but for the parts of a
    /// hello that is not yet whole, within
    /// [`max_queue_rx_bytes`](Self::max_queue_rx_bytes). Each whole hello gets an
    /// answer, and no timer sends that again. If the server refuses it, that answer
    /// is an alert, the application gets
    /// [`Output::HelloRefused`](crate::Output::HelloRefused), and the server waits
    /// for another. What is wrong in the hello with its cookie, or after it, ends the
    /// session. Without the cookie exchange, that is so from the first hello on.
    ///
    /// The time of [`handshake_timeout`](Self::handshake_timeout) begins again with
    /// each answer, so a session that nobody goes on with ends.
    pub fn use_server_cookie(mut self, use_cookie: bool) -> Self {
        self.use_server_cookie = use_cookie;
        self
    }

    /// Set whether the handshake goes on after an alert that is not protected.
    ///
    /// Until there are keys no alert is protected, so anyone who can send from
    /// the address of the peer can forge one. When true (the default), such an
    /// alert ends nothing and changes nothing (RFC 6347, section 4.1.2.7).
    /// [`Dtls::poll_alert`](crate::Dtls::poll_alert) still gives it, so the
    /// application can end the handshake itself, by dropping the endpoint. If it
    /// does not, a peer that did refuse is only noticed at the
    /// [`handshake_timeout`](Self::handshake_timeout).
    ///
    /// When false, a fatal one ends the handshake, and in DTLS 1.2 a
    /// close_notify too, which then gets its answer. DTLS 1.3 ignores the level:
    /// there any ends it but user_canceled, and close_notify, after which later
    /// records are dropped.
    ///
    /// Once there are keys, an alert that is not protected never ends anything,
    /// whatever this is.
    pub fn ignore_unprotected_alerts(mut self, ignore: bool) -> Self {
        self.ignore_unprotected_alerts = ignore;
        self
    }

    /// Set whether a client ends the handshake with a DTLS 1.2 server that does not acknowledge
    /// `renegotiation_info`.
    ///
    /// The client always sends that extension. When this is true (the default), a server that leaves it
    /// out of its ServerHello is refused (RFC 5746, section 3.4, and RFC 9325, section 3.5).
    ///
    /// Some servers of embedded devices are built without the extension, and need false here. The client
    /// then goes on, but it loses this: such a server may allow a renegotiation that is not bound to the
    /// session before it. Then somebody between the two can begin a session of their own with the server,
    /// send data in it, and have the whole session of this client follow it as a renegotiation. The
    /// server takes both for one client, and this client cannot notice (RFC 5746, section 1).
    ///
    /// Whatever this is, an acknowledgement that is not empty ends the handshake, and there is never a
    /// renegotiation: a peer that asks for one is told `no_renegotiation`, and the session goes on. A
    /// server does not need the extension from its clients. DTLS 1.3 has neither.
    pub fn require_renegotiation_info(mut self, require: bool) -> Self {
        self.require_renegotiation_info = require;
        self
    }

    /// Set the time of first retry.
    ///
    /// Each flight starts its timer when its first packet is emitted. The base
    /// interval doubles after every retry, up to one minute, or to this if it
    /// is longer. Up to a quarter of it is added at random. The next flight
    /// begins with this again. Also governs DTLS 1.3 KeyUpdate flights.
    ///
    /// Defaults to 1 second. Must be nonzero and at most ten years (3650 days).
    pub fn flight_start_rto(mut self, rto: Duration) -> Self {
        self.flight_start_rto = rto;
        self
    }

    /// Set the max number of retries per flight.
    ///
    /// Excludes the initial transmission: zero disables retransmissions.
    /// In DTLS 1.2 it only counts what goes again as no answer came. A flight
    /// also goes again when that of the peer does, as RFC 6347, section 4.2.4,
    /// requires. In DTLS 1.3 both count, until the handshake has completed
    /// locally. Also governs DTLS 1.3 KeyUpdate flights.
    /// Defaults to 4.
    pub fn flight_retries(mut self, retries: usize) -> Self {
        self.flight_retries = retries;
        self
    }

    /// Set the timeout for the entire handshake, regardless of flights.
    ///
    /// Starts when the client emits its first ClientHello packet through
    /// [`crate::Output::Packet`], or when the server accepts its first
    /// structurally valid ClientHello fragment, even if its body is later rejected.
    /// Construction and idle time consume no budget. Uses the logical time
    /// supplied to [`crate::Dtls::handle_timeout`].
    ///
    /// While a server waits for a ClientHello with its cookie
    /// ([`use_server_cookie`](Self::use_server_cookie)), it starts again with each
    /// whole ClientHello that the server answers, and a last time with the one that has
    /// the cookie. So a client has all of the time from then on. A part of a hello does
    /// not start it again. If no client shows its cookie, the session ends this long after
    /// the last answer. Whoever goes on to send hellos can keep it, so an application
    /// with a session for each address should limit how many there are.
    ///
    /// Otherwise the absolute deadline survives Auto version selection, cookie
    /// exchanges, later flights, and retransmissions. It is disabled after completion
    /// and does not apply to application traffic or DTLS 1.3 KeyUpdate.
    ///
    /// Retry exhaustion may fail earlier; increasing this timeout does not
    /// increase [`Self::flight_retries`]. With the defaults, an unanswered flight
    /// exhausts retries after roughly 31 seconds, before the 40-second deadline.
    ///
    /// Defaults to 40 seconds. Must be nonzero and at most ten years (3650 days).
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Set a custom crypto provider.
    ///
    /// If not set, the default aws-lc-rs provider will be used, if the feature
    /// flag `aws-lc-rs` is enabled.
    ///
    /// [`build`](Self::build) tries it out each time. With
    /// [`with_validated_crypto_provider`](Self::with_validated_crypto_provider) that is done once for
    /// several configurations.
    pub fn with_crypto_provider(mut self, provider: CryptoProvider) -> Self {
        self.crypto_provider = Some(provider);
        self.is_provider_valid = false;
        self
    }

    /// Set a custom crypto provider that [`CryptoProvider::validated`] has tried out, so that
    /// [`build`](Self::build) does not do it again.
    ///
    /// It is for a device that is slow with elliptic curves and has a configuration for each of its
    /// peers.
    pub fn with_validated_crypto_provider(mut self, provider: ValidatedCryptoProvider) -> Self {
        self.crypto_provider = Some(provider.into_provider());
        self.is_provider_valid = true;
        self
    }

    /// Set a seed for deterministic random number generation.
    ///
    /// When set, most non-cryptographic randomness (backoff jitter, TLS random bytes,
    /// cookie secrets) will be deterministic based on this seed.
    ///
    /// This is useful for testing and reproducibility.
    /// Without a seed, these values come from the crypto provider's `secure_random`.
    ///
    /// Note: Cryptographic operations (key exchange, signatures) always use
    /// secure system randomness regardless of this setting.
    pub fn dangerously_set_rng_seed(mut self, seed: u64) -> Self {
        self.rng_seed = Some(seed);
        self
    }

    /// Set after how many records of ours at most a session needs new keys. This is for both versions.
    ///
    /// Defaults to 2^23 (8,388,608).
    ///
    /// # DTLS 1.2
    ///
    /// A session has one key for all that it sends. After this many records
    /// [`poll_output`](crate::Dtls::poll_output) returns
    /// [`NewHandshakeDue`](crate::Output::NewHandshakeDue), once. The session goes on, and it is for the
    /// application to make a new one and then close the old one. Only what this side sends counts.
    ///
    /// The suite can make it fewer: 23,726,566 records with AES-GCM (RFC 9325, section 4.4), and 2^23
    /// with AES-CCM, which is the number for DTLS 1.3 (RFC 9147, appendix B). No RFC has a number for
    /// ChaCha20-Poly1305 or CBC, so only this setting counts for them.
    ///
    /// # DTLS 1.3
    ///
    /// The session sends a KeyUpdate at a random point in the last quarter before that. This also asks the
    /// peer for one, unless the peer has yet to answer an earlier request (RFC 9846, section 4.7.3).
    /// Until the peer has acknowledged it, the session goes on with the old keys, but not for long: without
    /// an ACK, [`handle_timeout`](crate::Dtls::handle_timeout) returns
    /// [`Timeout`](crate::Error::Timeout) once [`flight_retries`](Self::flight_retries) are used up. That
    /// is about half a minute with the defaults.
    ///
    /// The old keys also have a limit of their own (RFC 9147, section 4.5.3): 23,726,566 records with
    /// AES-GCM, and all that can have a number with ChaCha20-Poly1305. If that is reached first, the session
    /// ends: the peer gets the alert `internal_error`, and the call that needed another record returns
    /// [`EncryptionLimit`](crate::SecurityError::EncryptionLimit).
    ///
    /// More than half of that limit counts as half of it, and 1 counts as 2.
    pub fn aead_encryption_limit(mut self, limit: u64) -> Self {
        self.aead_encryption_limit = limit;
        self
    }

    /// Set how many records may fail authentication with one key.
    ///
    /// Such a record is dropped, as anyone can have sent it. One more than this many ends the session:
    /// the peer gets the alert `bad_record_mac` (RFC 6347, section 4.1.2.7), and
    /// [`handle_packet`](crate::Dtls::handle_packet) the error
    /// [`AuthenticationFailureLimit`](crate::SecurityError::AuthenticationFailureLimit).
    ///
    /// In DTLS 1.3 the peer is asked for new keys after more than half as many (RFC 9147, section 4.5.3),
    /// unless it has yet to answer an earlier request.
    /// Then the session can go on: at the limit, keys that are not the newest are dropped, and it does not
    /// end. The limit is 2^36, and a higher number does not count.
    ///
    /// In DTLS 1.2 a session has one key. This defaults to 2^32 for the suites with CCM and 2^36 for all
    /// others. A lower number can be set.
    ///
    /// For AES-GCM, 2^36 is the limit of RFC 9147, section 4.5.3, for DTLS 1.3. RFC 9325, section 4.4,
    /// has 2^28 for DTLS 1.2, and says that its limits are not mandatory. It gets that number for
    /// random nonces. Here a nonce has the epoch and the number of the record, so none is random, as in
    /// DTLS 1.3.
    pub fn authentication_failure_limit(mut self, limit: u64) -> Self {
        self.authentication_failure_limit = Some(limit);
        self
    }

    /// Restrict which DTLS 1.2 cipher suites are offered and accepted.
    ///
    /// Only cipher suites present in both this list and the provider will
    /// be used. Passing an empty slice disables DTLS 1.2 (as long as
    /// DTLS 1.3 suites remain).
    ///
    /// By default all provider-supported DTLS 1.2 cipher suites are used.
    ///
    /// # Suites with CBC
    ///
    /// The `cbc` feature adds `ECDHE_ECDSA_AES128_CBC_SHA256` and
    /// `PSK_AES128_CBC_SHA256`, for an endpoint that has to reach peers without
    /// anything better, as an LwM2M server does. They are off unless this list
    /// names them, because their design allows attacks that AEAD suites do not
    /// have (RFC 7457, section 2.4). `Dtls12CipherSuite::all()` has neither.
    ///
    /// - A server only chooses one if it has no other suite in common with the
    ///   client, wherever it is in this list.
    /// - A client offers them after all others, wherever they are in this list,
    ///   and the server chooses. **A server that chooses one although it has
    ///   better ones that the client offers cannot be told from one that has
    ///   nothing else.** Nobody on the way can bring that about: a handshake
    ///   whose hellos were changed fails (RFC 5246, section 7.4.9). So only
    ///   name them for a client that has to reach such a server. Without that
    ///   it refuses a server that chooses one.
    /// - A client of [`Dtls::new_auto`](crate::Dtls::new_auto) never offers one together with DTLS 1.3.
    /// - A client that offers them also offers encrypt-then-MAC (RFC 7366), and
    ///   if both sides have it, it is used. Then a forged record is refused
    ///   before anything of it is decrypted.
    /// - Otherwise the MAC does not cover the padding. An endpoint that shows what
    ///   is wrong with a forged record, if only by how long it takes, then
    ///   gives away what is in other records. Here every wrong record is
    ///   dropped in silence. The code that checks padding and MAC is written with no
    ///   branch, index or number of hashed blocks that depends on them, only
    ///   on the length of the record, which anyone sees.
    ///
    /// What that does not promise: Rust does not guarantee that a compiler
    /// keeps such code free of branches. The `subtle` crate makes it unlikely,
    /// no more. AES and SHA-256 are those of the RustCrypto crates `aes` and
    /// `sha2`, whichever crypto provider there is. They are written without
    /// tables or branches that depend on secrets, for processors on which
    /// integer arithmetic takes the same time for all values. And once a
    /// record is accepted, what the application does with it takes a time that
    /// can depend on its content and length, as with every suite.
    ///
    /// These suites need an [`mtu`](Self::mtu) of at least 101.
    ///
    /// # Which one a server takes
    ///
    /// Of the suites that both sides can use, one without CBC goes before one with it. Then one with forward
    /// secrecy, which is each one with ECDHE, goes before one without it (RFC 9325, section 4.1). Then the order
    /// of the client counts. The order of this list does not.
    pub fn dtls12_cipher_suites(mut self, suites: &[Dtls12CipherSuite]) -> Self {
        self.dtls12_cipher_suites = Some(suites.to_vec());
        self
    }

    /// Restrict which DTLS 1.3 cipher suites are offered and accepted.
    ///
    /// Only cipher suites present in both this list and the provider will
    /// be used. Passing an empty slice disables DTLS 1.3 (as long as
    /// DTLS 1.2 suites remain).
    ///
    /// By default all provider DTLS 1.3 cipher suites are used.
    pub fn dtls13_cipher_suites(mut self, suites: &[Dtls13CipherSuite]) -> Self {
        self.dtls13_cipher_suites = Some(suites.to_vec());
        self
    }

    /// Ask for DTLS-SRTP, with these profiles in this order. [`SrtpProfile::ALL`] has all of them.
    ///
    /// Only for an application that sends RTP or RTCP (RFC 5764, section 4.1). Unless it calls this, neither
    /// side sends `use_srtp`, and there is no [`Output::KeyingMaterial`](crate::Output::KeyingMaterial).
    ///
    /// Clients advertise this order; servers select their first shared profile
    /// in this order for both DTLS 1.2 and 1.3.
    /// An empty list is as if this was not called.
    ///
    /// Once a profile is agreed on, DTLS 1.2 sends each record of application data in a datagram of its own
    /// (RFC 5764, section 4.1), of which [`max_queue_tx`](Self::max_queue_tx) can wait.
    ///
    /// The list must contain no duplicates; otherwise
    /// [`Self::build`] returns [`ConfigError::InvalidSrtpProfiles`].
    ///
    /// ```
    /// use dtls::{Config, SrtpProfile};
    ///
    /// # #[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
    /// # {
    /// let config = Config::builder()
    ///     .srtp_profiles(&[
    ///         SrtpProfile::AEAD_AES_256_GCM,
    ///         SrtpProfile::AES128_CM_SHA1_80,
    ///     ])
    ///     .build()?;
    /// # }
    /// # Ok::<(), dtls::Error>(())
    /// ```
    pub fn srtp_profiles(mut self, profiles: &[SrtpProfile]) -> Self {
        self.srtp_profiles = profiles.to_vec();
        self
    }

    /// Restrict which key exchange groups are offered and accepted.
    ///
    /// Only groups present in both this list and the provider will be
    /// used. Order determines preference (first = most preferred).
    ///
    /// By default all provider-supported groups are used in provider order.
    /// Explicit DTLS 1.3 clients send a share for the first group, fragmenting
    /// the ClientHello as needed. Auto clients start with a classical share
    /// and advertise the hybrid group for a HelloRetryRequest.
    /// DTLS 1.2 servers select their first mutually supported classical group.
    /// DTLS 1.3 servers first select their most preferred mutually supported
    /// post-quantum group and request its share if needed. If none is shared,
    /// they accept the first usable classical share in client order, or request
    /// their first mutually supported classical group when no share is usable.
    ///
    /// In DTLS 1.2 a client also says with this list which keys of a server it takes: the key of the certificate,
    /// or the raw public key, has to be on one of these curves (RFC 8422, section 5.3). So a client that prefers
    /// X25519 lists the curve of the server's key behind it. A server of dtls-rs shows no other key, and ends the
    /// handshake with [`CertificateError::CurveNotListedByPeer`](crate::CertificateError::CurveNotListedByPeer) if
    /// it has nothing else.
    pub fn kx_groups(mut self, groups: &[NamedGroup]) -> Self {
        self.kx_groups = Some(groups.to_vec());
        self
    }

    /// Configure PSK for a client endpoint.
    ///
    /// The `identity` is sent to the server during the handshake.
    /// The `resolver` looks up the shared secret by identity.
    ///
    /// If the server has another key, or does not know the identity, the handshake does not go on, and ends
    /// with [`Timeout`](crate::Error::Timeout). The server may send the alert `decrypt_error` at about that
    /// time. It is not protected, so it ends nothing by default: see
    /// [`poll_alert`](crate::Dtls::poll_alert).
    pub fn with_psk_client(mut self, identity: Vec<u8>, resolver: Arc<dyn PskResolver>) -> Self {
        self.psk = Some(Psk::Client { identity, resolver });
        self
    }

    /// The DNS name of the server that a client wants, which it tells the server at the start of the
    /// handshake (RFC 6066, section 3).
    ///
    /// It is for a client of any version, with a certificate or with a pre-shared key. If its
    /// [`Credentials`](crate::Credentials) have a name too, it asks for that one. A server ignores this.
    ///
    /// The name is only sent. Nothing checks that the server has it: that is up to the
    /// [`PeerVerifier`](crate::PeerVerifier), or to the application that looks at the certificate.
    ///
    /// It is a full name, without a dot at its end. An IP address is not allowed, and one with
    /// characters outside ASCII is written in its form that starts with `xn--`. With any other
    /// name, [`build`](Self::build) fails.
    ///
    /// Anybody on the way can read it.
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// The names of the protocols that the application speaks over a session, the preferred one first (ALPN,
    /// RFC 7301). They are as [IANA] lists them, such as `b"coap"` for CoAP over DTLS.
    ///
    /// A client sends them. A server takes the first of its own that the client has too. If there is none, it
    /// ends the handshake with the alert `no_application_protocol`, so a client for another protocol does not
    /// get through to it. A client ends the handshake if the server has chosen one that it did not send.
    ///
    /// If the other end does not have the extension, the handshake goes on, and
    /// [`Dtls::alpn_protocol`](crate::Dtls::alpn_protocol) is `None`. Without any names, which is the default, a
    /// client does not send the extension, and a server passes over it.
    ///
    /// Each name has 1 to 255 bytes and comes once, and all together have up to 1024 with one more for each
    /// name. Otherwise [`Self::build`] returns [`ConfigError::InvalidAlpnProtocols`].
    ///
    /// Anybody on the way can read them.
    ///
    /// [IANA]: https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids
    pub fn alpn_protocols(mut self, names: &[&[u8]]) -> Self {
        self.alpn_protocols = names.iter().map(|name| name.to_vec()).collect();
        self
    }

    /// The certificates and raw public keys that a client can expect of its server, so that the server need not send
    /// what the client has (`cached_info`, RFC 7924). They are public, and can come from flash. They have to come
    /// from a source that is trusted: one that only says where the server is, such as the DNS, is not enough.
    ///
    /// The client sends a hash of each. A server that shows one of them answers with its hash alone, which saves the
    /// bytes of its whole chain. The client then does with its own copy all that it does with one that has just come:
    /// the [`PeerVerifier`](crate::PeerVerifier) decides on it, the server has to prove that it has the private key,
    /// and the events are the same. So an entry here never stands for the decision to trust the server. A server that
    /// shows something else, or does not have the extension, sends that in full.
    ///
    /// So compare what the events of the handshake have with what is here:
    /// [`Output::Intermediate`](crate::Output::Intermediate) and [`Output::PeerCert`](crate::Output::PeerCert), or
    /// [`Output::PeerRawPublicKey`](crate::Output::PeerRawPublicKey). If anything in it is another, the server has
    /// changed it. Put the new one in place of the old once [`Output::Connected`](crate::Output::Connected) has
    /// come and the application has accepted it: without a verifier the handshake ends well with any certificate. Only
    /// store what came from a handshake that ended so, or from who set the device up (section 7).
    ///
    /// Anybody on the way can see the hashes, and so which of the servers that it knows the client has been to. Give a
    /// client only those of the server that it connects to.
    ///
    /// There are four at most, and none by default. A chain has 32 certificates at most, and none is empty. Otherwise
    /// [`Self::build`] returns [`ConfigError::InvalidCachedCertificates`]. Those of a type that the client does not
    /// take are not sent. None is sent if the ClientHello does not fit in one datagram of the [`mtu`](Self::mtu) with
    /// them, and the server then sends all that it has.
    ///
    /// Only a client of DTLS 1.2 has this, and not one of both versions, as of [`Dtls::new_auto`](crate::Dtls::new_auto).
    /// A server of DTLS 1.2 ignores this setting. It answers a client if it shows its certificate or raw public key and
    /// one of the hashes is that of its message. Otherwise it sends all of it.
    pub fn cached_certificates(mut self, cached: &[CachedCertificate]) -> Self {
        self.cached_certificates = cached.to_vec();
        self
    }

    /// Where a server can get the certificate of this client, so that the client need not send it
    /// (`client_certificate_url`, RFC 6066, section 5). There is none by default.
    ///
    /// The client then asks each server whether it takes a URL. One that does, and asks for a certificate, gets the
    /// URL and the hash, and the client signs as with its certificate. One that does not gets the certificate. So the
    /// client still needs the certificate with its key, and nothing checks here that the hash is that of the
    /// certificate. A client without a certificate does not ask, and neither does it send a URL in place of a raw
    /// public key.
    ///
    /// The server gets the certificate over HTTP before the handshake goes on. So only use this with a server that
    /// has room for that (RFC 7925, section 4.4.5), and with a URL that gives the certificate without a redirect, as
    /// the server must not follow one.
    ///
    /// If the server does not get the certificate, it sends the alert
    /// [`CERTIFICATE_UNOBTAINABLE`](crate::ReceivedAlert::CERTIFICATE_UNOBTAINABLE), and if that has another hash
    /// [`BAD_CERTIFICATE_HASH_VALUE`](crate::ReceivedAlert::BAD_CERTIFICATE_HASH_VALUE). Look for them with
    /// [`Dtls::poll_alert`](crate::Dtls::poll_alert). They are not protected, so a fatal one only ends the handshake
    /// at once if [`Self::ignore_unprotected_alerts`] is false. Another handshake without the URL can then do
    /// better. After a warning the handshake goes on.
    ///
    /// **Anybody on the way can read the URL**, as they can the certificate. So it has no user or password, which is
    /// an error here, nor anything else that is secret.
    ///
    /// Each URL is an absolute one of HTTP or HTTPS, in ASCII and with up to 255 bytes, and there are up to 32.
    /// Otherwise [`Self::build`] returns [`ConfigError::InvalidClientCertificateUrl`].
    ///
    /// Only a client of DTLS 1.2 has this, and not one of both versions, as of [`Dtls::new_auto`](crate::Dtls::new_auto).
    /// A server ignores this setting, and does not take the URL of a client.
    pub fn client_certificate_url(mut self, url: ClientCertificateUrl) -> Self {
        self.client_certificate_url = Some(url);
        self
    }

    /// Keep the session of a DTLS 1.2 client, so that the application can take it from
    /// [`Dtls::session`](crate::Dtls::session) and the next client can go on with it. Defaults to `false`.
    ///
    /// The secret of a session then stays in memory for as long as the application has it. Whoever gets that secret
    /// can read all connections of this session, also those with forward secrecy. So drop it at
    /// [`Session::ends_at`](crate::Session::ends_at).
    ///
    /// The server can give the client a ticket in place of a session ID (RFC 5077). One is kept with the session if the
    /// next ClientHello still fits in one datagram of the [`mtu`](Self::mtu) with it.
    ///
    /// It is not for a session with a CBC suite. A server ignores this setting, and has
    /// [`session_store`](Self::session_store) and [`session_ticket_keys`](Self::session_ticket_keys).
    pub fn keep_session(mut self, keep: bool) -> Self {
        self.keep_session = keep;
        self
    }

    /// Where a DTLS 1.2 server keeps its sessions, so that its clients can go on with them (RFC 5246, section 7.3).
    /// Without one, which is the default, each handshake is a full one.
    ///
    /// Give the same store to all servers that a client sees as one. A client can only go on with its session if the
    /// server would take it again: see [`SessionStore`](crate::SessionStore). The same applies to the secret as for
    /// [`keep_session`](Self::keep_session).
    ///
    /// A session with a client that shows a certificate or a raw public key is only kept if a
    /// [`PeerVerifier`](crate::PeerVerifier) has accepted that. So a server without one, as of
    /// [`Dtls::new_12`](crate::Dtls::new_12), does a full handshake with these clients each time.
    ///
    /// It is not for a session with a CBC suite, and a client ignores it.
    pub fn session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.session_store = Some(store);
        self
    }

    /// Let the clients of a DTLS 1.2 server keep its sessions, as tickets that only the server can read (RFC 5077).
    /// It then keeps nothing for them. Without a key, which is the default, there are no tickets.
    ///
    /// The first key makes the tickets, and all of them open those that they have made. A key makes tickets for 24
    /// hours and opens them for another 24. So put a new one in front each day, and leave only the last one behind
    /// it, in the configuration of the servers that come then.
    ///
    /// The application owns the keys, and has to keep them: the configuration does not. A key that it has dropped is
    /// wiped at once, and makes and opens no more tickets, also for the connections that have begun with it. They stay
    /// as they are. So a key is destroyed at the end of its time (RFC 9325, section 3.4) if the application drops it
    /// then, as here:
    ///
    /// ```
    /// # #[cfg(feature = "rust-crypto")]
    /// # {
    /// use dtls::{Config, Instant, SessionTicketKey};
    /// use dtls::crypto::rust_crypto::default_provider;
    ///
    /// let provider = default_provider();
    /// const DAY: u64 = 24 * 60 * 60 * 1_000_000;
    /// // They stay here.
    /// let mut keys = Vec::new();
    /// for now in [0, DAY, 2 * DAY].map(Instant::from_micros) {
    ///     // The one before the last is two days old now.
    ///     keys.truncate(1);
    ///     keys.insert(0, SessionTicketKey::new(&provider, now)?);
    ///     let _config = Config::builder()
    ///         .with_crypto_provider(provider.clone())
    ///         .session_ticket_keys(&keys)
    ///         .build()?;
    /// }
    /// # }
    /// # Ok::<(), dtls::Error>(())
    /// ```
    ///
    /// A ticket has the certificates of the client in it, if it has shown any. As with a store, such a client only gets
    /// one if a [`PeerVerifier`](crate::PeerVerifier) has accepted it. A ticket is only sent if the next
    /// ClientHello still fits in one datagram of the [`mtu`](Self::mtu) with it. A client without a ticket can go on
    /// with its session if there is a [`session_store`](Self::session_store) too, which only gets those sessions.
    ///
    /// With a store the server gives each new session an ID, also that of a client that then gets a ticket. RFC 5077,
    /// section 3.4, says that there should be none for such a client. But the ID goes out before the server knows how
    /// long the ticket is, and without one the store could not have the session whose ticket is too long. An ID
    /// beside a ticket is not in the store, and the client does not use it.
    ///
    /// A server cannot take a ticket back. So a session of one that has failed can go on in another connection, for
    /// as long as its [lifetime](Self::session_lifetime) (RFC 5077, section 5.1). All that a full handshake would ask
    /// is asked again all the same.
    ///
    /// It is not for a session with a CBC suite, and a client ignores it.
    pub fn session_ticket_keys(mut self, keys: &[SessionTicketKey]) -> Self {
        self.session_ticket_keys = keys.iter().map(|key| key.downgrade()).collect();
        self
    }

    /// For how long after its full handshake a session can begin another connection, for a client and for a server.
    /// A connection that is there then stays.
    ///
    /// Defaults to 24 hours, which is also the most (RFC 5246, appendix F.1.4). Zero and more than that is the
    /// error [`ConfigError::InvalidSessionLifetime`] of [`Self::build`]. It counts by the time that the
    /// application gives, so that has to go on while a device sleeps.
    pub fn session_lifetime(mut self, lifetime: Duration) -> Self {
        self.session_lifetime = lifetime;
        self
    }

    /// The most content that a record may have in either direction, which a client asks the server for at the
    /// start of the handshake (RFC 6066, section 4).
    ///
    /// It is for a client that has little memory for what it receives. If the server agrees, each of the two
    /// sends longer handshake messages in more records, and drops a record with more content. A server
    /// does not have to agree: [`Dtls::max_fragment_length`](crate::Dtls::max_fragment_length) says whether it
    /// has. Either way, this client takes no more than that from the application for a record.
    ///
    /// The size is that before protection, so what goes over the network is larger, and a datagram can have
    /// several records. [`mtu`](Self::mtu) is for the size of the datagrams that we send.
    ///
    /// A server ignores this setting. In DTLS 1.2 it agrees to what its client asks for. In DTLS 1.3 it
    /// does not answer.
    pub fn max_fragment_length(mut self, size: MaxFragmentLength) -> Self {
        self.max_fragment_length = Some(size);
        self
    }

    /// The signature algorithms that the application can check in the certificates of the peer, the preferred
    /// one first (RFC 8446, section 4.2.3).
    ///
    /// Unless this is set, they are the two that the messages of the handshake are signed with, ECDSA with
    /// P-256 and SHA-256, and with P-384 and SHA-384. A list replaces these, so it has them too if a chain can
    /// be signed with them.
    ///
    /// **To list an algorithm verifies nothing.** The peer may only be told of what the application really
    /// checks, with its [`PeerVerifier`](crate::PeerVerifier) or with the certificates that it gets as
    /// [`Output::PeerCert`](crate::Output::PeerCert) and
    /// [`Output::Intermediate`](crate::Output::Intermediate). This crate checks no signature in a certificate.
    ///
    /// If the verifier has a [list of its own](crate::PeerVerifier::chain_signature_algorithms), only that one
    /// counts. The key of the peer itself still has to be one for ECDSA, with P-256 or P-384.
    ///
    /// The peer gets the list in `signature_algorithms_cert`. An old peer of DTLS 1.2 may not know that
    /// extension, and a client of DTLS 1.2 is never told in that way. These only see the ECDSA algorithms above
    /// and those of the list that are RSA with PKCS #1 v1.5, but not with SHA-1 (RFC 9155, sections 2 and 3).
    ///
    /// ```
    /// use dtls::Config;
    /// use dtls::crypto::SignatureScheme;
    ///
    /// // The authority has an RSA key.
    /// let algorithms = [SignatureScheme::RSA_PKCS1_SHA256];
    /// let config = Config::builder().with_chain_signature_algorithms(&algorithms);
    /// ```
    ///
    /// [`build`](Self::build) fails if the list is empty, has more than 16 or one twice, or has one that must
    /// not be offered any more, such as those with MD5. Those with SHA-1 have to be the last ones.
    pub fn with_chain_signature_algorithms(mut self, algorithms: &[SignatureScheme]) -> Self {
        // It is checked here, so that a program without a list does not contain the check.
        self.chain_algorithms = ChainAlgorithms::new(algorithms);
        self
    }

    /// Send our certificates also to a peer that has not listed the algorithms that they are signed with.
    ///
    /// Each peer lists the signatures that it can check in certificates, with `signature_algorithms_cert` or else
    /// with `signature_algorithms`. Unless this is `true`:
    ///
    /// - A server of DTLS 1.2 shows its certificate only to a client that has listed the signature of each
    ///   certificate in the chain. For another it takes its raw public key or a pre-shared key, if both ends have
    ///   that, and else the handshake ends (RFC 5246, section 7.4.2).
    /// - A client then sends no certificate, and the server decides what that means (RFC 5246, section 7.4.6,
    ///   and RFC 8446, section 4.4.2.3).
    /// - A server of DTLS 1.3 sends its chain all the same, unless a certificate has a signature with SHA-1 that
    ///   the client has not listed (RFC 8446, section 4.4.2.2), or one with MD5, SHA-224 or DSA.
    ///
    /// MD5, SHA-224 and DSA must not be used in any version, so a list does not help them (RFC 8446, section 4.2.3).
    ///
    /// In DTLS 1.3 self-signed certificates do not count, for either end. One is taken for self-signed if it has
    /// the same name for issuer and subject, a signature that its own type of key makes, and no
    /// authorityKeyIdentifier of another key or certificate. One with extensions that cannot be read is not.
    ///
    /// The Brainpool curves are not known here. So a client of DTLS 1.3 holds back a chain with a certificate that
    /// one of its other certificates has signed with such a key, also if the server lists that signature.
    ///
    /// Our own certificates have to be in DER for that. They are read in each handshake, and not when the config
    /// is built, so one that cannot be read shows only there: with a warning in the log, that says which one it
    /// is and why. It counts as one that is not listed. A server of DTLS 1.3 sends it all the same, as nobody
    /// knows of any such signature in it. Raw public keys and pre-shared keys are not affected.
    ///
    /// `true` is for a peer that takes more than it lists. In DTLS 1.2 it breaks RFC 5246, sections 7.4.2 and
    /// 7.4.4. In DTLS 1.3, RFC 9846, section 4.5.1.2, lets a client send such a chain too, but neither end one with
    /// SHA-1 that the peer has not listed. MD5, SHA-224 and DSA stay forbidden. Defaults to `false`.
    pub fn send_chain_not_listed(mut self, send: bool) -> Self {
        self.sends_chain_not_listed = send;
        self
    }

    /// Configure PSK for a server endpoint.
    ///
    /// The optional `hint` is sent to the client in ServerKeyExchange.
    /// The `resolver` looks up the shared secret by client identity, and by the name of the server that the client
    /// asks for if it implements [`resolve_for_server`](PskResolver::resolve_for_server).
    ///
    /// A client with another key, or with an identity that the resolver does not know, first shows as a
    /// handshake that does not go on. Once its time is over
    /// ([`flight_retries`](Self::flight_retries) or [`handshake_timeout`](Self::handshake_timeout), about
    /// half a minute with the defaults), [`handle_timeout`](crate::Dtls::handle_timeout) returns
    /// [`Timeout`](crate::Error::Timeout), and the client gets the fatal alert `decrypt_error` (RFC 7925,
    /// section 6): poll until [`Output::Timeout`](crate::Output::Timeout) to send it. A client that has
    /// given up by then does not see it.
    pub fn with_psk_server(
        mut self,
        hint: Option<Vec<u8>>,
        resolver: Arc<dyn PskResolver>,
    ) -> Self {
        self.psk = Some(Psk::Server { hint, resolver });
        self
    }

    /// Build the configuration.
    ///
    /// Validates timing settings and the crypto provider, if that is not a validated one, before returning the
    /// configuration. Returns `Error::ConfigError` for invalid settings.
    ///
    /// The crypto provider is selected in the following priority order:
    /// 1. Explicit provider set via `with_crypto_provider()` or `with_validated_crypto_provider()`
    /// 2. Default provider installed via `CryptoProvider::install_default()`
    /// 3. AWS-LC provider (if `aws-lc-rs` feature is enabled)
    /// 4. RustCrypto provider (if `rust-crypto` feature is enabled)
    /// 5. Panic if no provider is available
    pub fn build(self) -> Result<Config, Error> {
        // Both versions support 32 entries including the leaf.
        if self.intermediates.len() > 31 || self.intermediates.iter().any(Vec::is_empty) {
            return Err(ConfigError::InvalidIntermediates.into());
        }
        if self.handshake_timeout.is_zero() || self.handshake_timeout > MAX_TIMING_DURATION {
            return Err(ConfigError::InvalidHandshakeTimeout.into());
        }
        if self.flight_start_rto.is_zero() || self.flight_start_rto > MAX_TIMING_DURATION {
            return Err(ConfigError::InvalidFlightStartRto.into());
        }
        let profiles = &self.srtp_profiles;
        if (0..profiles.len()).any(|i| profiles[..i].contains(&profiles[i])) {
            return Err(ConfigError::InvalidSrtpProfiles.into());
        }

        if self.session_lifetime.is_zero() || self.session_lifetime > MAX_LIFETIME {
            return Err(ConfigError::InvalidSessionLifetime.into());
        }

        alpn::check(&self.alpn_protocols)?;
        cached_info::check(&self.cached_certificates)?;
        if let Some(url) = &self.client_certificate_url {
            url.check()?;
        }

        // Before anything is moved out of the builder, as each way out after that has code of its own.
        let chain_algorithms = self.chain_algorithms?;
        if let Some(name) = &self.server_name
            && !is_host_name(name)
        {
            return Err(ConfigError::InvalidServerName.into());
        }

        let crypto_provider = self
            .crypto_provider
            .or_else(CryptoProvider::resolve_default);

        let crypto_provider = crypto_provider.expect(
            "No crypto provider available. Either set one explicitly via \
             with_crypto_provider(), install a default via CryptoProvider::install_default() (without std: \
             with the 'critical-section' feature), or enable the 'aws-lc-rs' or 'rust-crypto' feature.",
        );

        // Only `with_validated_crypto_provider` says that this was done.
        if !self.is_provider_valid {
            crypto_provider.validate()?;
        }

        // Validate MTU: must be large enough for DTLS record + handshake headers
        if self.mtu < MIN_MTU {
            return Err(Error::ConfigError(ConfigError::MtuTooSmall {
                mtu: self.mtu as u16,
                minimum: MIN_MTU as u16,
            }));
        }

        // Validate aead_encryption_limit: must be at least 1
        if self.aead_encryption_limit == 0 {
            return Err(Error::ConfigError(ConfigError::AeadEncryptionLimitTooSmall));
        }

        // Validate cipher suite filters: at least one version must have suites.
        // Mirror Config::dtls12_cipher_suites() by dropping PSK suites when no PSK
        // is configured, so a PSK-only filter without a PSK resolver fails fast.
        let has_psk = self.psk.is_some();
        #[allow(unused_mut)]
        let mut dtls12_suites: Vec<_> = {
            let all = crypto_provider.supported_cipher_suites();
            match &self.dtls12_cipher_suites {
                Some(list) => all
                    .filter(|cs| list.contains(&cs.suite()))
                    .filter(|cs| has_psk || !cs.suite().is_psk())
                    .collect(),
                None => all.filter(|cs| has_psk || !cs.suite().is_psk()).collect(),
            }
        };
        #[cfg(feature = "cbc")]
        {
            let named = self.dtls12_cipher_suites.as_ref();
            let cbc = cbc_cipher_suites(named).filter(|cs| has_psk || !cs.suite().is_psk());
            let before = dtls12_suites.len();
            dtls12_suites.extend(cbc);
            // They do not come from the provider, but their hash does.
            let mut hashes = dtls12_suites.iter().map(|cs| cs.suite().hash_algorithm());
            if let Some(hash) = hashes.find(|hash| !crypto_provider.has_hash(*hash)) {
                let error = CryptoProviderValidationError::MissingHash(hash);
                return Err(ConfigError::CryptoProvider(error).into());
            }
            if dtls12_suites.len() > before && self.mtu < CBC_MIN_MTU {
                return Err(Error::ConfigError(ConfigError::MtuTooSmall {
                    mtu: self.mtu as u16,
                    minimum: CBC_MIN_MTU as u16,
                }));
            }
        }
        let dtls12_count = dtls12_suites.len();
        let dtls13_count = {
            let all = crypto_provider.dtls13_cipher_suites.iter();
            match &self.dtls13_cipher_suites {
                Some(list) => all.filter(|cs| list.contains(&cs.suite())).count(),
                None => all.count(),
            }
        };
        if dtls12_count + dtls13_count == 0 {
            return Err(Error::ConfigError(
                ConfigError::NoCipherSuitesAfterFiltering,
            ));
        }

        // When PSK is configured, at least one negotiable DTLS 1.2 suite must be
        // a PSK suite. The PSK suites we implement are all DTLS 1.2,
        // so a surviving DTLS 1.3 suite is not a fallback: Dtls::new_12_psk only
        // speaks DTLS 1.2, and under AuthMode::Psk every non-PSK suite is rejected
        // by CryptoContext::is_cipher_suite_compatible.
        if has_psk && !dtls12_suites.iter().any(|cs| cs.suite().is_psk()) {
            return Err(Error::ConfigError(
                ConfigError::PskConfiguredWithoutPskCipherSuite,
            ));
        }

        // All ECDHE suites, cert or PSK authenticated, require a compatible key
        // exchange group; plain PSK suites don't negotiate one. Every DTLS 1.3
        // suite does.
        let dtls12_needs_kx = dtls12_suites.iter().any(|cs| cs.suite().has_ecc());
        let dtls13_needs_kx = dtls13_count > 0;

        // Validate kx_groups filter: each enabled version needs compatible groups
        // (plain-PSK-only DTLS 1.2 configs don't need key exchange groups)
        let kx_groups = match &self.kx_groups {
            Some(names) => in_order_of(names, &crypto_provider),
            None => crypto_provider.supported_kx_groups().collect(),
        };
        let has_dtls12_group = kx_groups.iter().any(|group| group.name().is_supported());
        if dtls12_needs_kx && !has_dtls12_group {
            return Err(Error::ConfigError(
                ConfigError::NoDtls12KeyExchangeGroupsAfterFiltering,
            ));
        }
        if dtls13_needs_kx && kx_groups.is_empty() {
            return Err(Error::ConfigError(
                ConfigError::NoDtls13KeyExchangeGroupsAfterFiltering,
            ));
        }

        Ok(Config {
            mtu: self.mtu,
            max_queue_rx: self.max_queue_rx,
            max_queue_rx_bytes: self.max_queue_rx_bytes,
            max_handshake_bytes: self.max_handshake_bytes,
            max_queue_tx: self.max_queue_tx,
            require_client_certificate: self.require_client_certificate,
            intermediates: self.intermediates,
            use_server_cookie: self.use_server_cookie,
            ignore_unprotected_alerts: self.ignore_unprotected_alerts,
            require_renegotiation_info: self.require_renegotiation_info,
            flight_start_rto: self.flight_start_rto,
            flight_retries: self.flight_retries,
            handshake_timeout: self.handshake_timeout,
            crypto_provider,
            rng_seed: self.rng_seed,
            aead_encryption_limit: self.aead_encryption_limit,
            authentication_failure_limit: self.authentication_failure_limit,
            dtls12_cipher_suites: self.dtls12_cipher_suites,
            dtls13_cipher_suites: self.dtls13_cipher_suites,
            kx_groups,
            srtp_profiles: self.srtp_profiles,
            psk: self.psk,
            server_name: self.server_name,
            max_fragment_length: self.max_fragment_length,
            alpn_protocols: self.alpn_protocols,
            cached_certificates: self.cached_certificates,
            client_certificate_url: self.client_certificate_url,
            keep_session: self.keep_session,
            session_store: self.session_store,
            session_ticket_keys: self.session_ticket_keys,
            session_lifetime: self.session_lifetime,
            chain_algorithms,
            sends_chain_not_listed: self.sends_chain_not_listed,
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        Config::builder()
            .build()
            .expect("Default config should always validate")
    }
}

/// The groups of the provider that have one of these names, in the order of the names. If it has several
/// with one name, they stay in its own order.
///
/// Sorting them instead would add about 7 KB to the firmware of a small device.
fn in_order_of(
    names: &[NamedGroup],
    provider: &CryptoProvider,
) -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups = Vec::new();
    for (i, name) in names.iter().enumerate() {
        // A name counts where it is first.
        if !names[..i].contains(name) {
            let of_name = |group: &&dyn SupportedKxGroup| group.name() == *name;
            groups.extend(provider.supported_kx_groups().filter(of_name));
        }
    }
    groups
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Psk::Client { identity, .. } => f
                .debug_struct("Psk::Client")
                .field("identity", &identity)
                .field("resolver", &"...")
                .finish(),
            Psk::Server { hint, .. } => f
                .debug_struct("Psk::Server")
                .field("hint", &hint)
                .field("resolver", &"...")
                .finish(),
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("mtu", &self.mtu)
            .field("max_queue_rx", &self.max_queue_rx)
            .field("max_queue_rx_bytes", &self.max_queue_rx_bytes)
            .field("max_handshake_bytes", &self.max_handshake_bytes)
            .field("max_queue_tx", &self.max_queue_tx)
            .field(
                "require_client_certificate",
                &self.require_client_certificate,
            )
            .field("use_server_cookie", &self.use_server_cookie)
            .field("ignore_unprotected_alerts", &self.ignore_unprotected_alerts)
            .field(
                "require_renegotiation_info",
                &self.require_renegotiation_info,
            )
            .field("flight_start_rto", &self.flight_start_rto)
            .field("flight_retries", &self.flight_retries)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("crypto_provider", &self.crypto_provider)
            .field("rng_seed", &self.rng_seed)
            .field("aead_encryption_limit", &self.aead_encryption_limit)
            .field(
                "authentication_failure_limit",
                &self.authentication_failure_limit,
            )
            .field("dtls12_cipher_suites", &self.dtls12_cipher_suites)
            .field("dtls13_cipher_suites", &self.dtls13_cipher_suites)
            .field("kx_groups", &self.kx_groups)
            .field("srtp_profiles", &self.srtp_profiles)
            .field("psk", &self.psk)
            .field("server_name", &self.server_name)
            .field("max_fragment_length", &self.max_fragment_length)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("cached_certificates", &self.cached_certificates)
            .field("client_certificate_url", &self.client_certificate_url)
            .field("keep_session", &self.keep_session)
            .field("session_store", &self.session_store.is_some())
            .field("session_ticket_keys", &self.session_ticket_keys)
            .field("session_lifetime", &self.session_lifetime)
            .field("chain_algorithms", &self.chain_algorithms)
            .field("sends_chain_not_listed", &self.sends_chain_not_listed)
            .finish()
    }
}

impl fmt::Debug for ConfigBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigBuilder")
            .field("mtu", &self.mtu)
            .field("max_queue_rx", &self.max_queue_rx)
            .field("max_queue_rx_bytes", &self.max_queue_rx_bytes)
            .field("max_handshake_bytes", &self.max_handshake_bytes)
            .field("max_queue_tx", &self.max_queue_tx)
            .field(
                "require_client_certificate",
                &self.require_client_certificate,
            )
            .field("use_server_cookie", &self.use_server_cookie)
            .field("ignore_unprotected_alerts", &self.ignore_unprotected_alerts)
            .field(
                "require_renegotiation_info",
                &self.require_renegotiation_info,
            )
            .field("flight_start_rto", &self.flight_start_rto)
            .field("flight_retries", &self.flight_retries)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("crypto_provider", &self.crypto_provider)
            .field("rng_seed", &self.rng_seed)
            .field("aead_encryption_limit", &self.aead_encryption_limit)
            .field(
                "authentication_failure_limit",
                &self.authentication_failure_limit,
            )
            .field("dtls12_cipher_suites", &self.dtls12_cipher_suites)
            .field("dtls13_cipher_suites", &self.dtls13_cipher_suites)
            .field("kx_groups", &self.kx_groups)
            .field("srtp_profiles", &self.srtp_profiles)
            .field("psk", &self.psk)
            .field("server_name", &self.server_name)
            .field("max_fragment_length", &self.max_fragment_length)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("cached_certificates", &self.cached_certificates)
            .field("client_certificate_url", &self.client_certificate_url)
            .field("keep_session", &self.keep_session)
            .field("session_store", &self.session_store.is_some())
            .field("session_ticket_keys", &self.session_ticket_keys)
            .field("session_lifetime", &self.session_lifetime)
            .field("chain_algorithms", &self.chain_algorithms)
            .field("sends_chain_not_listed", &self.sends_chain_not_listed)
            .finish()
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use super::*;

    #[test]
    fn duplicate_srtp_profile_lists_are_rejected() {
        assert!(matches!(
            Config::builder()
                .srtp_profiles(&[SrtpProfile::AEAD_AES_256_GCM, SrtpProfile::AEAD_AES_256_GCM])
                .build(),
            Err(Error::ConfigError(ConfigError::InvalidSrtpProfiles))
        ));
    }

    #[test]
    fn timing_defaults() {
        let config = Config::default();
        assert_eq!(config.handshake_timeout(), Duration::from_secs(40));
        assert_eq!(config.flight_start_rto(), Duration::from_secs(1));
        assert_eq!(config.flight_retries(), 4);
    }

    #[test]
    fn timing_duration_bounds() {
        for duration in [
            Duration::ZERO,
            MAX_TIMING_DURATION + Duration::from_nanos(1),
            Duration::MAX,
        ] {
            let error = Config::builder()
                .handshake_timeout(duration)
                .build()
                .expect_err("unsupported handshake timeout");
            assert_eq!(
                error,
                Error::ConfigError(ConfigError::InvalidHandshakeTimeout)
            );
            assert_eq!(
                error.to_string(),
                "config error: handshake_timeout must be nonzero and at most 3650 days"
            );
            let error = Config::builder()
                .flight_start_rto(duration)
                .build()
                .expect_err("unsupported initial RTO");
            assert_eq!(
                error,
                Error::ConfigError(ConfigError::InvalidFlightStartRto)
            );
            assert_eq!(
                error.to_string(),
                "config error: flight_start_rto must be nonzero and at most 3650 days"
            );
        }
        for duration in [Duration::from_nanos(1), MAX_TIMING_DURATION] {
            for retries in [0, usize::MAX] {
                let config = Config::builder()
                    .handshake_timeout(duration)
                    .flight_start_rto(duration)
                    .flight_retries(retries)
                    .build()
                    .expect("supported timing boundaries");
                assert_eq!(config.handshake_timeout(), duration);
                assert_eq!(config.flight_start_rto(), duration);
                assert_eq!(config.flight_retries(), retries);
            }
        }
    }

    #[test]
    fn rejects_zero_mtu() {
        match Config::builder().mtu(0).build() {
            Err(Error::ConfigError(ConfigError::MtuTooSmall { mtu, minimum })) => {
                assert_eq!(mtu, 0);
                assert_eq!(minimum, 64);
            }
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error for MTU=0"),
        }
    }

    #[test]
    fn rejects_small_mtu() {
        match Config::builder().mtu(32).build() {
            Err(Error::ConfigError(ConfigError::MtuTooSmall { mtu, minimum })) => {
                assert_eq!(mtu, 32);
                assert_eq!(minimum, 64);
            }
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error for MTU=32"),
        }
    }

    #[test]
    fn accepts_minimum_mtu() {
        Config::builder()
            .mtu(64)
            .build()
            .expect("MTU 64 should be accepted");
    }

    #[test]
    fn rejects_zero_aead_limit() {
        match Config::builder().aead_encryption_limit(0).build() {
            Err(Error::ConfigError(ConfigError::AeadEncryptionLimitTooSmall)) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error for aead_encryption_limit=0"),
        }
    }

    #[test]
    fn accepts_minimum_aead_limit() {
        Config::builder()
            .aead_encryption_limit(1)
            .build()
            .expect("aead_encryption_limit 1 should be accepted");
    }

    #[test]
    fn filter_dtls12_cipher_suite() {
        let config = Config::builder()
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .build()
            .expect("should accept single DTLS 1.2 suite");
        let suites: Vec<_> = config.dtls12_cipher_suites().map(|cs| cs.suite()).collect();
        assert_eq!(suites, &[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256]);
    }

    #[test]
    fn filter_dtls13_cipher_suite() {
        let config = Config::builder()
            .dtls13_cipher_suites(&[Dtls13CipherSuite::AES_256_GCM_SHA384])
            .build()
            .expect("should accept single DTLS 1.3 suite");
        let suites: Vec<_> = config.dtls13_cipher_suites().map(|cs| cs.suite()).collect();
        assert_eq!(suites, &[Dtls13CipherSuite::AES_256_GCM_SHA384]);
    }

    #[test]
    fn filter_kx_groups_in_configured_order() {
        let config = Config::builder()
            .kx_groups(&[
                NamedGroup::Secp384r1,
                NamedGroup::X25519,
                NamedGroup::Secp384r1,
            ])
            .build()
            .expect("should accept single kx group");
        let groups: Vec<_> = config.kx_groups().map(|g| g.name()).collect();
        assert_eq!(groups, &[NamedGroup::Secp384r1, NamedGroup::X25519]);
    }

    /// A group whose `Debug` shows which one it is.
    #[derive(Debug)]
    struct Numbered(NamedGroup, #[allow(dead_code)] u8);

    impl SupportedKxGroup for Numbered {
        fn name(&self) -> NamedGroup {
            self.0
        }

        fn start_exchange(
            &self,
            _: crate::crypto::Buf,
        ) -> Result<Box<dyn crate::crypto::ActiveKeyExchange>, crate::CryptoError> {
            unreachable!()
        }
    }

    #[test]
    fn groups_are_in_the_order_of_every_list_of_names() {
        // Two have one name.
        static GROUPS: &[&dyn SupportedKxGroup] = &[
            &Numbered(NamedGroup::X25519, 1),
            &Numbered(NamedGroup::Secp256r1, 2),
            &Numbered(NamedGroup::X25519, 3),
            &Numbered(NamedGroup::Secp384r1, 4),
        ];
        // The provider does not have the last one.
        let names = [
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
            NamedGroup::Secp521r1,
        ];
        let provider = CryptoProvider {
            kx_groups: GROUPS,
            ..Config::default().crypto_provider().clone()
        };

        // Every list of up to five names, so also with a name twice, or with some left out.
        let mut lists = vec![Vec::new()];
        for from in 0.. {
            let Some(list) = lists.get(from).cloned() else {
                break;
            };
            if list.len() < 5 {
                lists.extend(names.map(|name| [&list[..], &[name]].concat()));
            }
            // A stable sort by the place of the name gives the same.
            let mut sorted: Vec<_> = provider.supported_kx_groups().collect();
            sorted.retain(|group| list.contains(&group.name()));
            sorted.sort_by_key(|group| list.iter().position(|name| *name == group.name()));

            let groups = in_order_of(&list, &provider);
            assert_eq!(format!("{groups:?}"), format!("{sorted:?}"), "{list:?}");
        }
        assert_eq!(lists.len(), 1 + 4 + 16 + 64 + 256 + 1024);
    }

    #[test]
    fn empty_dtls12_filter_disables_version() {
        let config = Config::builder()
            .dtls12_cipher_suites(&[])
            .build()
            .expect("should accept empty DTLS 1.2 when 1.3 has suites");
        assert_eq!(config.dtls12_cipher_suites().count(), 0);
        assert!(config.dtls13_cipher_suites().count() > 0);
    }

    #[test]
    fn empty_dtls13_filter_disables_version() {
        let config = Config::builder()
            .dtls13_cipher_suites(&[])
            .build()
            .expect("should accept empty DTLS 1.3 when 1.2 has suites");
        assert!(config.dtls12_cipher_suites().count() > 0);
        assert_eq!(config.dtls13_cipher_suites().count(), 0);
    }

    #[test]
    fn both_empty_filters_rejected() {
        match Config::builder()
            .dtls12_cipher_suites(&[])
            .dtls13_cipher_suites(&[])
            .build()
        {
            Err(Error::ConfigError(ConfigError::NoCipherSuitesAfterFiltering)) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error when both versions are empty"),
        }
    }

    #[test]
    fn empty_kx_groups_filter_rejected() {
        match Config::builder().kx_groups(&[]).build() {
            Err(Error::ConfigError(
                ConfigError::NoDtls12KeyExchangeGroupsAfterFiltering
                | ConfigError::NoDtls13KeyExchangeGroupsAfterFiltering,
            )) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error for empty kx groups"),
        }
    }

    #[test]
    fn x25519_only_accepted_for_dtls12() {
        // X25519 is supported for DTLS 1.2 and should be accepted.
        let config = Config::builder()
            .dtls13_cipher_suites(&[])
            .kx_groups(&[NamedGroup::X25519])
            .build()
            .expect("X25519-only should be accepted for DTLS 1.2");
        let groups: Vec<_> = config.kx_groups().map(|g| g.name()).collect();
        assert_eq!(groups, &[NamedGroup::X25519]);
    }

    #[test]
    fn x25519_only_accepted_for_dtls13_only() {
        // X25519-only is fine when DTLS 1.2 is disabled.
        let config = Config::builder()
            .dtls12_cipher_suites(&[])
            .kx_groups(&[NamedGroup::X25519])
            .build()
            .expect("X25519-only should be accepted for DTLS 1.3-only config");
        let groups: Vec<_> = config.kx_groups().map(|g| g.name()).collect();
        assert_eq!(groups, &[NamedGroup::X25519]);
    }

    #[test]
    #[cfg(feature = "rust-crypto")]
    fn hybrid_group_requires_dtls13() {
        let provider = rust_crypto::default_provider();
        let result = Config::builder()
            .with_crypto_provider(provider.clone())
            .kx_groups(&[NamedGroup::X25519MLKEM768])
            .build();
        assert!(matches!(
            result,
            Err(Error::ConfigError(
                ConfigError::NoDtls12KeyExchangeGroupsAfterFiltering
            ))
        ));
        Config::builder()
            .with_crypto_provider(provider)
            .dtls12_cipher_suites(&[])
            .kx_groups(&[NamedGroup::X25519MLKEM768])
            .build()
            .expect("hybrid-only DTLS 1.3 config");
    }

    #[test]
    fn kx_groups_match_provider_when_unfiltered() {
        let config = Config::default();
        let from_config: Vec<_> = config.kx_groups().map(|g| g.name()).collect();
        let from_provider: Vec<_> = config
            .crypto_provider()
            .supported_kx_groups()
            .map(|g| g.name())
            .collect();
        assert_eq!(from_config, from_provider);
    }

    #[test]
    fn no_filter_returns_all() {
        let config = Config::default();
        // Default provider should have at least 2 DTLS 1.2 and 2 DTLS 1.3 suites
        // (PSK suites are excluded without a resolver, so only non-PSK count)
        assert!(config.dtls12_cipher_suites().count() >= 2);
        assert!(config.dtls13_cipher_suites().count() >= 2);
        assert!(config.kx_groups().count() >= 2);
    }

    #[test]
    fn psk_suites_excluded_without_resolver() {
        let config = Config::default();
        assert!(
            config.dtls12_cipher_suites().all(|cs| !cs.suite().is_psk()),
            "PSK suites should be excluded when no PskResolver is configured"
        );
    }

    #[test]
    fn psk_suites_included_with_resolver() {
        struct DummyResolver;
        impl PskResolver for DummyResolver {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                None
            }
        }

        let config = Config::builder()
            .with_psk_server(None, Arc::new(DummyResolver))
            .build()
            .expect("config with PSK resolver should build");
        assert!(
            config.dtls12_cipher_suites().any(|cs| cs.suite().is_psk()),
            "PSK suites should be included when a PskResolver is configured"
        );
    }

    #[test]
    fn psk_config_with_only_non_psk_dtls12_filter_rejected() {
        struct DummyResolver;
        impl PskResolver for DummyResolver {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                Some(b"key".to_vec())
            }
        }

        // PSK config but the user filtered DTLS 1.2 down to a cert-only suite
        // and disabled DTLS 1.3. AuthMode::Psk would reject every surviving
        // suite at runtime, so build() should fail fast here.
        let result = Config::builder()
            .with_psk_client(b"identity".to_vec(), Arc::new(DummyResolver))
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .dtls13_cipher_suites(&[])
            .build();
        match result {
            Err(Error::ConfigError(ConfigError::PskConfiguredWithoutPskCipherSuite)) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error for PSK config with only non-PSK suites"),
        }
    }

    #[test]
    fn psk_with_dtls13_but_no_psk_dtls12_suite_rejected() {
        struct DummyResolver;
        impl PskResolver for DummyResolver {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                Some(b"key".to_vec())
            }
        }

        // PSK configured, DTLS 1.2 filtered to cert-only, DTLS 1.3 left enabled.
        // The surviving DTLS 1.3 suite is not a fallback for Dtls::new_12_psk,
        // so build() must reject this config instead of producing one that can
        // never complete a PSK handshake.
        let result = Config::builder()
            .with_psk_client(b"identity".to_vec(), Arc::new(DummyResolver))
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .build();
        match result {
            Err(Error::ConfigError(ConfigError::PskConfiguredWithoutPskCipherSuite)) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!(
                "expected error for PSK config with only non-PSK DTLS 1.2 suites, \
                 even when DTLS 1.3 is enabled"
            ),
        }
    }

    #[cfg(feature = "rust-crypto")]
    #[test]
    fn psk_with_cert_dtls12_and_empty_kx_groups_rejected() {
        struct DummyResolver;
        impl PskResolver for DummyResolver {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                Some(b"key".to_vec())
            }
        }

        // Mixed config: PSK is set, but a cert-based DTLS 1.2 suite is also in
        // the filter alongside a PSK suite. That cert suite still needs an
        // ECDHE group, so kx_groups(&[]) must fail build — the fact that PSK
        // is also configured does not excuse the missing groups.
        let result = Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .with_psk_server(None, Arc::new(DummyResolver))
            .dtls12_cipher_suites(&[
                Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
                Dtls12CipherSuite::PSK_AES128_CCM_8,
            ])
            .dtls13_cipher_suites(&[])
            .kx_groups(&[])
            .build();
        match result {
            Err(Error::ConfigError(ConfigError::NoDtls12KeyExchangeGroupsAfterFiltering)) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!(
                "expected error when a cert-based DTLS 1.2 suite is enabled \
                 without any kx groups, even alongside PSK"
            ),
        }
    }

    #[test]
    fn ecdhe_psk_only_with_empty_kx_groups_rejected() {
        struct DummyResolver;
        impl PskResolver for DummyResolver {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                Some(b"key".to_vec())
            }
        }

        // ECDHE_PSK authenticates with the PSK but still negotiates an ECDHE
        // group, so a PSK-only filter that keeps it must have kx groups.
        let result = Config::builder()
            .with_psk_server(None, Arc::new(DummyResolver))
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256])
            .dtls13_cipher_suites(&[])
            .kx_groups(&[])
            .build();
        match result {
            Err(Error::ConfigError(ConfigError::NoDtls12KeyExchangeGroupsAfterFiltering)) => {}
            Err(other) => panic!("expected ConfigError, got: {other:?}"),
            Ok(_) => panic!("expected error for ECDHE_PSK without any kx groups"),
        }
    }

    #[cfg(feature = "rust-crypto")]
    #[test]
    fn psk_client_with_empty_kx_groups_builds() {
        struct DummyResolver;
        impl PskResolver for DummyResolver {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                Some(b"key".to_vec())
            }
        }

        // PSK suites don't need ECDHE groups. A truly PSK-only endpoint (with
        // the DTLS 1.2 filter narrowed to PSK suites and DTLS 1.3 disabled)
        // should be able to opt out of kx_groups entirely.
        Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .with_psk_client(b"identity".to_vec(), Arc::new(DummyResolver))
            .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
            .dtls13_cipher_suites(&[])
            .kx_groups(&[])
            .build()
            .expect("PSK-only client with empty kx_groups should build");
    }

    #[test]
    fn filter_with_explicit_provider() {
        #[cfg(feature = "aws-lc-rs")]
        {
            let config = Config::builder()
                .with_crypto_provider(aws_lc_rs::default_provider())
                .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384])
                .dtls13_cipher_suites(&[Dtls13CipherSuite::AES_128_GCM_SHA256])
                .kx_groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                .build()
                .expect("should accept filtered config with explicit provider");
            let suites12: Vec<_> = config.dtls12_cipher_suites().map(|cs| cs.suite()).collect();
            assert_eq!(
                suites12,
                &[Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384]
            );
            let suites13: Vec<_> = config.dtls13_cipher_suites().map(|cs| cs.suite()).collect();
            assert_eq!(suites13, &[Dtls13CipherSuite::AES_128_GCM_SHA256]);
            let groups: Vec<_> = config.kx_groups().map(|g| g.name()).collect();
            assert_eq!(groups, &[NamedGroup::X25519, NamedGroup::Secp256r1]);
        }
    }
}
