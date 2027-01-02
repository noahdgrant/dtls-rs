//! dtls-rs as an endpoint of the link.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use dtls::crypto::{CryptoProvider, Dtls12CipherSuite};
use dtls::{Config, ConfigBuilder, Credentials, Dtls, DtlsCertificate, Instant, Output};
use dtls::{NamedGroup, PeerRejected, PeerVerifier, PskResolver, VerifiedClientHello};

use super::{Auth, Endpoint, Identity, PSK, PSK_IDENTITY, Setup, Side};

/// The time of the link starts here.
const START: Instant = Instant::from_micros(1_000_000);

pub struct DtlsRs {
    dtls: Dtls,
    /// The certificate that the peer has to show, where only the application compares it.
    expected: Option<&'static [u8]>,
    deadline: Option<Duration>,
    datagrams: VecDeque<Vec<u8>>,
    received: Vec<Vec<u8>>,
    is_connected: bool,
    /// Whether the peer has to show a certificate or a raw public key, and has not yet.
    lacks_credential: bool,
}

type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, dtls::Error>;

struct Psk;

impl PskResolver for Psk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == PSK_IDENTITY.as_bytes()).then(|| PSK.to_vec())
    }
}

/// Trusts the other side of the link.
struct Trusted(Identity);

impl PeerVerifier for Trusted {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        let is_known = public_key == self.0.public_key;
        is_known
            .then_some(None)
            .ok_or(PeerRejected::CertificateUnknown)
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let is_known = chain == [self.0.certificate];
        is_known.then_some(None).ok_or(PeerRejected::UnknownCa)
    }
}

/// With the provider that has CCM, which the endpoints of DTLS 1.2 here want, also where aws-lc-rs is there too.
pub fn builder() -> ConfigBuilder {
    let config = Config::builder();
    #[cfg(feature = "rust-crypto")]
    let config = config.with_crypto_provider(dtls::crypto::rust_crypto::default_provider());
    config
}

impl DtlsRs {
    pub fn new(setup: &Setup) -> Self {
        // It does not give up before the link is good again.
        let config = builder()
            .flight_retries(12)
            .handshake_timeout(Duration::from_secs(500));
        Self::with(config, setup)
    }

    pub fn with_provider(provider: CryptoProvider, setup: &Setup) -> Self {
        Self::with(Config::builder().with_crypto_provider(provider), setup)
    }

    /// It waits as long as it does by default.
    pub fn with_usual_patience(setup: &Setup) -> Self {
        Self::with(builder(), setup)
    }

    /// A client that offers both versions, though the server has the one of `setup`. It asks for SRTP too, which
    /// makes its hello longer.
    pub fn of_both_versions(setup: &Setup) -> Self {
        let config = builder()
            .flight_retries(12)
            .srtp_profiles(dtls::SrtpProfile::ALL);
        Self::with_constructor(config, setup, Some(Dtls::new_auto))
    }

    /// A server that begins with a hello whose cookie was right.
    pub fn with_client_hello(
        setup: &Setup,
        hello: &VerifiedClientHello,
        now: Duration,
    ) -> Result<Self, String> {
        let mut server = Self::new(setup);
        let now = START.checked_add(now).expect("a time");
        let taken = server.dtls.handle_client_hello(hello, now);
        server.poll()?;
        taken.map_err(|e| format!("dtls-rs: {e:?}"))?;
        Ok(server)
    }

    fn with(config: ConfigBuilder, setup: &Setup) -> Self {
        Self::with_constructor(config, setup, None)
    }

    /// With certificates, `new` can make the endpoint in place of what `setup` has.
    fn with_constructor(config: ConfigBuilder, setup: &Setup, new: Option<New>) -> Self {
        let own = setup.side.identity();
        let config = config
            .mtu(setup.mtu.into())
            .dangerously_set_rng_seed(setup.seed * 2 + setup.side as u64);
        let build = |config: ConfigBuilder| Arc::new(config.build().expect("config"));
        let ecdsa = [Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8];
        let credentials = Credentials::new(Arc::new(Trusted(setup.side.other().identity())));
        let certificate = DtlsCertificate {
            certificate: own.certificate.to_vec(),
            private_key: own.private_key.to_vec(),
        };

        let dtls = match setup.auth {
            Auth::Psk => {
                let config = config.dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8]);
                let config = match setup.side {
                    Side::Client => config.with_psk_client(PSK_IDENTITY.into(), Arc::new(Psk)),
                    Side::Server => config.with_psk_server(None, Arc::new(Psk)),
                };
                Dtls::new_12_psk(build(config), START)
            }
            Auth::RawPublicKey => {
                let (public_key, private_key) = (own.public_key.into(), own.private_key.into());
                let credentials = credentials.with_raw_public_key(public_key, private_key);
                let config = build(config.dtls12_cipher_suites(&ecdsa));
                Dtls::new_12_with_credentials(config, credentials, START).expect("credentials")
            }
            Auth::Certificate => {
                let config = build(config.dtls12_cipher_suites(&ecdsa));
                if let Some(new) = new {
                    return Self::around(
                        new(config, certificate, START).expect("a certificate"),
                        setup,
                        true,
                    );
                }
                let credentials = credentials.with_certificate(certificate);
                Dtls::new_12_with_credentials(config, credentials, START).expect("credentials")
            }
            Auth::Certificate13 => new.unwrap_or(Dtls::new_13)(build(config), certificate, START)
                .expect("a certificate"),
            Auth::Certificate13SmallHello | Auth::Certificate13Retry => {
                let config = config.kx_groups(&[NamedGroup::X25519, NamedGroup::Secp256r1]);
                new.unwrap_or(Dtls::new_13)(build(config), certificate, START)
                    .expect("a certificate")
            }
        };
        Self::around(dtls, setup, setup.auth.is_13())
    }

    fn around(mut dtls: Dtls, setup: &Setup, compares_certificate: bool) -> Self {
        dtls.set_active(setup.side == Side::Client);
        let peer = setup.side.other().identity();
        DtlsRs {
            dtls,
            expected: compares_certificate.then_some(peer.certificate),
            deadline: None,
            datagrams: VecDeque::new(),
            received: Vec::new(),
            is_connected: false,
            lacks_credential: setup.auth != Auth::Psk,
        }
    }

    fn poll(&mut self) -> Result<(), String> {
        let mut buffer = vec![0; 4096];
        loop {
            match self.dtls.poll_output(&mut buffer) {
                Output::Packet(datagram) => self.datagrams.push_back(datagram.to_vec()),
                Output::Connected => self.is_connected = true,
                Output::PeerCert(certificate) => {
                    self.lacks_credential = false;
                    if self.expected.is_some_and(|known| known != certificate) {
                        return Err("the peer shows another certificate".into());
                    }
                }
                Output::ApplicationData(data) => self.received.push(data.to_vec()),
                Output::Timeout(at) => {
                    self.deadline = Some(at.duration_since(START));
                    if self.is_connected && self.lacks_credential {
                        return Err("connected, and the peer has not shown who it is".into());
                    }
                    return Ok(());
                }
                Output::PeerRawPublicKey(_) => self.lacks_credential = false,
                Output::KeyingMaterial(..) => {}
                other => return Err(format!("unexpected {other:?}")),
            }
        }
    }

    /// Set the time. It answers with what was due before.
    fn set_time(&mut self, now: Duration) -> Result<(), String> {
        let now = START.checked_add(now).expect("a time");
        let handled = self.dtls.handle_timeout(now);
        self.poll()?;
        handled.map_err(|e| format!("dtls-rs: {e:?}"))
    }
}

impl Endpoint for DtlsRs {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String> {
        self.set_time(now)?;
        let handled = self.dtls.handle_packet(datagram);
        self.poll()?;
        handled.map_err(|e| format!("dtls-rs: {e:?}"))
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), String> {
        self.set_time(now)
    }

    fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop_front()
    }

    /// dtls-rs keeps the size that it started with. See `Refragment`.
    fn set_mtu(&mut self, _mtu: u16) {}

    fn is_connected(&self) -> bool {
        self.is_connected
    }

    fn send(&mut self, now: Duration, data: &[u8]) -> Result<(), String> {
        self.set_time(now)?;
        let sent = self.dtls.send_application_data(data);
        self.poll()?;
        let len = sent.map_err(|e| format!("dtls-rs: {e:?}"))?;
        (len == data.len())
            .then_some(())
            .ok_or("dtls-rs did not take all data".into())
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.received)
    }
}
