use core::fmt;

use crate::dtls12::Client;
use crate::{Arc, Config, Credentials, Error, Instant};
use crate::{MaxFragmentLength, Output, ReceivedAlert, Session};

/// Sans-IO DTLS 1.2 client that never becomes a server or speaks DTLS 1.3.
///
/// It does what [`Dtls::new_12_psk`](crate::Dtls::new_12_psk) or
/// [`Dtls::new_12_with_credentials`](crate::Dtls::new_12_with_credentials) does after
/// `set_active(true)`, and is driven the same way. A [`Dtls`](crate::Dtls)
/// can become any role and version, so a program with one contains all of
/// them. A program with only this type leaves out the servers and DTLS 1.3,
/// which matters to a device with little flash. One that never calls
/// [`with_credentials`](Self::with_credentials) also leaves out what only certificates and raw
/// public keys need. A [`CryptoProvider`](crate::crypto::CryptoProvider) with only the needed
/// algorithms leaves out more.
///
/// [`ConfigBuilder::max_queue_rx_bytes`](crate::ConfigBuilder::max_queue_rx_bytes)
/// limits the memory that forged packets can take.
pub struct Dtls12Client {
    client: Client,
}

/// A [`Dtls12Client`] by the name for one with pre-shared keys.
pub type PskClient = Dtls12Client;

impl Dtls12Client {
    /// Create a new client with a pre-shared key that draws nothing from the provider's
    /// [`secure_random`](crate::crypto::CryptoProvider::secure_random), which has to be a `static`.
    ///
    /// All its random values come from a generator with this seed. That goes for its part of a key
    /// exchange too if the provider's groups have
    /// [`start_exchange_with_rng`](crate::crypto::SupportedKxGroup::start_exchange_with_rng), as those
    /// of RustCrypto do. With aws-lc-rs the keys of an exchange, as with
    /// `ECDHE_PSK_CHACHA20_POLY1305_SHA256`, always come from the generator of aws-lc-rs itself,
    /// and not from the seed.
    ///
    /// Once the handshake is over, the generator takes a new seed from its own output. The client does
    /// not wipe the caller's copy of the seed.
    ///
    /// The seed has to be from a cryptographically secure source, be new for each client, and
    /// stay secret. [`ConfigBuilder::dangerously_set_rng_seed`](crate::ConfigBuilder::dangerously_set_rng_seed)
    /// has no effect on it. Otherwise it is as [`new`](Self::new).
    pub fn with_random_seed(config: Arc<Config>, seed: [u8; 32], now: impl Into<Instant>) -> Self {
        Self::check(&config);
        Dtls12Client {
            client: Client::new_psk_with_seed(config, seed, now.into()),
        }
    }

    /// Create a new client with raw public keys (RFC 7250) or certificates, and a random source of its
    /// own. The handshake starts with the first [`handle_timeout`](Self::handle_timeout).
    ///
    /// The seed is as with [`with_random_seed`](Self::with_random_seed), and so is what the key
    /// exchange draws from it. Signatures are the provider's: those of RustCrypto need no random
    /// numbers (RFC 6979).
    ///
    /// The errors are those of
    /// [`Dtls::new_12_with_credentials`](crate::Dtls::new_12_with_credentials).
    pub fn with_credentials(
        config: Arc<Config>,
        credentials: Credentials,
        seed: [u8; 32],
        now: impl Into<Instant>,
    ) -> Result<Self, Error> {
        let client = Client::with_credentials_and_seed(config, credentials, seed, now.into())?;
        Ok(Dtls12Client { client })
    }

    /// Create a new client with a pre-shared key. The handshake starts with the first
    /// [`handle_timeout`](Self::handle_timeout).
    ///
    /// Panics if `config` has no PSK identity, which
    /// [`ConfigBuilder::with_psk_client`](crate::ConfigBuilder::with_psk_client)
    /// sets.
    pub fn new(config: Arc<Config>, now: impl Into<Instant>) -> Self {
        Self::check(&config);
        Dtls12Client {
            client: Client::new_psk(config, now.into()),
        }
    }

    fn check(config: &Config) {
        assert!(
            config.psk_identity().is_some(),
            "Dtls12Client::new requires a PSK client configuration; \
             set one via ConfigBuilder::with_psk_client"
        );
    }

    /// Process an incoming DTLS datagram.
    ///
    /// See [`Dtls::handle_packet`](crate::Dtls::handle_packet).
    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.client.handle_packet(packet)
    }

    /// Poll for pending output. Continue until [`Output::Timeout`].
    ///
    /// See [`Dtls::poll_output`](crate::Dtls::poll_output).
    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        self.client.poll_output(buf)
    }

    /// Take the oldest alert of the server that nobody has taken.
    ///
    /// See [`Dtls::poll_alert`](crate::Dtls::poll_alert).
    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.client.poll_alert()
    }

    /// Handle time-based events such as retransmission timers.
    ///
    /// See [`Dtls::handle_timeout`](crate::Dtls::handle_timeout).
    pub fn handle_timeout(&mut self, now: impl Into<Instant>) -> Result<(), Error> {
        self.client.handle_timeout(now.into())
    }

    /// Send application data, after the handshake if that is not done yet.
    ///
    /// Returns the number of bytes accepted, which is all of them. See
    /// [`Dtls::send_application_data`](crate::Dtls::send_application_data).
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.client.send_application_data(data).map(|()| data.len())
    }

    /// The most content that a record has in this session, if the server has agreed to a size.
    ///
    /// See [`Dtls::max_fragment_length`](crate::Dtls::max_fragment_length).
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.client.max_fragment_length()
    }

    /// The protocol that the two have agreed to speak over this session.
    ///
    /// See [`Dtls::alpn_protocol`](crate::Dtls::alpn_protocol).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.client.alpn_protocol()
    }

    /// The session, for [`resume`](Self::resume) of the next client.
    ///
    /// See [`Dtls::session`](crate::Dtls::session).
    pub fn session(&self) -> Option<Session> {
        self.client.session()
    }

    /// Ask the server to go on with this session, in place of a full handshake. To be called before the first
    /// [`handle_timeout`](Self::handle_timeout).
    ///
    /// See [`Dtls::resume`](crate::Dtls::resume).
    pub fn resume(&mut self, session: &Session) -> bool {
        self.client.resume(session)
    }

    /// Whether this connection goes on with a session of an earlier one.
    ///
    /// See [`Dtls::is_resumed`](crate::Dtls::is_resumed).
    pub fn is_resumed(&self) -> bool {
        self.client.is_resumed()
    }

    /// The most application data that goes in one datagram of this size.
    ///
    /// See [`Dtls::max_data_in`](crate::Dtls::max_data_in).
    pub fn max_data_in(&self, datagram: usize) -> Option<usize> {
        self.client.max_data_in(datagram)
    }

    /// Change the [`mtu`](crate::ConfigBuilder::mtu) of this session.
    ///
    /// See [`Dtls::set_mtu`](crate::Dtls::set_mtu).
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        self.client.set_mtu(mtu)
    }

    /// End the session with a fatal alert that has this description.
    ///
    /// See [`Dtls::close_with_alert`](crate::Dtls::close_with_alert).
    pub fn close_with_alert(&mut self, description: u8) -> Result<(), Error> {
        self.client.close_with_alert(description)
    }

    /// Initiate graceful shutdown by sending a `close_notify` alert.
    ///
    /// See [`Dtls::close`](crate::Dtls::close).
    pub fn close(&mut self) -> Result<(), Error> {
        self.client.close()
    }

    /// Whether the connection has ended with output still left to poll.
    ///
    /// See [`Dtls::is_closing`](crate::Dtls::is_closing).
    pub fn is_closing(&self) -> bool {
        self.client.is_closing()
    }

    /// Whether the connection has ended and nothing is left to poll.
    ///
    /// See [`Dtls::is_closed`](crate::Dtls::is_closed).
    pub fn is_closed(&self) -> bool {
        self.client.is_closed()
    }
}

impl fmt::Debug for Dtls12Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dtls12Client")
            .field("state", &self.client.state_name())
            .finish()
    }
}
