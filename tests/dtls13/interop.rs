//! DTLS 1.3 interop scenarios shared by every external peer.
//!
//! OpenSSL and WolfSSL can't be linked into the same test binary, so this file is
//! compiled into one binary per peer. Each peer implements [`Peer`] and calls
//! `interop_tests!`, which expands to the full list of scenarios. A scenario added
//! to that list runs against all peers.
//!
//! Tests that only make sense for one peer live next to its [`Peer`] impl.

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{
    CryptoProvider, Digest, HashAlgorithm, HmacProvider, SignatureAlgorithm, SignatureVerifier,
};
use dtls::{
    Config, ConfigBuilder, CryptoError, Dtls, DtlsCertificate, NamedGroup, ProtocolVersion,
    SrtpProfile,
};

use crate::common::{DrainedOutputs, drain_outputs};

const MESSAGES: &[&[u8]] = &[
    b"Message 1",
    b"Message 2",
    b"Message 3 is a bit longer",
    b"Message 4",
    b"Message 5 - the final one",
];

/// Declares one `#[test]` per shared scenario for the given [`Peer`].
macro_rules! interop_tests {
    ($peer:ty) => {
        $crate::interop::interop_tests! { @each $peer;
            client_handshake,
            client_handshake_auto,
            client_names_the_server,
            both_ends_with_algorithms_for_a_chain,
            client_data_exchange,
            client_bidirectional_data,
            client_multiple_messages,
            client_many_small_messages,
            client_retransmit_on_timeout,
            client_handshake_after_packet_loss,
            client_handshake_with_early_packet_loss,
            client_handles_duplicates,
            client_handles_out_of_order,
            client_recovers_from_corruption,
            client_small_mtu,
            #[ignore = "dtls-rs does not fragment application data by MTU"]
            client_large_data_fragmented,
            server_handshake,
            server_data_exchange,
            server_bidirectional_data,
            server_multiple_messages,
            server_many_small_messages,
            server_handshake_after_packet_loss,
            server_handshake_with_early_packet_loss,
            server_handles_duplicates,
            server_handles_out_of_order,
            server_recovers_from_corruption,
            server_small_mtu,
            peer_is_told_about_a_wrong_signature,
            peer_is_told_about_a_wrong_finished,
        }
    };
    (@each $peer:ty; $($(#[$attr:meta])* $name:ident,)*) => {
        $(
            #[test]
            $(#[$attr])*
            fn $name() {
                $crate::interop::$name::<$peer>();
            }
        )*
    };
}
pub(crate) use interop_tests;

/// A DTLS 1.3 implementation to test dtls-rs against.
pub trait Peer: Sized {
    /// What its error says when the alert `decrypt_error` has come.
    const DECRYPT_ERROR: &str;

    /// Create the endpoint with its own certificate. A client must have its first
    /// flight ready to poll.
    fn new(is_server: bool) -> Self;

    /// Create a server that acknowledges this name (RFC 6066, section 3), and takes no other.
    fn named(name: &'static str) -> Self;

    fn handle_receive(
        &mut self,
        packet: &[u8],
        events: &mut VecDeque<PeerEvent>,
    ) -> Result<(), String>;

    fn poll_datagram(&mut self) -> Option<Vec<u8>>;

    fn write(&mut self, data: &[u8]) -> Result<(), String>;
}

#[derive(Debug)]
pub enum PeerEvent {
    Connected,
    Data(Vec<u8>),
}

/// Alters the datagrams of one tick before they are delivered.
type Filter = Box<dyn FnMut(Vec<Vec<u8>>) -> Vec<Vec<u8>>>;

/// dtls-rs and a peer connected by an in-memory link.
///
/// Time only advances for dtls-rs, so it drives the retransmissions. The link repeats the ClientHello of a
/// peer, as nothing else does when its answer is lost (RFC 9147, section 3.1).
pub struct Link<P> {
    dtls_rs: Dtls,
    peer: P,
    now: Instant,
    to_peer: Filter,
    to_dtls_rs: Filter,
    dtls_rs_connected: bool,
    peer_connected: bool,
    dtls_rs_received: Vec<u8>,
    peer_received: Vec<u8>,
    max_dtls_rs_packet: usize,
    /// Every datagram delivered to dtls-rs.
    dtls_rs_datagrams: Vec<Vec<u8>>,
    /// The last flight of the peer, if it is a ClientHello.
    client_hello: Vec<Vec<u8>>,
}

impl<P: Peer> Link<P> {
    pub fn client(config: Arc<Config>) -> Self {
        Self::new(config, Dtls::new_13, P::new(true), true)
    }

    pub fn server(config: Arc<Config>) -> Self {
        Self::new(config, Dtls::new_13, P::new(false), false)
    }

    pub fn new(
        config: Arc<Config>,
        new_dtls_rs: fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, dtls::Error>,
        peer: P,
        dtls_rs_is_client: bool,
    ) -> Self {
        let _ = env_logger::try_init();

        let now = Instant::now();
        let cert = generate_self_signed_certificate().expect("dtls-rs certificate");
        let mut dtls_rs = new_dtls_rs(config, cert, now).expect("a certificate");
        dtls_rs.set_active(dtls_rs_is_client);

        Self {
            dtls_rs,
            peer,
            now,
            to_peer: Box::new(|packets| packets),
            to_dtls_rs: Box::new(|packets| packets),
            dtls_rs_connected: false,
            peer_connected: false,
            dtls_rs_received: Vec::new(),
            peer_received: Vec::new(),
            max_dtls_rs_packet: 0,
            dtls_rs_datagrams: Vec::new(),
            client_hello: Vec::new(),
        }
    }

    /// Handshake without loss.
    pub fn connect(&mut self) {
        for _ in 0..50 {
            self.tick();
            if self.is_connected() {
                break;
            }
            self.now += Duration::from_millis(10);
        }
        self.assert_connected();
    }

    /// Handshake with regular jumps in time that make dtls-rs retransmit, and a client.
    pub fn connect_with_retransmits(&mut self) {
        for i in 0..60 {
            self.tick();
            if self.is_connected() {
                break;
            }
            if i % 5 == 4 {
                self.now += Duration::from_secs(2);
                for packet in &self.client_hello {
                    self.dtls_rs.handle_packet(packet).expect("a ClientHello");
                }
            } else {
                self.now += Duration::from_millis(10);
            }
        }
        self.assert_connected();
    }

    /// Exchange datagrams until `done`, without triggering retransmissions.
    pub fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..50 {
            self.tick();
            if done(self) {
                return;
            }
            self.now += Duration::from_millis(10);
        }
    }

    /// Deliver what the peer has sent, then what dtls-rs sends in response.
    pub fn tick(&mut self) {
        self.dtls_rs
            .handle_timeout(self.now)
            .expect("dtls-rs timeout");

        let mut responses = self.drain_dtls_rs();

        let packets: Vec<_> = std::iter::from_fn(|| self.peer.poll_datagram()).collect();
        if let Some(first) = packets.first() {
            // A handshake record in epoch 0, with a ClientHello
            let is_hello = first[0] == 22 && first[3..5] == [0, 0] && first[13] == 1;
            self.client_hello = packets.clone();
            self.client_hello.retain(|_| is_hello);
        }
        for packet in (self.to_dtls_rs)(packets) {
            self.dtls_rs
                .handle_packet(&packet)
                .expect("dtls-rs receive");
            self.dtls_rs_datagrams.push(packet);
            responses.extend(self.drain_dtls_rs());
        }

        let responses = (self.to_peer)(responses);
        self.deliver_to_peer(&responses);
    }

    /// Collect dtls-rs's outputs and return its packets undelivered.
    fn drain_dtls_rs(&mut self) -> Vec<Vec<u8>> {
        let DrainedOutputs {
            packets,
            connected,
            app_data,
            ..
        } = drain_outputs(&mut self.dtls_rs);

        self.dtls_rs_connected |= connected;
        self.dtls_rs_received.extend(app_data.into_iter().flatten());
        for packet in &packets {
            self.max_dtls_rs_packet = self.max_dtls_rs_packet.max(packet.len());
        }
        packets
    }

    fn deliver_to_peer(&mut self, packets: &[Vec<u8>]) {
        let mut events = VecDeque::new();
        for packet in packets {
            let result = self.peer.handle_receive(packet, &mut events);
            result.expect("peer receive");
        }
        for event in events {
            match event {
                PeerEvent::Connected => self.peer_connected = true,
                PeerEvent::Data(data) => self.peer_received.extend(data),
            }
        }
    }

    /// Whether a datagram delivered to dtls-rs contained `bytes` in plaintext.
    #[allow(unused)] // Not every peer needs it.
    pub fn dtls_rs_was_sent(&self, bytes: &[u8]) -> bool {
        let mut datagrams = self.dtls_rs_datagrams.iter();
        datagrams.any(|datagram| datagram.windows(bytes.len()).any(|window| window == bytes))
    }

    /// Size of the largest datagram delivered to dtls-rs.
    #[allow(unused)] // Not every peer needs it.
    pub fn max_peer_packet(&self) -> usize {
        let sizes = self.dtls_rs_datagrams.iter().map(Vec::len);
        sizes.max().unwrap_or(0)
    }

    fn is_connected(&self) -> bool {
        self.dtls_rs_connected && self.peer_connected
    }

    fn assert_connected(&self) {
        assert!(self.dtls_rs_connected, "dtls-rs should be connected");
        assert!(self.peer_connected, "peer should be connected");
        assert_eq!(
            self.dtls_rs.protocol_version(),
            Some(ProtocolVersion::DTLS1_3)
        );
    }
}

// =============================================================================
// dtls-rs client <-> peer server
// =============================================================================

pub fn client_handshake<P: Peer>() {
    Link::<P>::client(build(config())).connect();
}

pub fn client_handshake_auto<P: Peer>() {
    let config = build(Config::builder().srtp_profiles(SrtpProfile::ALL));
    Link::new(config, Dtls::new_auto, P::new(true), true).connect();
}

pub fn client_names_the_server<P: Peer>() {
    let name = "server.example";
    for new in [Dtls::new_13, Dtls::new_auto] {
        let config = build(config().with_server_name(name));
        Link::new(config, new, P::named(name), true).connect();
    }
}

/// The peer reads the list in our ClientHello, or in our CertificateRequest.
pub fn both_ends_with_algorithms_for_a_chain<P: Peer>() {
    let listed = dtls::crypto::SignatureScheme::all();
    for is_client in [true, false] {
        for new in [Dtls::new_13, Dtls::new_auto] {
            let config = build(config().with_chain_signature_algorithms(listed));
            Link::new(config, new, P::new(is_client), is_client).connect();
        }
    }
}

pub fn client_data_exchange<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();
    check_dtls_rs_sends(&mut link, &[b"Hello from dtls-rs client!"]);
}

pub fn client_bidirectional_data<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();
    check_bidirectional_data(&mut link);
}

pub fn client_multiple_messages<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();
    check_dtls_rs_sends(&mut link, MESSAGES);
}

pub fn client_many_small_messages<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();

    let messages = small_messages();
    for message in &messages {
        link.dtls_rs.send_application_data(message).expect("send");
    }
    let expected = messages.concat();
    link.run_until(|link| link.peer_received.len() >= expected.len());

    assert_eq!(link.peer_received, expected);
}

pub fn client_retransmit_on_timeout<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));

    // Lose the initial ClientHello.
    link.dtls_rs.handle_timeout(link.now).expect("client start");
    let initial = link.drain_dtls_rs();
    assert!(!initial.is_empty(), "client should send ClientHello");

    link.now += Duration::from_secs(2);
    link.dtls_rs
        .handle_timeout(link.now)
        .expect("client timeout");
    let retransmit = link.drain_dtls_rs();
    assert_eq!(initial.len(), retransmit.len(), "same flight again");

    // The retransmitted flight alone must complete the handshake.
    link.deliver_to_peer(&retransmit);
    link.connect();
}

pub fn client_handshake_after_packet_loss<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.to_peer = drop_first(1);
    link.connect_with_retransmits();
}

pub fn client_handshake_with_early_packet_loss<P: Peer>() {
    let mut link = Link::<P>::client(build(config().flight_retries(8)));
    link.to_peer = drop_first(3);
    link.connect_with_retransmits();
}

pub fn client_handles_duplicates<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.to_peer = duplicate();
    link.to_dtls_rs = duplicate();
    link.connect();
}

pub fn client_handles_out_of_order<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();

    let mut packets = Vec::new();
    for message in [b"First ", b"Second", b"Third "] {
        link.dtls_rs.send_application_data(message).expect("send");
        packets.extend(link.drain_dtls_rs());
    }
    assert_eq!(packets.len(), 3, "one datagram per message");
    packets.reverse();
    link.deliver_to_peer(&packets);

    assert_eq!(link.peer_received, b"Third SecondFirst ");
}

pub fn client_recovers_from_corruption<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.to_peer = corrupt_first();
    link.connect_with_retransmits();
}

pub fn client_small_mtu<P: Peer>() {
    let mut link = Link::<P>::client(build(config().mtu(600)));
    link.connect();
    assert!(
        link.max_dtls_rs_packet <= 600,
        "{}",
        link.max_dtls_rs_packet
    );
}

/// dtls-rs only fragments handshake messages. Neither DTLS 1.2 nor 1.3 splits
/// application data into several records.
pub fn client_large_data_fragmented<P: Peer>() {
    let mut link = Link::<P>::client(build(config().mtu(300)));
    link.connect();

    let data = [0xAB; 1000];
    link.dtls_rs.send_application_data(&data).expect("send");
    let packets = link.drain_dtls_rs();
    link.deliver_to_peer(&packets);

    assert_eq!(link.peer_received, data);
    assert!(packets.len() >= 2, "data should span several packets");
}

// =============================================================================
// peer client <-> dtls-rs server
// =============================================================================

pub fn server_handshake<P: Peer>() {
    Link::<P>::server(build(config())).connect();
}

pub fn server_data_exchange<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();
    check_peer_sends(&mut link, &[b"Hello from the peer!"]);
}

pub fn server_bidirectional_data<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();
    check_bidirectional_data(&mut link);
}

pub fn server_multiple_messages<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();
    check_peer_sends(&mut link, MESSAGES);
}

pub fn server_many_small_messages<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();

    let messages = small_messages();
    for message in &messages {
        link.peer.write(message).expect("send");
    }
    let expected = messages.concat();
    link.run_until(|link| link.dtls_rs_received.len() >= expected.len());

    assert_eq!(link.dtls_rs_received, expected);
}

pub fn server_handshake_after_packet_loss<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.to_peer = drop_first(1);
    link.connect_with_retransmits();
}

pub fn server_handshake_with_early_packet_loss<P: Peer>() {
    let mut link = Link::<P>::server(build(
        Config::builder()
            .srtp_profiles(SrtpProfile::ALL)
            .flight_retries(8),
    ));
    link.to_peer = drop_first(3);
    link.connect_with_retransmits();
}

pub fn server_handles_duplicates<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.to_peer = duplicate();
    link.to_dtls_rs = duplicate();
    link.connect();
}

pub fn server_handles_out_of_order<P: Peer>() {
    // A small MTU spreads the server's flight over several datagrams.
    let mut link = Link::<P>::server(build(config().mtu(300)));
    let longest_flight = Rc::new(Cell::new(0));
    let longest = longest_flight.clone();
    link.to_peer = Box::new(move |mut packets| {
        longest.set(longest.get().max(packets.len()));
        packets.reverse();
        packets
    });
    link.connect_with_retransmits();
    assert!(longest_flight.get() > 1, "nothing was reordered");
}

pub fn server_recovers_from_corruption<P: Peer>() {
    let mut link = Link::<P>::server(build(
        Config::builder()
            .srtp_profiles(SrtpProfile::ALL)
            .flight_retries(8),
    ));
    link.to_peer = corrupt_first();
    link.connect_with_retransmits();
}

pub fn server_small_mtu<P: Peer>() {
    let mut link = Link::<P>::server(build(config().mtu(600)));
    link.connect();
    assert!(
        link.max_dtls_rs_packet <= 600,
        "{}",
        link.max_dtls_rs_packet
    );
}

// =============================================================================
// Shared checks and filters
// =============================================================================

/// A single classical key share, which keeps the ClientHello in one datagram.
/// WolfSSL doesn't answer a fragmented one.
fn config() -> ConfigBuilder {
    Config::builder()
        .srtp_profiles(SrtpProfile::ALL)
        .kx_groups(&[NamedGroup::X25519])
}

// =============================================================================
// What dtls-rs says when the peer has no right proof
// =============================================================================

/// Says of each signature that it is wrong, once a test wants that. The configuration checks the provider
/// before.
#[derive(Debug, Default)]
struct WrongSignature {
    is_on: AtomicBool,
}

impl SignatureVerifier for WrongSignature {
    fn verify_signature(
        &self,
        cert_der: &[u8],
        digest: &Digest,
        signature: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        if !self.is_on.load(Ordering::Relaxed) {
            let default = Config::default().crypto_provider().signature_verification;
            return default.verify_signature(cert_der, digest, signature, algorithm);
        }
        Err(CryptoError::SignatureVerificationFailed {
            signature: algorithm,
            hash: digest.algorithm(),
            group: NamedGroup::Secp256r1,
        })
    }

    fn check_public_key(&self, public_key: &[u8]) -> Result<(), CryptoError> {
        let default = Config::default().crypto_provider().signature_verification;
        default.check_public_key(public_key)
    }
}

/// HMAC as in the default provider, but the key of one Finished is another one (RFC 8446, section 4.4.4).
#[derive(Debug)]
struct WrongFinished {
    /// How many keys of a Finished come before that one.
    before: AtomicUsize,
}

impl HmacProvider for WrongFinished {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let default = Config::default().crypto_provider().hmac_provider;
        let len = default.hmac(hash, key, data, out)?;
        let label = b"dtls13finished";
        let is_finished = data.windows(label.len()).any(|bytes| bytes == label);
        if is_finished && self.before.fetch_sub(1, Ordering::Relaxed) == 0 {
            out[0] ^= 1;
        }
        Ok(len)
    }
}

/// The error of the peer, whose handshake dtls-rs refuses.
fn refused<P: Peer>(is_client: bool, config: Arc<Config>) -> String {
    let mut link = match is_client {
        true => Link::<P>::client(config),
        false => Link::<P>::server(config),
    };
    let mut events = VecDeque::new();
    for _ in 0..50 {
        let _ = link.dtls_rs.handle_timeout(link.now);
        let mut packets = link.drain_dtls_rs();
        while let Some(packet) = link.peer.poll_datagram() {
            let _ = link.dtls_rs.handle_packet(&packet);
            packets.extend(link.drain_dtls_rs());
        }
        for packet in packets {
            if let Err(error) = link.peer.handle_receive(&packet, &mut events) {
                assert!(!link.dtls_rs_connected);
                return error;
            }
        }
        link.now += Duration::from_millis(10);
    }
    panic!("the peer got no alert");
}

fn assert_decrypt_error<P: Peer>(error: &str) {
    assert!(error.contains(P::DECRYPT_ERROR), "{error}");
}

/// RFC 8446, section 4.4.3.
pub fn peer_is_told_about_a_wrong_signature<P: Peer>() {
    for is_client in [true, false] {
        let verifier: &WrongSignature = Box::leak(Box::default());
        let provider = CryptoProvider {
            signature_verification: verifier,
            ..Config::default().crypto_provider().clone()
        };
        let config = build(config().with_crypto_provider(provider));
        verifier.is_on.store(true, Ordering::Relaxed);
        assert_decrypt_error::<P>(&refused::<P>(is_client, config));
    }
}

/// RFC 8446, section 4.4.4. A client checks that of the server before it makes its own, and a server does
/// so after it.
pub fn peer_is_told_about_a_wrong_finished<P: Peer>() {
    for (is_client, before) in [(true, 0), (false, 1)] {
        let before = AtomicUsize::new(before);
        let provider = CryptoProvider {
            hmac_provider: Box::leak(Box::new(WrongFinished { before })),
            ..Config::default().crypto_provider().clone()
        };
        let config = build(config().with_crypto_provider(provider));
        assert_decrypt_error::<P>(&refused::<P>(is_client, config));
    }
}

fn build(builder: ConfigBuilder) -> Arc<Config> {
    Arc::new(builder.build().expect("valid config"))
}

/// Each message must arrive before the next one is sent.
fn check_dtls_rs_sends<P: Peer>(link: &mut Link<P>, messages: &[&[u8]]) {
    for message in messages {
        link.peer_received.clear();
        link.dtls_rs.send_application_data(message).expect("send");
        link.run_until(|link| !link.peer_received.is_empty());
        assert_eq!(&link.peer_received, message);
    }
}

fn check_peer_sends<P: Peer>(link: &mut Link<P>, messages: &[&[u8]]) {
    for message in messages {
        link.dtls_rs_received.clear();
        link.peer.write(message).expect("send");
        link.run_until(|link| !link.dtls_rs_received.is_empty());
        assert_eq!(&link.dtls_rs_received, message);
    }
}

fn check_bidirectional_data<P: Peer>(link: &mut Link<P>) {
    link.dtls_rs
        .send_application_data(b"Hello from dtls-rs!")
        .expect("dtls-rs send");
    link.peer.write(b"Hello from the peer!").expect("peer send");
    link.run_until(|link| !link.dtls_rs_received.is_empty() && !link.peer_received.is_empty());

    assert_eq!(link.dtls_rs_received, b"Hello from the peer!");
    assert_eq!(link.peer_received, b"Hello from dtls-rs!");
}

fn small_messages() -> Vec<Vec<u8>> {
    (0..100).map(|i| format!("M{i}").into_bytes()).collect()
}

fn drop_first(mut count: usize) -> Filter {
    Box::new(move |mut packets| {
        let dropped = count.min(packets.len());
        count -= dropped;
        packets.split_off(dropped)
    })
}

fn duplicate() -> Filter {
    Box::new(|packets| packets.into_iter().flat_map(|p| [p.clone(), p]).collect())
}

fn corrupt_first() -> Filter {
    let mut corrupted = false;
    Box::new(move |mut packets| {
        if corrupted {
            return packets;
        }
        if let Some(packet) = packets.iter_mut().find(|p| p.len() > 20) {
            packet[15] ^= 0xFF;
            packet[16] ^= 0xFF;
            corrupted = true;
        }
        packets
    })
}
