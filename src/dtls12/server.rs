// DTLS Server Handshake Flow:
//
// 1. Client sends ClientHello (maybe without cookie)
// 2. If cookie missing/invalid, Server sends HelloVerifyRequest (stateless cookie)
//    - Client resends ClientHello with cookie
// 3. Server sends ServerHello, Certificate, ServerKeyExchange,
//    CertificateRequest (required), ServerHelloDone
// 4. Client sends Certificate (required when requested), ClientKeyExchange,
//    CertificateVerify (if client cert), ChangeCipherSpec, Finished
// 5. Server verifies Finished, then sends ChangeCipherSpec, Finished
// 6. Handshake complete, application data can flow
//
// This implementation mirrors the client structure and ordering for a DTLS server.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem;
use core::ops::Range;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use crate::Instant;
use crate::alert::ReceivedAlert;
use crate::buffer::{Buf, ToBuf};
use crate::client_hello::{HANDSHAKE_FAILURE, VerifiedClientHello, compute_cookie, verify_cookie};
use crate::crypto::SrtpProfile;
use crate::dtls12::Client;
use crate::dtls12::auth::{CertificateAuth, Refusal, proof_alert};
use crate::dtls12::client::LocalEvent;
use crate::dtls12::context::{AuthMode, PreSharedKey};
use crate::dtls12::engine::Engine;
use crate::dtls12::message::PskParams;
use crate::dtls12::message::SignatureAndHashAlgorithm;
use crate::dtls12::message::{Body, CertificateRequest, CertificateTypeVec, Dtls12CipherSuite};
use crate::dtls12::message::{ClientCertificateType, CompressionMethod, ContentType};
use crate::dtls12::message::{CurveType, DistinguishedName, ExchangeKeys, ExtensionType};
use crate::dtls12::message::{HashAlgorithm, HelloVerifyRequest, KeyExchangeAlgorithm};
use crate::dtls12::message::{MessageType, NamedGroup, NamedGroupVec, ProtocolVersion, Random};
use crate::dtls12::message::{SelectedTypes, ServerHello, SessionId, SignatureAlgorithm};
use crate::dtls12::message::{SignatureAndHashAlgorithmVec, SrtpProfileId, parse_host_name};
use crate::failure::ILLEGAL_PARAMETER;
use crate::records::MAX_CONTENT;
use crate::sync::Arc;
use crate::timer::Timeout;
use crate::{Config, Credentials, CryptoError, Error, Output, SeededRng};

/// Length of the random dummy PSK used when identity resolution fails.
/// Fixed so handshake timing does not leak the failure, and long enough
/// that a coincidental match with a real 32-byte PSK is cryptographically
/// impossible.
const DUMMY_PSK_LEN: usize = 32;

/// DTLS server
pub struct Server {
    /// Current server state.
    state: State,

    /// Engine in common between server and client.
    engine: Engine,

    /// Storage for extension data
    extension_data: Buf,

    /// Client's offered supported_groups (if any)
    client_supported_groups: Option<NamedGroupVec>,

    /// Client's offered signature_algorithms (if any)
    client_signature_algorithms: Option<SignatureAndHashAlgorithmVec>,

    /// The name of the server that the client wants, if it said so
    server_name: Option<String>,

    /// Client random. Set by ClientHello.
    client_random: Option<Random>,

    /// Client certificates, or its raw public key
    client_certificates: Vec<Buf>,

    /// What the verifier calls the client, until it has shown its private key
    peer_name: Option<String>,

    /// Buffer for defragmenting handshakes
    defragment_buffer: Buf,

    /// The last now we seen
    last_now: Instant,

    /// Events we are to emit from this Server.
    local_events: VecDeque<LocalEvent>,

    /// Data that is sent before we are connected.
    queued_data: Vec<Buf>,
}

/// What the server is at. A step takes its state by value and gives the next one, so a handshake that has
/// failed has no state to go on with.
enum State {
    AwaitHello(AwaitHello),
    AwaitKeyExchange(AwaitKeyExchange),
    /// With a cipher suite that has a certificate or a raw public key
    WithCertificate(Hs, CertificateStep),
    AwaitCertificateVerify(AwaitCertificateVerify),
    AwaitFinished(AwaitFinished),
    Finishing(Finishing),
    Open(Authenticated),
    /// With what is known of the client, if the handshake was complete
    Closed(Option<Authenticated>),
}

/// What comes of a step.
enum Step {
    /// The next state may have something to do at once.
    Ready(State),
    /// Nothing more happens before something else has come.
    Waiting(State),
}

/// Why the handshake ends.
struct Failure {
    error: Error,
    /// The alert for the client, where the place that fails knows it better than the table of errors
    alert: Option<u8>,
}

/// Nothing of a client has been taken yet.
struct AwaitHello {
    /// Ours. Drawn when it is needed first
    random: Option<Random>,
    /// Cookie secret for HMAC, drawn per-server instance
    cookie_secret: Option<[u8; 32]>,
    /// Whether this server has DTLS 1.3 too, which its random then says
    has_dtls13: bool,
}

/// What the hellos have settled.
struct Hs {
    suite: Dtls12CipherSuite,
    client_random: Random,
    server_random: Random,
    srtp_profile: Option<SrtpProfile>,
}

/// What only our ServerHello says.
struct Answer {
    certificate_types: SelectedTypes,
    encrypt_then_mac: bool,
    renegotiation_info: bool,
    point_formats: bool,
}

/// How a pre-shared key makes the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exchange {
    Psk,
    EcdhePsk,
}

/// Our flight with a pre-shared key has gone.
struct AwaitKeyExchange {
    hs: Hs,
    exchange: Exchange,
}

/// The client has named its key, and nobody has looked for it yet.
struct NeedsPsk {
    hs: Hs,
    identity: Range<usize>,
    /// The share of the client, with ECDHE
    public_key: Option<Range<usize>>,
}

/// The master secret is there, and the keys are made of it. The secret itself is with the cryptography that
/// a client has too.
struct Master(());

/// The client has shown a certificate or a raw public key that was accepted, and not yet that it has the
/// private key.
struct AwaitCertificateVerify {
    hs: Hs,
    master: Master,
}

/// Who the client says it is. It counts for nothing without [`RightFinished`].
enum Claim {
    /// It has named a key that we know.
    Psk(Vec<u8>),
    /// It has named one that we do not know.
    UnknownPsk,
    /// It has the private key of a certificate or a raw public key that was accepted. With what the
    /// verifier calls it.
    Certificate(Option<String>),
    /// We have not asked.
    NotAsked,
}

/// The Finished of the client is over the same handshake and by the same master secret as ours. Only
/// [`check_finished`] makes one.
struct RightFinished(());

/// There are keys, and all that is left to come is ChangeCipherSpec and Finished.
struct AwaitFinished {
    hs: Hs,
    master: Master,
    claim: Claim,
    /// Whether ChangeCipherSpec has come, so that only what is protected is read
    reads_protected: bool,
}

/// All of the client is right. The handshake is over once our last flight is made.
struct Finishing {
    hs: Hs,
    client: Authenticated,
}

/// Who the client is. Only [`Claim::settle`] makes one.
struct Authenticated {
    psk_identity: Option<Vec<u8>>,
    name: Option<String>,
}

/// Where a handshake with a certificate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertificateStep {
    SendCertificate,
    SendServerKeyExchange,
    SendCertificateRequest,
    SendServerHelloDone,
    AwaitCertificate,
    AwaitClientKeyExchange,
}

impl<E: Into<Error>> From<E> for Failure {
    fn from(error: E) -> Self {
        Failure {
            error: error.into(),
            alert: None,
        }
    }
}

impl Failure {
    fn with_alert(alert: u8, error: impl Into<Error>) -> Self {
        Failure {
            error: error.into(),
            alert: Some(alert),
        }
    }

    /// The key exchange cannot go on. A share that is no key is the fault of the peer (RFC 8422, section
    /// 5.11), and the same error is of its certificate elsewhere.
    fn of_key_share(error: CryptoError) -> Self {
        match error {
            CryptoError::InvalidPublicKey(_) => Self::with_alert(ILLEGAL_PARAMETER, error),
            _ => error.into(),
        }
    }
}

impl Server {
    /// Create a new DTLS server
    pub fn new(config: Arc<Config>, certificate: crate::DtlsCertificate, now: Instant) -> Server {
        let auth = CertificateAuth::new(certificate, &config, "Server");
        let auth = AuthMode::Certificate(Box::new(auth));
        let engine = Engine::new(config, auth);
        Self::new_with_engine(engine, now)
    }

    /// Create a new DTLS server with credentials that say whom to trust.
    pub fn with_credentials(
        config: Arc<Config>,
        credentials: Credentials,
        now: Instant,
    ) -> Result<Server, Error> {
        let auth = CertificateAuth::with_credentials(credentials, &config)?;
        let engine = Engine::new(config, AuthMode::Certificate(Box::new(auth)));
        Ok(Self::new_with_engine(engine, now))
    }

    /// Create a new PSK-only DTLS server (no certificate).
    pub fn new_psk(config: Arc<Config>, now: Instant) -> Server {
        let engine = Engine::new(config, AuthMode::Psk);
        Self::new_with_engine(engine, now)
    }

    pub(crate) fn new_with_engine(mut engine: Engine, now: Instant) -> Server {
        engine.set_client(false);
        // Preserve the seeded sequence while deferring provider draws until needed.
        let cookie_secret = engine.rng.seeded_bytes();

        let extension_data = engine.pop_buffer();
        let defragment_buffer = Buf::new();

        Server {
            state: State::AwaitHello(AwaitHello {
                random: None,
                cookie_secret,
                has_dtls13: false,
            }),
            engine,
            extension_data,
            client_supported_groups: None,
            client_signature_algorithms: None,
            client_random: None,
            server_name: None,
            client_certificates: Vec::with_capacity(3),
            peer_name: None,
            defragment_buffer,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
        }
    }

    /// The signature algorithms that a CertificateRequest lists: those of the client that we have, or all
    /// that we have if there are none.
    fn requested_signature_algorithms(&self) -> SignatureAndHashAlgorithmVec {
        let ours = self.engine.crypto_context().signature_algorithms();
        let theirs = self.client_signature_algorithms.as_ref();
        let both = select_certificate_request_sig_algs(theirs, &ours);
        if both.is_empty() { ours } else { both }
    }

    pub fn into_client(self) -> Client {
        Client::new_with_engine(self.engine, self.last_now)
    }

    /// Whether this server, which takes DTLS 1.2, has 1.3 too. To be said before anything else happens.
    pub fn set_has_dtls13(&mut self, has_dtls13: bool) {
        if let State::AwaitHello(state) = &mut self.state {
            state.has_dtls13 = has_dtls13;
        }
    }

    pub fn set_handshake_deadline(&mut self, deadline: Timeout) {
        self.engine.set_handshake_deadline(deadline);
    }

    pub(crate) fn state_name(&self) -> &'static str {
        self.state.name()
    }

    /// The name of the server that the client wants, if it said so.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn is_closing(&self) -> bool {
        matches!(self.state, State::Closed(_)) && !self.is_closed()
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed(_))
            && self.local_events.is_empty()
            && !self.engine.has_pending_close_output()
    }

    /// The client, once it has proved who it is. It stays known after the session.
    fn authenticated(&self) -> Option<&Authenticated> {
        match &self.state {
            State::Open(client) | State::Closed(Some(client)) => Some(client),
            _ => None,
        }
    }

    /// What the verifier calls the peer, once the peer has proved who it is.
    pub fn peer_name(&self) -> Option<&str> {
        self.authenticated()?.name.as_deref()
    }

    /// The identity of the client's pre-shared key, once the client has proved that it has the key.
    pub fn peer_psk_identity(&self) -> Option<&[u8]> {
        self.authenticated()?.psk_identity.as_deref()
    }

    /// The random of the client, once its hello was taken.
    pub fn client_random(&self) -> Option<Random> {
        self.client_random
    }

    /// Start with a hello whose cookie was checked before this server was made.
    pub fn handle_client_hello(
        &mut self,
        hello: &VerifiedClientHello,
        now: Instant,
    ) -> Result<(), Error> {
        let not_taken = Error::InvalidState(crate::InvalidStateError::ClientHelloNotTaken);
        if !matches!(self.state, State::AwaitHello(_)) || self.engine.has_input() {
            return Err(not_taken);
        }
        self.handle_timeout(now)?;
        self.engine.stop_awaiting_cookie(0);
        self.engine
            .continue_after_verify_requests(hello.message_seq());
        self.handle_packet(hello.record())?;
        if matches!(self.state, State::AwaitHello(_)) {
            return Err(not_taken);
        }
        Ok(())
    }

    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        if self.engine.has_ended() {
            return Ok(());
        }
        let result = self.take_packet(packet);
        self.end_if_failed(result)
    }

    /// An error of the handshake or of the peer ends the session.
    fn end_if_failed(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        let result = result.map_err(|error| self.engine.fail(error));
        if self.engine.has_ended() {
            self.end();
        }
        result
    }

    fn end(&mut self) {
        self.state = match self.take_state() {
            State::Open(client) => State::Closed(Some(client)),
            State::Closed(client) => State::Closed(client),
            _ => State::Closed(None),
        };
    }

    /// Without its state, the session is closed until it gets the next one.
    fn take_state(&mut self) -> State {
        mem::replace(&mut self.state, State::Closed(None))
    }

    fn take_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.ensure_random()?;
        let Some(mut datagram) = self.engine.begin_datagram(packet) else {
            return Ok(());
        };
        loop {
            while self.engine.take_record(&mut datagram, self.last_now)? {
                self.make_progress()?;
            }
            match self.engine.next_datagram(datagram) {
                Some(waiting) => datagram = waiting,
                None => return Ok(()),
            }
        }
    }

    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.engine.poll_alert()
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        if let Some(event) = self.local_events.pop_front() {
            match event.into_output(buf, &self.client_certificates) {
                Ok(output) => return output,
                Err((event, needed)) => {
                    self.local_events.push_front(event);
                    return Output::BufferTooSmall { needed };
                }
            }
        }
        match self.engine.poll_output(buf, self.last_now) {
            // There is room now for what is left.
            Output::Timeout(_)
                if matches!(self.state, State::Open(_)) && !self.queued_data.is_empty() =>
            {
                Output::Timeout(self.last_now)
            }
            output => output,
        }
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        if self.engine.has_ended() {
            return Ok(());
        }
        let result = self.take_timeout(now);
        self.end_if_failed(result)
    }

    fn take_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.ensure_random()?;
        self.engine.handle_timeout(now)?;
        self.make_progress()
    }

    fn ensure_random(&mut self) -> Result<(), Error> {
        let State::AwaitHello(state) = &mut self.state else {
            return Ok(());
        };
        if state.random.is_none() {
            let rng = &mut self.engine.rng;
            state.random = Some(match state.has_dtls13 {
                true => Random::with_downgrade(rng)?,
                false => Random::new_with_time(self.last_now, rng)?,
            });
        }
        Ok(())
    }

    /// Send application data when the server is in the Running state
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if matches!(self.state, State::Closed(_)) {
            return Err(Error::ConnectionClosed);
        }

        if data.len() > MAX_CONTENT {
            return Err(Error::RecordTooLarge);
        }

        if !matches!(self.state, State::Open(_)) {
            self.queued_data.push(data.to_buf());
            return Ok(());
        }

        self.engine.send_queued_data(&mut self.queued_data)?;
        self.engine.send_data(data)
    }

    /// Initiate graceful shutdown by sending a `close_notify` alert.
    pub fn close(&mut self) -> Result<(), Error> {
        if matches!(self.state, State::Closed(_)) {
            return Ok(());
        }
        if !matches!(self.state, State::Open(_)) {
            self.engine.abort();
            self.end();
            return Ok(());
        }
        self.engine.send_queued_data(&mut self.queued_data)?;
        self.engine.create_record(ContentType::Alert, 1, |body| {
            body.push(1); // level: warning
            body.push(0); // description: close_notify
        })?;
        self.engine.note_closed();
        self.end();
        Ok(())
    }

    /// Let the states run until they wait, and send what they have to say.
    fn make_progress(&mut self) -> Result<(), Error> {
        self.run_states()?;
        self.engine.send_flight()
    }

    fn run_states(&mut self) -> Result<(), Error> {
        loop {
            let before = self.state.name();
            let is_ready = match self.take_state() {
                // These two stay as they are if there is no room to send.
                State::Finishing(state) => {
                    if let Err(error) = self.engine.send_flight() {
                        self.state = State::Finishing(state);
                        return Err(error);
                    }
                    self.state = State::Open(state.complete(self));
                    true
                }
                State::Open(client) => {
                    self.state = State::Open(client);
                    return self.serve_application();
                }
                State::Closed(client) => {
                    self.state = State::Closed(client);
                    return Ok(());
                }
                state => match state.next(self) {
                    Ok(Step::Ready(state)) => {
                        self.state = state;
                        true
                    }
                    Ok(Step::Waiting(state)) => {
                        self.state = state;
                        false
                    }
                    Err(Failure { error, alert: None }) => return Err(error),
                    Err(Failure {
                        error,
                        alert: Some(alert),
                    }) => return Err(self.engine.end_session(alert, error)),
                },
            };
            if !is_ready {
                return Ok(());
            }
            trace!("{} -> {}", before, self.state.name());
        }
    }

    /// The handshake is over.
    fn serve_application(&mut self) -> Result<(), Error> {
        if self.engine.close_notify_received() {
            // RFC 5246 §7.2.1: respond with a reciprocal close_notify and
            // close down immediately, discarding any pending writes.
            self.engine.discard_pending_writes()?;
            self.engine.create_record(ContentType::Alert, 1, |body| {
                body.push(1); // level: warning
                body.push(0); // description: close_notify
            })?;
            self.engine.note_closed();
            self.end();
            return Ok(());
        }

        // Now send any application data that was queued before we were connected.
        match self.engine.send_queued_data(&mut self.queued_data) {
            // The rest goes once there is room.
            Ok(()) | Err(Error::TransmitQueueFull) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            State::AwaitHello(_) => "AwaitClientHello",
            State::AwaitKeyExchange(_) => "AwaitClientKeyExchange",
            State::WithCertificate(_, step) => step.name(),
            State::AwaitCertificateVerify(_) => "AwaitCertificateVerify",
            State::AwaitFinished(state) if !state.reads_protected => "AwaitChangeCipherSpec",
            State::AwaitFinished(_) => "AwaitFinished",
            State::Finishing(_) => "CompleteHandshake",
            State::Open(_) => "AwaitApplicationData",
            State::Closed(_) => "Closed",
        }
    }

    fn next(self, server: &mut Server) -> Result<Step, Failure> {
        match self {
            State::AwaitHello(state) => state.next(server),
            State::AwaitKeyExchange(state) => state.next(server),
            State::WithCertificate(hs, step) => step.next(hs, server),
            State::AwaitCertificateVerify(state) => state.next(server),
            State::AwaitFinished(state) => state.next(server),
            State::Finishing(_) | State::Open(_) | State::Closed(_) => Ok(Step::Waiting(self)),
        }
    }
}

impl AwaitHello {
    #[inline(never)]
    fn next(mut self, server: &mut Server) -> Result<Step, Failure> {
        let maybe = server
            .engine
            .next_handshake(MessageType::ClientHello, &mut server.defragment_buffer)?;

        let Some(handshake) = maybe else {
            return Ok(Step::Waiting(State::AwaitHello(self)));
        };

        let Body::ClientHello(ch) = handshake.body else {
            unreachable!()
        };

        server.engine.answer_client_hello();

        if let Some(version) = ch.version_without_dtls12() {
            server.engine.abort_with_version(version);
            let error = crate::SecurityError::UnsupportedClientVersion(version);
            return Err(error.into());
        }

        // Enforce Null compression only (client must offer it)
        let has_null = ch.compression_methods.contains(&CompressionMethod::Null);
        if !has_null {
            return Err(crate::SecurityError::UnsupportedClientCompression.into());
        }

        trace!(
            "ClientHello: cookie_len={}, offered_suites={}",
            ch.cookie.len(),
            ch.cipher_suites.len()
        );

        // One that was verified before this server was made has its cookie from there.
        let needs_cookie = server.engine.awaits_cookie();
        let client_random = ch.random;
        let message_seq = handshake.header.message_seq;
        let hmac_provider = server.engine.config().crypto_provider().hmac_provider;
        let retry_cookie = if needs_cookie {
            let secret = server_cookie_secret(&mut self.cookie_secret, &mut server.engine.rng)?;
            let body = &server.defragment_buffer;
            // This server has one client, and does not know its address.
            if verify_cookie(hmac_provider, &secret, &[], body, &ch.cookie) {
                None
            } else {
                Some(compute_cookie(hmac_provider, &secret, &[], body)?)
            }
        } else {
            None
        };

        if let Some(cookie) = retry_cookie {
            debug!("Invalid/missing cookie; sending HelloVerifyRequest");

            // RFC 6347 4.2.1: The server_version field in the HelloVerifyRequest
            // message MUST be set to DTLS 1.0
            let request = HelloVerifyRequest::new(ProtocolVersion::DTLS1_0, cookie);
            server.engine.send_verify_request(message_seq, &request)?;
            return Ok(Step::Waiting(State::AwaitHello(self)));
        }

        trace!("Accepted ClientHello cookie; proceeding with handshake");
        let hello_bytes = server.defragment_buffer.len();
        server.engine.stop_awaiting_cookie(hello_bytes);

        if ch.lacks_uncompressed_points() {
            let error = crate::SecurityError::UncompressedPointFormatMissing;
            return Err(error.into());
        }

        // Suites that do an ECDHE exchange are only usable with a group in common
        // with the client (RFC 8422 §5.1); otherwise a later suite may still work.
        let has_common_group =
            negotiate_named_group(server.engine.config(), ch.supported_groups()).is_ok();

        // Suites with a certificate or key are only usable with a type of it in common with the
        // client (RFC 7250, section 4.2). Otherwise one with a pre-shared key may still work.
        let ask_client = server.engine.config().require_client_certificate();
        let certificate_types = server
            .engine
            .crypto_context_mut()
            .certificate_auth_mut()
            .map(|auth| auth.choose_types(ch.certificate_types(), ask_client));
        let has_common_type = !matches!(certificate_types, Some(Err(_)));

        // Client offered suites; we pick per client order intersecting allowed and server key compatibility.
        // One with CBC is only taken if there is no other, whatever the client prefers.
        let mut selected: Option<Dtls12CipherSuite> = None;
        for s in ch.cipher_suites.iter() {
            if s.is_cbc() && selected.is_some() {
                continue;
            }
            let is_allowed = server.engine.is_cipher_suite_allowed(*s);
            let is_compatible = server
                .engine
                .crypto_context()
                .is_cipher_suite_compatible(*s);
            let has_usable_kx = !s.has_ecc() || has_common_group;
            let has_usable_type = s.is_psk() || has_common_type;
            if is_allowed && is_compatible && has_usable_kx && has_usable_type {
                selected = Some(*s);
                if !s.is_cbc() {
                    break;
                }
            }
        }

        let Some(cs) = selected else {
            if let Some(Err(refusal)) = certificate_types {
                return Err(Failure::with_alert(refusal.alert, refusal.error));
            }
            // RFC 5246, section 7.4.1.3.
            let error = crate::SecurityError::NoMutuallyAcceptableCipherSuite;
            return Err(Failure::with_alert(HANDSHAKE_FAILURE, error));
        };

        // The answers of RFC 7250 only belong in a hello that comes before a certificate or key.
        let certificate_types = match certificate_types {
            Some(Ok(types)) if !cs.is_psk() => types,
            _ => SelectedTypes::default(),
        };

        server.engine.set_cipher_suite(cs);
        let point_formats = cs.has_ecc() && ch.has_point_formats();
        server.client_random = Some(client_random);

        // RFC 7366, section 3: only a suite with CBC has it.
        #[cfg(feature = "cbc")]
        let encrypt_then_mac = cs.is_cbc()
            && ch
                .extensions
                .iter()
                .any(|ext| ext.extension_type == ExtensionType::EncryptThenMac);
        #[cfg(not(feature = "cbc"))]
        let encrypt_then_mac = false;
        #[cfg(feature = "cbc")]
        let crypto_context = server.engine.crypto_context_mut();
        #[cfg(feature = "cbc")]
        crypto_context.set_encrypt_then_mac(encrypt_then_mac);

        debug!("Selected cipher suite: {:?}", cs);

        let client_offers_ems = ch
            .extensions
            .iter()
            .any(|ext| ext.extension_type == ExtensionType::ExtendedMasterSecret);
        let client_srtp_profiles = ch.srtp_profiles();
        let client_supported_groups = ch.supported_groups().cloned();
        let client_signature_algorithms = ch.signature_algorithms().cloned();

        // EMS is mandatory
        if !client_offers_ems {
            return Err(crate::SecurityError::ExtendedMasterSecretNotNegotiated.into());
        }

        let renegotiation_info = ch.asks_for_renegotiation_info(&server.defragment_buffer)?;

        // Select a shared SRTP profile in the server's configured or default order.
        let mut srtp_profile: Option<SrtpProfile> = None;
        if let Some(profiles) = client_srtp_profiles {
            for &preferred in server.engine.config().effective_srtp_profiles() {
                if profiles.iter().any(|pid| preferred == (*pid).into()) {
                    srtp_profile = Some(preferred);
                    break;
                }
            }
            if let Some(profile) = srtp_profile {
                debug!("Negotiated SRTP profile: {:?}", profile);
            }
        }

        // RFC 6066, section 3: we do not answer, as the name has no part in what we do. Only the
        // application gets to know it.
        let server_name = ch
            .extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::ServerName)
            .map(|ext| parse_host_name(ext.extension_data(&server.defragment_buffer)));
        server.server_name = match server_name {
            Some(Ok(name)) => name.map(String::from),
            Some(Err(alert)) => {
                let error = crate::SecurityError::MalformedServerName;
                return Err(Failure::with_alert(alert, error));
            }
            None => None,
        };

        // Store client's offers for later selection
        server.client_supported_groups = client_supported_groups;
        server.client_signature_algorithms = client_signature_algorithms;

        // If the client has to sign, it does so with one of the algorithms that we list.
        let signed = match cs.is_psk() || !server.engine.config().require_client_certificate() {
            true => ArrayVec::new(),
            false => server.requested_signature_algorithms(),
        };
        server.engine.run_transcript(signed.iter().map(|a| a.hash));

        // Proceed to send the server flight
        trace!("Extended Master Secret enabled");
        let hs = Hs {
            suite: cs,
            client_random,
            // unwrap: both packet and timeout handling initialize the random before advancing
            server_random: self.random.unwrap(),
            srtp_profile,
        };
        let answer = Answer {
            certificate_types,
            encrypt_then_mac,
            renegotiation_info,
            point_formats,
        };
        hs.send_server_hello(&answer, server)?;
        let exchange = match cs.as_key_exchange_algorithm() {
            KeyExchangeAlgorithm::PSK => Exchange::Psk,
            KeyExchangeAlgorithm::ECDHE_PSK => Exchange::EcdhePsk,
            _ => {
                let state = State::WithCertificate(hs, CertificateStep::SendCertificate);
                return Ok(Step::Ready(state));
            }
        };
        send_psk_flight(exchange, server)?;
        let state = AwaitKeyExchange { hs, exchange };
        Ok(Step::Ready(State::AwaitKeyExchange(state)))
    }
}

impl Hs {
    fn send_server_hello(&self, answer: &Answer, server: &mut Server) -> Result<(), Error> {
        trace!("Sending ServerHello");

        // Start/restart flight timer for server Flight 4
        server.engine.flight_begin(4);

        let extension_data = &mut server.extension_data;
        server
            .engine
            .create_handshake(MessageType::ServerHello, |body, _| {
                handshake_create_server_hello(body, self, answer, extension_data);
                Ok(())
            })
    }

    /// Make the keys, once the secret of the key exchange is there.
    fn derive_keys(&self, server: &mut Server) -> Result<Master, Error> {
        // The session hash is of all messages up to and including ClientKeyExchange (RFC 7627, section 3).
        let suite_hash = self.suite.hash_algorithm();
        let session_hash = server.engine.transcript_digest(suite_hash);
        let session_hash = session_hash.map_err(Error::CryptoError)?;

        // Derive master secret and keys (needed to decrypt client's Finished)
        let client_random_buf = {
            let mut b = Buf::new();
            self.client_random.serialize(&mut b);
            b
        };
        let server_random_buf = {
            let mut b = Buf::new();
            self.server_random.serialize(&mut b);
            b
        };

        let mut out = server.engine.pop_buffer();
        let mut scratch = server.engine.pop_buffer();
        server
            .engine
            .crypto_context_mut()
            .derive_extended_master_secret(
                session_hash.as_ref(),
                suite_hash,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        let keys = server
            .engine
            .crypto_context_mut()
            .derive_keys(
                self.suite,
                &client_random_buf,
                &server_random_buf,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        server.engine.set_keys(keys)?;

        server.engine.push_buffer(out);
        server.engine.push_buffer(scratch);

        trace!("Derived session keys (EMS) and ready to verify Finished");
        Ok(Master(()))
    }
}

/// What comes after the ServerHello with a pre-shared key. There is no Certificate and no CertificateRequest.
fn send_psk_flight(exchange: Exchange, server: &mut Server) -> Result<(), Error> {
    trace!("Sending ServerKeyExchange");
    let hint = server.engine.config().psk_identity_hint();
    let hint = hint.map(<[u8]>::to_vec);
    match (exchange, hint) {
        // Without a hint this message is left out (RFC 4279, section 2).
        (Exchange::Psk, None) => {}
        (Exchange::Psk, Some(hint)) => {
            server
                .engine
                .create_handshake(MessageType::ServerKeyExchange, |body, _| {
                    PskParams::serialize_from_bytes(&hint, body);
                    Ok(())
                })?;
        }
        // The hint, which is empty if there is none, and our ECDH parameters. They are unsigned: the PSK is
        // mixed into the pre-master secret, so a peer without it cannot produce a valid Finished (RFC
        // 5489).
        (Exchange::EcdhePsk, hint) => {
            let named_group = negotiate_named_group(
                server.engine.config(),
                server.client_supported_groups.as_ref(),
            )?;
            server
                .engine
                .create_handshake(MessageType::ServerKeyExchange, |body, engine| {
                    PskParams::serialize_from_bytes(&hint.unwrap_or_default(), body);
                    let pubkey = engine
                        .crypto_context
                        .init_ecdh_server(named_group, Buf::new(), &mut engine.rng)
                        .map_err(Error::CryptoError)?;
                    body.push(CurveType::NamedCurve.as_u8());
                    body.extend_from_slice(&named_group.as_u16().to_be_bytes());
                    body.push(pubkey.len() as u8);
                    body.extend_from_slice(pubkey);
                    Ok(())
                })?;
        }
    }

    trace!("Sending ServerHelloDone");
    server
        .engine
        .create_handshake(MessageType::ServerHelloDone, |_, _| Ok(()))
}

impl AwaitKeyExchange {
    #[inline(never)]
    fn next(self, server: &mut Server) -> Result<Step, Failure> {
        let maybe = server.engine.next_handshake(
            MessageType::ClientKeyExchange,
            &mut server.defragment_buffer,
        )?;
        let Some(handshake) = maybe else {
            return Ok(Step::Waiting(State::AwaitKeyExchange(self)));
        };
        let Body::ClientKeyExchange(ckx) = handshake.body else {
            unreachable!()
        };

        let (identity, public_key) = match (self.exchange, ckx.exchange_keys) {
            (Exchange::Psk, ExchangeKeys::Psk(keys)) => (keys.identity_range, None),
            (Exchange::EcdhePsk, ExchangeKeys::EcdhePsk(keys)) => (
                keys.identity.identity_range,
                Some(keys.ecdh.public_key_range),
            ),
            (Exchange::EcdhePsk, _) => {
                let error = crate::UnexpectedMessageError::ClientKeyExchangeNotEcdhePsk;
                return Err(Error::UnexpectedMessage(error).into());
            }
            (Exchange::Psk, _) => {
                let error = crate::UnexpectedMessageError::EcdheClientKeyExchangeInPskPath;
                return Err(Error::UnexpectedMessage(error).into());
            }
        };
        let needs = NeedsPsk {
            hs: self.hs,
            identity,
            public_key,
        };
        let key = needs.look_up(server)?;
        let state = needs.on_key(key, server)?;
        Ok(Step::Ready(State::AwaitFinished(state)))
    }
}

impl NeedsPsk {
    /// Ask the application for the key.
    fn look_up(&self, server: &mut Server) -> Result<Option<PreSharedKey>, Error> {
        server.engine.note_psk_lookup(server.last_now);
        let identity = &server.defragment_buffer[self.identity.clone()];
        trace!("PSK identity ({} bytes)", identity.len());
        let resolver = server.engine.config().psk_resolver();
        let resolver = resolver.ok_or(Error::PskError(crate::PskError::NoPskResolverConfigured))?;
        Ok(resolver.resolve(identity).and_then(PreSharedKey::new))
    }

    /// Go on with the key, or without one.
    ///
    /// Without one a random dummy of fixed length takes its place, so that the handshake proceeds as with a
    /// known identity (no timing oracle). The Finished of the client is then wrong, and the claim could
    /// not be settled even if it was right.
    fn on_key(
        self,
        key: Option<PreSharedKey>,
        server: &mut Server,
    ) -> Result<AwaitFinished, Failure> {
        let identity = &server.defragment_buffer[self.identity];
        let (key, claim) = match key {
            Some(key) => (key, Claim::Psk(identity.to_vec())),
            None => {
                let dummy: [u8; DUMMY_PSK_LEN] = server.engine.rng.random()?;
                (PreSharedKey::from(dummy), Claim::UnknownPsk)
            }
        };

        let crypto = server.engine.crypto_context_mut();
        match self.public_key {
            None => {
                crypto.set_psk(key);
                crypto.compute_psk_pre_master_secret()?;
            }
            Some(public_key) => {
                let client_pub = &server.defragment_buffer[public_key];
                let shared = crypto.compute_shared_secret(client_pub, Buf::new());
                shared.map_err(Failure::of_key_share)?;
                crypto.set_psk(key);
                crypto.compute_ecdhe_psk_pre_master_secret()?;
            }
        }
        // The session keeps the identity, and so not also the message that it came in.
        server.defragment_buffer = Buf::new();
        let master = self.hs.derive_keys(server)?;
        Ok(AwaitFinished::new(self.hs, master, claim))
    }
}

impl Claim {
    /// The claim holds once the Finished of the client is right, and only if there is something to it.
    fn settle(self, _: RightFinished) -> Result<Authenticated, Failure> {
        let (psk_identity, name) = match self {
            Claim::Psk(identity) => (Some(identity), None),
            Claim::Certificate(name) => (None, name),
            Claim::NotAsked => (None, None),
            // As if its Finished was wrong, which it is with a random key.
            Claim::UnknownPsk => {
                return Err(crate::SecurityError::ClientFinishedVerificationFailed.into());
            }
        };
        Ok(Authenticated { psk_identity, name })
    }
}

impl AwaitFinished {
    fn new(hs: Hs, master: Master, claim: Claim) -> Self {
        AwaitFinished {
            hs,
            master,
            claim,
            reads_protected: false,
        }
    }

    fn state(hs: Hs, master: Master, claim: Claim) -> State {
        State::AwaitFinished(Self::new(hs, master, claim))
    }

    #[inline(never)]
    fn next(mut self, server: &mut Server) -> Result<Step, Failure> {
        if !self.reads_protected {
            if !server.engine.has_change_cipher_spec() {
                return Ok(Step::Waiting(State::AwaitFinished(self)));
            }
            // Expect every record to be decrypted from now on.
            trace!("Received ChangeCipherSpec; enabling peer encryption");
            server.engine.enable_peer_encryption()?;
            self.reads_protected = true;
        }
        let Some(right) = check_finished(&self.master, server)? else {
            return Ok(Step::Waiting(State::AwaitFinished(self)));
        };
        let client = self.claim.settle(right)?;
        send_last_flight(server)?;
        let state = Finishing {
            hs: self.hs,
            client,
        };
        Ok(Step::Ready(State::Finishing(state)))
    }
}

/// Read the Finished of the client. `None` if it has not come yet.
fn check_finished(_: &Master, server: &mut Server) -> Result<Option<RightFinished>, Failure> {
    if !server.engine.has_awaited_handshake() {
        return Ok(None);
    }

    // It is over the messages before it, so this comes first (RFC 5246, section 7.4.9).
    let expected = server.engine.generate_verify_data(true /* client */)?;
    let maybe = server
        .engine
        .next_handshake(MessageType::Finished, &mut server.defragment_buffer)?;
    let Some(handshake) = maybe else {
        return Ok(None);
    };
    let Body::Finished(finished) = handshake.body else {
        unreachable!()
    };

    let verify_data = &server.defragment_buffer[finished.verify_data_range];
    // Use constant-time comparison to prevent timing attacks
    let is_eq: bool = verify_data.ct_eq(expected.as_slice()).into();
    if !is_eq {
        return Err(crate::SecurityError::ClientFinishedVerificationFailed.into());
    }
    trace!("Client Finished verified successfully");
    Ok(Some(RightFinished(())))
}

/// Flight 6 is ChangeCipherSpec and Finished.
fn send_last_flight(server: &mut Server) -> Result<(), Error> {
    trace!("Sending ChangeCipherSpec and Finished");
    server.engine.flight_begin(6);
    server.engine.create_change_cipher_spec();
    server
        .engine
        .create_handshake(MessageType::Finished, |body, engine| {
            let verify_data = engine.generate_verify_data(false /* server */)?;
            body.extend_from_slice(&verify_data);
            Ok(())
        })
}

impl Finishing {
    /// Our last flight is made, so the handshake is over.
    #[inline(never)]
    fn complete(self, server: &mut Server) -> Authenticated {
        // Final flight sent; stop periodic retransmission timers per RFC 6347 FINISHED state.
        // If this flight need resending, it relies on the client to resend its last flight.
        server.engine.flight_stop_resend_timers(server.last_now);

        // Handshake complete
        debug!("Handshake complete; ready for application data");
        server.local_events.push_back(LocalEvent::Connected);

        // Emit SRTP keying material if negotiated
        if let Some(profile) = self.hs.srtp_profile {
            let suite_hash = self.hs.suite.hash_algorithm();
            let mut out = server.engine.pop_buffer();
            let mut scratch = server.engine.pop_buffer();
            if let Ok(keying_material) = server
                .engine
                .crypto_context()
                .extract_srtp_keying_material(profile, suite_hash, &mut out, &mut scratch)
            {
                server.engine.push_buffer(out);
                server.engine.push_buffer(scratch);
                debug!(
                    "SRTP keying material extracted ({} bytes) for profile: {:?}",
                    keying_material.len(),
                    profile
                );
                server
                    .local_events
                    .push_back(LocalEvent::KeyingMaterial(keying_material, profile));
            } else {
                server.engine.push_buffer(out);
                server.engine.push_buffer(scratch);
            }
        }

        server.engine.release_application_data();
        self.client
    }
}

impl CertificateStep {
    fn name(self) -> &'static str {
        match self {
            CertificateStep::SendCertificate => "SendCertificate",
            CertificateStep::SendServerKeyExchange => "SendServerKeyExchange",
            CertificateStep::SendCertificateRequest => "SendCertificateRequest",
            CertificateStep::SendServerHelloDone => "SendServerHelloDone",
            CertificateStep::AwaitCertificate => "AwaitCertificate",
            CertificateStep::AwaitClientKeyExchange => "AwaitClientKeyExchange",
        }
    }

    #[inline(never)]
    fn next(self, hs: Hs, server: &mut Server) -> Result<Step, Failure> {
        let next = match self {
            CertificateStep::SendCertificate => self.send_certificate(server)?,
            CertificateStep::SendServerKeyExchange => self.send_server_key_exchange(&hs, server)?,
            CertificateStep::SendCertificateRequest => self.send_certificate_request(server)?,
            CertificateStep::SendServerHelloDone => self.send_server_hello_done(server)?,
            CertificateStep::AwaitCertificate => self.await_certificate(server)?,
            CertificateStep::AwaitClientKeyExchange => {
                return self.await_client_key_exchange(hs, server);
            }
        };
        let state = State::WithCertificate(hs, next);
        Ok(match next == self {
            true => Step::Waiting(state),
            false => Step::Ready(state),
        })
    }

    fn send_certificate(self, server: &mut Server) -> Result<Self, Error> {
        trace!("Sending Certificate");

        server
            .engine
            .create_handshake(MessageType::Certificate, handshake_create_certificate)?;

        Ok(Self::SendServerKeyExchange)
    }

    fn send_server_key_exchange(self, hs: &Hs, server: &mut Server) -> Result<Self, Error> {
        trace!("Sending ServerKeyExchange");

        // Select ECDHE group from the intersection of:
        // - client offers, and
        // - server-allowed DTLS 1.2 groups (provider + config filter)
        // Preference follows Config::kx_groups() order.
        let selected_named_group = negotiate_named_group(
            server.engine.config(),
            server.client_supported_groups.as_ref(),
        )?;

        // Select signature/hash for SKE by intersecting client's list
        // with our key type, preferring the key's native hash algorithm.
        // unwrap: ServerKeyExchange signature only needed for certificate-based suites
        let selected_signature = select_ske_signature_algorithm(
            server.client_signature_algorithms.as_ref(),
            server
                .engine
                .crypto_context()
                .signature_algorithm()
                .unwrap(),
            server
                .engine
                .crypto_context()
                .private_key_default_hash_algorithm()
                .unwrap(),
            server
                .engine
                .crypto_context()
                .private_key_supported_hash_algorithms()
                .as_slice(),
        );

        debug!(
            "ServerKeyExchange params: group={:?}, signature_alg={:?}",
            selected_named_group, selected_signature
        );

        server
            .engine
            .create_handshake(MessageType::ServerKeyExchange, |body, engine| {
                handshake_create_server_key_exchange(
                    body,
                    engine,
                    hs.client_random,
                    hs.server_random,
                    selected_named_group,
                    selected_signature,
                )
            })?;

        if server.engine.config().require_client_certificate() {
            Ok(Self::SendCertificateRequest)
        } else {
            Ok(Self::SendServerHelloDone)
        }
    }

    fn send_certificate_request(self, server: &mut Server) -> Result<Self, Error> {
        debug!("Sending CertificateRequest");
        let sig_algs = server.requested_signature_algorithms();
        debug!(
            "CertificateRequest will advertise {} signature algorithms",
            sig_algs.len()
        );

        server
            .engine
            .create_handshake(MessageType::CertificateRequest, move |body, _| {
                handshake_serialize_certificate_request(body, sig_algs)
            })?;

        Ok(Self::SendServerHelloDone)
    }

    fn send_server_hello_done(self, server: &mut Server) -> Result<Self, Error> {
        trace!("Sending ServerHelloDone");

        server
            .engine
            .create_handshake(MessageType::ServerHelloDone, |_, _| Ok(()))?;

        if server.engine.config().require_client_certificate() {
            Ok(Self::AwaitCertificate)
        } else {
            Ok(Self::AwaitClientKeyExchange)
        }
    }

    fn await_certificate(self, server: &mut Server) -> Result<Self, Failure> {
        let maybe = server
            .engine
            .next_handshake(MessageType::Certificate, &mut server.defragment_buffer)?;

        let Some(ref handshake) = maybe else {
            // Stay in same state
            return Ok(self);
        };

        let Body::Certificate(certificate) = &handshake.body else {
            unreachable!()
        };

        // Extract certificate ranges before dropping handshake
        let cert_ranges: ArrayVec<_, 32> = certificate
            .certificate_list
            .iter()
            .map(|cert| cert.0.clone())
            .collect();

        drop(maybe);

        if cert_ranges.is_empty() {
            let refusal = Refusal {
                alert: 40, // handshake_failure
                error: crate::CertificateError::NoClientCertificateReceived,
            };
            return Err(Failure::with_alert(refusal.alert, refusal.error));
        } else {
            // Store and verify via callback
            debug!(
                "Received client certificate chain with {} certificate(s)",
                cert_ranges.len()
            );
            for (i, range) in cert_ranges.iter().enumerate() {
                let cert_data = &server.defragment_buffer[range.clone()];
                trace!(
                    "Client Certificate #{} size: {} bytes",
                    i + 1,
                    cert_data.len()
                );
                server.client_certificates.push(cert_data.to_buf());
            }

            // Ask whether to trust the client. CertificateVerify then has to prove that it has
            // the private key.
            let auth = server.engine.crypto_context().certificate_auth();
            let auth = auth.ok_or(Error::CryptoError(
                crate::CryptoError::NoPrivateKeyConfigured,
            ))?;
            let has_verifier = auth.has_verifier();
            match auth.verify_peer(&server.client_certificates) {
                Ok(name) => server.peer_name = name,
                Err(refusal) => {
                    return Err(Failure::with_alert(refusal.alert, refusal.error));
                }
            }

            // Without a verifier, the application gets the certificate at once.
            if !has_verifier {
                let count = server.client_certificates.len();
                server
                    .local_events
                    .extend(LocalEvent::of_peer(count, false));
            }
        }

        Ok(Self::AwaitClientKeyExchange)
    }

    fn await_client_key_exchange(self, hs: Hs, server: &mut Server) -> Result<Step, Failure> {
        let maybe = server.engine.next_handshake(
            MessageType::ClientKeyExchange,
            &mut server.defragment_buffer,
        )?;

        let Some(handshake) = maybe else {
            return Ok(Step::Waiting(State::WithCertificate(hs, self)));
        };

        let Body::ClientKeyExchange(ckx) = handshake.body else {
            unreachable!()
        };

        let public_key_range = match ckx.exchange_keys {
            ExchangeKeys::Ecdh(keys) => keys.public_key_range,
            ExchangeKeys::Psk(_) | ExchangeKeys::EcdhePsk(_) => {
                return Err(Error::UnexpectedMessage(
                    crate::UnexpectedMessageError::PskClientKeyExchangeInEcdhePath,
                )
                .into());
            }
        };
        let client_pub = &server.defragment_buffer[public_key_range];
        let crypto = server.engine.crypto_context_mut();
        let shared = crypto.compute_shared_secret(client_pub, Buf::new());
        shared.map_err(Failure::of_key_share)?;

        let master = hs.derive_keys(server)?;
        Ok(Step::Ready(if !server.client_certificates.is_empty() {
            State::AwaitCertificateVerify(AwaitCertificateVerify { hs, master })
        } else {
            AwaitFinished::state(hs, master, Claim::NotAsked)
        }))
    }
}

impl AwaitCertificateVerify {
    #[inline(never)]
    fn next(self, server: &mut Server) -> Result<Step, Failure> {
        if !server.engine.has_awaited_handshake() {
            return Ok(Step::Waiting(State::AwaitCertificateVerify(self)));
        }

        // The signature is over all handshake messages before this one (RFC 5246, section 7.4.8). Only
        // the message itself says which hash it is with.
        let digests: ArrayVec<_, 2> = server.engine.transcript_digests().collect();

        let maybe = server.engine.next_handshake(
            MessageType::CertificateVerify,
            &mut server.defragment_buffer,
        )?;

        if maybe.is_none() {
            return Ok(Step::Waiting(State::AwaitCertificateVerify(self)));
        };

        // Extract signature data before accessing buffer
        let (signature_range, signature_algorithm) = {
            let handshake = maybe.as_ref().unwrap();
            let Body::CertificateVerify(cv) = &handshake.body else {
                unreachable!()
            };

            (cv.signed.signature_range.clone(), cv.signed.algorithm)
        };

        // Drop maybe to release buffer borrow
        drop(maybe);

        // Now access the buffer
        let signature_bytes = &server.defragment_buffer[signature_range];

        if server.client_certificates.is_empty() {
            return Err(Error::CertificateError(
                crate::CertificateError::NoClientCertificateForVerification,
            )
            .into());
        }

        let hash = signature_algorithm.hash;
        let requested = server.requested_signature_algorithms();
        let verified = if !requested.contains(&signature_algorithm) {
            Err(crate::CryptoError::SignatureAlgorithmNotRequested)
        } else if let Some(digest) = digests.iter().find(|d| d.algorithm() == hash) {
            server.engine.crypto_context().verify_signature(
                digest,
                signature_bytes,
                signature_algorithm.signature,
                &server.client_certificates[0],
            )
        } else {
            Err(crate::CryptoError::UnsupportedHash(hash))
        };
        if let Err(error) = verified {
            let is_raw = server.engine.crypto_context().peer_has_raw_public_key();
            return Err(Failure::with_alert(proof_alert(&error, is_raw), error));
        }

        debug!("Client CertificateVerify verified successfully");
        server.engine.keep_transcript(None);

        let crypto = server.engine.crypto_context();
        if crypto
            .certificate_auth()
            .is_some_and(|auth| auth.has_verifier())
        {
            server.local_events.extend(LocalEvent::of_peer(
                server.client_certificates.len(),
                crypto.peer_has_raw_public_key(),
            ));
        }

        let claim = Claim::Certificate(server.peer_name.take());
        let state = AwaitFinished::state(self.hs, self.master, claim);
        Ok(Step::Ready(state))
    }
}

/// The server's cookie secret: drawn from the random source the first time, then kept.
fn server_cookie_secret(
    slot: &mut Option<[u8; 32]>,
    rng: &mut SeededRng,
) -> Result<[u8; 32], Error> {
    if let Some(secret) = *slot {
        return Ok(secret);
    }
    let secret = rng.random()?;
    *slot = Some(secret);
    Ok(secret)
}

/// Pick the ECDHE group from the client's offer and the server's configured groups.
fn negotiate_named_group(
    config: &Config,
    client_groups: Option<&NamedGroupVec>,
) -> Result<NamedGroup, Error> {
    let server_groups = config
        .kx_groups()
        .filter(|g| g.name().is_supported())
        .map(|g| g.name());
    select_named_group(client_groups, server_groups).ok_or_else(|| {
        if client_groups.is_some() {
            Error::SecurityError(crate::SecurityError::NoCommonKeyExchangeGroup)
        } else {
            Error::CryptoError(crate::CryptoError::NoDtls12KeyExchangeGroupsConfigured)
        }
    })
}

fn select_named_group(
    client_groups: Option<&NamedGroupVec>,
    mut server_groups: impl Iterator<Item = NamedGroup>,
) -> Option<NamedGroup> {
    if let Some(groups) = client_groups {
        // Server preference order from Config::kx_groups(). None means the client
        // advertised supported_groups, but there is no overlap.
        return server_groups.find(|sg| groups.iter().any(|g| g == sg));
    }

    // Fallback only when client did not advertise supported_groups:
    // pick the first server-configured group.
    server_groups.next()
}

fn handshake_create_certificate(body: &mut Buf, engine: &mut Engine) -> Result<(), Error> {
    let crypto = engine.crypto_context();
    crypto
        .serialize_certificate(body)
        .map_err(Error::CryptoError)
}

fn handshake_create_server_hello(
    body: &mut Buf,
    hs: &Hs,
    answer: &Answer,
    extension_data: &mut Buf,
) {
    let srtp_pid = hs.srtp_profile.map(|p| match p {
        SrtpProfile::AEAD_AES_256_GCM => SrtpProfileId::SRTP_AEAD_AES_256_GCM,
        SrtpProfile::AEAD_AES_128_GCM => SrtpProfileId::SRTP_AEAD_AES_128_GCM,
        SrtpProfile::AES128_CM_SHA1_80 => SrtpProfileId::SRTP_AES128_CM_SHA1_80,
    });

    let sh = ServerHello::new(
        ProtocolVersion::DTLS1_2,
        hs.server_random,
        SessionId::empty(),
        hs.suite,
        CompressionMethod::Null,
        None,
    )
    .with_extensions(
        extension_data,
        srtp_pid,
        answer.certificate_types,
        answer.encrypt_then_mac,
        answer.renegotiation_info,
        answer.point_formats,
    );

    sh.serialize(extension_data, body);
}

fn handshake_create_server_key_exchange(
    body: &mut Buf,
    engine: &mut Engine,
    client_random: Random,
    server_random: Random,
    named_group: NamedGroup,
    algorithm: SignatureAndHashAlgorithm,
) -> Result<(), Error> {
    let Some(cipher_suite) = engine.cipher_suite() else {
        return Err(Error::InvalidState(
            crate::InvalidStateError::NoCipherSuiteSelected,
        ));
    };

    let key_exchange_algorithm = cipher_suite.as_key_exchange_algorithm();
    debug!("Using key exchange algorithm: {:?}", key_exchange_algorithm);

    // Use hash part from selected algorithm
    let hash_alg = algorithm.hash;

    match key_exchange_algorithm {
        KeyExchangeAlgorithm::EECDH => {
            let (curve_type, named_group) = (CurveType::NamedCurve, named_group);
            let kx_buf = Buf::new();
            let pubkey = engine
                .crypto_context
                .init_ecdh_server(named_group, kx_buf, &mut engine.rng)
                .map_err(Error::CryptoError)?;

            trace!(
                "SKE ECDHE: group={:?}, pubkey_len={}",
                named_group,
                pubkey.len()
            );

            // Build signed_data = client_random || server_random || params(without signature)
            let mut signed_data = Buf::new();
            client_random.serialize(&mut signed_data);
            server_random.serialize(&mut signed_data);
            // Write params directly for signing
            signed_data.push(curve_type.as_u8());
            signed_data.extend_from_slice(&named_group.as_u16().to_be_bytes());
            signed_data.push(pubkey.len() as u8);
            signed_data.extend_from_slice(pubkey);

            let mut signature = engine.pop_buffer();

            trace!("SKE signature hash: {:?}", hash_alg);
            let provider = engine.config().crypto_provider();
            let digest = provider.digest(hash_alg, &signed_data);
            let digest = digest.map_err(Error::CryptoError)?;
            engine
                .crypto_context
                .sign_digest(&digest, &mut signature)
                .map_err(Error::CryptoError)?;

            // unwrap: safe because init_ecdh_server() above sets key_exchange = Some(...).
            // If that failed, we returned Err earlier and never reach this point.
            let pubkey = engine
                .crypto_context_mut()
                .maybe_init_key_exchange()
                .unwrap();

            // For sending, we don't use DigitallySigned struct, just write the params and signature directly
            body.push(curve_type.as_u8());
            body.extend_from_slice(&named_group.as_u16().to_be_bytes());
            body.push(pubkey.len() as u8);
            body.extend_from_slice(pubkey);

            // Write signature
            body.extend_from_slice(&algorithm.as_u16().to_be_bytes());
            body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
            body.extend_from_slice(&signature);

            engine.push_buffer(signature);

            Ok(())
        }
        _ => Err(Error::SecurityError(
            crate::SecurityError::UnsupportedKeyExchangeAlgorithm,
        )),
    }
}

fn handshake_serialize_certificate_request(
    body: &mut Buf,
    sig_algs: SignatureAndHashAlgorithmVec,
) -> Result<(), Error> {
    // Only advertise ECDSA_SIGN (the only supported client cert type)
    let mut cert_types = CertificateTypeVec::new();
    cert_types.push(ClientCertificateType::ECDSA_SIGN);

    let cert_auths: ArrayVec<DistinguishedName, 32> = ArrayVec::new();

    let cr = CertificateRequest::new(cert_types, sig_algs, cert_auths);
    cr.serialize(&[], body);
    Ok(())
}

fn select_ske_signature_algorithm(
    client_algs: Option<&SignatureAndHashAlgorithmVec>,
    our_sig: SignatureAlgorithm,
    our_hash: HashAlgorithm,
    supported_hashes: &[HashAlgorithm],
) -> SignatureAndHashAlgorithm {
    // Prefer the key's native hash first, then fall back to the other
    let hash_pref = match our_hash {
        HashAlgorithm::SHA384 => [HashAlgorithm::SHA384, HashAlgorithm::SHA256],
        _ => [HashAlgorithm::SHA256, HashAlgorithm::SHA384],
    };

    if let Some(list) = client_algs {
        for h in hash_pref.iter() {
            // Only consider hash algorithms the backend can actually sign with
            if !supported_hashes.contains(h) {
                continue;
            }
            if let Some(chosen) = list
                .iter()
                .find(|alg| alg.signature == our_sig && alg.hash == *h)
            {
                return *chosen;
            }
        }
    }

    // Fallback: use the key's native hash
    SignatureAndHashAlgorithm::new(our_hash, our_sig)
}

fn select_certificate_request_sig_algs(
    client_algs: Option<&SignatureAndHashAlgorithmVec>,
    ours: &[SignatureAndHashAlgorithm],
) -> SignatureAndHashAlgorithmVec {
    // Build intersection preserving client preference order
    let mut out = ArrayVec::new();
    if let Some(list) = client_algs {
        for alg in list.iter() {
            if ours
                .iter()
                .any(|a| a.hash == alg.hash && a.signature == alg.signature)
            {
                out.push(*alg);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named_group_vec(groups: &[NamedGroup]) -> NamedGroupVec {
        let mut out = NamedGroupVec::new();
        for g in groups {
            out.push(*g);
        }
        out
    }

    #[test]
    fn select_named_group_prefers_x25519_when_available() {
        let client = named_group_vec(&[
            NamedGroup::Secp256r1,
            NamedGroup::X25519,
            NamedGroup::Secp384r1,
        ]);
        let provider = [NamedGroup::X25519, NamedGroup::Secp256r1];

        let selected = select_named_group(Some(&client), provider.into_iter());

        assert_eq!(selected, Some(NamedGroup::X25519));
    }

    #[test]
    #[cfg(feature = "rust-crypto")]
    fn rust_crypto_keeps_dtls12_group_preference_with_pqc() {
        use crate::crypto::rust_crypto;

        let config = Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .build()
            .expect("RustCrypto configuration");
        let client_groups = named_group_vec(&[NamedGroup::X25519, NamedGroup::Secp384r1]);
        let selected = negotiate_named_group(&config, Some(&client_groups))
            .expect("negotiate a DTLS 1.2 key exchange group");

        assert_eq!(selected, NamedGroup::X25519);
    }

    #[test]
    fn select_named_group_respects_provider_capabilities() {
        let client = named_group_vec(&[NamedGroup::X25519, NamedGroup::Secp256r1]);
        let provider = [NamedGroup::Secp256r1];

        let selected = select_named_group(Some(&client), provider.into_iter());

        assert_eq!(selected, Some(NamedGroup::Secp256r1));
    }

    #[test]
    fn select_named_group_falls_back_to_provider_when_client_missing() {
        let provider = [NamedGroup::Secp384r1];

        let selected = select_named_group(None, provider.into_iter());

        assert_eq!(selected, Some(NamedGroup::Secp384r1));
    }

    #[test]
    fn select_named_group_rejects_when_client_has_no_overlap() {
        let client = named_group_vec(&[NamedGroup::X25519]);
        let provider = [NamedGroup::Secp256r1];

        let selected = select_named_group(Some(&client), provider.into_iter());

        assert_eq!(selected, None);
    }

    #[test]
    fn certificate_request_does_not_select_rsa_signatures() {
        let mut client = SignatureAndHashAlgorithmVec::new();
        client.push(SignatureAndHashAlgorithm::new(
            HashAlgorithm::SHA256,
            SignatureAlgorithm::ECDSA,
        ));
        client.push(SignatureAndHashAlgorithm::new(
            HashAlgorithm::SHA256,
            SignatureAlgorithm::RSA,
        ));

        let selected = select_certificate_request_sig_algs(
            Some(&client),
            SignatureAndHashAlgorithm::supported(),
        );

        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].signature, SignatureAlgorithm::ECDSA);
        assert_eq!(selected[0].hash, HashAlgorithm::SHA256);
    }

    #[test]
    fn certificate_request_rejects_rsa_only_signatures() {
        let mut client = SignatureAndHashAlgorithmVec::new();
        client.push(SignatureAndHashAlgorithm::new(
            HashAlgorithm::SHA256,
            SignatureAlgorithm::RSA,
        ));

        let selected = select_certificate_request_sig_algs(
            Some(&client),
            SignatureAndHashAlgorithm::supported(),
        );

        assert!(selected.is_empty());
    }
}
