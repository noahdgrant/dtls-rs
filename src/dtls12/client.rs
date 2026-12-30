// DTLS Client Handshake Flow:
//
// 1. Client sends ClientHello
// 2. Server may respond with HelloVerifyRequest containing a cookie
//    - If so, Client sends another ClientHello with the cookie
// 3. Server sends ServerHello, Certificate, ServerKeyExchange,
//    CertificateRequest (optional), ServerHelloDone
// 4. Client sends Certificate (if requested), ClientKeyExchange,
//    CertificateVerify (if client cert present), ChangeCipherSpec, Finished
// 5. Server sends ChangeCipherSpec, Finished
// 6. Handshake complete, application data can flow
//
// This implementation is a Sans-IO DTLS client.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use crate::Instant;
use crate::alert::ReceivedAlert;
use crate::auto::{Begun, HybridClientHello};
use crate::buffer::{Buf, ToBuf};
use crate::crypto::SrtpProfile;
use crate::dtls12::Server;
use crate::dtls12::auth::{CertificateAuth, proof_alert};
use crate::dtls12::context::{AuthMode, PreSharedKey};
use crate::dtls12::engine::Engine;
use crate::dtls12::message::ClientCertificateType;
use crate::dtls12::message::MAX_CIPHER_SUITES;
use crate::dtls12::message::{Body, CipherSuiteVec, ClientHello, ClientKeyExchange};
use crate::dtls12::message::{ClientEcdhePskKeys, ClientPskKeys, ServerKeyExchangeParams};
use crate::dtls12::message::{CompressionMethod, ContentType, Cookie, CurveType};
use crate::dtls12::message::{ExtensionType, KeyExchangeAlgorithm, MessageType, ProtocolVersion};
use crate::dtls12::message::{HashAlgorithm, SelectedTypes};
use crate::dtls12::message::{NamedGroup, Random, SessionId, SignatureAndHashAlgorithm};
use crate::dtls12::message::{has_renegotiation_info, serialize_host_name};
use crate::records::MAX_CONTENT;
use crate::{Arc, Config, Error, InternalError, KeyingMaterial, Output, SeededRng};

type ExtensionTypes = ArrayVec<ExtensionType, { ExtensionType::supported().len() }>;

/// DTLS client
pub struct Client {
    /// Current client state.
    state: State,

    /// Engine in common between server and client.
    engine: Engine,

    /// Random unique data (with gmt timestamp). Used for signature checks.
    random: Option<Random>,

    /// SessionId is set by the server and only sent by the client if we
    /// are reusing a session (key renegotiation).
    session_id: Option<SessionId>,

    /// The cookie in our last ClientHello. A server may do without one.
    cookie: Option<Cookie>,

    /// The cookie of the newest HelloVerifyRequest, if no ClientHello has it yet.
    newest_cookie: Option<Cookie>,

    /// Original auto-sense offer, retained for cookie retries.
    hybrid: Option<Box<HybridClientHello>>,

    /// Storage for extension data
    extension_data: Buf,

    /// The types of the extensions in our ClientHello
    asked_extensions: ExtensionTypes,

    /// The negotiated SRTP profile (if any)
    negotiated_srtp_profile: Option<SrtpProfile>,

    /// Server random. Set by ServerHello.
    server_random: Option<Random>,

    /// The types of certificate or key that the server selected in its ServerHello
    certificate_types: SelectedTypes,

    /// Server certificates, or its raw public key
    server_certificates: Vec<Buf>,

    /// Buffer for defragmenting handshakes
    defragment_buffer: Buf,

    /// Whether the server asked for a certificate, so that we send a Certificate message
    certificate_requested: bool,

    /// What the verifier calls the server.
    peer_name: Option<String>,

    /// The hash of the CertificateVerify that we send. `None` if we send none: the server did not ask, or
    /// we do not have what it asked for.
    certificate_verify: Option<HashAlgorithm>,

    /// The last now we seen
    last_now: Instant,

    /// Local events
    local_events: VecDeque<LocalEvent>,

    /// Data that is sent before we are connected.
    queued_data: Vec<Buf>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LocalEvent {
    PeerCert(usize),
    PeerRawPublicKey,
    Connected,
    KeyingMaterial(ArrayVec<u8, 88>, SrtpProfile),
}

impl Client {
    /// Create a new PSK-only DTLS client (no certificate).
    pub fn new_psk(config: Arc<Config>, now: Instant) -> Client {
        let engine = Engine::new(config, AuthMode::Psk);
        Self::new_with_engine(engine, now)
    }

    /// The same with a random source of its own, which nobody can guess.
    pub fn new_psk_with_seed(config: Arc<Config>, seed: [u8; 32], now: Instant) -> Client {
        let rng = SeededRng::with_secret_seed(seed, config.crypto_provider().secure_random);
        let engine = Engine::with_rng(config, AuthMode::Psk, rng);
        Self::new_with_engine(engine, now)
    }

    pub(crate) fn new_with_engine(mut engine: Engine, now: Instant) -> Client {
        engine.set_client(true);
        let extension_data = engine.pop_buffer();
        let defragment_buffer = Buf::new();

        Client {
            state: State::SendClientHello,
            engine,
            random: None,
            session_id: None,
            cookie: None,
            newest_cookie: None,
            hybrid: None,
            extension_data,
            asked_extensions: ArrayVec::new(),
            negotiated_srtp_profile: None,
            server_random: None,
            certificate_types: SelectedTypes::default(),
            server_certificates: Vec::with_capacity(3),
            peer_name: None,
            defragment_buffer,
            certificate_requested: false,
            certificate_verify: None,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
        }
    }

    /// Create a client from a hybrid ClientHello probe (DTLS 1.2 fork).
    ///
    /// Accepts the hybrid's random and DTLS-framed handshake bytes so that:
    /// - The with-cookie ClientHello uses the same random (HMAC cookie verification).
    /// - The transcript contains the initial ClientHello (needed when the
    ///   server skips HelloVerifyRequest and sends ServerHello directly).
    ///
    /// If the server does send HVR, the transcript begins anew with the next ClientHello, so the
    /// injected bytes are harmless.
    pub(crate) fn new_from_hybrid(begun: Begun) -> Client {
        let Begun {
            hybrid,
            config,
            certificate,
            now,
            timers,
            next_number,
        } = begun;
        let auth = CertificateAuth::new(certificate, &config, "Client");
        let auth = AuthMode::Certificate(Box::new(auth));
        let mut engine = Engine::new(config, auth);
        engine.set_client(true);
        engine.inject_hybrid_client_hello(&hybrid.handshake_fragment, timers, next_number);
        let extension_data = engine.pop_buffer();
        let defragment_buffer = Buf::new();

        Client {
            state: State::AwaitServerHello,
            engine,
            random: Some(hybrid.random),
            session_id: None,
            cookie: None,
            newest_cookie: None,
            asked_extensions: types_of(&hybrid),
            hybrid: Some(Box::new(hybrid)),
            extension_data,
            negotiated_srtp_profile: None,
            server_random: None,
            certificate_types: SelectedTypes::default(),
            server_certificates: Vec::with_capacity(3),
            peer_name: None,
            defragment_buffer,
            certificate_requested: false,
            certificate_verify: None,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
        }
    }

    pub fn into_server(self) -> Server {
        Server::new_with_engine(self.engine, self.last_now)
    }

    pub(crate) fn state_name(&self) -> &'static str {
        self.state.name()
    }

    pub fn is_closing(&self) -> bool {
        self.state == State::Closed && !self.is_closed()
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
            && self.local_events.is_empty()
            && !self.engine.has_pending_close_output()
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
            self.state = State::Closed;
        }
        result
    }

    fn take_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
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

    /// What the verifier calls the peer, once the peer has proved who it is.
    pub fn peer_name(&self) -> Option<&str> {
        let name = self.peer_name.as_deref();
        name.filter(|_| self.engine.is_established())
    }

    /// The random of our hello, once there is one.
    pub fn client_random(&self) -> Option<Random> {
        self.random
    }

    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.engine.poll_alert()
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        if self.state == State::SendClientHello {
            return Output::Timeout(self.last_now);
        }
        if let Some(event) = self.local_events.pop_front() {
            match event.into_output(buf, &self.server_certificates) {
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
                if self.state == State::AwaitApplicationData && !self.queued_data.is_empty() =>
            {
                Output::Timeout(self.last_now)
            }
            output => output,
        }
    }

    /// Explicitly start the handshake process by sending a ClientHello
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        if self.engine.has_ended() {
            return Ok(());
        }
        let result = self.take_timeout(now);
        self.end_if_failed(result)
    }

    fn take_timeout(&mut self, now: Instant) -> Result<(), Error> {
        if self.random.is_none() {
            self.random = Some(Random::new_with_time(now, &mut self.engine.rng)?);
        }
        let is_late = self.engine.handle_timeout(now)?;
        if is_late && self.state == State::AwaitServerHello && self.newest_cookie.is_some() {
            self.state = State::SendClientHello;
        }
        self.make_progress()
    }

    /// Send application data when the client is in the Running state
    ///
    /// This should only be called when the client is in the Running state,
    /// after the handshake is complete.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state == State::Closed {
            return Err(Error::ConnectionClosed);
        }

        if data.len() > MAX_CONTENT {
            return Err(Error::RecordTooLarge);
        }

        if self.state != State::AwaitApplicationData {
            self.queued_data.push(data.to_buf());
            return Ok(());
        }

        self.engine.send_queued_data(&mut self.queued_data)?;
        self.engine.send_data(data)
    }

    /// Initiate graceful shutdown by sending a `close_notify` alert.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.state == State::Closed {
            return Ok(());
        }
        if self.state != State::AwaitApplicationData {
            self.engine.abort();
            self.state = State::Closed;
            return Ok(());
        }
        self.engine.send_queued_data(&mut self.queued_data)?;
        self.engine.create_record(ContentType::Alert, 1, |body| {
            body.push(1); // level: warning
            body.push(0); // description: close_notify
        })?;
        self.engine.note_closed();
        self.state = State::Closed;
        Ok(())
    }

    /// Let the states run until they wait, and send what they have to say.
    fn make_progress(&mut self) -> Result<(), Error> {
        self.run_states()?;
        self.engine.send_flight()
    }

    fn run_states(&mut self) -> Result<(), Error> {
        loop {
            let prev_state = self.state;

            let new_state = match prev_state.make_progress(self) {
                Ok(state) => state,
                Err(e) => return e.into_public_error().map_or(Ok(()), Err),
            };
            if prev_state != new_state {
                self.state = new_state;
                trace!("{:?} -> {:?}", prev_state, new_state);
            } else {
                break;
            }
        }
        Ok(())
    }
}

/// The states that only a client with certificates or raw public keys comes to.
///
/// They are called through a pointer that only [`CertificateAuth`] has. So a program that makes
/// none, as with [`PskClient`](crate::PskClient), does not contain them.
pub type CertificateStates = fn(State, &mut Client) -> Result<State, InternalError>;

pub(super) fn certificate_states(
    state: State,
    client: &mut Client,
) -> Result<State, InternalError> {
    match state {
        State::AwaitCertificate => state.await_certificate(client),
        State::AwaitServerKeyExchange => state.await_server_key_exchange_ecdhe(client),
        State::AwaitCertificateRequest => state.await_certificate_request(client),
        State::SendCertificate => state.send_certificate(client),
        State::SendCertificateVerify => state.send_certificate_verify(client),
        _ => unreachable!("not a state for certificates: {state:?}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    SendClientHello,
    AwaitServerHello,
    AwaitCertificate,
    AwaitServerKeyExchange,
    AwaitCertificateRequest,
    AwaitServerHelloDone,
    SendCertificate,
    SendClientKeyExchange,
    SendCertificateVerify,
    SendChangeCipherSpec,
    SendFinished,
    AwaitChangeCipherSpec,
    AwaitNewSessionTicket,
    AwaitFinished,
    AwaitApplicationData,
    Closed,
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            State::SendClientHello => "SendClientHello",
            State::AwaitServerHello => "AwaitServerHello",
            State::AwaitCertificate => "AwaitCertificate",
            State::AwaitServerKeyExchange => "AwaitServerKeyExchange",
            State::AwaitCertificateRequest => "AwaitCertificateRequest",
            State::AwaitServerHelloDone => "AwaitServerHelloDone",
            State::SendCertificate => "SendCertificate",
            State::SendClientKeyExchange => "SendClientKeyExchange",
            State::SendCertificateVerify => "SendCertificateVerify",
            State::SendChangeCipherSpec => "SendChangeCipherSpec",
            State::SendFinished => "SendFinished",
            State::AwaitChangeCipherSpec => "AwaitChangeCipherSpec",
            State::AwaitNewSessionTicket => "AwaitNewSessionTicket",
            State::AwaitFinished => "AwaitFinished",
            State::AwaitApplicationData => "AwaitApplicationData",
            State::Closed => "Closed",
        }
    }

    fn make_progress(self, client: &mut Client) -> Result<Self, InternalError> {
        match self {
            State::SendClientHello => self.send_client_hello(client),
            State::AwaitServerHello => self.await_server_hello(client),
            State::AwaitCertificate => self.with_certificates(client),
            State::AwaitServerKeyExchange => self.await_server_key_exchange(client),
            State::AwaitCertificateRequest => self.with_certificates(client),
            State::AwaitServerHelloDone => self.await_server_hello_done(client),
            State::SendCertificate => self.with_certificates(client),
            State::SendClientKeyExchange => self.send_client_key_exchange(client),
            State::SendCertificateVerify => self.with_certificates(client),
            State::SendChangeCipherSpec => self.send_change_cipher_spec(client),
            State::SendFinished => self.send_finished(client),
            State::AwaitChangeCipherSpec => self.await_change_cipher_spec(client),
            State::AwaitNewSessionTicket => self.await_new_session_ticket(client),
            State::AwaitFinished => self.await_finished(client),
            State::AwaitApplicationData => self.await_application_data(client),
            State::Closed => Ok(self),
        }
    }

    fn with_certificates(self, client: &mut Client) -> Result<Self, InternalError> {
        let auth = client.engine.crypto_context().certificate_auth();
        let auth = auth.ok_or(Error::CryptoError(
            crate::CryptoError::NoPrivateKeyConfigured,
        ))?;
        (auth.client_states)(self, client)
    }

    fn send_client_hello(self, client: &mut Client) -> Result<Self, InternalError> {
        let session_id = client.session_id.unwrap_or_else(SessionId::empty);
        let had_cookie = client.cookie.is_some();
        client.cookie = client.newest_cookie.take().or(client.cookie);
        let cookie = client.cookie.unwrap_or_else(Cookie::empty);
        // unwrap: is ok because we set the random in handle_timeout
        let random = client.random.unwrap();

        // Determine flight number: 1 for initial CH, 3 for the one with a cookie. Another cookie keeps
        // the timer and the retries that are left.
        match client.cookie {
            None => client.engine.flight_begin(1),
            Some(_) if !had_cookie => client.engine.flight_begin(3),
            Some(_) => client.engine.flight_replace(),
        }

        client.engine.create_client_hello(|body, engine| {
            if let Some(hybrid) = &mut client.hybrid {
                hybrid.set_legacy_cookie(cookie, engine.config());
                hybrid.serialize(body);
                client.asked_extensions = types_of(hybrid);
                return Ok(());
            }
            handshake_create_client_hello(
                body,
                engine,
                cookie,
                random,
                session_id,
                &mut client.extension_data,
                &mut client.asked_extensions,
            )
        })?;

        Ok(Self::AwaitServerHello)
    }

    /// Answer the newest HelloVerifyRequest (RFC 6347, section 4.2.1): the first of the handshake at once,
    /// and a later one with the next timeout, as the server may be answering our last hello already.
    ///
    /// Its version does not count, and says nothing about that of the ServerHello (the same section).
    fn answer_verify_request(self, client: &mut Client) -> Result<Self, InternalError> {
        let Some(request) = client.engine.next_verify_request() else {
            // Stay in this state
            return Ok(self);
        };

        debug!(
            "Received HelloVerifyRequest with cookie length: {}",
            request.cookie.len()
        );
        let is_new = client.cookie != Some(request.cookie);
        client.newest_cookie = is_new.then_some(request.cookie);
        if client.cookie.is_some() {
            return Ok(self);
        }
        Ok(Self::SendClientHello)
    }

    fn await_server_hello(self, client: &mut Client) -> Result<Self, InternalError> {
        let maybe = client
            .engine
            .next_handshake(MessageType::ServerHello, &mut client.defragment_buffer)?;

        let Some(handshake) = maybe else {
            return self.answer_verify_request(client);
        };
        client.engine.ignore_verify_requests();

        let Body::ServerHello(server_hello) = &handshake.body else {
            unreachable!()
        };

        debug!(
            "Received ServerHello with cipher suite: {:?}",
            server_hello.cipher_suite
        );

        // Enforce DTLS version
        if server_hello.server_version != ProtocolVersion::DTLS1_2 {
            return Err(
                Error::SecurityError(crate::SecurityError::UnsupportedServerVersion(
                    server_hello.server_version,
                ))
                .into(),
            );
        }

        // RFC 8446, section 4.1.3: a hybrid ClientHello offers DTLS 1.3, so a server that has it takes it.
        if client.hybrid.is_some() && server_hello.random.is_downgrade() {
            return Err(Error::SecurityError(crate::SecurityError::Downgrade).into());
        }

        // Enforce Null compression only
        if server_hello.compression_method != CompressionMethod::Null {
            return Err(
                Error::SecurityError(crate::SecurityError::UnsupportedServerCompression(
                    server_hello.compression_method,
                ))
                .into(),
            );
        }

        // Enforce cipher suite is known and allowed
        let cs = server_hello.cipher_suite;
        if cs.is_unknown() {
            return Err((Error::SecurityError(
                crate::SecurityError::ServerSelectedUnknownCipherSuite,
            ))
            .into());
        }

        // Enforce cipher suite is compatible with our private key and allowed by config
        let is_compatible = client
            .engine
            .crypto_context()
            .is_cipher_suite_compatible(cs);

        if !is_compatible {
            return Err(Error::SecurityError(
                crate::SecurityError::ServerSelectedIncompatibleCipherSuite(cs),
            )
            .into());
        }

        // A hybrid ClientHello offers none with CBC, whatever the config names.
        let is_offered = client.hybrid.is_none() || !cs.is_cbc();
        if !is_offered || !client.engine.is_cipher_suite_allowed(cs) {
            return Err(Error::SecurityError(
                crate::SecurityError::ServerSelectedDisallowedCipherSuite(cs),
            )
            .into());
        }

        // Note: we keep offered suites local; we don't enforce echo here
        client.engine.set_cipher_suite(cs);
        client.session_id = Some(server_hello.session_id);
        client.server_random = Some(server_hello.random);
        client.certificate_types = server_hello.certificate_types();

        let Some(extensions) = &server_hello.extensions else {
            return Err((Error::IncompleteServerHello).into());
        };
        let extended_master_secret = extensions
            .iter()
            .any(|ext| ext.extension_type == ExtensionType::ExtendedMasterSecret);
        #[cfg(feature = "cbc")]
        {
            // We offer it with each suite with CBC. Only those have it (RFC 7366, section 3).
            let encrypt_then_mac = cs.is_cbc()
                && extensions
                    .iter()
                    .any(|ext| ext.extension_type == ExtensionType::EncryptThenMac);
            let crypto_context = client.engine.crypto_context_mut();
            crypto_context.set_encrypt_then_mac(encrypt_then_mac);
        }
        let profiles = server_hello.srtp_profiles();
        let config = client.engine.config();
        config.validate_use_srtp(profiles.is_some())?;
        let selected = profiles.and_then(|profiles| profiles.first());
        if let Some(profile) = selected {
            config.validate_srtp_profile((*profile).into())?;
            client.negotiated_srtp_profile = Some((*profile).into());
        }

        // Without extended master secret, in DTLS1.2 a security attack
        // reusing the same master secret is possible.
        if !extended_master_secret {
            return Err(Error::SecurityError(
                crate::SecurityError::ExtendedMasterSecretNotNegotiated,
            )
            .into());
        }

        // RFC 5246, section 7.4.1.4
        let asked = &client.asked_extensions;
        if let Some(extension) = server_hello.unasked_extension(&client.defragment_buffer, asked) {
            let error = crate::SecurityError::UnaskedExtension(extension.as_u16());
            return Err(Error::SecurityError(error).into());
        }

        let has_info = has_renegotiation_info(extensions, &client.defragment_buffer)?;
        if !has_info && client.engine.config().require_renegotiation_info() {
            let error = crate::SecurityError::RenegotiationInfoNotAcknowledged;
            return Err(Error::SecurityError(error).into());
        }

        if server_hello.lacks_uncompressed_points() {
            let error = crate::SecurityError::UncompressedPointFormatMissing;
            return Err(Error::SecurityError(error).into());
        }

        if let Some(profile) = client.negotiated_srtp_profile {
            debug!("Negotiated SRTP profile: {:?}", profile);
        }
        trace!("Extended Master Secret enabled");

        client.hybrid = None;

        // PSK suites skip Certificate; go directly to ServerKeyExchange
        if cs.is_psk() {
            client.engine.run_transcript([]);
            Ok(Self::AwaitServerKeyExchange)
        } else {
            Ok(Self::AwaitCertificate)
        }
    }

    fn await_certificate(self, client: &mut Client) -> Result<Self, InternalError> {
        // The type that the server selected says how to read its Certificate message.
        let chosen = client.certificate_types;
        if let Some(auth) = client.engine.crypto_context_mut().certificate_auth_mut()
            && auth.peer_type().is_none()
            && let Err(refusal) = auth.take_server_choice(chosen)
        {
            return client.engine.refuse(refusal.alert, refusal.error);
        }
        // Only now it is known which key signs for us.
        let crypto = client.engine.crypto_context();
        let signed = crypto.private_key_supported_hash_algorithms();
        client.engine.run_transcript(signed);

        let maybe = client
            .engine
            .next_handshake(MessageType::Certificate, &mut client.defragment_buffer)?;

        let Some(ref handshake) = maybe else {
            // Stay in same state
            return Ok(self);
        };

        let Body::Certificate(certificate) = &handshake.body else {
            unreachable!()
        };

        if certificate.certificate_list.is_empty() {
            return Err((Error::CertificateError(
                crate::CertificateError::NoServerCertificateReceived,
            ))
            .into());
        }

        debug!(
            "Received Certificate message with {} certificate(s)",
            certificate.certificate_list.len()
        );

        // Extract certificate ranges before dropping handshake
        let cert_ranges: ArrayVec<_, 32> = certificate
            .certificate_list
            .iter()
            .map(|cert| cert.0.clone())
            .collect();

        drop(maybe);

        // Convert ASN.1 certificates to byte arrays
        for (i, range) in cert_ranges.iter().enumerate() {
            let cert_data = &client.defragment_buffer[range.clone()];
            trace!("Certificate #{} size: {} bytes", i + 1, cert_data.len());
            client.server_certificates.push(cert_data.to_buf());
        }

        // Ask whether to trust the server. That it has the private key is checked next.
        let auth = client.engine.crypto_context().certificate_auth();
        let auth = auth.ok_or(Error::CryptoError(
            crate::CryptoError::NoPrivateKeyConfigured,
        ))?;
        match auth.verify_peer(&client.server_certificates) {
            Ok(name) => client.peer_name = name,
            Err(refusal) => {
                return client.engine.refuse(refusal.alert, refusal.error);
            }
        }

        Ok(Self::AwaitServerKeyExchange)
    }

    fn await_server_key_exchange(self, client: &mut Client) -> Result<Self, InternalError> {
        let cipher_suite = client.engine.cipher_suite().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoCipherSuiteSelected,
        ))?;

        match cipher_suite.as_key_exchange_algorithm() {
            KeyExchangeAlgorithm::PSK => self.await_server_key_exchange_psk(client),
            KeyExchangeAlgorithm::ECDHE_PSK => self.await_server_key_exchange_ecdhe_psk(client),
            _ => self.with_certificates(client),
        }
    }

    fn await_server_key_exchange_ecdhe(self, client: &mut Client) -> Result<Self, InternalError> {
        let maybe = client.engine.next_handshake(
            MessageType::ServerKeyExchange,
            &mut client.defragment_buffer,
        )?;

        if maybe.is_none() {
            // Stay in same state
            return Ok(self);
        };

        // Extract all ranges/data we need before accessing buffer
        let (signature_range, signature_algorithm, curve_type, named_group, public_key_range) = {
            let handshake = maybe.as_ref().unwrap();
            let Body::ServerKeyExchange(server_key_exchange) = &handshake.body else {
                unreachable!()
            };

            let Some(d_signed) = server_key_exchange.signature() else {
                // We do not support anonymous key exchange
                return Err(Error::UnexpectedMessage(
                    crate::UnexpectedMessageError::ServerKeyExchangeWithoutSignature,
                )
                .into());
            };

            let signature_range = d_signed.signature_range.clone();
            let signature_algorithm = d_signed.algorithm;

            // Extract ECDH params ranges
            let (curve_type, named_group, public_key_range) = match &server_key_exchange.params {
                ServerKeyExchangeParams::Ecdh(ecdh) => (
                    ecdh.curve_type,
                    ecdh.named_group,
                    ecdh.public_key_range.clone(),
                ),
                ServerKeyExchangeParams::Psk(_) | ServerKeyExchangeParams::EcdhePsk(_) => {
                    return Err(Error::UnexpectedMessage(
                        crate::UnexpectedMessageError::PskServerKeyExchangeInEcdhePath,
                    )
                    .into());
                }
            };

            (
                signature_range,
                signature_algorithm,
                curve_type,
                named_group,
                public_key_range,
            )
        };

        // Only named curves are currently supported
        if curve_type != CurveType::NamedCurve {
            return Err(Error::SecurityError(
                crate::SecurityError::UnsupportedKeyExchangeAlgorithm,
            )
            .into());
        }

        // unwrap: is ok because we verify the order of the flight
        let client_random = client.random.unwrap();
        let server_random = client.server_random.unwrap();

        // Drop maybe to release the buffer borrow
        drop(maybe);

        check_group_offered(client, named_group)?;

        // Now we can access the buffer to get the actual bytes
        let signature_bytes = &client.defragment_buffer[signature_range];
        let public_key_vec = &client.defragment_buffer[public_key_range];

        // Build signed_data = client_random || server_random || SKE params (without signature)
        let mut signed_data = Buf::new();
        client_random.serialize(&mut signed_data);
        server_random.serialize(&mut signed_data);
        // Manually serialize SKE params
        signed_data.push(curve_type.as_u8());
        signed_data.extend_from_slice(&named_group.as_u16().to_be_bytes());
        signed_data.push(public_key_vec.len() as u8);
        signed_data.extend_from_slice(public_key_vec);

        let cipher_suite = client.engine.cipher_suite().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoCipherSuiteSelected,
        ))?;

        let is_raw = client.engine.crypto_context().peer_has_raw_public_key();

        // Ensure the server's (hash, signature) pair was offered by the client
        let offered = client.engine.crypto_context().signature_algorithms();
        let offered = offered.contains(&signature_algorithm);
        if !offered {
            let error = crate::CryptoError::SignatureAlgorithmNotOfferedByClient;
            return client.engine.refuse(proof_alert(&error, is_raw), error);
        }

        // Ensure the signature algorithm is compatible with the cipher suite
        if let Some(expected_sig) = cipher_suite.signature_algorithm()
            && signature_algorithm.signature != expected_sig
        {
            let error = crate::CryptoError::SignatureAlgorithmMismatch {
                expected: expected_sig,
                actual: signature_algorithm.signature,
            };
            return client.engine.refuse(proof_alert(&error, is_raw), error);
        }

        // unwrap: is ok because we verify the order of the flight
        let cert_der = client.server_certificates.first().unwrap();

        let provider = client.engine.config().crypto_provider();
        let digest = provider.digest(signature_algorithm.hash, &signed_data);
        let verified = digest.and_then(|digest| {
            let crypto = client.engine.crypto_context();
            let signature = signature_algorithm.signature;
            crypto.verify_signature(&digest, signature_bytes, signature, cert_der)
        });
        if let Err(error) = verified {
            return client.engine.refuse(proof_alert(&error, is_raw), error);
        }

        trace!(
            "ServerKeyExchange signature verified: {:?}",
            signature_algorithm
        );

        // Process the server key exchange parameters
        // We already have the curve and public key extracted
        let kx_buf = Buf::new();
        let shared_secret = Buf::new();
        let engine = &mut client.engine;
        let taken = engine.crypto_context.process_ecdh_params(
            named_group,
            public_key_vec,
            kx_buf,
            shared_secret,
            &mut engine.rng,
        );
        if let Err(error) = taken {
            return Err(engine.refuse_key_share(error).into());
        }

        Ok(Self::AwaitCertificateRequest)
    }

    /// PSK ServerKeyExchange carries only an optional identity hint (no signature).
    /// Per RFC 4279 §2, ServerKeyExchange is omitted when the server has no hint.
    fn await_server_key_exchange_psk(self, client: &mut Client) -> Result<Self, InternalError> {
        // If the server skipped ServerKeyExchange (no hint), go straight to ServerHelloDone
        let has_done = client
            .engine
            .has_complete_handshake(MessageType::ServerHelloDone);
        if has_done {
            return Ok(Self::AwaitServerHelloDone);
        }

        let maybe = client.engine.next_handshake(
            MessageType::ServerKeyExchange,
            &mut client.defragment_buffer,
        )?;

        let Some(handshake) = maybe else {
            return Ok(self);
        };

        let Body::ServerKeyExchange(ske) = &handshake.body else {
            unreachable!()
        };

        // PSK ServerKeyExchange contains only an identity hint per RFC 4279 §2
        // (no curve_type or named_group — those are ECDHE-only parameters).
        let hint_range = match &ske.params {
            ServerKeyExchangeParams::Psk(psk) => psk.hint_range.clone(),
            _ => {
                return Err(Error::UnexpectedMessage(
                    crate::UnexpectedMessageError::EcdheServerKeyExchangeInPskPath,
                )
                .into());
            }
        };

        drop(handshake);

        let hint = &client.defragment_buffer[hint_range];
        trace!("PSK identity hint ({} bytes)", hint.len());
        // Hint is informational only; we don't use it for PSK lookup currently

        // PSK has no CertificateRequest
        Ok(Self::AwaitServerHelloDone)
    }

    fn await_server_key_exchange_ecdhe_psk(
        self,
        client: &mut Client,
    ) -> Result<Self, InternalError> {
        let maybe = client.engine.next_handshake(
            MessageType::ServerKeyExchange,
            &mut client.defragment_buffer,
        )?;

        let Some(handshake) = maybe else {
            return Ok(self);
        };

        let Body::ServerKeyExchange(ske) = &handshake.body else {
            unreachable!()
        };

        // ECDHE_PSK ServerKeyExchange carries an identity hint and the server's ECDH
        // parameters. They are unsigned, the PSK is mixed into the pre-master secret
        // so a peer without it cannot produce a valid Finished.
        let (hint_range, curve_type, named_group, public_key_range) = match &ske.params {
            ServerKeyExchangeParams::EcdhePsk(p) => (
                p.hint.hint_range.clone(),
                p.ecdh.curve_type,
                p.ecdh.named_group,
                p.ecdh.public_key_range.clone(),
            ),
            _ => {
                return Err(Error::UnexpectedMessage(
                    crate::UnexpectedMessageError::ServerKeyExchangeNotEcdhePsk,
                )
                .into());
            }
        };

        drop(handshake);

        // Only named curves are currently supported
        if curve_type != CurveType::NamedCurve {
            return Err(Error::SecurityError(
                crate::SecurityError::UnsupportedKeyExchangeAlgorithm,
            )
            .into());
        }

        check_group_offered(client, named_group)?;

        trace!("ECDHE_PSK identity hint ({} bytes)", hint_range.len());
        // Hint is informational only; we don't use it for PSK lookup currently

        let public_key = &client.defragment_buffer[public_key_range];
        let kx_buf = Buf::new();
        let shared_secret = Buf::new();
        let engine = &mut client.engine;
        let taken = engine.crypto_context.process_ecdh_params(
            named_group,
            public_key,
            kx_buf,
            shared_secret,
            &mut engine.rng,
        );
        if let Err(error) = taken {
            return Err(engine.refuse_key_share(error).into());
        }

        // PSK has no CertificateRequest
        Ok(Self::AwaitServerHelloDone)
    }

    fn await_certificate_request(self, client: &mut Client) -> Result<Self, InternalError> {
        let has_done = client
            .engine
            .has_complete_handshake(MessageType::ServerHelloDone);

        if has_done {
            return Ok(Self::AwaitServerHelloDone);
        }

        let maybe = client.engine.next_handshake(
            MessageType::CertificateRequest,
            &mut client.defragment_buffer,
        )?;

        let Some(handshake) = maybe else {
            // stay in same state
            return Ok(self);
        };

        let Body::CertificateRequest(cr) = &handshake.body else {
            unreachable!()
        };

        client.certificate_requested = true;

        // The hash that goes with the curve of our key, or another that the server lists and the key can
        // sign with (RFC 5246, section 7.4.8).
        let crypto = client.engine.crypto_context();
        let own = crypto.private_key_default_hash_algorithm();
        let mut usable = crypto.private_key_supported_hash_algorithms();
        usable.retain(|hash| cr.supports_hash_algorithm(*hash));
        // All our keys are for ECDSA.
        let ecdsa = ClientCertificateType::ECDSA_SIGN;
        if !cr.certificate_types.contains(&ecdsa) {
            usable.clear();
        }
        let own = own.filter(|own| usable.contains(own));
        client.certificate_verify = own.or(usable.first().copied());
        debug!(
            "Received CertificateRequest; hash of our signature, if we have what it asks for: {:?}",
            client.certificate_verify
        );

        Ok(Self::AwaitServerHelloDone)
    }

    fn await_server_hello_done(self, client: &mut Client) -> Result<Self, InternalError> {
        let maybe = client
            .engine
            .next_handshake(MessageType::ServerHelloDone, &mut client.defragment_buffer)?;

        let Some(handshake) = maybe else {
            // stay in same state
            return Ok(self);
        };

        let Body::ServerHelloDone = handshake.body else {
            unreachable!()
        };

        trace!("Received ServerHelloDone");
        client.engine.keep_transcript(client.certificate_verify);

        let cipher_suite = client.engine.cipher_suite().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoCipherSuiteSelected,
        ))?;

        if cipher_suite.is_psk() {
            // PSK: no certificates involved
            return Ok(Self::SendClientKeyExchange);
        }

        // Validate the server certificate
        if client.server_certificates.is_empty() {
            return Err((Error::CertificateError(
                crate::CertificateError::NoServerCertificateReceived,
            ))
            .into());
        }

        // Send the server certificate or key as an event
        let has_raw_public_key = client.engine.crypto_context().peer_has_raw_public_key();
        client.local_events.extend(LocalEvent::of_peer(
            client.server_certificates.len(),
            has_raw_public_key,
        ));

        if client.certificate_requested {
            Ok(Self::SendCertificate)
        } else {
            Ok(Self::SendClientKeyExchange)
        }
    }

    fn send_certificate(self, client: &mut Client) -> Result<Self, InternalError> {
        debug!("Sending Certificate");

        // Start/restart flight timer for client Flight 5
        client.engine.flight_begin(5);

        // If nothing that we have fits, the list is empty, and the server decides what that means (RFC 5246,
        // section 7.4.6).
        let is_empty = client.certificate_verify.is_none();
        client
            .engine
            .create_handshake(MessageType::Certificate, |body, engine| {
                handshake_create_certificate(body, engine, is_empty)
            })?;

        Ok(Self::SendClientKeyExchange)
    }

    fn send_client_key_exchange(self, client: &mut Client) -> Result<Self, InternalError> {
        trace!("Sending ClientKeyExchange");

        // Start/restart flight timer only if this flight did not start with Certificate
        if !client.certificate_requested {
            client.engine.flight_begin(5);
        }

        // Send client key exchange message
        client.engine.create_handshake(
            MessageType::ClientKeyExchange,
            handshake_create_client_key_exchange,
        )?;

        // The session hash is of all messages up to and including ClientKeyExchange (RFC 7627, section 3).
        let cipher_suite = client.engine.cipher_suite().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoCipherSuiteSelected,
        ))?;

        let suite_hash = cipher_suite.hash_algorithm();
        let session_hash = client.engine.transcript_digest(suite_hash);
        let session_hash = session_hash.map_err(Error::CryptoError)?;
        let mut out = client.engine.pop_buffer();
        let mut scratch = client.engine.pop_buffer();
        client
            .engine
            .crypto_context_mut()
            .derive_extended_master_secret(
                session_hash.as_ref(),
                suite_hash,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;
        client.engine.push_buffer(out);
        client.engine.push_buffer(scratch);

        if client.certificate_verify.is_some() {
            Ok(Self::SendCertificateVerify)
        } else {
            Ok(Self::SendChangeCipherSpec)
        }
    }

    fn send_certificate_verify(self, client: &mut Client) -> Result<Self, InternalError> {
        debug!("Sending CertificateVerify");

        // Send the certificate verify message
        let hash = client.certificate_verify.ok_or(Error::CryptoError(
            crate::CryptoError::NoPrivateKeyConfigured,
        ))?;
        client
            .engine
            .create_handshake(MessageType::CertificateVerify, |body, engine| {
                handshake_create_certificate_verify(body, engine, hash)
            })?;
        client.engine.keep_transcript(None);

        Ok(Self::SendChangeCipherSpec)
    }

    fn send_change_cipher_spec(self, client: &mut Client) -> Result<Self, InternalError> {
        Self::derive_keys(client)?;

        // Send change cipher spec
        trace!("Sending ChangeCipherSpec");
        client.engine.create_change_cipher_spec();

        Ok(Self::SendFinished)
    }

    fn derive_keys(client: &mut Client) -> Result<(), Error> {
        trace!("Deriving keys");
        let Some(cipher_suite) = client.engine.cipher_suite() else {
            return Err(Error::InvalidState(
                crate::InvalidStateError::NoCipherSuiteSelected,
            ));
        };

        trace!("Using cipher suite for key derivation: {:?}", cipher_suite);

        let Some(server_random) = &client.server_random else {
            return Err(Error::InvalidState(
                crate::InvalidStateError::NoServerRandom,
            ));
        };

        // Extract and format the random values for key derivation
        let mut client_random_buf_b = Buf::new();
        let mut server_random_buf_b = Buf::new();

        // Serialize the random values to raw bytes
        // unwrap: is ok because we set the random in handle_timeout
        client.random.unwrap().serialize(&mut client_random_buf_b);
        server_random.serialize(&mut server_random_buf_b);
        let client_random_buf = client_random_buf_b;
        let server_random_buf = server_random_buf_b;

        let mut out = client.engine.pop_buffer();
        let mut scratch = client.engine.pop_buffer();
        // Derive the encryption/decryption keys
        let keys = client
            .engine
            .crypto_context_mut()
            .derive_keys(
                cipher_suite,
                &client_random_buf,
                &server_random_buf,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        client.engine.set_keys(keys)?;

        client.engine.push_buffer(out);
        client.engine.push_buffer(scratch);

        Ok(())
    }

    fn send_finished(self, client: &mut Client) -> Result<Self, InternalError> {
        trace!("Sending Finished message to complete handshake");

        client
            .engine
            .create_handshake(MessageType::Finished, |body, engine| {
                // Calculate verify data for Finished message using PRF
                let verify_data = engine.generate_verify_data(true)?;

                debug!("Generated verify data for Finished message (12 bytes)");

                // Directly write the verify data without creating Finished struct
                body.extend_from_slice(&verify_data);
                Ok(())
            })?;

        Ok(Self::AwaitChangeCipherSpec)
    }

    fn await_change_cipher_spec(self, client: &mut Client) -> Result<Self, InternalError> {
        if !client.engine.has_change_cipher_spec() {
            // Stay in same state
            return Ok(self);
        }

        // Expect every record to be decrypted from now on.
        trace!("Received ChangeCipherSpec; enabling peer encryption");
        client.engine.enable_peer_encryption()?;

        Ok(Self::AwaitNewSessionTicket)
    }

    fn await_new_session_ticket(self, client: &mut Client) -> Result<Self, InternalError> {
        let has_finished = client.engine.has_complete_handshake(MessageType::Finished);

        if has_finished {
            return Ok(Self::AwaitFinished);
        }

        let maybe = client
            .engine
            .next_handshake(MessageType::NewSessionTicket, &mut client.defragment_buffer)?;

        let Some(handshake) = maybe else {
            // Stay in same state
            return Ok(self);
        };

        let Body::NewSessionTicket(_t) = handshake.body else {
            unreachable!()
        };

        // TODO(martin): handle ticket for restart

        trace!("Received NewSessionTicket");

        Ok(Self::AwaitFinished)
    }

    fn await_finished(self, client: &mut Client) -> Result<Self, InternalError> {
        if !client.engine.has_awaited_handshake() {
            // stay in same state
            return Ok(self);
        }

        // Generate expected verify data based on current transcript.
        // This must be done before next_handshake() below since
        // it should not include Finished itself.
        let expected = client.engine.generate_verify_data(false)?;

        let maybe = client
            .engine
            .next_handshake(MessageType::Finished, &mut client.defragment_buffer)?;

        if maybe.is_none() {
            // stay in same state
            return Ok(self);
        }

        // Extract the range from the handshake
        let verify_data_range = if let Some(ref handshake) = maybe {
            if let Body::Finished(finished) = &handshake.body {
                finished.verify_data_range.clone()
            } else {
                panic!("Finished message should have been parsed");
            }
        } else {
            unreachable!()
        };

        // Drop maybe to release the buffer borrow
        drop(maybe);

        // Now we can access the buffer
        let verify_data = &client.defragment_buffer[verify_data_range];
        trace!(
            "Finished.verify_data received len={}, expected len={}",
            verify_data.len(),
            expected.len()
        );
        // Use constant-time comparison to prevent timing attacks
        let is_eq: bool = verify_data.ct_eq(expected.as_slice()).into();
        if !is_eq {
            return Err((Error::SecurityError(
                crate::SecurityError::ServerFinishedVerificationFailed,
            ))
            .into());
        }

        trace!("Server Finished verified successfully");

        // Receiving server Finished implicitly acks our Flight 5; stop resends
        client.engine.flight_stop_resend_timers(client.last_now);

        // Emit Connected event
        client.local_events.push_back(LocalEvent::Connected);

        // Extract and emit SRTP keying material if we have a negotiated profile
        if let Some(profile) = client.negotiated_srtp_profile {
            let suite_hash = client.engine.cipher_suite().unwrap().hash_algorithm();

            let mut out = client.engine.pop_buffer();
            let mut scratch = client.engine.pop_buffer();
            if let Ok(keying_material) = client
                .engine
                .crypto_context()
                .extract_srtp_keying_material(profile, suite_hash, &mut out, &mut scratch)
            {
                client.engine.push_buffer(out);
                client.engine.push_buffer(scratch);
                // Emit the keying material event with the negotiated profile
                debug!(
                    "SRTP keying material extracted ({} bytes) for profile: {:?}",
                    keying_material.len(),
                    profile
                );
                // expect should be correct here since we negotiated the profile
                let profile = client
                    .negotiated_srtp_profile
                    .expect("SRTP profile should be negotiated");
                client
                    .local_events
                    .push_back(LocalEvent::KeyingMaterial(keying_material, profile));
            } else {
                client.engine.push_buffer(out);
                client.engine.push_buffer(scratch);
            }
        }

        client.engine.release_application_data();

        debug!("Handshake complete; ready for application data");

        Ok(Self::AwaitApplicationData)
    }

    fn await_application_data(self, client: &mut Client) -> Result<Self, InternalError> {
        if client.engine.close_notify_received() {
            // RFC 5246 §7.2.1: respond with a reciprocal close_notify and
            // close down immediately, discarding any pending writes.
            client.engine.discard_pending_writes()?;
            client.engine.create_record(ContentType::Alert, 1, |body| {
                body.push(1); // level: warning
                body.push(0); // description: close_notify
            })?;
            client.engine.note_closed();
            return Ok(State::Closed);
        }

        match client.engine.send_queued_data(&mut client.queued_data) {
            // The rest goes once there is room.
            Ok(()) | Err(Error::TransmitQueueFull) => Ok(self),
            Err(error) => Err(error.into()),
        }
    }
}

fn handshake_create_client_hello(
    body: &mut Buf,
    engine: &mut Engine,
    cookie: Cookie,
    random: Random,
    session_id: SessionId,
    extension_data: &mut Buf,
    asked_extensions: &mut ExtensionTypes,
) -> Result<(), Error> {
    let client_version = ProtocolVersion::DTLS1_2;

    // Get cipher suites from config that are compatible with our key. Those with CBC come last.
    let cipher_suites: CipherSuiteVec = engine
        .config()
        .dtls12_cipher_suites()
        .map(|cs| cs.suite())
        .filter(|suite| engine.crypto_context().is_cipher_suite_compatible(*suite))
        .take(MAX_CIPHER_SUITES)
        .collect();

    #[cfg(feature = "cbc")]
    if cipher_suites.is_empty() {
        return Err(crate::ConfigError::NoCipherSuitesAfterFiltering.into());
    }

    debug!(
        "Sending ClientHello: DTLS version={:?}, cookie_len={}, offering {} cipher suites",
        client_version,
        cookie.len(),
        cipher_suites.len()
    );

    let mut compression_methods = ArrayVec::new();
    compression_methods.push(CompressionMethod::Null);

    let auth = engine.crypto_context().certificate_auth();
    let psk_server_name = engine
        .config()
        .psk_server_name()
        .map(|name| (ExtensionType::ServerName, serialize_host_name(name)));
    let extra = match auth {
        Some(auth) => auth.client_hello_extensions(),
        None => psk_server_name.as_slice(),
    };

    // Create ClientHello with all required extensions
    let client_hello = ClientHello::new(
        client_version,
        random,
        session_id,
        cookie,
        cipher_suites,
        compression_methods,
    )
    .with_extensions(extension_data, engine.config(), extra);

    client_hello.serialize(extension_data, body);
    let extensions = client_hello.extensions.iter();
    *asked_extensions = extensions.map(|ext| ext.extension_type).collect();
    Ok(())
}

/// What the hello of a client of both versions asks for.
fn types_of(hello: &HybridClientHello) -> ExtensionTypes {
    hello
        .extension_types()
        .map(ExtensionType::from_u16)
        .collect()
}

/// Check that the server-chosen group is one the client was configured to offer.
fn check_group_offered(client: &Client, group: NamedGroup) -> Result<(), Error> {
    if client
        .engine
        .config()
        .kx_groups()
        .any(|g| g.name() == group)
    {
        Ok(())
    } else {
        Err(Error::CryptoError(
            crate::CryptoError::UnsupportedEcdheNamedGroup(group),
        ))
    }
}

fn handshake_create_certificate(
    body: &mut Buf,
    engine: &mut Engine,
    is_empty: bool,
) -> Result<(), Error> {
    if is_empty {
        body.extend_from_slice(&[0; 3]);
        return Ok(());
    }
    let crypto = engine.crypto_context();
    crypto
        .serialize_certificate(body)
        .map_err(Error::CryptoError)
}

fn handshake_create_client_key_exchange(body: &mut Buf, engine: &mut Engine) -> Result<(), Error> {
    // Just check that a cipher suite exists without binding to unused variable
    let Some(cipher_suite) = engine.cipher_suite() else {
        return Err(Error::InvalidState(
            crate::InvalidStateError::NoCipherSuiteSelected,
        ));
    };
    let key_exchange_algorithm = cipher_suite.as_key_exchange_algorithm();

    debug!("Using key exchange algorithm: {:?}", key_exchange_algorithm);

    match key_exchange_algorithm {
        KeyExchangeAlgorithm::EECDH => {
            // Get group info before the mutable borrow
            let group_info = engine.crypto_context().get_key_exchange_group_info();

            // For ECDHE, use the group information we retrieved earlier
            let Some((curve_type, named_group)) = group_info else {
                unreachable!("No group info available for ECDHE");
            };

            trace!(
                "Using ECDHE group info: {:?}, {:?}",
                curve_type, named_group
            );

            let public_key = engine
                .crypto_context_mut()
                .maybe_init_key_exchange()
                .map_err(Error::CryptoError)?;

            trace!("Generated public key size: {} bytes", public_key.len());
            ClientKeyExchange::serialize_from_bytes(public_key, body);
        }
        KeyExchangeAlgorithm::PSK => {
            let identity = resolve_psk(engine)?;
            engine
                .crypto_context_mut()
                .compute_psk_pre_master_secret()
                .map_err(Error::CryptoError)?;
            ClientPskKeys::serialize_from_bytes(&identity, body);
        }
        KeyExchangeAlgorithm::ECDHE_PSK => {
            let identity = resolve_psk(engine)?;
            let crypto = engine.crypto_context_mut();
            // The ServerKeyExchange already gave us the ECDH shared secret
            crypto
                .compute_ecdhe_psk_pre_master_secret()
                .map_err(Error::CryptoError)?;
            let public_key = crypto
                .maybe_init_key_exchange()
                .map_err(Error::CryptoError)?;
            ClientEcdhePskKeys::serialize_from_bytes(&identity, public_key, body);
        }
        _ => {
            return Err(Error::SecurityError(
                crate::SecurityError::UnsupportedKeyExchangeAlgorithm,
            ));
        }
    }

    Ok(())
}

/// Set the PSK for the configured identity on the crypto context and return the identity.
///
/// Without a key it is an error, and there is no ClientKeyExchange.
fn resolve_psk(engine: &mut Engine) -> Result<Vec<u8>, Error> {
    let identity = engine
        .config()
        .psk_identity()
        .ok_or(Error::PskError(crate::PskError::NoPskIdentityConfigured))?
        .to_vec();

    let psk = engine
        .config()
        .psk_resolver()
        .ok_or(Error::PskError(crate::PskError::NoPskResolverConfigured))?
        .resolve(&identity)
        .and_then(PreSharedKey::new)
        .ok_or(Error::PskError(crate::PskError::ResolverReturnedNoKey))?;

    engine.crypto_context_mut().set_psk(psk);
    Ok(identity)
}

/// `hash_alg` need not be the hash of the cipher suite.
fn handshake_create_certificate_verify(
    body: &mut Buf,
    engine: &mut Engine,
    hash_alg: HashAlgorithm,
) -> Result<(), Error> {
    debug!("Using hash algorithm for signature: {:?}", hash_alg);

    // Get the signature algorithm type
    // unwrap: CertificateVerify only sent for certificate-based suites
    let sig_alg = engine.crypto_context().signature_algorithm().unwrap();
    debug!("Using signature algorithm: {:?}", sig_alg);

    // Create the signature algorithm
    let algorithm = SignatureAndHashAlgorithm::new(hash_alg, sig_alg);

    let mut signature = engine.pop_buffer();

    // Sign all handshake messages
    let digest = engine
        .transcript_digest(hash_alg)
        .map_err(Error::CryptoError)?;
    engine
        .crypto_context
        .sign_digest(&digest, &mut signature)
        .map_err(Error::CryptoError)?;

    debug!("Generated signature size: {} bytes", signature.len());

    // For sending, directly write the CertificateVerify bytes
    body.extend_from_slice(&algorithm.as_u16().to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(&signature);

    engine.push_buffer(signature);

    Ok(())
}

impl LocalEvent {
    /// What the peer has shown: its intermediates in reverse wire order and then its certificate,
    /// or its raw public key.
    pub fn of_peer(count: usize, has_raw_public_key: bool) -> impl Iterator<Item = LocalEvent> {
        (0..count).rev().map(move |index| match has_raw_public_key {
            true => LocalEvent::PeerRawPublicKey,
            false => LocalEvent::PeerCert(index),
        })
    }

    pub fn into_output<'a>(
        self,
        buf: &'a mut [u8],
        peer_certs: &[Buf],
    ) -> Result<Output<'a>, (Self, usize)> {
        match self {
            LocalEvent::PeerRawPublicKey => {
                let l = peer_certs[0].len();
                if l > buf.len() {
                    return Err((self, l));
                }
                buf[..l].copy_from_slice(&peer_certs[0]);
                Ok(Output::PeerRawPublicKey(&buf[..l]))
            }
            LocalEvent::PeerCert(index) => {
                let l = peer_certs[index].len();
                if l > buf.len() {
                    return Err((self, l));
                }
                buf[..l].copy_from_slice(&peer_certs[index]);
                if index == 0 {
                    Ok(Output::PeerCert(&buf[..l]))
                } else {
                    Ok(Output::Intermediate(&buf[..l]))
                }
            }
            LocalEvent::Connected => Ok(Output::Connected),
            LocalEvent::KeyingMaterial(m, profile) => {
                Ok(Output::KeyingMaterial(KeyingMaterial::new(&m), profile))
            }
        }
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::dtls12::message::Dtls12CipherSuite;

    /// Take a packet, without the states.
    fn take(client: &mut Client, packet: &[u8]) {
        let engine = &mut client.engine;
        let mut datagram = engine.begin_datagram(packet).expect("no limit of bytes");
        let mut take = || engine.take_record(&mut datagram, Instant::now());
        while take().expect("take a record") {}
    }

    fn psk_client() -> Client {
        let engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        Client::new_with_engine(engine, Instant::now())
    }

    fn epoch0_handshake_packet(msg_type: MessageType, message_seq: u16, body: &[u8]) -> Vec<u8> {
        let handshake_len = 12 + body.len();
        let mut packet = Vec::new();
        packet.push(ContentType::Handshake.as_u8());
        packet.extend_from_slice(&[0xfe, 0xfd]);
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u64.to_be_bytes()[2..]);
        packet.extend_from_slice(&(handshake_len as u16).to_be_bytes());
        packet.push(msg_type.as_u8());
        packet.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        packet.extend_from_slice(&message_seq.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes()[1..]);
        packet.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        packet.extend_from_slice(body);
        packet
    }

    #[cfg(feature = "rcgen")]
    #[test]
    fn server_cannot_select_an_unoffered_srtp_profile() {
        let profile = SrtpProfile::AEAD_AES_128_GCM;
        let expected = crate::SecurityError::ServerSelectedDisallowedSrtpProfile(profile);
        assert_srtp_rejected(&[SrtpProfile::AES128_CM_SHA1_80], expected);
        assert_srtp_rejected(&[], crate::SecurityError::UnexpectedUseSrtpExtension);
    }

    #[cfg(feature = "rcgen")]
    fn assert_srtp_rejected(offered: &[SrtpProfile], expected: crate::SecurityError) {
        let config = Arc::new(
            Config::builder()
                .srtp_profiles(offered)
                .build()
                .expect("client config"),
        );
        let cert =
            crate::certificate::generate_self_signed_certificate().expect("client certificate");
        let auth = CertificateAuth::new(cert, &config, "Client");
        let engine = Engine::new(config, AuthMode::Certificate(Box::new(auth)));
        let mut client = Client::new_with_engine(engine, Instant::now());
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0; 32]);
        body.push(0); // session_id
        body.extend_from_slice(
            &Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
                .as_u16()
                .to_be_bytes(),
        );
        body.push(0); // compression
        body.extend_from_slice(&[0, 13, 0, 23, 0, 0, 0, 14, 0, 5, 0, 2, 0, 7, 0]);
        // It selects AES-128-GCM.
        let hello = epoch0_handshake_packet(MessageType::ServerHello, 0, &body);
        take(&mut client, &hello);

        let err = State::AwaitServerHello
            .await_server_hello(&mut client)
            .expect_err("server must select an offered SRTP profile");
        assert!(matches!(
            err,
            InternalError::Fatal(Error::SecurityError(actual)) if actual == expected
        ));
    }

    #[test]
    fn empty_server_certificate_is_certificate_error() {
        let mut client = psk_client();
        let empty = epoch0_handshake_packet(MessageType::Certificate, 0, &[0, 0, 0]);
        take(&mut client, &empty);

        let err = State::AwaitCertificate
            .await_certificate(&mut client)
            .expect_err("empty server Certificate should fail");

        assert!(matches!(
            err,
            crate::InternalError::Fatal(Error::CertificateError(_))
        ));
    }

    #[test]
    fn derive_keys_without_cipher_suite_is_invalid_state() {
        let mut client = psk_client();

        let err = State::derive_keys(&mut client)
            .expect_err("derive_keys requires negotiated cipher suite");

        assert!(matches!(err, Error::InvalidState(_)));
    }

    #[test]
    fn derive_keys_without_server_random_is_invalid_state() {
        let mut client = psk_client();
        client
            .engine
            .set_cipher_suite(Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256);

        let err = State::derive_keys(&mut client).expect_err("derive_keys requires server random");

        assert!(matches!(err, Error::InvalidState(_)));
    }

    /// Both ends have the same keys, so the server's Finished decrypts. Only
    /// its content tells that the two have not seen the same handshake.
    #[test]
    fn finished_for_another_handshake_is_refused() {
        struct FixedPsk;

        impl crate::PskResolver for FixedPsk {
            fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
                Some(b"0123456789abcdef".to_vec())
            }
        }

        fn packets(mut poll: impl FnMut(&mut [u8]) -> Option<usize>) -> Vec<Vec<u8>> {
            let mut buffer = [0; 2048];
            let mut packets = Vec::new();
            while let Some(length) = poll(&mut buffer) {
                packets.push(buffer[..length].to_vec());
            }
            packets
        }

        fn length(output: Output<'_>) -> Option<usize> {
            match output {
                Output::Packet(packet) => Some(packet.len()),
                Output::Connected => Some(0),
                _ => None,
            }
        }

        let now = Instant::now();
        for suite in [
            // The default provider is that of aws-lc-rs if there are both
            #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
            Dtls12CipherSuite::PSK_AES128_CCM_8,
            Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256,
            #[cfg(feature = "cbc")]
            Dtls12CipherSuite::PSK_AES128_CBC_SHA256,
        ] {
            let builder = || {
                Config::builder()
                    .dtls12_cipher_suites(&[suite])
                    .srtp_profiles(&[])
            };
            let config = builder().with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
            let mut client = Client::new_psk(Arc::new(config.build().expect("config")), now);
            let config = builder().with_psk_server(None, Arc::new(FixedPsk));
            let mut server = Server::new_psk(Arc::new(config.build().expect("config")), now);
            client.handle_timeout(now).expect("start client");
            server.handle_timeout(now).expect("start server");

            let mut result = Ok(());
            // Three round trips are enough. A client that still waits after more fails the test.
            for _ in 0..8 {
                if result.is_err() {
                    break;
                }
                for packet in packets(|buffer| length(client.poll_output(buffer))) {
                    server.handle_packet(&packet).expect("server takes it");
                }
                if client.state == State::AwaitChangeCipherSpec {
                    // One more message in what the client has seen
                    client
                        .engine
                        .create_handshake(MessageType::Finished, |_, _| Ok(()))
                        .expect("change the transcript");
                }
                for packet in packets(|buffer| length(server.poll_output(buffer))) {
                    result = result.and_then(|()| client.handle_packet(&packet));
                }
            }
            assert_eq!(
                result,
                Err(Error::SecurityError(
                    crate::SecurityError::ServerFinishedVerificationFailed
                ))
            );
        }
    }

    /// A client that leaves out a part of its flight, and is right about all else.
    #[cfg(feature = "rcgen")]
    fn handshake_with_client(states: CertificateStates) -> (Client, Server) {
        let now = Instant::now();
        let config = Arc::new(Config::default());
        let certificate =
            || crate::certificate::generate_self_signed_certificate().expect("certificate");
        let mut auth = CertificateAuth::new(certificate(), &config, "Client");
        auth.client_states = states;
        let auth = AuthMode::Certificate(Box::new(auth));
        let mut client = Client::new_with_engine(Engine::new(Arc::clone(&config), auth), now);
        let mut server = Server::new(config, certificate(), now);
        client.handle_timeout(now).expect("start client");
        server.handle_timeout(now).expect("start server");

        let mut buffer = [0; 2048];
        loop {
            let mut idle = true;
            while !matches!(client.poll_output(&mut buffer), Output::Timeout(_)) {
                idle = false;
                if let Some(length) = record_length(&buffer) {
                    let _ = server.handle_packet(&buffer[..length]);
                }
                buffer.fill(0);
            }
            while !matches!(server.poll_output(&mut buffer), Output::Timeout(_)) {
                idle = false;
                if let Some(length) = record_length(&buffer) {
                    let _ = client.handle_packet(&buffer[..length]);
                }
                buffer.fill(0);
            }
            if idle {
                return (client, server);
            }
        }
    }

    /// The length of the datagram at the start of `buffer`, which has zeros after it.
    #[cfg(feature = "rcgen")]
    fn record_length(buffer: &[u8]) -> Option<usize> {
        let mut at = 0;
        while (20..=23).contains(&buffer[at]) && buffer[at + 1] == 0xfe {
            at += 13 + usize::from(u16::from_be_bytes([buffer[at + 11], buffer[at + 12]]));
        }
        (at > 0).then_some(at)
    }

    #[cfg(feature = "rcgen")]
    #[test]
    fn server_waits_for_the_proof_of_the_private_key() {
        fn honest(state: State, client: &mut Client) -> Result<State, InternalError> {
            certificate_states(state, client)
        }
        fn no_proof(state: State, client: &mut Client) -> Result<State, InternalError> {
            let next = certificate_states(state, client)?;
            // The certificate itself goes.
            if next == State::SendClientKeyExchange {
                client.certificate_verify = None;
            }
            Ok(next)
        }
        fn no_certificate(state: State, client: &mut Client) -> Result<State, InternalError> {
            let next = certificate_states(state, client)?;
            client.certificate_verify = None;
            client.certificate_requested = false;
            Ok(next)
        }

        let (client, server) = handshake_with_client(honest);
        assert_eq!(client.state_name(), "AwaitApplicationData");
        assert_eq!(server.state_name(), "AwaitApplicationData");

        let (client, server) = handshake_with_client(no_proof);
        assert_eq!(client.state_name(), "AwaitChangeCipherSpec");
        assert_eq!(server.state_name(), "AwaitCertificateVerify");

        let (client, server) = handshake_with_client(no_certificate);
        assert_eq!(client.state_name(), "AwaitChangeCipherSpec");
        assert_eq!(server.state_name(), "Closed");
    }
}
