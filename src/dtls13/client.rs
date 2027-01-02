// DTLS 1.3 Client Handshake Flow (RFC 9147):
//
// 1. Client sends ClientHello (plaintext, epoch 0)
// 2. Server may respond with HelloRetryRequest (special ServerHello with magic random)
//    - If so, Client replaces transcript with message_hash and sends new ClientHello
// 3. Server sends ServerHello (plaintext, epoch 0)
//    - Client derives handshake secrets, installs recv handshake keys, enables peer encryption
// 4. Server sends EncryptedExtensions (encrypted, epoch 2)
// 5. Server sends CertificateRequest (optional, encrypted, epoch 2)
// 6. Server sends Certificate (encrypted, epoch 2)
// 7. Server sends CertificateVerify (encrypted, epoch 2)
// 8. Server sends Finished (encrypted, epoch 2)
//    - Client derives application secrets, installs application keys
//    - Client installs send handshake keys for its own flight
// 9. Client sends Certificate (if requested, encrypted, epoch 2)
// 10. Client sends CertificateVerify (if cert present, encrypted, epoch 2)
// 11. Client sends Finished (encrypted, epoch 2)
// 12. Handshake complete, application data flows on epoch 3
//
// This implementation is a Sans-IO DTLS 1.3 client.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use crate::Instant;
use crate::alert::{self, ReceivedAlert};
use crate::alpn;
use crate::auto::{Begun, HybridClientHello};
use crate::buffer::Buf;
use crate::buffer::ToBuf;
use crate::crypto::{ActiveKeyExchange, SrtpProfile};
use crate::dtls12::message::serialize_host_name;
use crate::dtls13::Server;
use crate::dtls13::engine::{Engine, done_if_full};
use crate::dtls13::message::Asn1Cert;
use crate::dtls13::message::Body;
use crate::dtls13::message::Certificate;
use crate::dtls13::message::CertificateEntry;
use crate::dtls13::message::ClientHello;
use crate::dtls13::message::CompressionMethod;
use crate::dtls13::message::Cookie;
use crate::dtls13::message::Dtls13CipherSuite;
use crate::dtls13::message::Extension;
use crate::dtls13::message::ExtensionType;
use crate::dtls13::message::KeyShareClientHello;
use crate::dtls13::message::KeyShareEntry;
use crate::dtls13::message::KeyUpdateRequest;
use crate::dtls13::message::MessageType;
use crate::dtls13::message::NamedGroup;
use crate::dtls13::message::ProtocolVersion;
use crate::dtls13::message::Random;
use crate::dtls13::message::ServerHello;
use crate::dtls13::message::SessionId;
use crate::dtls13::message::SignatureScheme;
use crate::dtls13::message::SupportedGroupsExtension;
use crate::dtls13::message::SupportedVersionsClientHello;
use crate::dtls13::message::UseSrtpExtension;
use crate::failure::ILLEGAL_PARAMETER;
use crate::own_chain::{self, Rule};
use crate::types::MaxFragmentLength;
use crate::{Error, InternalError, KeyingMaterial, Output, SecurityError};

/// DTLS 1.3 client
pub struct Client {
    /// Current client state.
    state: State,

    /// Engine in common between server and client.
    engine: Engine,

    /// Random unique data. Used for ClientHello.
    random: Option<Random>,

    /// Original auto-sense offer, retained for cookie retries.
    hybrid: Option<Box<HybridClientHello>>,

    /// Storage for extension data
    extension_data: Buf,

    /// Which of our protocols the two speak (RFC 7301).
    protocol: Option<usize>,

    /// The negotiated SRTP profile (if any)
    negotiated_srtp_profile: Option<SrtpProfile>,

    /// Server certificates
    server_certificates: Vec<Buf>,

    /// Buffer for defragmenting handshakes
    defragment_buffer: Buf,

    /// Whether the server requested client authentication
    client_auth_requested: bool,

    /// Whether we can sign as the server wants it
    can_sign: bool,

    /// Saved certificate_request_context from server's CertificateRequest
    cert_request_context: Option<Buf>,

    /// Cookie received from HRR, to echo in the retry ClientHello
    saved_cookie: Option<Buf>,

    /// The last now we seen
    last_now: Instant,

    /// Local events
    local_events: VecDeque<LocalEvent>,

    /// Data that is sent before we are connected.
    queued_data: Vec<Buf>,

    /// Active key exchange state (ECDHE)
    active_key_exchange: Option<Box<dyn ActiveKeyExchange>>,

    /// Whether we received a HelloRetryRequest
    hello_retry: bool,

    /// Group selected by HRR for retry
    hrr_selected_group: Option<NamedGroup>,

    /// Saved handshake secret for deriving application secrets
    handshake_secret: Option<Buf>,

    /// Client handshake traffic secret (for client Finished)
    client_hs_traffic_secret: Option<Buf>,

    /// Server handshake traffic secret (for server Finished verification)
    server_hs_traffic_secret: Option<Buf>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LocalEvent {
    PeerCert(usize),
    Connected,
    KeyingMaterial(ArrayVec<u8, 88>, SrtpProfile),
}

impl Client {
    pub(crate) fn new_with_engine(mut engine: Engine, now: Instant) -> Client {
        engine.set_client(true);
        let extension_data = engine.pop_buffer();
        let defragment_buffer = engine.pop_buffer();

        Client {
            state: State::SendClientHello,
            engine,
            random: None,
            hybrid: None,
            extension_data,
            protocol: None,
            negotiated_srtp_profile: None,
            server_certificates: Vec::with_capacity(3),
            defragment_buffer,
            client_auth_requested: false,
            can_sign: false,
            cert_request_context: None,
            saved_cookie: None,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
            active_key_exchange: None,
            hello_retry: false,
            hrr_selected_group: None,
            handshake_secret: None,
            client_hs_traffic_secret: None,
            server_hs_traffic_secret: None,
        }
    }

    /// Create a client from a hybrid ClientHello probe.
    ///
    /// Injects the hybrid's message and ECDHE state into a fresh engine,
    /// then starts in `AwaitServerHello`. The engine's handshake sequence
    /// number is advanced to 1 (one CH has been sent). The hybrid CH was
    /// already sent on the wire by `ClientPending`, so no record is
    /// enqueued for output.
    pub(crate) fn new_from_hybrid(begun: Begun) -> Client {
        let Begun {
            mut hybrid,
            config,
            certificate,
            now,
            timers,
            next_number,
        } = begun;
        let mut engine =
            Engine::new(config, certificate).expect("`Dtls::new_auto` has read the key");
        engine.set_client(true);

        // Inject the message and the sequence state from the hybrid CH that was
        // already sent on the wire by ClientPending.
        engine.inject_hybrid_client_hello(&hybrid.handshake_fragment, timers, next_number);
        let extension_data = engine.pop_buffer();
        let defragment_buffer = engine.pop_buffer();

        let active_key_exchange = hybrid.active_key_exchange.take();

        Client {
            state: State::AwaitServerHello,
            engine,
            random: Some(hybrid.random),
            hybrid: Some(hybrid),
            extension_data,
            protocol: None,
            negotiated_srtp_profile: None,
            server_certificates: Vec::with_capacity(3),
            defragment_buffer,
            client_auth_requested: false,
            can_sign: false,
            cert_request_context: None,
            saved_cookie: None,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
            active_key_exchange,
            hello_retry: false,
            hrr_selected_group: None,
            handshake_secret: None,
            client_hs_traffic_secret: None,
            server_hs_traffic_secret: None,
        }
    }

    pub fn into_server(self) -> Server {
        Server::new_with_engine(self.engine, self.last_now, false)
    }

    pub(crate) fn state_name(&self) -> &'static str {
        self.state.name()
    }

    pub fn is_closing(&self) -> bool {
        (matches!(self.state, State::HalfClosedLocal | State::Closed) && !self.is_closed())
            || self.engine.close_notify_pending()
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
            && self.local_events.is_empty()
            && !self.engine.has_pending_close_output()
    }

    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        let result = self.take_packet(packet);
        let result = result.map_err(|error| self.engine.fail(error));
        self.close_if_ended();
        result
    }

    fn take_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        // The client starts the handshake (RFC 8446, section 4.1.2), so nothing before that is an answer.
        if self.state == State::Closed || self.state == State::SendClientHello {
            return Ok(());
        }

        let mut datagram = self.engine.datagram(packet);
        loop {
            while self.engine.take_record(&mut datagram, self.last_now)? {
                if let Some(error) = self
                    .make_progress()
                    .err()
                    .and_then(InternalError::into_public_error)
                {
                    return Err(error);
                }
            }
            match self.engine.next_datagram(datagram) {
                Some(waiting) => datagram = waiting,
                None => break,
            }
        }
        Ok(())
    }

    /// Nothing counts any more once the engine has ended the session.
    fn close_if_ended(&mut self) {
        if self.engine.has_ended() {
            self.state = State::Closed;
        }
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
        let result = self.take_timeout(now);
        let result = result.map_err(|error| self.engine.fail(error));
        self.close_if_ended();
        result
    }

    fn take_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        if self.random.is_none() {
            self.random = Some(self.engine.random()?);
        }
        self.engine.handle_timeout(now)?;
        match self.make_progress() {
            Ok(()) => Ok(()),
            Err(e) => e.into_public_error().map_or(Ok(()), Err),
        }
    }

    /// The size of records that the two have agreed on (RFC 6066, section 4).
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.engine.max_fragment_length()
    }

    /// The protocol that the two have agreed on (RFC 7301).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        let chosen = self.protocol?;
        Some(&self.engine.config().alpn_protocols()[chosen])
    }

    /// Send application data when the client is connected.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state == State::Closed || self.state == State::HalfClosedLocal {
            return Err(Error::ConnectionClosed);
        }

        if data.len() > self.engine.most_data() {
            return Err(Error::RecordTooLarge);
        }

        if self.state != State::AwaitApplicationData {
            self.queued_data.push(data.to_buf());
            return Ok(());
        }

        let queued = self.engine.send_queued_data(&mut self.queued_data);
        let sent = queued.and_then(|()| self.engine.send_data(data));
        self.close_if_ended();
        sent
    }

    /// End with a fatal alert. That of close_notify is no error.
    pub fn close_with_alert(&mut self, description: u8) -> Result<(), Error> {
        if description == 0 {
            return self.close();
        }
        alert::check_own(description, ProtocolVersion::DTLS1_3)?;
        match self.state {
            State::Closed => return Ok(()),
            // There is nobody to tell.
            State::SendClientHello => self.engine.abort(),
            _ => {
                _ = self
                    .engine
                    .end_session(description, Error::ConnectionClosed)
            }
        }
        self.state = State::Closed;
        Ok(())
    }

    /// See [`Engine::max_data_in`].
    pub fn max_data_in(&self, datagram: usize) -> Option<usize> {
        self.engine.max_data_in(datagram)
    }

    /// See [`Engine::set_mtu`].
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        self.engine.set_mtu(mtu)
    }

    /// Initiate graceful shutdown by sending a `close_notify` alert.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.state == State::Closed || self.state == State::HalfClosedLocal {
            return Ok(());
        }
        if self.state != State::AwaitApplicationData {
            self.engine.abort();
            self.state = State::Closed;
            return Ok(());
        }
        self.engine.send_queued_data(&mut self.queued_data)?;
        self.engine.close()?;
        self.state = if self.engine.is_over() {
            State::Closed
        } else {
            State::HalfClosedLocal
        };
        Ok(())
    }

    /// Let the states run until they wait, and send what they have to say.
    fn make_progress(&mut self) -> Result<(), InternalError> {
        self.run_states()?;
        self.engine.send_flight()?;
        Ok(())
    }

    fn run_states(&mut self) -> Result<(), InternalError> {
        loop {
            let prev_state = self.state;

            let new_state = prev_state.make_progress(self)?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    SendClientHello,
    AwaitServerHello,
    AwaitEncryptedExtensions,
    AwaitCertificateRequest,
    AwaitCertificate,
    AwaitCertificateVerify,
    AwaitFinished,
    SendCertificate,
    SendCertificateVerify,
    SendFinished,
    AwaitApplicationData,
    HalfClosedLocal,
    Closed,
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            State::SendClientHello => "SendClientHello",
            State::AwaitServerHello => "AwaitServerHello",
            State::AwaitEncryptedExtensions => "AwaitEncryptedExtensions",
            State::AwaitCertificateRequest => "AwaitCertificateRequest",
            State::AwaitCertificate => "AwaitCertificate",
            State::AwaitCertificateVerify => "AwaitCertificateVerify",
            State::AwaitFinished => "AwaitFinished",
            State::SendCertificate => "SendCertificate",
            State::SendCertificateVerify => "SendCertificateVerify",
            State::SendFinished => "SendFinished",
            State::AwaitApplicationData => "AwaitApplicationData",
            State::HalfClosedLocal => "HalfClosedLocal",
            State::Closed => "Closed",
        }
    }

    fn make_progress(self, client: &mut Client) -> Result<Self, InternalError> {
        if matches!(self, Self::AwaitApplicationData | Self::HalfClosedLocal) {
            // Session resumption is unsupported; consume tickets without changing the transcript.
            while client
                .engine
                .next_handshake_no_transcript(
                    MessageType::NewSessionTicket,
                    &mut client.defragment_buffer,
                )?
                .is_some()
            {
                client.engine.send_ack()?;
            }
        }

        match self {
            State::SendClientHello => self.send_client_hello(client),
            State::AwaitServerHello => self.await_server_hello(client),
            State::AwaitEncryptedExtensions => self.await_encrypted_extensions(client),
            State::AwaitCertificateRequest => self.await_certificate_request(client),
            State::AwaitCertificate => self.await_certificate(client),
            State::AwaitCertificateVerify => self.await_certificate_verify(client),
            State::AwaitFinished => self.await_finished(client),
            State::SendCertificate => self.send_certificate(client),
            State::SendCertificateVerify => self.send_certificate_verify(client),
            State::SendFinished => self.send_finished(client),
            State::AwaitApplicationData => self.await_application_data(client),
            State::HalfClosedLocal => self.half_closed_local(client),
            State::Closed => Ok(self),
        }
    }

    fn send_client_hello(self, client: &mut Client) -> Result<Self, InternalError> {
        // unwrap: is ok because we set the random in handle_timeout
        let random = client.random.unwrap();

        // Determine flight number: 1 for initial CH, 3 for HRR retry
        let flight_no = if client.hello_retry { 3 } else { 1 };
        client.engine.flight_begin(flight_no);

        // Generate key exchange for the first supported group (or HRR-selected group)
        let group = if let Some(hrr_group) = client.hrr_selected_group {
            hrr_group
        } else if let Some(exchange) = &client.active_key_exchange {
            // A cookie-only retry repeats the original share.
            exchange.group()
        } else {
            // Use the initial client preference from the configured groups.
            client
                .engine
                .config()
                .kx_groups()
                .next()
                .map(|g| g.name())
                .ok_or(Error::CryptoError(
                    crate::CryptoError::NoSupportedKeyExchangeGroups,
                ))?
        };

        let kx_group = client
            .engine
            .find_kx_group(group)
            .ok_or(Error::CryptoError(
                crate::CryptoError::KeyExchangeGroupNotFound(group),
            ))?;

        let key_exchange = if let Some(key_exchange) = client.active_key_exchange.take() {
            key_exchange
        } else {
            let kx_buf = client.engine.pop_buffer();
            kx_group
                .start_exchange_with_rng(kx_buf, &mut |bytes| {
                    client
                        .engine
                        .config()
                        .crypto_provider()
                        .secure_random
                        .fill(bytes)
                })
                .map_err(Error::CryptoError)?
        };

        // Build the key_share extension data into extension_data buffer
        client.extension_data.clear();

        // Serialize extensions into extension_data
        let pub_key = key_exchange.pub_key();
        let pub_key_start = client.extension_data.len();
        client.extension_data.extend_from_slice(pub_key);
        let pub_key_end = client.extension_data.len();

        client.active_key_exchange = Some(key_exchange);

        // Store cookie data in extension_data if we have one from HRR
        let cookie_range = if let Some(ref cookie) = client.saved_cookie {
            let cookie_start = client.extension_data.len();
            client.extension_data.extend_from_slice(cookie);
            let cookie_end = client.extension_data.len();
            Some(cookie_start..cookie_end)
        } else {
            None
        };

        client
            .engine
            .create_handshake(MessageType::ClientHello, |body, engine| {
                if let Some(hybrid) = &mut client.hybrid {
                    if let Some(cookie) = &client.saved_cookie {
                        hybrid.set_retry_cookie(cookie);
                    }
                    if client.hrr_selected_group.is_some() {
                        hybrid.set_key_share(
                            group,
                            &client.extension_data[pub_key_start..pub_key_end],
                        );
                    }
                    check_length(hybrid.extensions_len())?;
                    hybrid.serialize(body);
                    return Ok(());
                }
                handshake_create_client_hello(
                    body,
                    engine,
                    random,
                    group,
                    pub_key_start..pub_key_end,
                    cookie_range.clone(),
                    &client.extension_data,
                )
            })?;

        Ok(Self::AwaitServerHello)
    }

    fn await_server_hello(self, client: &mut Client) -> Result<Self, InternalError> {
        let maybe = client
            .engine
            .next_hello(MessageType::ServerHello, &mut client.defragment_buffer)?;

        let Some(handshake) = maybe else {
            return Ok(self);
        };

        let Body::ServerHello(ref server_hello) = handshake.body else {
            unreachable!()
        };

        let is_retry = server_hello.is_hello_retry_request();
        if is_retry && client.hello_retry {
            return Err(Error::SecurityError(
                crate::SecurityError::UnexpectedSecondHelloRetryRequest,
            )
            .into());
        }

        // The version comes before anything that a server of DTLS 1.2 may choose (RFC 8446, appendix D.1).
        // `legacy_version` has no part in the choice (section 4.2.1).
        if !is_retry && server_hello.extensions.is_none() {
            return Err(Error::IncompleteServerHello.into());
        }
        let error = match is_retry {
            true => SecurityError::HrrDidNotSelectDtls13,
            false => SecurityError::ServerDidNotNegotiateDtls13,
        };
        check_version(client, server_hello, error)?;
        // RFC 9846, sections 4.2.3 and 4.2.4
        if server_hello.legacy_version != ProtocolVersion::DTLS1_2 {
            let error = SecurityError::WrongLegacyVersion(server_hello.legacy_version);
            return Err(Error::SecurityError(error).into());
        }

        // Neither may differ in a HelloRetryRequest (RFC 8446, section 4.1.4).
        if server_hello.legacy_compression_method != CompressionMethod::Null {
            return Err((Error::SecurityError(
                crate::SecurityError::ServerHelloCompressionMustBeNull,
            ))
            .into());
        }
        // Ours is empty (RFC 8446, section 4.1.3).
        if !server_hello.legacy_session_id.is_empty() {
            return Err(Error::SecurityError(SecurityError::ServerHelloSessionIdNotEchoed).into());
        }
        if let Some(kind) = server_hello.misplaced() {
            // RFC 8446, section 4.2: the one alert is for what we have asked for, and the other for what we have not.
            let is_alpn = kind == ExtensionType::ApplicationLayerProtocolNegotiation;
            if is_alpn && client.engine.config().alpn_protocols().is_empty() {
                let error = SecurityError::UnaskedExtension(kind.as_u16());
                return Err(Error::SecurityError(error).into());
            }
            return Err(Error::SecurityError(kind.refuse()).into());
        }

        if is_retry {
            debug!("Received HelloRetryRequest");

            client.hrr_selected_group = server_hello.retry_group();

            // Extract the cookie from HRR extensions
            if let Some(ref extensions) = server_hello.extensions {
                for ext in extensions {
                    if ext.extension_type == ExtensionType::Cookie {
                        let ext_data = ext.extension_data(&client.defragment_buffer);
                        let mut cookie = client.engine.pop_buffer();
                        cookie.extend_from_slice(ext_data);
                        client.saved_cookie = Some(cookie);
                    }
                }
            }

            // Validate HRR cipher suite
            if !client
                .engine
                .is_cipher_suite_allowed(server_hello.cipher_suite)
            {
                return Err((Error::SecurityError(
                    crate::SecurityError::HrrSelectedDisallowedCipherSuite,
                ))
                .into());
            }
            client.engine.set_cipher_suite(server_hello.cipher_suite);

            // RFC 8446, section 4.2.8. Without a retry before it, the share that has gone is of this group.
            if let Some(group) = client.hrr_selected_group {
                let sent = client.active_key_exchange.as_ref().map(|key| key.group());
                if sent == Some(group) || client.engine.find_kx_group(group).is_none() {
                    let error = SecurityError::HrrSelectedWrongGroup(group);
                    return Err(Error::SecurityError(error).into());
                }
            } else if client.saved_cookie.is_none() {
                return Err(Error::SecurityError(SecurityError::HrrChangesNothing).into());
            }

            client
                .engine
                .replace_first_hello()
                .map_err(Error::CryptoError)?;
            client
                .engine
                .add_to_transcript(MessageType::ServerHello, &client.defragment_buffer);
            client.hello_retry = true;

            // Per RFC 9846 Section 4.2.2: a retry may replace key_share only when HRR
            // contains key_share. Keep the original exchange for cookie-only
            // retries so ClientHello2 and the eventual shared secret use the
            // same key pair as ClientHello1.
            if client.hrr_selected_group.is_some() {
                client.active_key_exchange = None;
            }

            return Ok(Self::SendClientHello);
        }

        debug!(
            "Received ServerHello with cipher suite: {:?}",
            server_hello.cipher_suite
        );

        // Validate cipher suite
        let cs = server_hello.cipher_suite;
        if cs.is_unknown() {
            return Err((Error::SecurityError(
                crate::SecurityError::ServerSelectedUnknownCipherSuite,
            ))
            .into());
        }

        if !client.engine.is_cipher_suite_allowed(cs) {
            return Err(Error::SecurityError(
                crate::SecurityError::ServerSelectedDisallowedDtls13CipherSuite(cs),
            )
            .into());
        }

        // RFC 8446, section 4.1.4
        if client.hello_retry && client.engine.cipher_suite() != Some(cs) {
            return Err(
                Error::SecurityError(crate::SecurityError::CipherSuiteChangedAfterRetry(cs)).into(),
            );
        }

        client.engine.set_cipher_suite(cs);
        client.engine.run_transcript();
        client
            .engine
            .add_to_transcript(MessageType::ServerHello, &client.defragment_buffer);

        let key_share = server_hello.key_share().ok_or(Error::SecurityError(
            crate::SecurityError::ServerMissingKeyShare,
        ))?;
        let server_group = key_share.entry.group;

        // Complete ECDHE key exchange
        let key_exchange = client
            .active_key_exchange
            .take()
            .ok_or(Error::InvalidState(
                crate::InvalidStateError::NoActiveKeyExchange,
            ))?;

        if key_exchange.group() != server_group {
            return Err(
                Error::SecurityError(crate::SecurityError::ServerKeyShareGroupMismatch {
                    expected: key_exchange.group(),
                    actual: server_group,
                })
                .into(),
            );
        }

        let peer_pub_key = key_share.entry.key_exchange(&client.defragment_buffer);
        let mut shared_secret = client.engine.pop_buffer();
        key_exchange
            .complete(peer_pub_key, &mut shared_secret)
            .map_err(|error| client.engine.refuse_key_share(error))?;

        // Derive handshake secrets
        let (c_hs_traffic, s_hs_traffic, handshake_secret) =
            client.engine.derive_handshake_secrets(&shared_secret)?;

        // Save handshake secret for later application key derivation
        client.handshake_secret = Some(handshake_secret);
        client.engine.push_buffer(shared_secret);

        // Install handshake keys (recv for server messages, send installed later)
        client
            .engine
            .install_handshake_keys(&c_hs_traffic, &s_hs_traffic)?;

        // Retain the derived buffers for Finished verification and client flight.
        client.server_hs_traffic_secret = Some(s_hs_traffic);
        client.client_hs_traffic_secret = Some(c_hs_traffic);

        // Enable peer encryption for server's epoch 2 messages
        client.engine.enable_peer_encryption();

        client.hybrid = None;

        Ok(Self::AwaitEncryptedExtensions)
    }

    fn await_encrypted_extensions(self, client: &mut Client) -> Result<Self, InternalError> {
        let maybe = client.engine.next_handshake(
            MessageType::EncryptedExtensions,
            &mut client.defragment_buffer,
        )?;

        let Some(handshake) = maybe else {
            return Ok(self);
        };

        let Body::EncryptedExtensions(ref ee) = handshake.body else {
            unreachable!()
        };

        if let Some(kind) = ee.misplaced() {
            return Err(Error::SecurityError(kind.refuse()).into());
        }
        // RFC 8446, section 4.2
        if ee.has_server_name() && client.engine.config().server_name().is_none() {
            let error = SecurityError::UnaskedExtension(ExtensionType::ServerName.as_u16());
            return Err(Error::SecurityError(error).into());
        }
        // RFC 6066, section 4: the server repeats the value, or leaves the extension out.
        if let Some(value) = ee.max_fragment_length() {
            let error = match client.engine.config().max_fragment_length() {
                Some(size) if size.as_u8() == value => {
                    client.engine.agree_on(size);
                    None
                }
                Some(_) => Some(SecurityError::WrongMaxFragmentLength(value)),
                None => {
                    let kind = ExtensionType::MaxFragmentLength.as_u16();
                    Some(SecurityError::UnaskedExtension(kind))
                }
            };
            if let Some(error) = error {
                return Err(Error::SecurityError(error).into());
            }
        }
        // RFC 7301, section 3.1, and RFC 9325, section 3.8
        let kind = ExtensionType::ApplicationLayerProtocolNegotiation;
        let mut chosen = ee.extensions.iter();
        if let Some(chosen) = chosen.find(|ext| ext.extension_type == kind) {
            let protocols = client.engine.config().alpn_protocols();
            let data = chosen.extension_data(&client.defragment_buffer);
            let chosen = match protocols.is_empty() {
                true => Err(SecurityError::UnaskedExtension(kind.as_u16())),
                false => alpn::chosen(protocols, data),
            };
            client.protocol = Some(chosen.map_err(Error::SecurityError)?);
        }
        let selected = ee.srtp_profile();
        let config = client.engine.config();
        config.validate_use_srtp(selected.is_some())?;
        if let Some(profile) = selected {
            let error = Error::SecurityError(SecurityError::ServerMustSelectOneSrtpProfile);
            let profile = profile.ok_or(error)?.into();
            config.validate_srtp_profile(profile)?;
            client.negotiated_srtp_profile = Some(profile);
        }

        Ok(Self::AwaitCertificateRequest)
    }

    fn await_certificate_request(self, client: &mut Client) -> Result<Self, InternalError> {
        // CertificateRequest is optional. Check if Certificate is available instead.
        let has_cert = client
            .engine
            .has_complete_handshake(MessageType::Certificate);

        if has_cert {
            return Ok(Self::AwaitCertificate);
        }

        let maybe = client.engine.next_handshake(
            MessageType::CertificateRequest,
            &mut client.defragment_buffer,
        )?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::CertificateRequest(ref request) = handshake.body else {
            unreachable!()
        };
        if let Some(kind) = request.misplaced() {
            return Err(Error::SecurityError(kind.refuse()).into());
        }
        // RFC 8446, sections 4.3.2 and 4.4.3
        let Some(schemes) = request.schemes(&client.defragment_buffer) else {
            let error = SecurityError::CertificateRequestMissingSignatureAlgorithms;
            return Err(Error::SecurityError(error).into());
        };
        let ours = client.engine.signing_scheme();
        client.can_sign = ours.is_some_and(|ours| schemes.contains(&ours.as_u16().to_be_bytes()));
        // Section 4.4.2.3
        let listed = request.schemes_for_chain(&client.defragment_buffer);
        let own = client.engine.certificate_der();
        if let Some(listed) = listed.filter(|_| client.can_sign && !own.is_empty())
            && let Err(error) =
                own_chain::check(Rule::Client13, own, client.engine.config(), listed)
        {
            debug!("The server cannot check our certificate: {}", error);
            client.can_sign = false;
        }

        let context = request.context(&client.defragment_buffer);
        if !context.is_empty() {
            let mut ctx = client.engine.pop_buffer();
            ctx.extend_from_slice(context);
            client.cert_request_context = Some(ctx);
        }

        // CertificateRequest received - we'll send client Certificate + CertificateVerify
        debug!("Received CertificateRequest; enabling client authentication path");
        client.client_auth_requested = true;

        Ok(Self::AwaitCertificate)
    }

    fn await_certificate(self, client: &mut Client) -> Result<Self, InternalError> {
        let maybe = client
            .engine
            .next_handshake(MessageType::Certificate, &mut client.defragment_buffer)?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::Certificate(ref certificate) = handshake.body else {
            unreachable!()
        };

        if !certificate.context_range.is_empty() {
            return Err(Error::CertificateError(
                crate::CertificateError::ServerCertificateContextMustBeEmpty,
            )
            .into());
        }

        certificate.check(&client.defragment_buffer)?;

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

        // Extract certificate data before dropping handshake
        let cert_ranges: ArrayVec<_, 32> = certificate
            .certificate_list
            .iter()
            .map(|entry| entry.cert.as_slice(&client.defragment_buffer).to_vec())
            .collect();

        drop(maybe);

        for (i, cert_data) in cert_ranges.iter().enumerate() {
            trace!("Certificate #{} size: {} bytes", i + 1, cert_data.len());
            let mut buf = client.engine.pop_buffer();
            buf.extend_from_slice(cert_data);
            client.server_certificates.push(buf);
        }

        Ok(Self::AwaitCertificateVerify)
    }

    fn await_certificate_verify(self, client: &mut Client) -> Result<Self, InternalError> {
        if !client.engine.has_awaited_handshake() {
            return Ok(self);
        }

        // Compute transcript hash BEFORE consuming CertificateVerify.
        // Per RFC 8446 §4.4.3, the hash covers all messages up to but NOT
        // including CertificateVerify. next_handshake() will append CV to
        // the transcript, so we must capture the hash first.
        let transcript_hash = client
            .engine
            .transcript_hash()
            .map_err(Error::CryptoError)?;

        let maybe = client.engine.next_handshake(
            MessageType::CertificateVerify,
            &mut client.defragment_buffer,
        )?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::CertificateVerify(ref cv) = handshake.body else {
            unreachable!()
        };

        let scheme = cv.signed.scheme;
        let signature = cv.signed.signature(&client.defragment_buffer);

        // RFC 8446 §4.4.3: The receiver MUST verify that the signature algorithm
        // is one that was offered in the signature_algorithms extension.
        if !client.engine.signature_schemes().contains(&scheme) {
            return Err(
                Error::SecurityError(crate::SecurityError::SignatureSchemeNotOffered(scheme))
                    .into(),
            );
        }

        // Build the signed content per RFC 8446 Section 4.4.3:
        // 0x20 * 64 || "TLS 1.3, server CertificateVerify\0" || transcript_hash
        let mut signed_content = Buf::new();
        signed_content.extend_from_slice(&[0x20u8; 64]);
        signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed_content.extend_from_slice(transcript_hash.as_ref());

        // Copy signature data since we need to drop handshake reference
        let mut signature_copy = ArrayVec::<u8, 512>::new();
        signature_copy
            .try_extend_from_slice(signature)
            .map_err(|_| Error::SecurityError(crate::SecurityError::SignatureTooLarge))?;

        drop(maybe);

        // Verify the signature
        let cert_der = client
            .server_certificates
            .first()
            .ok_or(Error::CertificateError(
                crate::CertificateError::NoServerCertificateForVerification,
            ))?;

        #[cfg(feature = "_crypto-common")]
        verify_scheme_curve(scheme, cert_der)?;

        let (hash_alg, sig_alg) = signature_scheme_to_components(scheme)?;

        client.engine.verify_signature(
            cert_der,
            &signed_content,
            &signature_copy,
            hash_alg,
            sig_alg,
        )?;

        trace!("Server CertificateVerify verified: {:?}", scheme);

        // Only now has the peer proven that the certificate is its own.
        client.local_events.extend(
            (0..client.server_certificates.len())
                .rev()
                .map(LocalEvent::PeerCert),
        );

        Ok(Self::AwaitFinished)
    }

    fn await_finished(self, client: &mut Client) -> Result<Self, InternalError> {
        if !client.engine.has_awaited_handshake() {
            return Ok(self);
        }

        // Compute expected verify_data BEFORE consuming Finished
        // (verify_data uses transcript hash up to but not including Finished)
        let server_hs_secret =
            client
                .server_hs_traffic_secret
                .as_ref()
                .ok_or(Error::InvalidState(
                    crate::InvalidStateError::NoServerHandshakeTrafficSecret,
                ))?;
        let expected_verify_data = client.engine.compute_verify_data(server_hs_secret)?;

        let maybe = client
            .engine
            .next_handshake(MessageType::Finished, &mut client.defragment_buffer)?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::Finished(ref finished) = handshake.body else {
            unreachable!()
        };

        let verify_data = finished.verify_data(&client.defragment_buffer);

        trace!(
            "Finished.verify_data received len={}, expected len={}",
            verify_data.len(),
            expected_verify_data.len()
        );

        // Constant-time comparison
        let is_eq: bool = verify_data.ct_eq(&*expected_verify_data).into();
        if !is_eq {
            return Err((Error::SecurityError(
                crate::SecurityError::ServerFinishedVerificationFailed,
            ))
            .into());
        }

        trace!("Server Finished verified successfully");

        drop(maybe);

        // Derive application secrets from handshake secret + transcript through server Finished
        let handshake_secret = client.handshake_secret.as_ref().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoHandshakeSecretForApplicationKeyDerivation,
        ))?;

        let (c_ap_traffic, s_ap_traffic) =
            client.engine.derive_application_secrets(handshake_secret)?;

        // Install application keys
        client
            .engine
            .install_application_keys(&c_ap_traffic, &s_ap_traffic)?;

        // Note: send handshake keys were already installed by install_handshake_keys()
        // after ServerHello. Do NOT reinstall them here — that would reset hs_send_seq
        // to 0, colliding with ACK records already sent on epoch 2.

        if client.client_auth_requested {
            Ok(Self::SendCertificate)
        } else {
            Ok(Self::SendFinished)
        }
    }

    fn send_certificate(self, client: &mut Client) -> Result<Self, InternalError> {
        debug!("Sending Certificate");

        // Start a new flight for the client's Certificate/CertificateVerify/Finished.
        // This clears the old ClientHello flight.
        client.engine.flight_begin(5);

        // With nothing that fits, the list is empty, and the server decides what that means (RFC 8446, section
        // 4.4.2).
        let has_cert = client.can_sign && !client.engine.certificate_der().is_empty();
        let context = client.cert_request_context.take().unwrap_or_default();

        client
            .engine
            .create_handshake(MessageType::Certificate, |body, engine| {
                if has_cert {
                    return handshake_create_certificate(body, engine, &context);
                }
                // It came with a length of one byte.
                body.push(context.len() as u8);
                body.extend_from_slice(&context);
                body.extend_from_slice(&[0; 3]);
                Ok(())
            })?;

        match has_cert {
            true => Ok(Self::SendCertificateVerify),
            false => Ok(Self::SendFinished),
        }
    }

    fn send_certificate_verify(self, client: &mut Client) -> Result<Self, InternalError> {
        debug!("Sending CertificateVerify");

        client
            .engine
            .create_handshake(MessageType::CertificateVerify, |body, engine| {
                handshake_create_certificate_verify(
                    body,
                    engine,
                    b"TLS 1.3, client CertificateVerify\0",
                )
            })?;

        Ok(Self::SendFinished)
    }

    fn send_finished(self, client: &mut Client) -> Result<Self, InternalError> {
        trace!("Sending Finished message to complete handshake");

        // When the server did NOT request client authentication, we skip
        // send_certificate (which calls flight_begin(5)). Start flight 5
        // here so the old ClientHello flight records are cleared before
        // building the Finished retransmission set.
        if !client.client_auth_requested {
            client.engine.flight_begin(5);
        }

        let client_hs_secret =
            client
                .client_hs_traffic_secret
                .as_ref()
                .ok_or(Error::InvalidState(
                    crate::InvalidStateError::NoClientHandshakeTrafficSecretForFinished,
                ))?;
        let mut client_hs_secret_copy = Buf::new();
        client_hs_secret_copy.extend_from_slice(client_hs_secret);
        let client_hs_secret = client_hs_secret_copy;

        client
            .engine
            .create_handshake(MessageType::Finished, |body, engine| {
                let verify_data = engine.compute_verify_data(&client_hs_secret)?;
                body.extend_from_slice(&verify_data);
                Ok(())
            })?;

        // Don't stop flight timers here - the server needs to receive our Finished.
        // Timers will stop when we receive an ACK from the server confirming it
        // received our epoch-2 flight.

        let srtp_keys = match client.negotiated_srtp_profile {
            Some(profile) => Some(client.engine.extract_srtp_keying_material(profile)?),
            None => None,
        };
        client.local_events.push_back(LocalEvent::Connected);
        if let Some((keys, profile)) = srtp_keys {
            let event = LocalEvent::KeyingMaterial(keys, profile);
            client.local_events.push_back(event);
        }

        client.engine.release_application_data()?;

        debug!("Handshake complete; ready for application data");

        Ok(Self::AwaitApplicationData)
    }

    fn await_application_data(self, client: &mut Client) -> Result<Self, InternalError> {
        // One of the peer counts before we begin one of our own, and is answered before our next data (RFC
        // 9846, section 4.7.3).
        if client.engine.has_complete_handshake(MessageType::KeyUpdate) {
            let maybe = client.engine.next_handshake_no_transcript(
                MessageType::KeyUpdate,
                &mut client.defragment_buffer,
            )?;

            if let Some(handshake) = maybe {
                let Body::KeyUpdate(request) = handshake.body else {
                    unreachable!()
                };

                // Install new recv keys
                client.engine.update_recv_keys()?;

                let acknowledged = client.engine.send_ack();
                if request == KeyUpdateRequest::UpdateRequested {
                    client.engine.answer_key_update()?;
                }
                acknowledged?;

                debug!("Received KeyUpdate (request={:?})", request);
            }
        }

        if client.engine.wants_new_keys() {
            client.engine.begin_key_update()?;
        }

        done_if_full(client.engine.send_queued_data(&mut client.queued_data))?;

        Ok(self)
    }

    fn half_closed_local(self, client: &mut Client) -> Result<Self, InternalError> {
        // Write half is closed: drain incoming KeyUpdate to keep recv keys in sync,
        // but do not send our own KeyUpdate response.
        if client.engine.has_complete_handshake(MessageType::KeyUpdate) {
            let maybe = client.engine.next_handshake_no_transcript(
                MessageType::KeyUpdate,
                &mut client.defragment_buffer,
            )?;
            if let Some(handshake) = maybe {
                let Body::KeyUpdate(_) = handshake.body else {
                    unreachable!()
                };
                client.engine.update_recv_keys()?;
            }
        }

        if client.engine.is_over() {
            return Ok(State::Closed);
        }

        Ok(self)
    }
}

// =========================================================================
// Helper Functions
// =========================================================================

fn handshake_create_client_hello(
    body: &mut Buf,
    engine: &mut Engine,
    random: Random,
    kx_group: NamedGroup,
    pub_key_range: core::ops::Range<usize>,
    cookie_range: Option<core::ops::Range<usize>>,
    extension_data: &Buf,
) -> Result<(), Error> {
    let legacy_version = ProtocolVersion::DTLS1_2;
    let legacy_session_id = SessionId::empty();
    // DTLS 1.3: legacy_cookie MUST be zero length
    let legacy_cookie = Cookie::empty();

    // Cipher suites from config (filtered)
    let cipher_suites: ArrayVec<Dtls13CipherSuite, 3> = engine
        .config()
        .dtls13_cipher_suites()
        .map(|cs| cs.suite())
        .take(3)
        .collect();

    // A hello has at least one (RFC 8446, section 4.1.2). The config can have some of DTLS 1.2 alone.
    if cipher_suites.is_empty() {
        return Err(crate::ConfigError::NoCipherSuitesAfterFiltering.into());
    }

    debug!(
        "Sending ClientHello: offering {} cipher suites",
        cipher_suites.len()
    );

    let mut compression_methods = ArrayVec::new();
    compression_methods.push(CompressionMethod::Null);

    // Build extensions
    let mut extensions: ArrayVec<Extension, 10> = ArrayVec::new();
    let mut ext_buf = Buf::new();

    // 1. supported_versions extension (DTLS 1.3)
    let sv_start = ext_buf.len();
    let mut versions = ArrayVec::new();
    versions.push(ProtocolVersion::DTLS1_3);
    let sv = SupportedVersionsClientHello { versions };
    sv.serialize(&mut ext_buf);
    let sv_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::SupportedVersions,
        extension_data_range: sv_start..sv_end,
    });

    // 2. supported_groups extension
    let sg_start = ext_buf.len();
    let groups: ArrayVec<NamedGroup, 5> = engine.config().kx_groups().map(|g| g.name()).collect();
    let sg = SupportedGroupsExtension { groups };
    sg.serialize(&mut ext_buf);
    let sg_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::SupportedGroups,
        extension_data_range: sg_start..sg_end,
    });

    // 3. key_share extension
    let ks_start = ext_buf.len();
    let mut entries = ArrayVec::new();
    entries.push(KeyShareEntry {
        group: kx_group,
        key_exchange_range: pub_key_range,
    });
    let ks = KeyShareClientHello::new(entries);
    ks.serialize(extension_data, &mut ext_buf);
    let ks_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::KeyShare,
        extension_data_range: ks_start..ks_end,
    });

    // 4. signature_algorithms extension
    let sa_start = ext_buf.len();
    let ours = SignatureScheme::supported_by(engine.config().crypto_provider());
    let chain = engine.config().chain_algorithms();
    ext_buf.extend_from_slice(&chain.signature_algorithms(&ours));
    let sa_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::SignatureAlgorithms,
        extension_data_range: sa_start..sa_end,
    });

    // 5. use_srtp extension
    let srtp_profiles = engine.config().srtp_profiles();
    if !srtp_profiles.is_empty() {
        let srtp_start = ext_buf.len();
        let use_srtp = UseSrtpExtension::new(srtp_profiles.iter().copied(), []);
        use_srtp.serialize(&mut ext_buf);
        let srtp_end = ext_buf.len();
        extensions.push(Extension {
            extension_type: ExtensionType::UseSrtp,
            extension_data_range: srtp_start..srtp_end,
        });
    }

    // 6. server_name extension (RFC 6066, section 3)
    if let Some(name) = engine.config().server_name() {
        let start = ext_buf.len();
        ext_buf.extend_from_slice(&serialize_host_name(name));
        extensions.push(Extension {
            extension_type: ExtensionType::ServerName,
            extension_data_range: start..ext_buf.len(),
        });
    }

    // 7. max_fragment_length extension (RFC 6066, section 4)
    if let Some(size) = engine.config().max_fragment_length() {
        let start = ext_buf.len();
        ext_buf.push(size.as_u8());
        extensions.push(Extension {
            extension_type: ExtensionType::MaxFragmentLength,
            extension_data_range: start..ext_buf.len(),
        });
    }

    // 8. application_layer_protocol_negotiation extension (RFC 7301)
    let protocols = engine.config().alpn_protocols();
    if !protocols.is_empty() {
        let start = ext_buf.len();
        ext_buf.extend_from_slice(&alpn::serialize(protocols.iter().map(Vec::as_slice)));
        extensions.push(Extension {
            extension_type: ExtensionType::ApplicationLayerProtocolNegotiation,
            extension_data_range: start..ext_buf.len(),
        });
    }

    // 9. signature_algorithms_cert extension
    if let Some(listed) = chain.signature_algorithms_cert(&ours) {
        let start = ext_buf.len();
        ext_buf.extend_from_slice(&listed);
        extensions.push(Extension {
            extension_type: ExtensionType::SignatureAlgorithmsCert,
            extension_data_range: start..ext_buf.len(),
        });
    }

    // 10. cookie extension (echo from HRR if present)
    if let Some(cookie_range) = cookie_range {
        let cookie_start = ext_buf.len();
        // Cookie data already includes the u16 length prefix from the HRR
        ext_buf.extend_from_slice(&extension_data[cookie_range]);
        let cookie_end = ext_buf.len();
        extensions.push(Extension {
            extension_type: ExtensionType::Cookie,
            extension_data_range: cookie_start..cookie_end,
        });
    }

    let mut client_hello = ClientHello::new(
        legacy_version,
        random,
        legacy_session_id,
        legacy_cookie,
        cipher_suites,
        compression_methods,
    );
    client_hello.extensions = extensions;

    check_length(client_hello.extensions_len())?;
    client_hello.serialize(&ext_buf, body);
    Ok(())
}

pub(crate) fn handshake_create_certificate(
    body: &mut Buf,
    engine: &mut Engine,
    context: &[u8],
) -> Result<(), Error> {
    // Build a source buffer: context bytes then cert DER
    let mut src = Buf::new();
    let context_start = src.len();
    src.extend_from_slice(context);
    let context_end = src.len();

    let mut certificate_list = ArrayVec::new();
    let chain = core::iter::once(engine.certificate_der())
        .chain(engine.config().intermediates().iter().map(Vec::as_slice));
    for der in chain {
        let start = src.len();
        src.extend_from_slice(der);
        // ConfigBuilder reserves one slot for the leaf.
        certificate_list.push(CertificateEntry {
            cert: Asn1Cert(start..src.len()),
            extensions_range: 0..0,
        });
    }

    let certificate = Certificate {
        context_range: context_start..context_end,
        certificate_list,
        is_too_long: false,
    };

    certificate.serialize(&src, body);
    Ok(())
}

/// The extensions of a ClientHello have a length of two bytes, and the cookie of the server is one of them
/// (RFC 8446, sections 4.1.2 and 4.2.2).
fn check_length(extensions_len: usize) -> Result<(), Error> {
    if extensions_len > usize::from(u16::MAX) {
        return Err(SecurityError::ClientHelloTooLong.into());
    }
    Ok(())
}

/// Give the error unless a server has selected DTLS 1.3. Another version in `supported_versions` is an
/// illegal parameter (RFC 8446, section 4.2.1), and without the extension it has an older one.
fn check_version(
    client: &mut Client,
    hello: &ServerHello,
    error: SecurityError,
) -> Result<(), Error> {
    match hello.selected_version() {
        Some(ProtocolVersion::DTLS1_3) => Ok(()),
        Some(_) => Err(client.engine.end_session(ILLEGAL_PARAMETER, error.into())),
        None => Err(error.into()),
    }
}

pub(crate) fn handshake_create_certificate_verify(
    body: &mut Buf,
    engine: &mut Engine,
    context_string: &[u8],
) -> Result<(), Error> {
    let Some(scheme) = engine.signing_scheme() else {
        let key = engine.signing_key();
        return Err(Error::CryptoError(
            crate::CryptoError::UnsupportedSignaturePair {
                signature: key.algorithm(),
                hash: key.hash_algorithm(),
            },
        ));
    };
    // Build signed content: 0x20*64 || context_string || transcript_hash
    let mut signed_content = Buf::new();
    signed_content.extend_from_slice(&[0x20u8; 64]);
    signed_content.extend_from_slice(context_string);

    let transcript_hash = engine.transcript_hash()?;
    signed_content.extend_from_slice(transcript_hash.as_ref());

    // Sign with our private key
    let hash_alg = engine.signing_key().hash_algorithm();

    let provider = engine.config().crypto_provider();
    let digest = provider.digest(hash_alg, &signed_content)?;
    let mut signature = Buf::new();
    engine
        .signing_key()
        .sign_digest(&digest, &mut signature)
        .map_err(Error::CryptoError)?;

    // Write CertificateVerify: scheme(2) + signature_len(2) + signature
    body.extend_from_slice(&scheme.as_u16().to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(&signature);

    Ok(())
}

/// Map a TLS 1.3 SignatureScheme to the (HashAlgorithm, SignatureAlgorithm) pair
/// needed by the SignatureVerifier trait.
pub(crate) fn signature_scheme_to_components(
    scheme: SignatureScheme,
) -> Result<
    (
        crate::types::HashAlgorithm,
        crate::types::SignatureAlgorithm,
    ),
    Error,
> {
    use crate::types::{HashAlgorithm, SignatureAlgorithm};
    match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => {
            Ok((HashAlgorithm::SHA256, SignatureAlgorithm::ECDSA))
        }
        SignatureScheme::ECDSA_SECP384R1_SHA384 => {
            Ok((HashAlgorithm::SHA384, SignatureAlgorithm::ECDSA))
        }
        SignatureScheme::ECDSA_SECP521R1_SHA512 => {
            Ok((HashAlgorithm::SHA512, SignatureAlgorithm::ECDSA))
        }
        SignatureScheme::ED25519 => Err(Error::SecurityError(
            crate::SecurityError::UnsupportedSignatureScheme(scheme),
        )),
        SignatureScheme::RSA_PSS_RSAE_SHA256 => {
            Ok((HashAlgorithm::SHA256, SignatureAlgorithm::RSA))
        }
        SignatureScheme::RSA_PSS_RSAE_SHA384 => {
            Ok((HashAlgorithm::SHA384, SignatureAlgorithm::RSA))
        }
        SignatureScheme::RSA_PSS_RSAE_SHA512 => {
            Ok((HashAlgorithm::SHA512, SignatureAlgorithm::RSA))
        }
        SignatureScheme::RSA_PSS_PSS_SHA256 => Ok((HashAlgorithm::SHA256, SignatureAlgorithm::RSA)),
        SignatureScheme::RSA_PSS_PSS_SHA384 => Ok((HashAlgorithm::SHA384, SignatureAlgorithm::RSA)),
        SignatureScheme::RSA_PSS_PSS_SHA512 => Ok((HashAlgorithm::SHA512, SignatureAlgorithm::RSA)),
        SignatureScheme::RSA_PKCS1_SHA256
        | SignatureScheme::RSA_PKCS1_SHA384
        | SignatureScheme::RSA_PKCS1_SHA512 => Err(Error::SecurityError(
            crate::SecurityError::UnsupportedSignatureScheme(scheme),
        )),
        _ => Err(Error::SecurityError(
            crate::SecurityError::UnsupportedSignatureScheme(scheme),
        )),
    }
}

/// RFC 8446 §4.4.3: For ECDSA schemes, verify the curve in the [`SignatureScheme`]
/// matches the certificate's public key curve.
#[cfg(feature = "_crypto-common")]
pub(crate) fn verify_scheme_curve(scheme: SignatureScheme, cert_der: &[u8]) -> Result<(), Error> {
    if let Some(expected_group) = scheme.named_group() {
        let cert_group =
            crate::crypto::cert_named_group(cert_der).map_err(Error::CertificateError)?;
        if expected_group != cert_group {
            return Err(Error::SecurityError(
                crate::SecurityError::SignatureSchemeCertificateCurveMismatch {
                    scheme,
                    expected: expected_group,
                    actual: cert_group,
                },
            ));
        }
    }
    Ok(())
}

// =========================================================================
// Standard Trait Impls
// =========================================================================

impl LocalEvent {
    pub fn into_output<'a>(
        self,
        buf: &'a mut [u8],
        peer_certs: &[Buf],
    ) -> Result<Output<'a>, (Self, usize)> {
        match self {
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

#[cfg(all(
    test,
    feature = "rcgen",
    any(feature = "aws-lc-rs", feature = "rust-crypto")
))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::Config;
    use crate::certificate::generate_self_signed_certificate;
    use crate::dtls13::message::ContentType;
    use crate::{CryptoError, SecurityError};

    #[derive(Debug)]
    struct TestKeyExchange {
        group: NamedGroup,
    }

    impl ActiveKeyExchange for TestKeyExchange {
        fn pub_key(&self) -> &[u8] {
            &[]
        }

        fn complete(self: Box<Self>, _peer_pub: &[u8], _out: &mut Buf) -> Result<(), CryptoError> {
            unreachable!("mismatched server key share should fail before completing ECDHE")
        }

        fn group(&self) -> NamedGroup {
            self.group
        }
    }

    fn client() -> Client {
        let cert = generate_self_signed_certificate().expect("generate cert");
        let engine = Engine::new(Arc::new(Config::default()), cert).expect("a certificate");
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

    /// RFC 8446, section 6.2: at the limit of its keys the client tells the peer that the session is over,
    /// also if the peer asks for new keys just then.
    #[test]
    fn the_peer_gets_an_alert_at_the_limit_of_our_keys() {
        const INTERNAL_ERROR: u8 = 80;
        let at_limit = Error::from(SecurityError::EncryptionLimit);
        for request in [
            None,
            Some(KeyUpdateRequest::UpdateNotRequested),
            Some(KeyUpdateRequest::UpdateRequested),
        ] {
            let mut client = client();
            client.engine = Engine::connected();
            client.state = State::AwaitApplicationData;
            let mut peer = Engine::connected();
            // It is for the alert.
            client.engine.leave_records(3, 1);
            peer.leave_records(3, 20);

            let now = Instant::now();
            let mut buffer = [0; 2048];
            if let Some(request) = request {
                peer.create_key_update(request).expect("a KeyUpdate");
                let Output::Packet(packet) = peer.poll_output(&mut buffer, now) else {
                    panic!("a KeyUpdate");
                };
                assert_eq!(client.handle_packet(packet), Err(at_limit.clone()));
            } else {
                assert_eq!(client.send_application_data(b"data"), Err(at_limit.clone()));
            }
            let sent = client.send_application_data(b"data");
            assert_eq!(sent, Err(Error::ConnectionClosed));

            let Output::Packet(packet) = client.poll_output(&mut buffer) else {
                panic!("an alert after {request:?}");
            };
            let told = SecurityError::FatalAlert {
                description: INTERNAL_ERROR,
            };
            assert_eq!(peer.take_datagram(packet), Err(told.into()));
            // It is over, and asks for no call.
            let Output::Timeout(timeout) = client.poll_output(&mut buffer) else {
                panic!("nothing more after {request:?}");
            };
            assert!(timeout > now + core::time::Duration::from_secs(60));
        }
    }

    #[test]
    fn server_cannot_select_an_unoffered_srtp_profile() {
        let profile = SrtpProfile::AEAD_AES_128_GCM;
        let expected = SecurityError::ServerSelectedDisallowedSrtpProfile(profile);
        assert_srtp_rejected(&[SrtpProfile::AES128_CM_SHA1_80], expected);
        assert_srtp_rejected(&[], SecurityError::UnexpectedUseSrtpExtension);
    }

    fn assert_srtp_rejected(offered: &[SrtpProfile], expected: SecurityError) {
        let config = Config::builder()
            .srtp_profiles(offered)
            .build()
            .expect("client config");
        let cert = generate_self_signed_certificate().expect("client certificate");
        let engine = Engine::new(Arc::new(config), cert).expect("a certificate");
        let mut client = Client::new_with_engine(engine, Instant::now());
        client
            .engine
            .take_datagram(&epoch0_handshake_packet(
                MessageType::EncryptedExtensions,
                0,
                &[0, 9, 0, 14, 0, 5, 0, 2, 0, 7, 0],
            ))
            .expect("queue EncryptedExtensions selecting AES-128-GCM");

        let err = State::AwaitEncryptedExtensions
            .await_encrypted_extensions(&mut client)
            .expect_err("server must select an offered SRTP profile");
        assert!(matches!(
            err,
            InternalError::Fatal(Error::SecurityError(actual)) if actual == expected
        ));
    }

    #[test]
    fn retransmitted_ticket_does_not_discard_coalesced_new_ticket() {
        for same_record in [false, true] {
            let mut client = client();
            let cert = generate_self_signed_certificate().expect("server certificate");
            let mut server = Engine::new(Arc::new(Config::default()), cert).expect("a certificate");
            let mut secret = Buf::new();
            secret.extend_from_slice(&[0x42; 32]);
            for engine in [&mut client.engine, &mut server] {
                engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);
                engine
                    .install_application_keys(&secret, &secret)
                    .expect("application keys");
                engine.enable_peer_encryption();
                engine.release_application_data().expect("a new epoch");
            }
            client.state = State::AwaitApplicationData;
            let now = Instant::now();
            let mut buffer = [0; 2048];
            let ticket = &[0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 42, 0, 0][..];
            // Lose the first ACK, then coalesce the retransmission and a fresh ticket.
            for messages in [
                &[(0, MessageType::NewSessionTicket, ticket)][..],
                &[
                    (0, MessageType::NewSessionTicket, ticket),
                    (1, MessageType::NewSessionTicket, ticket),
                ][..],
                &[(2, MessageType::KeyUpdate, &[0][..])][..],
            ] {
                if same_record {
                    server
                        .create_record(ContentType::Handshake, 3, |fragment| {
                            for &(seq, msg_type, body) in messages {
                                let packet = epoch0_handshake_packet(msg_type, seq, body);
                                fragment.extend_from_slice(&packet[13..]);
                            }
                        })
                        .expect("send coalesced handshake messages");
                } else {
                    for &(seq, msg_type, body) in messages {
                        let packet = epoch0_handshake_packet(msg_type, seq, body);
                        server
                            .create_record(ContentType::Handshake, 3, |fragment| {
                                fragment.extend_from_slice(&packet[13..]);
                            })
                            .expect("send post-handshake message");
                    }
                }
                let mut packets = 0;
                loop {
                    match server.poll_output(&mut buffer, now) {
                        Output::Packet(packet) => {
                            packets += 1;
                            client.handle_packet(packet).expect("accept messages");
                            loop {
                                match client.poll_output(&mut [0; 2048]) {
                                    Output::Packet(_) => {}
                                    Output::Timeout(_) => break,
                                    output => panic!("unexpected client output: {output:?}"),
                                }
                            }
                        }
                        Output::Timeout(_) => break,
                        output => panic!("unexpected server output: {output:?}"),
                    }
                }
                assert_eq!(packets, 1, "messages must share one datagram");
            }
            assert!(
                client.engine.is_reading(4),
                "the fresh ticket must advance the sequence so KeyUpdate can be processed"
            );
        }
    }

    #[test]
    fn post_handshake_tickets_are_discarded_and_acked() {
        for half_closed in [false, true] {
            let mut client = client();
            let cert = generate_self_signed_certificate().expect("server certificate");
            let mut server = Engine::new(Arc::new(Config::default()), cert).expect("a certificate");
            let mut secret = Buf::new();
            secret.extend_from_slice(&[0x42; 32]);
            for engine in [&mut client.engine, &mut server] {
                engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);
                engine
                    .install_application_keys(&secret, &secret)
                    .expect("application keys");
                engine.enable_peer_encryption();
                engine.release_application_data().expect("a new epoch");
            }
            client.state = if half_closed {
                State::HalfClosedLocal
            } else {
                State::AwaitApplicationData
            };
            let now = Instant::now();
            let mut buffer = [0; 2048];
            // A ticket, its retransmission in a new record, another ticket, then KeyUpdate.
            for (seq, msg_type, body) in [
                (
                    0,
                    MessageType::NewSessionTicket,
                    &[0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 42, 0, 0][..],
                ),
                (
                    0,
                    MessageType::NewSessionTicket,
                    &[0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 42, 0, 0][..],
                ),
                (
                    1,
                    MessageType::NewSessionTicket,
                    &[0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 43, 0, 0][..],
                ),
                (2, MessageType::KeyUpdate, &[0][..]),
            ] {
                let packet = epoch0_handshake_packet(msg_type, seq, body);
                server
                    .create_record(ContentType::Handshake, 3, |fragment| {
                        fragment.extend_from_slice(&packet[13..]);
                    })
                    .expect("send post-handshake message");
                loop {
                    match server.poll_output(&mut buffer, now) {
                        Output::Packet(packet) => client
                            .handle_packet(packet)
                            .expect("accept post-handshake message"),
                        Output::Timeout(_) => break,
                        output => panic!("unexpected server output: {output:?}"),
                    }
                }
                let mut acks = 0;
                loop {
                    match client.poll_output(&mut buffer) {
                        Output::Packet(packet) => {
                            server.take_datagram(packet).expect("receive ACK");
                            acks += 1;
                        }
                        Output::Timeout(_) => break,
                        output => panic!("unexpected client output: {output:?}"),
                    }
                }
                if msg_type == MessageType::NewSessionTicket || !half_closed {
                    assert_eq!(acks, 1, "ACK each ticket, including retransmissions");
                }
            }
            assert!(client.engine.is_reading(4));
            server
                .create_record(ContentType::ApplicationData, 3, |body| {
                    body.extend_from_slice(b"after tickets");
                })
                .expect("send application data");
            loop {
                match server.poll_output(&mut buffer, now) {
                    Output::Packet(packet) => client
                        .handle_packet(packet)
                        .expect("receive application data"),
                    Output::Timeout(_) => break,
                    output => panic!("unexpected server output: {output:?}"),
                }
            }
            let mut received = false;
            loop {
                match client.poll_output(&mut buffer) {
                    Output::ApplicationData(data) => {
                        assert_eq!(data, b"after tickets");
                        received = true;
                    }
                    Output::Timeout(_) => break,
                    output => panic!("unexpected client output: {output:?}"),
                }
            }
            assert!(received, "tickets must not block the following KeyUpdate");
        }
    }

    fn server_hello_with_key_share(group: NamedGroup) -> Vec<u8> {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&group.as_u16().to_be_bytes());
        key_share.extend_from_slice(&1u16.to_be_bytes());
        key_share.push(0);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&ExtensionType::SupportedVersions.as_u16().to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&ProtocolVersion::DTLS1_3.as_u16().to_be_bytes());
        extensions.extend_from_slice(&ExtensionType::KeyShare.as_u16().to_be_bytes());
        extensions.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&key_share);

        let mut body = Vec::new();
        body.extend_from_slice(&ProtocolVersion::DTLS1_2.as_u16().to_be_bytes());
        body.extend_from_slice(&[7; 32]);
        body.push(0); // legacy_session_id
        body.extend_from_slice(&Dtls13CipherSuite::AES_128_GCM_SHA256.as_u16().to_be_bytes());
        body.push(CompressionMethod::Null.as_u8());
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        body
    }

    #[test]
    fn empty_server_certificate_is_certificate_error() {
        let mut client = client();

        client
            .engine
            .take_datagram(&epoch0_handshake_packet(
                MessageType::Certificate,
                0,
                &[0, 0, 0, 0],
            ))
            .expect("queue empty Certificate");

        let err = State::AwaitCertificate
            .await_certificate(&mut client)
            .expect_err("empty server Certificate should fail");

        assert!(matches!(
            err,
            crate::InternalError::Fatal(Error::CertificateError(_))
        ));
    }

    #[test]
    fn server_key_share_group_mismatch_reports_expected_and_actual_groups() {
        let mut client = client();
        client.active_key_exchange = Some(Box::new(TestKeyExchange {
            group: NamedGroup::X25519,
        }));

        client
            .engine
            .take_datagram(&epoch0_handshake_packet(
                MessageType::ServerHello,
                0,
                &server_hello_with_key_share(NamedGroup::Secp256r1),
            ))
            .expect("queue mismatched ServerHello");

        let err = State::AwaitServerHello
            .await_server_hello(&mut client)
            .expect_err("mismatched server key share group should fail");

        assert!(matches!(
            err,
            crate::InternalError::Fatal(Error::SecurityError(
                SecurityError::ServerKeyShareGroupMismatch {
                    expected: NamedGroup::X25519,
                    actual: NamedGroup::Secp256r1,
                }
            ))
        ));
    }
}
