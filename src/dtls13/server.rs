// DTLS 1.3 Server Handshake Flow (RFC 9147):
//
// 1. Client sends ClientHello (plaintext, epoch 0)
//    - Server checks supported_versions for DTLS1.3 (legacy_version has no part in that,
//      but has to be that of DTLS 1.2)
//    - Server validates: null compression and no other, the extensions that must be there
//    - Server selects cipher suite, key exchange group, SRTP profile
//    - If no cookie: send HelloRetryRequest with HMAC-based cookie, and forget the hello
//    - If cookie present: validate HMAC, take from it what the retry was, proceed
//    - If no matching key_share but supported_groups match: HRR for key exchange
// 2. Server sends ServerHello (plaintext, epoch 0)
//    - Derives handshake secrets, installs handshake keys
// 3. Server sends EncryptedExtensions (encrypted, epoch 2)
// 4. Server sends CertificateRequest (optional, encrypted, epoch 2)
// 5. Server sends Certificate (encrypted, epoch 2)
// 6. Server sends CertificateVerify (encrypted, epoch 2)
// 7. Server sends Finished (encrypted, epoch 2)
//    - Derives application secrets, installs application keys
//    - Enables peer encryption for client's epoch 2
// 8. Client sends Certificate (if requested, encrypted, epoch 2)
// 9. Client sends CertificateVerify (if cert present, encrypted, epoch 2)
// 10. Client sends Finished (encrypted, epoch 2)
//     - Server verifies, emits Connected, extracts SRTP keying material
// 11. Application data flows on epoch 3
//
// This implementation is a Sans-IO DTLS 1.3 server.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use crate::Instant;
use crate::alert::{self, ReceivedAlert};
use crate::alpn;
use crate::buffer::Buf;
use crate::buffer::ToBuf;
use crate::client_hello::{compute_cookie, verify_cookie, verify_request};
use crate::crypto::{ActiveKeyExchange, SrtpProfile};
use crate::dtls12::message::{ClientHello as ClientHello12, parse_host_name};
use crate::dtls13::Client;
use crate::dtls13::client::LocalEvent;
use crate::dtls13::client::handshake_create_certificate;
use crate::dtls13::client::handshake_create_certificate_verify;
use crate::dtls13::client::signature_scheme_to_components;
#[cfg(feature = "_crypto-common")]
use crate::dtls13::client::verify_scheme_curve;
use crate::dtls13::cookie::Retry;
use crate::dtls13::engine::{Engine, done_if_full};
use crate::dtls13::message::Body;
use crate::dtls13::message::ClientHello;
use crate::dtls13::message::CompressionMethod;
use crate::dtls13::message::Extension;
use crate::dtls13::message::ExtensionType;
use crate::dtls13::message::KeyShareEntry;
use crate::dtls13::message::KeyShareServerHello;
use crate::dtls13::message::KeyUpdateRequest;
use crate::dtls13::message::MessageType;
use crate::dtls13::message::NamedGroup;
use crate::dtls13::message::ProtocolVersion;
use crate::dtls13::message::Random;
use crate::dtls13::message::ServerHello;
use crate::dtls13::message::SessionId;
use crate::dtls13::message::SignatureAlgorithmsExtension;
use crate::dtls13::message::SupportedVersionsServerHello;
use crate::dtls13::message::UseSrtpExtension;
use crate::dtls13::message::parse_cookie_extension;
use crate::own_chain::{self, Rule};
use crate::sync::Arc;
use crate::timer::Timeout;
use crate::{Config, DtlsCertificate, Error, InternalError, Output, SecurityError};

/// DTLS 1.3 server
pub struct Server {
    /// Current server state.
    state: State,

    /// Engine in common between server and client.
    engine: Engine,

    /// Random unique data. Used for ServerHello.
    random: Option<Random>,

    /// Client's session ID echoed from ClientHello.
    client_session_id: Option<SessionId>,

    /// Storage for extension data.
    extension_data: Buf,

    /// Which of our protocols the two speak (RFC 7301).
    protocol: Option<usize>,

    /// The negotiated SRTP profile (if any).
    negotiated_srtp_profile: Option<SrtpProfile>,

    /// Client certificates.
    client_certificates: Vec<Buf>,

    /// Buffer for defragmenting handshakes.
    defragment_buffer: Buf,

    /// The last now we seen.
    last_now: Instant,

    /// Local events.
    local_events: VecDeque<LocalEvent>,

    /// Data that is sent before we are connected.
    queued_data: Vec<Buf>,

    /// Why the last ClientHello was refused, until the application knows it.
    refused: Option<SecurityError>,

    /// Active key exchange state (ECDHE).
    active_key_exchange: Option<Box<dyn ActiveKeyExchange>>,

    /// Saved shared secret for deriving application secrets later.
    shared_secret: Option<Buf>,

    /// Saved handshake secret for deriving application secrets.
    handshake_secret: Option<Buf>,

    /// Client handshake traffic secret (for client Finished verification).
    client_hs_traffic_secret: Option<Buf>,

    /// Server handshake traffic secret (for server Finished).
    server_hs_traffic_secret: Option<Buf>,

    /// The name of the server that the client wants, if it said so.
    server_name: Option<String>,

    /// Whether we requested client authentication.
    client_auth_requested: bool,

    /// Whether the client goes on after a HelloRetryRequest. It has shown its cookie then, if we ask for one.
    hello_retry: bool,

    /// The group that the client was asked for in it.
    asked_group: Option<NamedGroup>,

    /// Cookie secret for HMAC-based DoS protection.
    cookie_secret: Option<[u8; 32]>,

    /// The same for DTLS 1.2. It is another one, so that no cookie of one version is good in the other.
    cookie_secret_12: Option<[u8; 32]>,

    /// When true, a ClientHello without DTLS 1.3 in `supported_versions`
    /// returns [`Error::Dtls12Fallback`] instead of a security error, once it
    /// has its cookie. Used by the auto-sense server path.
    auto_mode: bool,

    hello_of_12: HelloOf12,
}

/// The ClientHello that led to [`Error::Dtls12Fallback`].
#[derive(Default)]
pub struct HelloOf12 {
    /// It is in datagrams for a server of DTLS 1.2, and what came behind it too.
    pub datagrams: Vec<Buf>,
    /// Its number, if it has its cookie.
    pub verified: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitClientHello,
    SendServerHello,
    SendEncryptedExtensions,
    SendCertificateRequest,
    SendCertificate,
    SendCertificateVerify,
    SendFinished,
    AwaitCertificate,
    AwaitCertificateVerify,
    AwaitFinished,
    AwaitApplicationData,
    HalfClosedLocal,
    Closed,
}

impl Server {
    /// Create a new DTLS 1.3 server.
    pub fn new(config: Arc<Config>, certificate: DtlsCertificate, now: Instant) -> Server {
        let engine = Engine::new(config, certificate);
        Self::new_with_engine(engine, now, false)
    }

    /// Create a new DTLS 1.3 server in auto-sense mode.
    ///
    /// In auto-sense mode, if the ClientHello does not offer DTLS 1.3
    /// in `supported_versions`, the server returns [`Error::Dtls12Fallback`]
    /// instead of a fatal security error, allowing the caller to switch
    /// to a DTLS 1.2 server. If the config asks for a cookie, the server
    /// first answers with a HelloVerifyRequest and keeps nothing.
    pub fn new_auto(config: Arc<Config>, certificate: DtlsCertificate, now: Instant) -> Server {
        // The session can become one of DTLS 1.2.
        crate::own_chain::check_for_12(&certificate.certificate, &config)
            .unwrap_or_else(|e| panic!("certificate: {e}"));
        let engine = Engine::new(config, certificate);
        Self::new_with_engine(engine, now, true)
    }

    pub fn new_with_engine(mut engine: Engine, now: Instant, auto_mode: bool) -> Server {
        engine.set_client(false);
        engine.set_takes_dtls12(auto_mode);
        // Preserve the seeded sequence while deferring provider draws until needed.
        let cookie_secret = engine.seeded_random_arr();
        let extension_data = engine.pop_buffer();
        let defragment_buffer = engine.pop_buffer();

        Server {
            state: State::AwaitClientHello,
            engine,
            random: None,
            client_session_id: None,
            extension_data,
            protocol: None,
            negotiated_srtp_profile: None,
            client_certificates: Vec::with_capacity(3),
            defragment_buffer,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
            refused: None,
            active_key_exchange: None,
            shared_secret: None,
            handshake_secret: None,
            client_hs_traffic_secret: None,
            server_hs_traffic_secret: None,
            server_name: None,
            client_auth_requested: false,
            hello_retry: false,
            asked_group: None,
            cookie_secret,
            cookie_secret_12: None,
            auto_mode,
            hello_of_12: HelloOf12::default(),
        }
    }

    pub fn into_client(self) -> Client {
        Client::new_with_engine(self.engine, self.last_now)
    }

    /// Whether this server is in auto-sense mode.
    pub fn is_auto_mode(&self) -> bool {
        self.auto_mode
    }

    /// Whether this client can have DTLS 1.3 from us. A server of both versions only has it with a cipher suite of
    /// it (RFC 8446, section 4.2.1).
    fn takes_dtls13(&self, hello: &ClientHello) -> bool {
        let has_dtls13 = !self.auto_mode || crate::has_dtls13(self.engine.config());
        has_dtls13 && hello.offers_dtls13()
    }

    /// Take all relevant config from this server instance.
    ///
    /// This is used in two cases:
    ///
    /// 1. Switching a server pending (auto-mode) to dtls12 server
    /// 2. set_active(true), turning a server pending (auto-mode) to a ClientPending
    pub fn into_parts(self) -> (Arc<Config>, DtlsCertificate, Instant, HelloOf12, Timeout) {
        let (config, cert, deadline) = self.engine.into_fallback();
        (config, cert, self.last_now, self.hello_of_12, deadline)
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
        if self.state == State::Closed {
            return Ok(());
        }

        self.ensure_random()?;
        let mut datagram = self.engine.datagram(packet);
        loop {
            while self.engine.take_record(&mut datagram, self.last_now)? {
                if let Some(error) = self
                    .make_progress()
                    .err()
                    .and_then(InternalError::into_public_error)
                {
                    if matches!(error, Error::Dtls12Fallback) && !datagram.rest().is_empty() {
                        let rest = datagram.rest().to_buf();
                        self.hello_of_12.datagrams.push(rest);
                    }
                    return Err(error);
                }
            }
            match self.engine.next_datagram(datagram) {
                Some(waiting) => datagram = waiting,
                None => break,
            }
        }

        // Sending a retry without a cookie also commits the server to DTLS 1.3,
        // even though the state machine waits for another ClientHello.
        let selected_dtls13 = self.hello_retry || self.state != State::AwaitClientHello;
        if self.auto_mode && selected_dtls13 {
            self.auto_mode = self.state == State::AwaitClientHello;
        }

        Ok(())
    }

    /// Nothing counts any more once the engine has ended the session.
    fn close_if_ended(&mut self) {
        if self.engine.has_ended() {
            self.state = State::Closed;
        }
    }

    /// The name of the server that the client wants, if it said so.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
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
                if self.state == State::AwaitApplicationData && !self.queued_data.is_empty() =>
            {
                Output::Timeout(self.last_now)
            }
            Output::Timeout(when) => {
                let refused = self.refused.take();
                refused.map_or(Output::Timeout(when), Output::HelloRefused)
            }
            output => output,
        }
    }

    /// Handle a timeout event.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        let result = self.take_timeout(now);
        let result = result.map_err(|error| self.engine.fail(error));
        self.close_if_ended();
        result
    }

    fn take_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        self.ensure_random()?;
        self.engine.handle_timeout(now)?;
        if self.state == State::AwaitClientHello {
            // A hello is read when it comes, as only then it can go to a server of DTLS 1.2.
            return self.engine.send_flight();
        }
        match self.make_progress() {
            Ok(()) => Ok(()),
            Err(e) => e.into_public_error().map_or(Ok(()), Err),
        }
    }

    fn ensure_random(&mut self) -> Result<(), Error> {
        if self.random.is_none() {
            self.random = Some(self.engine.random()?);
        }
        Ok(())
    }

    /// The protocol that the two have agreed on (RFC 7301).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        let chosen = self.protocol?;
        Some(&self.engine.config().alpn_protocols()[chosen])
    }

    /// Send application data when the server is connected.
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
            State::AwaitClientHello => self.engine.abort(),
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

impl State {
    fn name(&self) -> &'static str {
        match self {
            State::AwaitClientHello => "AwaitClientHello",
            State::SendServerHello => "SendServerHello",
            State::SendEncryptedExtensions => "SendEncryptedExtensions",
            State::SendCertificateRequest => "SendCertificateRequest",
            State::SendCertificate => "SendCertificate",
            State::SendCertificateVerify => "SendCertificateVerify",
            State::SendFinished => "SendFinished",
            State::AwaitCertificate => "AwaitCertificate",
            State::AwaitCertificateVerify => "AwaitCertificateVerify",
            State::AwaitFinished => "AwaitFinished",
            State::AwaitApplicationData => "AwaitApplicationData",
            State::HalfClosedLocal => "HalfClosedLocal",
            State::Closed => "Closed",
        }
    }

    fn make_progress(self, server: &mut Server) -> Result<Self, InternalError> {
        match self {
            State::AwaitClientHello => self.await_client_hello(server),
            State::SendServerHello => self.send_server_hello(server),
            State::SendEncryptedExtensions => self.send_encrypted_extensions(server),
            State::SendCertificateRequest => self.send_certificate_request(server),
            State::SendCertificate => self.send_certificate(server),
            State::SendCertificateVerify => self.send_certificate_verify(server),
            State::SendFinished => self.send_finished(server),
            State::AwaitCertificate => self.await_certificate(server),
            State::AwaitCertificateVerify => self.await_certificate_verify(server),
            State::AwaitFinished => self.await_finished(server),
            State::AwaitApplicationData => self.await_application_data(server),
            State::HalfClosedLocal => self.half_closed_local(server),
            State::Closed => Ok(self),
        }
    }

    fn await_client_hello(self, server: &mut Server) -> Result<Self, InternalError> {
        let maybe = server
            .engine
            .next_hello(MessageType::ClientHello, &mut server.defragment_buffer)?;

        let Some(handshake) = maybe else {
            return Ok(self);
        };

        let Body::ClientHello(ref client_hello) = handshake.body else {
            unreachable!()
        };

        let seq = handshake.header.message_seq;
        if seq > 1 && server.takes_dtls13(client_hello) {
            // RFC 9147, section 5.2. Only one of DTLS 1.2 can have a higher number.
            return Ok(self);
        }
        let awaited_cookie = server.engine.awaits_cookie();
        let next = match self.take_client_hello(server, client_hello) {
            Err(InternalError::Fatal(Error::Dtls12Fallback)) => self.take_hello_of_12(server, seq),
            next => next,
        };
        // One that ends the session has ended its time too.
        let goes_on = !server.engine.has_ended();
        if awaited_cookie && goes_on && !matches!(next, Err(InternalError::Transient(_))) {
            server.engine.restart_handshake(server.last_now);
        }
        match next {
            // There is no handshake yet that it could end (RFC 9147, section 5.1), and nothing is kept of it.
            Err(InternalError::Fatal(Error::SecurityError(error)))
                if server.engine.awaits_cookie() =>
            {
                debug!("Refused a ClientHello: {}", error);
                server.engine.refuse_hello(&error);
                server.refused = Some(error);
                Ok(self)
            }
            next => next,
        }
    }

    /// Take a ClientHello that cannot have DTLS 1.3. If it still needs its cookie, a HelloVerifyRequest is
    /// all that comes of it (RFC 6347, section 4.2.1). Otherwise it is for a server of DTLS 1.2.
    fn take_hello_of_12(self, server: &mut Server, seq: u16) -> Result<Self, InternalError> {
        let body = &server.defragment_buffer;
        let mut verified = None;
        if server.engine.awaits_cookie() {
            let Ok(([], hello)) = ClientHello12::parse(body, 0) else {
                return Err(InternalError::parse_incomplete());
            };
            if let Some(error) = hello.refusal() {
                return Err(Error::SecurityError(error).into());
            }
            let secret = server_cookie_secret(&mut server.cookie_secret_12, &mut server.engine)?;
            let hmac = server.engine.config().crypto_provider().hmac_provider;
            // This server has one client, and does not know its address.
            if !verify_cookie(hmac, &secret, &[], body, &hello.cookie) {
                let cookie = compute_cookie(hmac, &secret, &[], body)?;
                server
                    .engine
                    .send_verify_request(&verify_request(seq, cookie))?;
                return Ok(self);
            }
            verified = Some(seq);
        }
        server.hello_of_12 = HelloOf12 {
            datagrams: server.engine.hello_for_dtls12(seq, body),
            verified,
        };
        Err(Error::Dtls12Fallback.into())
    }

    fn take_client_hello(
        self,
        server: &mut Server,
        client_hello: &ClientHello,
    ) -> Result<Self, InternalError> {
        let client_random = client_hello.random;
        let mut extensions = client_hello.extensions.iter();
        let cookie = extensions.find(|ext| ext.extension_type == ExtensionType::Cookie);
        if let Some(cookie) = cookie {
            let cookie = cookie.extension_data(&server.defragment_buffer);
            let (_, cookie) = parse_cookie_extension(cookie).map_err(InternalError::from)?;
            let secret = server_cookie_secret(&mut server.cookie_secret, &mut server.engine)?;
            let hmac = server.engine.config().crypto_provider().hmac_provider;
            let begun = Retry::from_cookie(cookie, &client_random, &secret, hmac);
            let Some((retry, first_hello)) = begun.map_err(Error::CryptoError)? else {
                // RFC 9147, section 5.1. A server that gave none gets here too, as nobody knows its secret.
                return Err(Error::SecurityError(SecurityError::InvalidCookieInClientHello).into());
            };
            debug!("Cookie validated successfully");
            let message = retry.message(Some(cookie));
            server.engine.continue_after_retry(&first_hello, &message);
            server.engine.set_cipher_suite(retry.suite);
            server.hello_retry = true;
            server.asked_group = retry.group;
        }

        // Before anything that a client of DTLS 1.2 may send (RFC 8446, appendix D.2). `legacy_version` has
        // no part in the choice (section 4.2.1).
        if !server.takes_dtls13(client_hello) {
            if server.auto_mode && !server.hello_retry {
                return Err((Error::Dtls12Fallback).into());
            }
            return Err(Error::SecurityError(
                crate::SecurityError::ClientHelloMissingDtls13SupportedVersions,
            )
            .into());
        }

        // RFC 9846, section 4.2.2, and RFC 9147, section 5.3
        if client_hello.legacy_version != ProtocolVersion::DTLS1_2 {
            let error = crate::SecurityError::WrongLegacyVersion(client_hello.legacy_version);
            return Err(Error::SecurityError(error).into());
        }

        if !client_hello.legacy_cookie.is_empty() {
            return Err(Error::SecurityError(
                crate::SecurityError::InvalidLegacyCookieInClientHello,
            )
            .into());
        }

        // RFC 8446, section 4.1.2
        if client_hello.legacy_compression_methods[..] != [CompressionMethod::Null] {
            return Err(Error::SecurityError(
                crate::SecurityError::ClientHelloMustOfferNullCompression,
            )
            .into());
        }

        // RFC 8446, section 9.2
        for kind in [
            ExtensionType::SignatureAlgorithms,
            ExtensionType::SupportedGroups,
            ExtensionType::KeyShare,
        ] {
            let mut listed = client_hello.extensions.iter();
            if !listed.any(|ext| ext.extension_type == kind) {
                let error = crate::SecurityError::ClientHelloMissingExtension(kind.as_u16());
                return Err(Error::SecurityError(error).into());
            }
        }

        let key_shares = client_hello
            .key_share()
            .map(|ks| ks.entries.as_slice())
            .unwrap_or(&[]);
        let client_groups = client_hello
            .supported_groups()
            .map(|groups| groups.as_slice())
            .unwrap_or(&[]);
        // RFC 8446, section 4.2.8
        if let Some(group) = client_hello.key_share().and_then(|ks| ks.repeated) {
            let error = crate::SecurityError::RepeatedKeyShare(group);
            return Err(Error::SecurityError(error).into());
        }
        let mut shared = key_shares.iter().map(|entry| entry.group);
        if let Some(group) = shared.find(|group| !client_groups.contains(group)) {
            let error = crate::SecurityError::KeyShareOfUnlistedGroup(group);
            return Err(Error::SecurityError(error).into());
        }
        let client_srtp_profiles = client_hello.srtp_profiles();

        // RFC 6066, section 3: we do not answer, as the name has no part in what we do. Only the
        // application gets to know it.
        let server_name = client_hello
            .extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::ServerName)
            .map(|ext| parse_host_name(ext.extension_data(&server.defragment_buffer)));
        let server_name = match server_name {
            Some(Ok(name)) => name.map(String::from),
            Some(Err(error)) => return Err(Error::SecurityError(error).into()),
            None => None,
        };

        // RFC 7301, section 3.2
        let protocols = server.engine.config().alpn_protocols();
        let offered = client_hello
            .extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::ApplicationLayerProtocolNegotiation)
            .filter(|_| !protocols.is_empty())
            .map(|ext| ext.extension_data(&server.defragment_buffer));
        let protocol = offered.map(|data| alpn::choose(protocols, data));
        let protocol = protocol.transpose().map_err(Error::SecurityError)?;

        // Select cipher suite: first from client's list that is in our provider
        let selected_cipher_suite = client_hello
            .cipher_suites
            .iter()
            .find(|cs| server.engine.is_cipher_suite_allowed(**cs))
            .copied()
            .ok_or(Error::SecurityError(
                crate::SecurityError::NoCommonCipherSuite,
            ))?;

        // RFC 8446, sections 4.1.1 and 4.4.3. A key without a scheme fails when it has to sign.
        let ours = server.engine.signing_scheme();
        let listed = client_hello.signature_algorithms();
        if ours.is_some_and(|ours| !listed.is_some_and(|listed| listed.contains(&ours))) {
            let error = crate::SecurityError::NoCommonSignatureAlgorithm;
            return Err(Error::SecurityError(error).into());
        }

        // After a retry it is the group that was asked for (RFC 8446, section 4.1.4).
        let group = server.asked_group.or_else(|| {
            select_key_exchange_group(server.engine.config(), client_groups, key_shares)
        });
        let matching_entry = group.and_then(|g| key_shares.iter().find(|entry| entry.group == g));
        let retry_group = group.filter(|_| matching_entry.is_none());
        let retry = Retry {
            suite: selected_cipher_suite,
            group: retry_group,
        };
        if server.engine.awaits_cookie() {
            return send_retry_with_cookie(server, &retry, &client_random).map(|()| self);
        }

        // RFC 8446, section 4.4.2.2. The certificates are read only for a client that has shown its address, if
        // it has to (RFC 9147, section 5.1).
        if let Some(listed) = client_hello.listed_for_chain(&server.defragment_buffer) {
            let own = server.engine.certificate_der();
            own_chain::check(Rule::Server13, own, server.engine.config(), listed)
                .map_err(Error::CertificateError)?;
        }

        // RFC 8446, section 4.1.4
        if server.hello_retry && server.engine.cipher_suite() != Some(selected_cipher_suite) {
            return Err(
                Error::SecurityError(crate::SecurityError::CipherSuiteChangedAfterRetry(
                    selected_cipher_suite,
                ))
                .into(),
            );
        }
        server
            .engine
            .add_to_transcript(MessageType::ClientHello, &server.defragment_buffer);
        if retry_group.is_some() {
            if server.hello_retry {
                return Err(Error::SecurityError(
                    crate::SecurityError::CannotSendSecondHelloRetryRequest,
                )
                .into());
            }
            send_retry(server, &retry)?;
            return Ok(Self::AwaitClientHello);
        }

        let Some(entry) = matching_entry else {
            return Err(
                Error::SecurityError(crate::SecurityError::NoCommonKeyExchangeGroup).into(),
            );
        };
        let selected_group = entry.group;
        let peer_key_range = entry.key_exchange_range.clone();

        // Start ECDHE key exchange
        let kx_group = server
            .engine
            .find_kx_group(selected_group)
            .ok_or(Error::CryptoError(
                crate::CryptoError::KeyExchangeGroupNotFound(selected_group),
            ))?;

        let peer_pub_key = &server.defragment_buffer[peer_key_range];
        let shared_secret = if selected_group == NamedGroup::X25519MLKEM768 {
            let mut secret = server.engine.pop_buffer();
            kx_group
                .complete_exchange(peer_pub_key, &mut server.extension_data, &mut secret)
                .map_err(|error| server.engine.refuse_key_share(error))?;
            secret
        } else {
            let kx_buf = server.engine.pop_buffer();
            let key_exchange = kx_group
                .start_exchange_with_rng(kx_buf, &mut |bytes| {
                    server
                        .engine
                        .config()
                        .crypto_provider()
                        .secure_random
                        .fill(bytes)
                })
                .map_err(Error::CryptoError)?;

            // Store server's public key in extension_data
            server.extension_data.clear();
            let pub_key = key_exchange.pub_key();
            server.extension_data.extend_from_slice(pub_key);

            // Complete ECDHE with client's public key
            let mut secret = server.engine.pop_buffer();
            key_exchange
                .complete(peer_pub_key, &mut secret)
                .map_err(|error| server.engine.refuse_key_share(error))?;
            secret
        };
        let pub_key_start = 0;
        let pub_key_end = server.extension_data.len();

        server.shared_secret = Some(shared_secret);

        // Select SRTP profile: first from server list that the client supports.
        // Per RFC 5764 Section 4.1.1, the server MUST select a profile that
        // both sides support.
        if let Some(profiles) = client_srtp_profiles {
            for &profile in server.engine.config().srtp_profiles() {
                if profiles.iter().any(|id| profile == (*id).into()) {
                    server.negotiated_srtp_profile = Some(profile);
                    break;
                }
            }
        }

        // Store selected group and public key range for ServerHello
        // already completed
        server.active_key_exchange = None;

        server.server_name = server_name;
        server.protocol = protocol;

        // Save the session ID, the selected cipher suite and key data for SendServerHello
        server.client_session_id = Some(client_hello.legacy_session_id);
        server.engine.set_cipher_suite(selected_cipher_suite);
        server.engine.run_transcript();

        // Store the selected group and pub key range in a way SendServerHello can access.
        // We encode them into extension_data: first the group as 2 bytes, then the start/end
        // Actually, we already wrote the pub key above. We'll store selected_group separately.
        // Re-use extension_data: [pub_key_bytes...] at indices pub_key_start..pub_key_end.
        // We'll pass this info through the state transition.
        // For simplicity, store group and range in the Buf after pub_key:
        server
            .extension_data
            .extend_from_slice(&selected_group.as_u16().to_be_bytes());
        server
            .extension_data
            .extend_from_slice(&(pub_key_start as u32).to_be_bytes());
        server
            .extension_data
            .extend_from_slice(&(pub_key_end as u32).to_be_bytes());

        debug!(
            "ClientHello processed: cipher_suite={:?}, group={:?}",
            selected_cipher_suite, selected_group
        );

        Ok(Self::SendServerHello)
    }

    fn send_server_hello(self, server: &mut Server) -> Result<Self, InternalError> {
        // unwrap: both packet and timeout handling initialize the random before advancing
        let random = server.random.unwrap();

        // Extract stored data from extension_data
        let ext_data_len = server.extension_data.len();
        // Last 10 bytes: group(2) + start(4) + end(4)
        let meta_start = ext_data_len - 10;
        let group_bytes = [
            server.extension_data[meta_start],
            server.extension_data[meta_start + 1],
        ];
        let selected_group = NamedGroup::from_u16(u16::from_be_bytes(group_bytes));
        let pub_key_start = u32::from_be_bytes([
            server.extension_data[meta_start + 2],
            server.extension_data[meta_start + 3],
            server.extension_data[meta_start + 4],
            server.extension_data[meta_start + 5],
        ]) as usize;
        let pub_key_end = u32::from_be_bytes([
            server.extension_data[meta_start + 6],
            server.extension_data[meta_start + 7],
            server.extension_data[meta_start + 8],
            server.extension_data[meta_start + 9],
        ]) as usize;

        // Truncate the metadata we appended
        server.extension_data.resize(meta_start, 0);

        let client_session_id = SessionId::empty();

        server.engine.flight_begin(2);

        server
            .engine
            .create_handshake(MessageType::ServerHello, |body, engine| {
                handshake_create_server_hello(
                    body,
                    engine,
                    random,
                    client_session_id,
                    selected_group,
                    pub_key_start..pub_key_end,
                    &server.extension_data,
                )
            })?;

        // Derive handshake secrets
        let shared_secret = server.shared_secret.take().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoSharedSecretForHandshakeKeyDerivation,
        ))?;

        let (c_hs_traffic, s_hs_traffic, handshake_secret) =
            server.engine.derive_handshake_secrets(&shared_secret)?;

        // Save handshake secret for later application key derivation
        server.handshake_secret = Some(handshake_secret);
        server.engine.push_buffer(shared_secret);

        // Install handshake keys
        server
            .engine
            .install_handshake_keys(&c_hs_traffic, &s_hs_traffic)?;

        // Retain the derived buffers for Finished verification.
        server.server_hs_traffic_secret = Some(s_hs_traffic);
        server.client_hs_traffic_secret = Some(c_hs_traffic);

        Ok(Self::SendEncryptedExtensions)
    }

    fn send_encrypted_extensions(self, server: &mut Server) -> Result<Self, InternalError> {
        debug!("Sending EncryptedExtensions");

        let negotiated_srtp = server.negotiated_srtp_profile;
        let protocol = server.alpn_protocol();
        let protocol = protocol.map(|name| alpn::serialize(core::iter::once(name)));

        server
            .engine
            .create_handshake(MessageType::EncryptedExtensions, |body, _engine| {
                handshake_create_encrypted_extensions(body, negotiated_srtp, protocol.as_deref())
            })?;

        if server.engine.config().require_client_certificate() {
            Ok(Self::SendCertificateRequest)
        } else {
            Ok(Self::SendCertificate)
        }
    }

    fn send_certificate_request(self, server: &mut Server) -> Result<Self, InternalError> {
        debug!("Sending CertificateRequest");

        server
            .engine
            .create_handshake(MessageType::CertificateRequest, |body, engine| {
                handshake_create_certificate_request(body, engine.config())
            })?;

        server.client_auth_requested = true;

        Ok(Self::SendCertificate)
    }

    fn send_certificate(self, server: &mut Server) -> Result<Self, InternalError> {
        debug!("Sending Certificate");

        server
            .engine
            .create_handshake(MessageType::Certificate, |body, engine| {
                handshake_create_certificate(body, engine, &[])
            })?;

        Ok(Self::SendCertificateVerify)
    }

    fn send_certificate_verify(self, server: &mut Server) -> Result<Self, InternalError> {
        debug!("Sending CertificateVerify");

        server
            .engine
            .create_handshake(MessageType::CertificateVerify, |body, engine| {
                handshake_create_certificate_verify(
                    body,
                    engine,
                    b"TLS 1.3, server CertificateVerify\0",
                )
            })?;

        Ok(Self::SendFinished)
    }

    fn send_finished(self, server: &mut Server) -> Result<Self, InternalError> {
        trace!("Sending server Finished message");

        let server_hs_secret =
            server
                .server_hs_traffic_secret
                .as_ref()
                .ok_or(Error::InvalidState(
                    crate::InvalidStateError::NoServerHandshakeTrafficSecretForFinished,
                ))?;
        let mut server_hs_secret_copy = Buf::new();
        server_hs_secret_copy.extend_from_slice(server_hs_secret);
        let server_hs_secret = server_hs_secret_copy;

        server
            .engine
            .create_handshake(MessageType::Finished, |body, engine| {
                let verify_data = engine.compute_verify_data(&server_hs_secret)?;
                body.extend_from_slice(&verify_data);
                Ok(())
            })?;

        // Derive application secrets from handshake secret + transcript through server Finished
        let handshake_secret = server.handshake_secret.as_ref().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoHandshakeSecretForApplicationKeyDerivation,
        ))?;

        let (c_ap_traffic, s_ap_traffic) =
            server.engine.derive_application_secrets(handshake_secret)?;

        // Install application keys
        server
            .engine
            .install_application_keys(&c_ap_traffic, &s_ap_traffic)?;

        // Enable peer encryption so we can decrypt client's epoch 2 messages
        server.engine.enable_peer_encryption();

        if server.client_auth_requested {
            Ok(Self::AwaitCertificate)
        } else {
            Ok(Self::AwaitFinished)
        }
    }

    fn await_certificate(self, server: &mut Server) -> Result<Self, InternalError> {
        let maybe = server
            .engine
            .next_handshake(MessageType::Certificate, &mut server.defragment_buffer)?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::Certificate(ref certificate) = handshake.body else {
            unreachable!()
        };

        // Our request had none (RFC 8446, section 4.4.2).
        if !certificate.context_range.is_empty() {
            return Err(Error::CertificateError(
                crate::CertificateError::ClientCertificateContextMustBeEmpty,
            )
            .into());
        }

        certificate.check(&server.defragment_buffer)?;

        if certificate.certificate_list.is_empty() {
            return Err(Error::CertificateError(
                crate::CertificateError::NoClientCertificateReceived,
            )
            .into());
        }

        debug!(
            "Received client Certificate message with {} certificate(s)",
            certificate.certificate_list.len()
        );

        // Extract certificate data before dropping handshake
        let cert_ranges: ArrayVec<_, 32> = certificate
            .certificate_list
            .iter()
            .map(|entry| entry.cert.as_slice(&server.defragment_buffer).to_vec())
            .collect();

        drop(maybe);

        for (i, cert_data) in cert_ranges.iter().enumerate() {
            trace!(
                "Client certificate #{} size: {} bytes",
                i + 1,
                cert_data.len()
            );
            let mut buf = server.engine.pop_buffer();
            buf.extend_from_slice(cert_data);
            server.client_certificates.push(buf);
        }

        Ok(Self::AwaitCertificateVerify)
    }

    fn await_certificate_verify(self, server: &mut Server) -> Result<Self, InternalError> {
        if !server.engine.has_awaited_handshake() {
            return Ok(self);
        }

        // Compute transcript hash BEFORE consuming CertificateVerify.
        // Per RFC 8446 §4.4.3, the hash covers all messages up to but NOT
        // including CertificateVerify. next_handshake() will append CV to
        // the transcript, so we must capture the hash first.
        let transcript_hash = server
            .engine
            .transcript_hash()
            .map_err(Error::CryptoError)?;

        let maybe = server.engine.next_handshake(
            MessageType::CertificateVerify,
            &mut server.defragment_buffer,
        )?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::CertificateVerify(ref cv) = handshake.body else {
            unreachable!()
        };

        let scheme = cv.signed.scheme;
        let signature = cv.signed.signature(&server.defragment_buffer);

        // RFC 8446 §4.4.3: The signature algorithm MUST be one offered in
        // the signature_algorithms field of the CertificateRequest message.
        if !server.engine.signature_schemes().contains(&scheme) {
            return Err(
                Error::SecurityError(crate::SecurityError::SignatureSchemeNotOffered(scheme))
                    .into(),
            );
        }

        // Build the signed content per RFC 8446 Section 4.4.3:
        // 0x20 * 64 || "TLS 1.3, client CertificateVerify\0" || transcript_hash
        let mut signed_content = Buf::new();
        signed_content.extend_from_slice(&[0x20u8; 64]);
        signed_content.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
        signed_content.extend_from_slice(transcript_hash.as_ref());

        // Copy signature data since we need to drop handshake reference
        let mut signature_copy = ArrayVec::<u8, 512>::new();
        signature_copy
            .try_extend_from_slice(signature)
            .map_err(|_| Error::SecurityError(crate::SecurityError::SignatureTooLarge))?;

        drop(maybe);

        // Verify the signature
        let cert_der = server
            .client_certificates
            .first()
            .ok_or(Error::CertificateError(
                crate::CertificateError::NoClientCertificateForVerification,
            ))?;

        #[cfg(feature = "_crypto-common")]
        verify_scheme_curve(scheme, cert_der)?;

        let (hash_alg, sig_alg) = signature_scheme_to_components(scheme)?;

        server.engine.verify_signature(
            cert_der,
            &signed_content,
            &signature_copy,
            hash_alg,
            sig_alg,
        )?;

        trace!("Client CertificateVerify verified: {:?}", scheme);

        // Only now has the peer proven that the certificate is its own.
        server.local_events.extend(
            (0..server.client_certificates.len())
                .rev()
                .map(LocalEvent::PeerCert),
        );

        Ok(Self::AwaitFinished)
    }

    fn await_finished(self, server: &mut Server) -> Result<Self, InternalError> {
        if !server.engine.has_awaited_handshake() {
            return Ok(self);
        }

        // Compute expected verify_data BEFORE consuming Finished
        // (verify_data uses transcript hash up to but not including Finished)
        let client_hs_secret =
            server
                .client_hs_traffic_secret
                .as_ref()
                .ok_or(Error::InvalidState(
                    crate::InvalidStateError::NoClientHandshakeTrafficSecret,
                ))?;
        let expected_verify_data = server.engine.compute_verify_data(client_hs_secret)?;

        let maybe = server
            .engine
            .next_handshake(MessageType::Finished, &mut server.defragment_buffer)?;

        let Some(ref handshake) = maybe else {
            return Ok(self);
        };

        let Body::Finished(ref finished) = handshake.body else {
            unreachable!()
        };

        let verify_data = finished.verify_data(&server.defragment_buffer);

        trace!(
            "Client Finished.verify_data received len={}, expected len={}",
            verify_data.len(),
            expected_verify_data.len()
        );

        // Constant-time comparison
        let is_eq: bool = verify_data.ct_eq(&*expected_verify_data).into();
        if !is_eq {
            return Err((Error::SecurityError(
                crate::SecurityError::ClientFinishedVerificationFailed,
            ))
            .into());
        }

        trace!("Client Finished verified successfully");

        drop(maybe);

        // ACK the client's epoch-2 flight so it stops retransmitting
        server.engine.send_ack()?;

        let srtp_keys = match server.negotiated_srtp_profile {
            Some(profile) => Some(server.engine.extract_srtp_keying_material(profile)?),
            None => None,
        };
        server.local_events.push_back(LocalEvent::Connected);
        if let Some((keys, profile)) = srtp_keys {
            let event = LocalEvent::KeyingMaterial(keys, profile);
            server.local_events.push_back(event);
        }

        server
            .engine
            .release_application_data_retaining_handshake_keys(server.last_now)?;

        debug!("Handshake complete; ready for application data");

        Ok(Self::AwaitApplicationData)
    }

    fn await_application_data(self, server: &mut Server) -> Result<Self, InternalError> {
        // One of the peer counts before we begin one of our own, and is answered before our next data (RFC
        // 9846, section 4.7.3).
        if server.engine.has_complete_handshake(MessageType::KeyUpdate) {
            let maybe = server.engine.next_handshake_no_transcript(
                MessageType::KeyUpdate,
                &mut server.defragment_buffer,
            )?;

            if let Some(handshake) = maybe {
                let Body::KeyUpdate(request) = handshake.body else {
                    unreachable!()
                };

                // Install new recv keys
                server.engine.update_recv_keys()?;

                let acknowledged = server.engine.send_ack();
                if request == KeyUpdateRequest::UpdateRequested {
                    server.engine.answer_key_update()?;
                }
                acknowledged?;

                debug!("Received KeyUpdate (request={:?})", request);
            }
        }

        if server.engine.wants_new_keys() {
            server.engine.begin_key_update()?;
        }

        done_if_full(server.engine.send_queued_data(&mut server.queued_data))?;

        Ok(self)
    }

    fn half_closed_local(self, server: &mut Server) -> Result<Self, InternalError> {
        // Write half is closed: drain incoming KeyUpdate to keep recv keys in sync,
        // but do not send our own KeyUpdate response.
        if server.engine.has_complete_handshake(MessageType::KeyUpdate) {
            let maybe = server.engine.next_handshake_no_transcript(
                MessageType::KeyUpdate,
                &mut server.defragment_buffer,
            )?;
            if let Some(handshake) = maybe {
                let Body::KeyUpdate(_) = handshake.body else {
                    unreachable!()
                };
                server.engine.update_recv_keys()?;
            }
        }

        if server.engine.is_over() {
            return Ok(State::Closed);
        }

        Ok(self)
    }
}

// =========================================================================
// Helper Functions
// =========================================================================

fn select_key_exchange_group(
    config: &Config,
    client_groups: &[NamedGroup],
    key_shares: &[KeyShareEntry],
) -> Option<NamedGroup> {
    let groups = || config.kx_groups().map(|group| group.name());
    let hybrid = NamedGroup::X25519MLKEM768;
    if client_groups.contains(&hybrid) && groups().any(|group| group == hybrid) {
        return Some(hybrid);
    }

    // Prefer a usable classical share in client order before requesting another group.
    for entry in key_shares {
        let group = entry.group;
        if group.is_supported() && groups().any(|ours| ours == group) {
            return Some(group);
        }
    }
    groups().find(|group| group.is_supported() && client_groups.contains(group))
}

/// The server's cookie secret: drawn from the engine's random source the first time, then kept.
fn server_cookie_secret(
    slot: &mut Option<[u8; 32]>,
    engine: &mut Engine,
) -> Result<[u8; 32], Error> {
    if let Some(secret) = *slot {
        return Ok(secret);
    }
    let secret = engine.random_arr()?;
    *slot = Some(secret);
    Ok(secret)
}

/// Answer a first ClientHello with a HelloRetryRequest whose cookie has all that there is to know about it
/// (RFC 9147, section 5.1).
fn send_retry_with_cookie(
    server: &mut Server,
    retry: &Retry,
    client_random: &Random,
) -> Result<(), InternalError> {
    let secret = server_cookie_secret(&mut server.cookie_secret, &mut server.engine)?;
    let hello = server
        .engine
        .hash_of_hello(&server.defragment_buffer, retry.suite)
        .map_err(Error::CryptoError)?;
    let hmac = server.engine.config().crypto_provider().hmac_provider;
    let cookie = retry
        .cookie(&hello, client_random, &secret, hmac)
        .map_err(Error::CryptoError)?;
    server
        .engine
        .send_retry(&retry.message(Some(&cookie)))
        .map_err(InternalError::from)
}

/// Ask for another key share, without a cookie. Then the server has to remember the ClientHello, but no timer
/// sends this again (RFC 9147, section 3.1): it is the answer to a hello that comes again.
fn send_retry(server: &mut Server, retry: &Retry) -> Result<(), Error> {
    server.engine.set_cipher_suite(retry.suite);
    server.engine.replace_first_hello()?;
    server.engine.flight_begin(2);
    let message = retry.message(None);
    server
        .engine
        .create_handshake(MessageType::ServerHello, |body, _engine| {
            body.extend_from_slice(&message);
            Ok(())
        })?;
    server.engine.flight_stop_resend_timers();
    server.hello_retry = true;
    server.asked_group = retry.group;
    Ok(())
}

fn handshake_create_server_hello(
    body: &mut Buf,
    engine: &mut Engine,
    random: Random,
    client_session_id: SessionId,
    selected_group: NamedGroup,
    pub_key_range: core::ops::Range<usize>,
    extension_data: &Buf,
) -> Result<(), Error> {
    // unwrap: cipher_suite is set by AwaitClientHello
    let cipher_suite = engine.cipher_suite().unwrap();

    // Build extensions
    let mut ext_buf = Buf::new();
    let mut extensions: ArrayVec<Extension, 5> = ArrayVec::new();

    // 1. supported_versions extension (DTLS 1.3)
    let sv_start = ext_buf.len();
    let sv = SupportedVersionsServerHello {
        selected_version: ProtocolVersion::DTLS1_3,
    };
    sv.serialize(&mut ext_buf);
    let sv_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::SupportedVersions,
        extension_data_range: sv_start..sv_end,
    });

    // 2. key_share extension (server's public key)
    let ks_start = ext_buf.len();
    let ks = KeyShareServerHello {
        entry: KeyShareEntry {
            group: selected_group,
            key_exchange_range: pub_key_range,
        },
    };
    ks.serialize(extension_data, &mut ext_buf);
    let ks_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::KeyShare,
        extension_data_range: ks_start..ks_end,
    });

    let server_hello = ServerHello::new(
        ProtocolVersion::DTLS1_2,
        random,
        client_session_id,
        cipher_suite,
        CompressionMethod::Null,
        Some(extensions),
    );

    server_hello.serialize(&ext_buf, body);
    Ok(())
}

fn handshake_create_encrypted_extensions(
    body: &mut Buf,
    negotiated_srtp: Option<SrtpProfile>,
    protocol: Option<&[u8]>,
) -> Result<(), Error> {
    let mut ext_buf = Buf::new();
    let mut extensions: ArrayVec<Extension, 5> = ArrayVec::new();

    // use_srtp extension if negotiated
    if let Some(profile) = negotiated_srtp {
        let srtp_start = ext_buf.len();
        let use_srtp = UseSrtpExtension::new([profile], []);
        use_srtp.serialize(&mut ext_buf);
        let srtp_end = ext_buf.len();
        extensions.push(Extension {
            extension_type: ExtensionType::UseSrtp,
            extension_data_range: srtp_start..srtp_end,
        });
    }

    // application_layer_protocol_negotiation extension, with the protocol that we have chosen
    if let Some(data) = protocol {
        let start = ext_buf.len();
        ext_buf.extend_from_slice(data);
        extensions.push(Extension {
            extension_type: ExtensionType::ApplicationLayerProtocolNegotiation,
            extension_data_range: start..ext_buf.len(),
        });
    }

    // Serialize EncryptedExtensions: extensions_len(2) + extensions
    let mut extensions_len = 0usize;
    for ext in &extensions {
        let ext_data = ext.extension_data(&ext_buf);
        extensions_len += 4 + ext_data.len();
    }

    body.extend_from_slice(&(extensions_len as u16).to_be_bytes());

    for ext in &extensions {
        ext.serialize(&ext_buf, body);
    }

    Ok(())
}

fn handshake_create_certificate_request(body: &mut Buf, config: &Config) -> Result<(), Error> {
    // CertificateRequest format (RFC 8446 Section 4.3.2):
    // certificate_request_context<0..255>
    body.push(0); // empty context

    // extensions<2..2^16-1>
    let mut ext_buf = Buf::new();
    let mut extensions: ArrayVec<Extension, 5> = ArrayVec::new();

    // signature_algorithms extension (required)
    let sa_start = ext_buf.len();
    let sa = SignatureAlgorithmsExtension::supported_by(config.crypto_provider());
    sa.serialize(&mut ext_buf);
    let sa_end = ext_buf.len();
    extensions.push(Extension {
        extension_type: ExtensionType::SignatureAlgorithms,
        extension_data_range: sa_start..sa_end,
    });

    // signature_algorithms_cert extension
    let ours = &sa.supported_signature_algorithms;
    if let Some(listed) = config.chain_algorithms().signature_algorithms_cert(ours) {
        let start = ext_buf.len();
        ext_buf.extend_from_slice(&listed);
        extensions.push(Extension {
            extension_type: ExtensionType::SignatureAlgorithmsCert,
            extension_data_range: start..ext_buf.len(),
        });
    }

    // Calculate total extensions length
    let mut extensions_len = 0usize;
    for ext in &extensions {
        let ext_data = ext.extension_data(&ext_buf);
        extensions_len += 4 + ext_data.len();
    }

    body.extend_from_slice(&(extensions_len as u16).to_be_bytes());

    for ext in &extensions {
        ext.serialize(&ext_buf, body);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8446, section 6.2: at the limit of its keys the server tells the peer that the session is over,
    /// also if the peer asks for new keys just then.
    #[test]
    #[cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]
    fn the_peer_gets_an_alert_at_the_limit_of_our_keys() {
        use crate::SecurityError;
        use crate::certificate::generate_self_signed_certificate;

        const INTERNAL_ERROR: u8 = 80;
        let at_limit = Error::from(SecurityError::EncryptionLimit);
        for request in [
            None,
            Some(KeyUpdateRequest::UpdateNotRequested),
            Some(KeyUpdateRequest::UpdateRequested),
        ] {
            let certificate = generate_self_signed_certificate().expect("certificate");
            let mut server = Server::new(Arc::new(Config::default()), certificate, Instant::now());
            server.engine = Engine::connected();
            server.state = State::AwaitApplicationData;
            let mut peer = Engine::connected();
            // It is for the alert.
            server.engine.leave_records(3, 1);
            peer.leave_records(3, 20);

            let now = Instant::now();
            let mut buffer = [0; 2048];
            if let Some(request) = request {
                peer.create_key_update(request).expect("a KeyUpdate");
                let Output::Packet(packet) = peer.poll_output(&mut buffer, now) else {
                    panic!("a KeyUpdate");
                };
                assert_eq!(server.handle_packet(packet), Err(at_limit.clone()));
            } else {
                assert_eq!(server.send_application_data(b"data"), Err(at_limit.clone()));
            }
            let sent = server.send_application_data(b"data");
            assert_eq!(sent, Err(Error::ConnectionClosed));

            let Output::Packet(packet) = server.poll_output(&mut buffer) else {
                panic!("an alert after {request:?}");
            };
            let told = SecurityError::FatalAlert {
                description: INTERNAL_ERROR,
            };
            assert_eq!(peer.take_datagram(packet), Err(told.into()));
            // It is over, and asks for no call.
            let Output::Timeout(timeout) = server.poll_output(&mut buffer) else {
                panic!("nothing more after {request:?}");
            };
            assert!(timeout > now + core::time::Duration::from_secs(60));
        }
    }

    #[test]
    fn certificate_request_omits_empty_certificate_authorities() {
        let mut body = Buf::new();
        handshake_create_certificate_request(&mut body, &Config::default())
            .expect("create CertificateRequest");

        assert_eq!(body[0], 0, "certificate_request_context");
        let ext_len = u16::from_be_bytes([body[1], body[2]]) as usize;
        assert_eq!(body.len(), 3 + ext_len);

        let mut extension_types = Vec::new();
        let mut pos = 3;
        while pos < body.len() {
            assert!(pos + 4 <= body.len());
            let extension_type =
                ExtensionType::from_u16(u16::from_be_bytes([body[pos], body[pos + 1]]));
            let extension_data_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            assert!(pos + extension_data_len <= body.len());

            extension_types.push(extension_type);
            pos += extension_data_len;
        }

        assert!(extension_types.contains(&ExtensionType::SignatureAlgorithms));
        assert!(!extension_types.contains(&ExtensionType::CertificateAuthorities));
    }
}
