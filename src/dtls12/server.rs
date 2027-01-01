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
// If the client can go on with a session that we have, 3 is ServerHello, ChangeCipherSpec and Finished, and 4 only
// ChangeCipherSpec and Finished. Then there is no 5.
//
// A client can get a ticket: then 5 begins with NewSessionTicket.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem;
use core::ops::Range;

use arrayvec::ArrayVec;

use crate::Instant;
use crate::alert::ReceivedAlert;
use crate::alpn;
use crate::buffer::{Buf, ToBuf};
use crate::cached_info;
use crate::client_hello::{VerifiedClientHello, compute_cookie, verify_cookie};
use crate::crypto::{ActiveKeyExchange, Digest, SrtpProfile};
use crate::dtls12::Client;
use crate::dtls12::auth::CertificateAuth;
use crate::dtls12::client::LocalEvent;
use crate::dtls12::context::{AuthMode, CryptoContext};
use crate::dtls12::engine::Engine;
use crate::dtls12::message::PskParams;
use crate::dtls12::message::SignatureAndHashAlgorithm;
use crate::dtls12::message::{Answer, SelectedTypes, ServerHello, SessionId};
use crate::dtls12::message::{CachedCertificateMessage, NewSessionTicket};
use crate::dtls12::message::{
    Certificate, CertificateRequest, CertificateTypeVec, ClientHello, ClientKeyExchange,
    Dtls12CipherSuite,
};
use crate::dtls12::message::{ClientCertificateType, CompressionMethod, ContentType};
use crate::dtls12::message::{CurveType, DistinguishedName, ExchangeKeys, ExtensionType};
use crate::dtls12::message::{HashAlgorithm, KeyExchangeAlgorithm};
use crate::dtls12::message::{MessageType, NamedGroup, NamedGroupVec, ProtocolVersion, Random};
use crate::dtls12::message::{SignatureAndHashAlgorithmVec, SrtpProfileId, parse_host_name};
use crate::dtls12::proof::{Accepted, Authenticated, Claim, Master};
use crate::dtls12::resume::{self, Asked};
use crate::dtls12::secrets::{PreMaster, PreSharedKey, SharedSecret, start_exchange};
use crate::dtls12::step::{self, Failure, Hs};
use crate::failure::HANDSHAKE_FAILURE;
use crate::session::{Kept, Peer, Session};
use crate::sync::Arc;
use crate::ticket::{self, SessionTicketKey};
use crate::timer::Timeout;
use crate::types::MaxFragmentLength;
use crate::{Config, Credentials, Error, Output, SecurityError, SeededRng};

type Step = step::Step<State>;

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

    /// Which of our protocols the two speak (RFC 7301).
    protocol: Option<usize>,

    /// The name of the server that the client wants, if it said so
    server_name: Option<String>,

    /// What is in the store for other connections, if this one goes on with it or has made it
    session: Option<Session>,

    /// Whether this connection goes on with a session of an earlier one
    is_resumed: bool,

    /// Client random. Set by ClientHello.
    client_random: Option<Random>,

    /// Client certificates, or its raw public key
    client_certificates: Vec<Buf>,

    /// Buffer for defragmenting handshakes
    defragment_buffer: Buf,

    /// The last now we seen
    last_now: Instant,

    /// Events we are to emit from this Server.
    local_events: VecDeque<LocalEvent>,

    /// Data that is sent before we are connected.
    queued_data: Vec<Buf>,

    /// Why the last ClientHello was refused, until the application knows it.
    refused: Option<SecurityError>,
}

/// What the server is at. A step takes its state by value and gives the next one, so a handshake that has
/// failed has no state to go on with.
enum State {
    AwaitHello(AwaitHello),
    AwaitCertificate(AwaitCertificate),
    AwaitKeyExchange(AwaitKeyExchange),
    AwaitCertificateVerify(AwaitCertificateVerify),
    AwaitFinished(AwaitFinished),
    Finishing(Finishing),
    Open(Authenticated),
    /// With what is known of the client, if the handshake was complete
    Closed(Option<Authenticated>),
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

/// What a ClientHello has settled, and what our flight still needs of it.
struct Chosen {
    hs: Hs,
    answer: Answer,
    /// The groups of the client, if it named any
    groups: Option<NamedGroupVec>,
    /// What we sign our key share with, if the suite has a certificate or key
    signature: Option<SignatureAndHashAlgorithm>,
    /// The fingerprint of our Certificate message, if the client has that already
    cached: Option<Digest>,
    /// Those that our CertificateRequest lists, if we ask for a certificate
    requested: Option<SignatureAndHashAlgorithmVec>,
    /// The session that the two go on with, and who the client is if it has its secret
    resumed: Option<(Session, Claim)>,
}

/// What a full handshake is with.
struct Suite {
    suite: Dtls12CipherSuite,
    certificate_types: SelectedTypes,
    signature: Option<SignatureAndHashAlgorithm>,
}

/// Our key for this handshake, with ECDHE.
type OwnKey = Box<dyn ActiveKeyExchange>;

/// How the secret is made.
enum Exchange {
    Psk,
    EcdhePsk(OwnKey),
    /// We have shown a certificate or a raw public key. With what the client has shown, if we asked.
    Ecdhe(OwnKey, Option<Accepted>),
}

/// We have asked the client for a certificate or a raw public key.
struct AwaitCertificate {
    hs: Hs,
    ours: OwnKey,
    /// The signature algorithms that we listed
    requested: SignatureAndHashAlgorithmVec,
}

/// Our flight has gone, and the client has shown its certificate if we asked for one.
struct AwaitKeyExchange {
    hs: Hs,
    exchange: Exchange,
}

/// The client has named its key, and nobody has looked for it yet.
struct NeedsPsk {
    hs: Hs,
    identity: Range<usize>,
    /// Our key and the share of the client, with ECDHE
    shares: Option<(OwnKey, Range<usize>)>,
}

/// There are keys. The client still has to prove that it has the private key of what it has shown.
struct AwaitCertificateVerify {
    hs: Hs,
    master: Master,
    client: Accepted,
}

/// There are keys, and all that is left to come is ChangeCipherSpec and Finished.
struct AwaitFinished {
    hs: Hs,
    master: Master,
    claim: Claim,
    /// The session that the two go on with. Then our own Finished has gone already, and it comes after that of the
    /// client otherwise
    resumed: Option<Session>,
    /// Whether ChangeCipherSpec has come, so that only what is protected is read
    reads_protected: bool,
}

/// All of the client is right. The handshake is over once all that we have to say has gone.
struct Finishing {
    hs: Hs,
    master: Master,
    client: Authenticated,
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

    /// The server of both versions has pre-shared keys too, if its configuration has them.
    pub fn allow_psk(&mut self) {
        if let Some(auth) = self.engine.crypto_context_mut().certificate_auth_mut() {
            auth.allow_psk();
        }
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
            protocol: None,
            session: None,
            is_resumed: false,
            client_random: None,
            server_name: None,
            client_certificates: Vec::with_capacity(3),
            defragment_buffer,
            last_now: now,
            local_events: VecDeque::new(),
            queued_data: Vec::new(),
            refused: None,
        }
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

    pub fn is_resumed(&self) -> bool {
        self.is_resumed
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
        self.authenticated()?.name()
    }

    /// The identity of the client's pre-shared key, once the client has proved that it has the key.
    pub fn peer_psk_identity(&self) -> Option<&[u8]> {
        self.authenticated()?.psk_identity()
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
        self.await_verified(hello.message_seq());
        self.handle_packet(hello.record())?;
        if matches!(self.state, State::AwaitHello(_)) {
            return Err(not_taken);
        }
        Ok(())
    }

    /// Await a hello with this number whose cookie was checked before this server was made.
    pub fn await_verified(&mut self, message_seq: u16) {
        self.engine.stop_awaiting_cookie(0);
        self.engine.continue_after_verify_requests(message_seq);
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
        self.drop_failed_session();
        result
    }

    fn end(&mut self) {
        self.state = match self.take_state() {
            State::Open(client) => State::Closed(Some(client)),
            State::Closed(client) => State::Closed(client),
            _ => State::Closed(None),
        };
        if self.engine.has_ended() {
            self.local_events.retain(LocalEvent::outlives_failure);
        }
        self.drop_failed_session();
    }

    /// Nobody goes on with a session that has failed.
    fn drop_failed_session(&mut self) {
        let has_failed = self.engine.session_has_failed();
        if let Some(session) = self.session.take_if(|_| has_failed) {
            session.fail();
            if let Some(store) = self.engine.config().session_store() {
                store.remove(session.id());
            }
        }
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
            Output::Timeout(when) => {
                let refused = self.refused.take();
                let when = self.next_timeout(when);
                refused.map_or(Output::Timeout(when), Output::HelloRefused)
            }
            output => output,
        }
    }

    /// When to call [`Self::handle_timeout`], if the engine wants that at this time: also when the session that we
    /// keep is too old.
    fn next_timeout(&self, when: Instant) -> Instant {
        let lifetime = self.engine.config().session_lifetime();
        let end = self.session.as_ref();
        end.map_or(when, |session| session.ends_after(lifetime).min(when))
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        // RFC 5246, appendix F.1.4. The keys of the records stay.
        let lifetime = self.engine.config().session_lifetime();
        self.session
            .take_if(|session| session.is_too_old(now, lifetime));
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

    /// The size of records that the two have agreed on (RFC 6066, section 4).
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.engine.max_fragment_length()
    }

    /// The protocol that the two have agreed on (RFC 7301).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        let chosen = self.protocol?;
        Some(&self.engine.config().alpn_protocols()[chosen])
    }

    /// Send application data when the server is in the Running state
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if matches!(self.state, State::Closed(_)) {
            return Err(Error::ConnectionClosed);
        }

        if data.len() > self.engine.most_data() {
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
            // No step may return `TransmitQueueFull`: the session goes on after it, and the step has taken
            // its state.
            let step = match self.take_state() {
                State::AwaitHello(state) => state.next(self),
                State::AwaitCertificate(state) => state.next(self),
                State::AwaitKeyExchange(state) => state.next(self),
                State::AwaitCertificateVerify(state) => state.next(self),
                State::AwaitFinished(state) => state.next(self),
                // These two stay as they are if there is no room to send.
                State::Finishing(state) => {
                    if let Err(error) = self.engine.send_flight() {
                        self.state = State::Finishing(state);
                        return Err(error);
                    }
                    let client = state.complete(self);
                    client.map(|client| Step::Ready(State::Open(client)))
                }
                State::Open(client) => {
                    self.state = State::Open(client);
                    return self.serve_application();
                }
                State::Closed(client) => {
                    self.state = State::Closed(client);
                    return Ok(());
                }
            };
            match step {
                Ok(Step::Ready(state)) => self.state = state,
                Ok(Step::Waiting(state)) => {
                    self.state = state;
                    return Ok(());
                }
                Err(Failure { error, alert: None }) => return Err(error),
                Err(Failure {
                    error,
                    alert: Some(alert),
                }) => return Err(self.engine.end_session(alert, error)),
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
            State::AwaitCertificate(_) => "AwaitCertificate",
            State::AwaitKeyExchange(_) => "AwaitClientKeyExchange",
            State::AwaitCertificateVerify(_) => "AwaitCertificateVerify",
            State::AwaitFinished(state) if !state.reads_protected => "AwaitChangeCipherSpec",
            State::AwaitFinished(_) => "AwaitFinished",
            State::Finishing(_) => "CompleteHandshake",
            State::Open(_) => "AwaitApplicationData",
            State::Closed(_) => "Closed",
        }
    }
}

impl AwaitHello {
    #[inline(never)]
    fn next(mut self, server: &mut Server) -> Result<Step, Failure> {
        match self.choose(server)? {
            Some(chosen) => Ok(Step::Ready(chosen.send_flight(server)?)),
            None => Ok(Step::Waiting(State::AwaitHello(self))),
        }
    }

    /// Take a ClientHello, and choose what this handshake is with. `None` if there is none yet, or if its
    /// cookie is still to come.
    #[inline(never)]
    fn choose(&mut self, server: &mut Server) -> Result<Option<Chosen>, Failure> {
        let body = &mut server.defragment_buffer;
        let Some(ch) = server.engine.next_handshake::<ClientHello>(body)? else {
            return Ok(None);
        };

        server.engine.answer_client_hello();

        // One that was verified before this server was made has its cookie from there.
        let needs_cookie = server.engine.awaits_cookie();
        if needs_cookie {
            server.engine.restart_handshake(server.last_now);
        }

        if let Some(error) = ch.refusal() {
            if !needs_cookie {
                server.engine.abort();
            }
            server.engine.refuse_hello(&error);
            if !needs_cookie {
                return Err(error.into());
            }
            // There is no handshake yet that it could end (RFC 6347, section 4.2.1).
            debug!("Refused a ClientHello: {}", error);
            server.refused = Some(error);
            return Ok(None);
        }

        trace!(
            "ClientHello: cookie_len={}, offered_suites={}",
            ch.cookie.len(),
            ch.cipher_suites.len()
        );

        let client_random = ch.random;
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
            server.engine.send_verify_request(cookie)?;
            return Ok(None);
        }

        trace!("Accepted ClientHello cookie; proceeding with handshake");
        let hello_bytes = server.defragment_buffer.len();
        server.engine.stop_awaiting_cookie(hello_bytes);

        // RFC 8422, section 4: with a session of before, the curves and point formats do not count.
        let resumed = find_session(&ch, server);
        if resumed.is_none() && ch.lacks_uncompressed_points() {
            let error = crate::SecurityError::UncompressedPointFormatMissing;
            return Err(error.into());
        }

        // RFC 6066, section 4: a value that there is not ends the handshake. We agree to each other one. That of a
        // session stays, and is not answered again (section 1.1).
        let asked = ch.max_fragment_length();
        let wrong = crate::SecurityError::WrongMaxFragmentLength;
        let size = |value| MaxFragmentLength::from_u8(value).ok_or(wrong(value));
        let asked = asked.map(size).transpose()?;
        let of_session = resumed.as_ref().map(|(session, _)| &*session.0);
        let (max_fragment_length, size) = match of_session {
            Some(session) => (None, session.max_fragment_length),
            None => (asked, asked),
        };
        if let Some(size) = size {
            server.engine.agree_on(size);
        }

        let Suite {
            suite: cs,
            certificate_types,
            signature,
        } = match of_session {
            // RFC 5246, section 7.4.1.3
            Some(session) => Suite {
                suite: session.suite,
                certificate_types: SelectedTypes::default(),
                signature: None,
            },
            None => choose_suite(&ch, server)?,
        };

        server.engine.set_cipher_suite(cs);
        let point_formats = cs.has_ecc() && ch.has_point_formats() && resumed.is_none();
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

        // EMS is mandatory
        if !client_offers_ems {
            return Err(crate::SecurityError::ExtendedMasterSecretNotNegotiated.into());
        }

        let renegotiation_info = ch.asks_for_renegotiation_info(&server.defragment_buffer)?;

        // Select a shared SRTP profile in the server's configured or default order.
        let mut srtp_profile: Option<SrtpProfile> = None;
        if let Some(profiles) = client_srtp_profiles {
            for &preferred in server.engine.config().srtp_profiles() {
                if profiles.iter().any(|pid| preferred == (*pid).into()) {
                    srtp_profile = Some(preferred);
                    break;
                }
            }
            if let Some(profile) = srtp_profile {
                debug!("Negotiated SRTP profile: {:?}", profile);
            }
        }

        // RFC 6066, section 3: we do not answer, as we cannot tell whether the name made a difference. The
        // application gets to know it, and it guides the choice of a pre-shared key (RFC 7925, section 4.2).
        let server_name = ch
            .extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::ServerName)
            .map(|ext| parse_host_name(ext.extension_data(&server.defragment_buffer)));
        server.server_name = match server_name {
            Some(Ok(name)) => name.map(String::from),
            Some(Err(error)) => return Err(error.into()),
            None => None,
        };

        // RFC 7301, section 3.2
        let protocols = server.engine.config().alpn_protocols();
        let offered = ch
            .extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::ApplicationLayerProtocolNegotiation)
            .filter(|_| !protocols.is_empty())
            .map(|ext| ext.extension_data(&server.defragment_buffer));
        let protocol = offered.map(|data| alpn::choose(protocols, data));
        server.protocol = protocol.transpose()?;
        let protocol = server.alpn_protocol();
        let protocol = protocol.map(|name| alpn::serialize(core::iter::once(name)));

        // RFC 7924, section 4.1: a client that has our Certificate message gets only its fingerprint. We do not answer
        // one that has another, nor where there is no such message.
        let fingerprints = ch
            .extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::CachedInfo)
            .map(|ext| ext.extension_data(&server.defragment_buffer));
        let known_len = fingerprints.map_or(0, |data| 4 + data.len());
        let cached = match fingerprints {
            Some(data) => {
                let crypto = server.engine.crypto_context();
                let shows = !cs.is_psk() && resumed.is_none();
                let own = shows.then(|| crypto.certificate_fingerprint()).flatten();
                let has = cached_info::has(data, own.as_ref().map_or(&[], |own| own.as_ref()))?;
                own.filter(|_| has)
            }
            None => None,
        };

        // If the client has to sign, it does so with one of the algorithms that we list.
        let asks = !cs.is_psk()
            && resumed.is_none()
            && server.engine.config().require_client_certificate();
        let requested = asks.then(|| {
            let ours = server.engine.crypto_context().signature_algorithms();
            select_certificate_request_sig_algs(ch.signature_algorithms(), &ours)
        });
        let signed = requested.as_deref().unwrap_or_default();
        server.engine.run_transcript(signed.iter().map(|a| a.hash));

        // That of a client is only kept if a verifier has accepted what the client shows.
        let auth = server.engine.crypto_context().certificate_auth();
        let is_judged = !asks || auth.is_some_and(CertificateAuth::has_verifier);
        let can_go_on = is_judged && !cs.is_cbc();

        // A client that can keep a ticket gets one, if it still has to be made and there is a key for it (RFC 5077,
        // section 3.2).
        let has_key = || sealing_key(server).is_some();
        let ticket = session_ticket(&ch, &server.defragment_buffer);
        let ticket = ticket.filter(|_| of_session.is_none() && can_go_on && has_key());
        let ticket_room = ticket.map(|ticket| {
            let others = ch.session_id.len() + ch.cookie.len() + ticket.len();
            // The next hello can do without what the client knows.
            ticket::room(
                server.engine.config().mtu(),
                hello_bytes - others - known_len,
            )
        });

        // A session that is not in the store has no name. One that is has a name that nobody can guess, and that
        // says nothing (RFC 5246, section 7.4.1.2). That goes before the ticket, which can still turn out too long.
        let has_store = server.engine.config().session_store().is_some() && can_go_on;
        let session_id = match of_session {
            // RFC 5077, section 3.4: with a ticket this is the client's own.
            Some(_) => ch.session_id,
            None if has_store => {
                let id: [u8; 32] = server.engine.rng.secret()?;
                SessionId::try_new(&id).unwrap_or_else(|_| SessionId::empty())
            }
            None => SessionId::empty(),
        };

        trace!("Extended Master Secret enabled");
        Ok(Some(Chosen {
            hs: Hs {
                suite: cs,
                client_random,
                // unwrap: both packet and timeout handling initialize the random before advancing
                server_random: self.random.unwrap(),
                srtp_profile,
                is_kept: has_store || ticket_room.is_some(),
                session_id,
                ticket_room,
            },
            answer: Answer {
                certificate_types,
                encrypt_then_mac,
                renegotiation_info,
                point_formats,
                max_fragment_length,
                protocol,
                cached_info: cached.is_some(),
                session_ticket: ticket_room.is_some(),
            },
            groups: ch.supported_groups().cloned(),
            signature,
            cached,
            requested,
            resumed,
        }))
    }
}

/// The session that the client wants to go on with, if we have it and it would get it again. If not, the handshake is
/// a full one, and the client is not told why.
fn find_session(ch: &ClientHello, server: &mut Server) -> Option<(Session, Claim)> {
    let config = server.engine.config();
    let now = server.last_now;
    let ticket = session_ticket(ch, &server.defragment_buffer);
    let session = match ticket.filter(|ticket| !ticket.is_empty()) {
        // RFC 5077, section 3.4: the ID is not one of ours then.
        Some(ticket) => {
            let mut keys = config.session_ticket_keys();
            Session(Arc::new(keys.find_map(|key| key.open(ticket, now))?))
        }
        None => find_stored(&ch.session_id, server)?,
    };
    // RFC 5246, section 7.4.1.2: the client still offers the suite.
    if !ch.cipher_suites.contains(&session.0.suite) {
        return None;
    }
    // What is malformed ends the full handshake.
    let name = ch
        .extensions
        .iter()
        .find(|ext| ext.extension_type == ExtensionType::ServerName)
        .map(|ext| parse_host_name(ext.extension_data(&server.defragment_buffer)));
    let size = ch.max_fragment_length().map(MaxFragmentLength::from_u8);
    let asked = Asked {
        server_name: name.transpose().ok()?.flatten(),
        max_fragment_length: match size {
            Some(size) => Some(size?),
            None => None,
        },
    };
    let claim = resume::claim(&session, &asked, &server.engine, now)?;
    Some((session, claim))
}

/// The session of the store with this ID.
fn find_stored(id: &SessionId, server: &Server) -> Option<Session> {
    let config = server.engine.config();
    let store = config.session_store().filter(|_| !id.is_empty())?;
    let session = store.get(id).filter(|session| session.0.id == *id)?;
    if session.is_over(server.last_now, config.session_lifetime()) {
        store.remove(id);
        return None;
    }
    Some(session)
}

/// The ticket of a client that knows of tickets. It is empty if it has none.
fn session_ticket<'a>(ch: &ClientHello, body: &'a [u8]) -> Option<&'a [u8]> {
    let mut extensions = ch.extensions.iter();
    let ticket = extensions.find(|ext| ext.extension_type == ExtensionType::SessionTicket);
    ticket.map(|ext| ext.extension_data(body))
}

/// The key for a new ticket, if there is one that still makes any.
fn sealing_key(server: &Server) -> Option<SessionTicketKey> {
    let key = server.engine.config().session_ticket_keys().next();
    key.filter(|key| key.can_seal(server.last_now))
}

/// Choose the cipher suite of a full handshake, and what it needs of the client.
#[inline(never)]
fn choose_suite(ch: &ClientHello, server: &mut Server) -> Result<Suite, Failure> {
    // Suites that do an ECDHE exchange are only usable with a group and a point format in common
    // with the client (RFC 8422 §5.1); otherwise a later suite may still work.
    let has_common_group = ch.takes_uncompressed_points()
        && negotiate_named_group(server.engine.config(), ch.supported_groups()).is_ok();

    // Suites with a certificate or key are only usable with a type of it in common with the
    // client (RFC 7250, section 4.2). Otherwise one with a pre-shared key may still work.
    let ask_client = server.engine.config().require_client_certificate();
    // Without a group in common there is no suite for a certificate or key anyway.
    let groups = ch.supported_groups().filter(|_| has_common_group);
    // The certificate has to be signed in a way that the client has listed (RFC 5246, section 7.4.2).
    // Without a signature that we have too, there is no suite for one anyway.
    let listed = ch.listed_for_chain(&server.defragment_buffer);
    let listed = listed.filter(|_| {
        ch.signature_algorithms()
            .is_some_and(|ours| !ours.is_empty())
    });
    let auth = server.engine.crypto_context().certificate_auth();
    let chain = match (listed, auth) {
        (Some(listed), Some(auth)) => auth.check_chain(listed, server.engine.config()),
        _ => Ok(()),
    };
    let certificate_types = server
        .engine
        .crypto_context_mut()
        .certificate_auth_mut()
        .map(|auth| auth.choose_types(ch.certificate_types(), ask_client, chain, groups));
    let has_common_type = !matches!(certificate_types, Some(Err(_)));

    // We also have to sign in a way that the client can check (RFC 5246, section 7.4.3). One that
    // names none can only check SHA-1 (section 7.4.1.4.1), which we do not have.
    let crypto = server.engine.crypto_context();
    let theirs = ch.signature_algorithms();
    let signature = theirs.and_then(|theirs| choose_signature(theirs, crypto));

    // One with CBC is only taken if there is no other (RFC 7925, section 13). Then one with forward secrecy
    // goes first (RFC 9325, section 4.1), which are those with a curve. Then the order of the client counts.
    let rank = |suite: Dtls12CipherSuite| (suite.is_cbc(), !suite.has_ecc());
    let mut selected: Option<Dtls12CipherSuite> = None;
    let mut lacks_only_signature = false;
    for s in ch.cipher_suites.iter() {
        if selected.is_some_and(|selected| rank(selected) <= rank(*s)) {
            continue;
        }
        let is_allowed = server.engine.is_cipher_suite_allowed(*s);
        let is_compatible = server
            .engine
            .crypto_context()
            .is_cipher_suite_compatible(*s);
        let has_usable_kx = !s.has_ecc() || has_common_group;
        let has_usable_type = s.is_psk() || has_common_type;
        let has_usable_signature = s.is_psk() || signature.is_some();
        if is_allowed && is_compatible && has_usable_kx && has_usable_type {
            if !has_usable_signature {
                lacks_only_signature = true;
                continue;
            }
            selected = Some(*s);
        }
    }

    let Some(cs) = selected else {
        if let Some(Err(refusal)) = certificate_types {
            return Err(Failure::with_alert(refusal.alert, refusal.error));
        }
        // RFC 5246, section 7.4.1.3.
        let error = match lacks_only_signature {
            true => crate::SecurityError::NoCommonSignatureAlgorithm,
            false => crate::SecurityError::NoMutuallyAcceptableCipherSuite,
        };
        return Err(Failure::with_alert(HANDSHAKE_FAILURE, error));
    };

    // The answers of RFC 7250 only belong in a hello that comes before a certificate or key.
    let certificate_types = match certificate_types {
        Some(Ok(types)) if !cs.is_psk() => types,
        _ => SelectedTypes::default(),
    };
    Ok(Suite {
        suite: cs,
        certificate_types,
        signature,
    })
}

impl Chosen {
    /// Flight 4, from ServerHello to ServerHelloDone.
    #[inline(never)]
    fn send_flight(self, server: &mut Server) -> Result<State, Error> {
        self.hs.send_server_hello(&self.answer, server)?;
        if let Some((session, claim)) = self.resumed {
            return go_on_with(session, claim, self.hs, server);
        }
        let exchange = match self.hs.suite.as_key_exchange_algorithm() {
            KeyExchangeAlgorithm::PSK => {
                send_psk_hint(server)?;
                Exchange::Psk
            }
            KeyExchangeAlgorithm::ECDHE_PSK => {
                Exchange::EcdhePsk(send_psk_key_share(self.groups.as_ref(), server)?)
            }
            _ => {
                trace!("Sending Certificate");
                let cached = self.cached.as_ref();
                server
                    .engine
                    .create_handshake(MessageType::Certificate, |body, engine| match cached {
                        Some(own) => {
                            CachedCertificateMessage::serialize(own.as_ref(), body);
                            Ok(())
                        }
                        None => handshake_create_certificate(body, engine),
                    })?;
                Exchange::Ecdhe(self.send_signed_key_share(server)?, None)
            }
        };
        if let Some(requested) = &self.requested {
            debug!(
                "Sending CertificateRequest with {} signature algorithms",
                requested.len()
            );
            server
                .engine
                .create_handshake(MessageType::CertificateRequest, |body, engine| {
                    handshake_serialize_certificate_request(body, requested, engine)
                })?;
        }
        trace!("Sending ServerHelloDone");
        server
            .engine
            .create_handshake(MessageType::ServerHelloDone, |_, _| Ok(()))?;

        let hs = self.hs;
        Ok(match (self.requested, exchange) {
            (Some(requested), Exchange::Ecdhe(ours, _)) => {
                State::AwaitCertificate(AwaitCertificate {
                    hs,
                    ours,
                    requested,
                })
            }
            (_, exchange) => State::AwaitKeyExchange(AwaitKeyExchange { hs, exchange }),
        })
    }

    #[inline(never)]
    fn send_signed_key_share(&self, server: &mut Server) -> Result<OwnKey, Error> {
        trace!("Sending ServerKeyExchange");

        // Select ECDHE group from the intersection of:
        // - client offers, and
        // - server-allowed DTLS 1.2 groups (provider + config filter)
        // Preference follows Config::kx_groups() order.
        let selected_named_group =
            negotiate_named_group(server.engine.config(), self.groups.as_ref())?;

        // unwrap: a suite with a certificate or key is only chosen with one
        let selected_signature = self.signature.unwrap();

        debug!(
            "ServerKeyExchange params: group={:?}, signature_alg={:?}",
            selected_named_group, selected_signature
        );

        let ours = start_exchange(selected_named_group, &mut server.engine)?;
        server
            .engine
            .create_handshake(MessageType::ServerKeyExchange, |body, engine| {
                handshake_create_server_key_exchange(
                    body,
                    engine,
                    &self.hs,
                    &*ours,
                    selected_signature,
                )
            })?;
        Ok(ours)
    }
}

/// The rest of our flight is ChangeCipherSpec and Finished (RFC 5246, section 7.3).
fn go_on_with(session: Session, claim: Claim, hs: Hs, server: &mut Server) -> Result<State, Error> {
    debug!("Going on with a session of the client");
    let master = Master::resume(&session, &hs, &mut server.engine)?;
    // That of a ticket is not in the store.
    let is_stored = !session.0.id.is_empty();
    server.session = is_stored.then(|| session.clone());
    write_finished(&hs, &master, server)?;
    Ok(State::AwaitFinished(AwaitFinished {
        resumed: Some(session),
        ..AwaitFinished::new(hs, master, claim)
    }))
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

    /// The client has sent its share. It has to show its private key next, if it has shown a certificate.
    #[inline(never)]
    fn on_key_share(
        self,
        ours: OwnKey,
        public_key: Range<usize>,
        client: Option<Accepted>,
        server: &mut Server,
    ) -> Result<State, Failure> {
        let client_pub = &server.defragment_buffer[public_key];
        let shared = SharedSecret::new(ours, client_pub).map_err(Failure::of_key_share)?;

        let pre_master = PreMaster::of_ecdhe(shared);
        let master = Master::derive(&self, pre_master, &mut server.engine)?;
        Ok(match client {
            Some(client) => State::AwaitCertificateVerify(AwaitCertificateVerify {
                hs: self,
                master,
                client,
            }),
            None => State::AwaitFinished(AwaitFinished::new(self, master, Claim::NotAsked)),
        })
    }
}

/// Without a hint this message is left out (RFC 4279, section 2).
fn send_psk_hint(server: &mut Server) -> Result<(), Error> {
    let hint = server.engine.config().psk_identity_hint();
    let Some(hint) = hint.map(<[u8]>::to_vec) else {
        return Ok(());
    };
    trace!("Sending ServerKeyExchange");
    server
        .engine
        .create_handshake(MessageType::ServerKeyExchange, |body, _| {
            PskParams::serialize_from_bytes(&hint, body);
            Ok(())
        })
}

/// The hint, which is empty if there is none, and our ECDH parameters. They are unsigned: the PSK is mixed
/// into the pre-master secret, so a peer without it cannot produce a valid Finished (RFC 5489).
fn send_psk_key_share(
    groups: Option<&NamedGroupVec>,
    server: &mut Server,
) -> Result<OwnKey, Error> {
    trace!("Sending ServerKeyExchange");
    let hint = server.engine.config().psk_identity_hint();
    let hint = hint.map(<[u8]>::to_vec).unwrap_or_default();
    let named_group = negotiate_named_group(server.engine.config(), groups)?;
    let ours = start_exchange(named_group, &mut server.engine)?;
    server
        .engine
        .create_handshake(MessageType::ServerKeyExchange, |body, _| {
            PskParams::serialize_from_bytes(&hint, body);
            serialize_key_share(&*ours, body);
            Ok(())
        })?;
    Ok(ours)
}

/// Our ECDH parameters (RFC 8422, section 5.4).
fn serialize_key_share(ours: &dyn ActiveKeyExchange, body: &mut Buf) {
    let public_key = ours.pub_key();
    body.push(CurveType::NamedCurve.as_u8());
    body.extend_from_slice(&ours.group().as_u16().to_be_bytes());
    body.push(public_key.len() as u8);
    body.extend_from_slice(public_key);
}

impl AwaitCertificate {
    #[inline(never)]
    fn next(self, server: &mut Server) -> Result<Step, Failure> {
        let body = &mut server.defragment_buffer;
        let Some(certificate) = server.engine.next_handshake::<Certificate>(body)? else {
            return Ok(Step::Waiting(State::AwaitCertificate(self)));
        };

        if certificate.is_too_long {
            return Err(crate::CertificateError::ChainTooLong.into());
        }
        if certificate.certificate_list.is_empty() {
            let error = crate::CertificateError::NoClientCertificateReceived;
            return Err(Failure::with_alert(HANDSHAKE_FAILURE, error));
        }
        debug!(
            "Received client certificate chain with {} certificate(s)",
            certificate.certificate_list.len()
        );
        for certificate in &certificate.certificate_list {
            let der = &server.defragment_buffer[certificate.0.clone()];
            server.client_certificates.push(der.to_buf());
        }

        // CertificateVerify then has to prove that it has the private key.
        let client = Accepted::verify(self.requested, &server.client_certificates, &server.engine)?;

        Ok(Step::Ready(State::AwaitKeyExchange(AwaitKeyExchange {
            hs: self.hs,
            exchange: Exchange::Ecdhe(self.ours, Some(client)),
        })))
    }
}

impl AwaitKeyExchange {
    #[inline(never)]
    fn next(self, server: &mut Server) -> Result<Step, Failure> {
        let body = &mut server.defragment_buffer;
        let Some(ckx) = server.engine.next_handshake::<ClientKeyExchange>(body)? else {
            return Ok(Step::Waiting(State::AwaitKeyExchange(self)));
        };

        let (identity, shares) = match (self.exchange, ckx.exchange_keys) {
            (Exchange::Psk, ExchangeKeys::Psk(keys)) => (keys.identity_range, None),
            (Exchange::EcdhePsk(ours), ExchangeKeys::EcdhePsk(keys)) => (
                keys.identity.identity_range,
                Some((ours, keys.ecdh.public_key_range)),
            ),
            (Exchange::Ecdhe(ours, client), ExchangeKeys::Ecdh(keys)) => {
                let public_key = keys.public_key_range;
                let state = self.hs.on_key_share(ours, public_key, client, server)?;
                return Ok(Step::Ready(state));
            }
            (exchange, _) => {
                use crate::UnexpectedMessageError::*;
                return Err(Error::UnexpectedMessage(match exchange {
                    Exchange::Psk => EcdheClientKeyExchangeInPskPath,
                    Exchange::EcdhePsk(_) => ClientKeyExchangeNotEcdhePsk,
                    Exchange::Ecdhe(..) => PskClientKeyExchangeInEcdhePath,
                })
                .into());
            }
        };
        let needs = NeedsPsk {
            hs: self.hs,
            identity,
            shares,
        };
        let key = needs.look_up(server)?;
        let state = needs.on_key(key, server)?;
        Ok(Step::Ready(State::AwaitFinished(state)))
    }
}

impl NeedsPsk {
    /// Ask the application for the key.
    fn look_up(&self, server: &mut Server) -> Result<Option<PreSharedKey>, Error> {
        server.engine.await_psk_finished();
        let identity = &server.defragment_buffer[self.identity.clone()];
        trace!("PSK identity ({} bytes)", identity.len());
        let resolver = server.engine.config().psk_resolver();
        let resolver = resolver.ok_or(Error::PskError(crate::PskError::NoPskResolverConfigured))?;
        let key = resolver.resolve_for_server(identity, server.server_name.as_deref());
        Ok(key.and_then(PreSharedKey::new))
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
        let (key, is_known) = match key {
            Some(key) => (key, true),
            None => {
                let dummy: [u8; DUMMY_PSK_LEN] = server.engine.rng.random()?;
                (PreSharedKey::from(dummy), false)
            }
        };
        let identity = server.defragment_buffer[self.identity].to_vec();
        let tag = resume::tag(&key, &self.hs, &server.engine)?;
        let claim = match is_known {
            true => Claim::Psk(identity, tag),
            false => Claim::UnknownPsk,
        };

        let shared = match self.shares {
            Some((ours, public_key)) => {
                let client_pub = &server.defragment_buffer[public_key];
                Some(SharedSecret::new(ours, client_pub).map_err(Failure::of_key_share)?)
            }
            None => None,
        };
        let pre_master = PreMaster::of_psk(key, shared)?;
        // The session keeps the identity, and so not also the message that it came in.
        server.defragment_buffer = Buf::new();
        let master = Master::derive(&self.hs, pre_master, &mut server.engine)?;
        Ok(AwaitFinished::new(self.hs, master, claim))
    }
}

impl AwaitCertificateVerify {
    #[inline(never)]
    fn next(self, server: &mut Server) -> Result<Step, Failure> {
        let body = &mut server.defragment_buffer;
        let certificates = &server.client_certificates;
        let has_key = self.client.check(certificates, &mut server.engine, body)?;
        let Some(has_key) = has_key else {
            return Ok(Step::Waiting(State::AwaitCertificateVerify(self)));
        };
        debug!("Client CertificateVerify verified successfully");
        server.engine.keep_transcript(None);

        // Only now has the client proven that the certificate is its own.
        let is_raw = server.engine.crypto_context().peer_has_raw_public_key();
        let count = server.client_certificates.len();
        let events = LocalEvent::of_peer(count, is_raw);
        server.local_events.extend(events);

        let claim = Claim::Certificate(self.client.trust(has_key));
        let state = AwaitFinished::new(self.hs, self.master, claim);
        Ok(Step::Ready(State::AwaitFinished(state)))
    }
}

impl AwaitFinished {
    fn new(hs: Hs, master: Master, claim: Claim) -> Self {
        AwaitFinished {
            hs,
            master,
            claim,
            resumed: None,
            reads_protected: false,
        }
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
        let body = &mut server.defragment_buffer;
        let right = self
            .master
            .check_finished(&self.hs, &mut server.engine, body)?;
        let Some(right) = right else {
            return Ok(Step::Waiting(State::AwaitFinished(self)));
        };
        let peer = match &self.resumed {
            None => self.claim.peer(&server.client_certificates, &server.engine),
            Some(_) => None,
        };
        let client = self.claim.settle(right)?;
        server.is_resumed = self.resumed.is_some();
        server.session = match self.resumed {
            Some(session) => {
                // Only now has the client proven that it has the secret of the session.
                if let Peer::Shown { is_raw, chain } = &session.0.peer {
                    server.client_certificates = chain.iter().cloned().map(Vec::to_buf).collect();
                    let events = LocalEvent::of_peer(chain.len(), *is_raw);
                    server.local_events.extend(events);
                }
                server.session.take()
            }
            None => {
                let name = server.server_name.clone();
                let now = server.last_now;
                let engine = &server.engine;
                let mut kept = resume::keep(&self.hs, &self.master, peer, name, engine, now)?;
                // Flight 6 is ChangeCipherSpec and Finished, with a ticket in front if we have said so.
                server.engine.flight_begin(6);
                if let Some(room) = self.hs.ticket_room
                    && send_ticket(kept.as_ref(), room, server)?
                {
                    kept = None;
                }
                write_finished(&self.hs, &self.master, server)?;
                let session = kept.filter(|kept| !kept.id.is_empty());
                let session = session.map(|kept| Session(Arc::new(kept)));
                if let (Some(session), Some(store)) =
                    (&session, server.engine.config().session_store())
                {
                    store.insert(session.clone());
                }
                session
            }
        };
        let state = Finishing {
            hs: self.hs,
            master: self.master,
            client,
        };
        Ok(Step::Ready(State::Finishing(state)))
    }
}

/// Send a ticket for the session, which is empty if it would have more than `room` bytes (RFC 5077, section 3.3).
/// Gives whether the client has got one.
fn send_ticket(kept: Option<&Kept>, room: usize, server: &mut Server) -> Result<bool, Error> {
    let salt = server.engine.rng.secret()?;
    let ticket = match (kept, sealing_key(server)) {
        (Some(kept), Some(key)) => key.seal(kept, salt, room)?,
        _ => None,
    };
    let lifetime = server.engine.config().session_lifetime().as_secs();
    // Zero would say nothing.
    let hint = u32::try_from(lifetime).unwrap_or(u32::MAX).max(1);
    trace!("Sending NewSessionTicket");
    let bytes = ticket.as_deref().unwrap_or(&[]);
    server
        .engine
        .create_handshake(MessageType::NewSessionTicket, |body, _| {
            NewSessionTicket::serialize(hint, bytes, body);
            Ok(())
        })?;
    Ok(ticket.is_some())
}

fn write_finished(hs: &Hs, master: &Master, server: &mut Server) -> Result<(), Error> {
    trace!("Sending ChangeCipherSpec and Finished");
    server.engine.create_change_cipher_spec();
    server
        .engine
        .create_handshake(MessageType::Finished, |body, engine| {
            let verify_data = master.verify_data(false /* server */, hs, engine)?;
            body.extend_from_slice(&verify_data);
            Ok(())
        })
}

impl Finishing {
    /// The handshake is over.
    #[inline(never)]
    fn complete(self, server: &mut Server) -> Result<Authenticated, Failure> {
        // Final flight sent; stop periodic retransmission timers per RFC 6347 FINISHED state.
        // If this flight need resending, it relies on the client to resend its last flight. With a session of before,
        // the last flight is that of the client.
        server
            .engine
            .flight_stop_resend_timers(!server.is_resumed, server.last_now);

        let srtp_keys = self.master.srtp_keys(&self.hs, &mut server.engine)?;
        debug!("Handshake complete; ready for application data");
        server.local_events.push_back(LocalEvent::Connected);
        if let Some(keys) = srtp_keys {
            let event = LocalEvent::KeyingMaterial(Box::new(keys));
            server.local_events.push_back(event);
        }

        server.engine.release_application_data();
        Ok(self.client)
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
        hs.session_id,
        hs.suite,
        CompressionMethod::Null,
        None,
    )
    .with_extensions(extension_data, srtp_pid, answer);

    sh.serialize(extension_data, body);
}

fn handshake_create_server_key_exchange(
    body: &mut Buf,
    engine: &mut Engine,
    hs: &Hs,
    ours: &dyn ActiveKeyExchange,
    algorithm: SignatureAndHashAlgorithm,
) -> Result<(), Error> {
    serialize_key_share(ours, body);

    // The signature is over both randoms and our parameters (RFC 8422, section 5.4).
    let mut signed_data = Buf::new();
    hs.client_random.serialize(&mut signed_data);
    hs.server_random.serialize(&mut signed_data);
    signed_data.extend_from_slice(body);

    let mut signature = engine.pop_buffer();

    trace!("SKE signature hash: {:?}", algorithm.hash);
    let provider = engine.config().crypto_provider();
    let digest = provider.digest(algorithm.hash, &signed_data)?;
    engine.crypto_context.sign_digest(&digest, &mut signature)?;

    // For sending, we don't use DigitallySigned struct, just write the signature directly
    body.extend_from_slice(&algorithm.as_u16().to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(&signature);

    engine.push_buffer(signature);
    Ok(())
}

fn handshake_serialize_certificate_request(
    body: &mut Buf,
    sig_algs: &SignatureAndHashAlgorithmVec,
    engine: &Engine,
) -> Result<(), Error> {
    // Only advertise ECDSA_SIGN (the only supported client cert type)
    let mut cert_types = CertificateTypeVec::new();
    cert_types.push(ClientCertificateType::ECDSA_SIGN);

    let cert_auths: ArrayVec<DistinguishedName, 32> = ArrayVec::new();

    let cr = CertificateRequest::new(cert_types, sig_algs.clone(), cert_auths);
    let auth = engine.crypto_context().certificate_auth();
    let for_chain = auth.map(CertificateAuth::requested_for_chain);
    cr.serialize(&[], &for_chain.unwrap_or_default(), body);
    Ok(())
}

/// The first of what our key can sign with that the client can check: the hash of the key itself, and then
/// the other. `None` if there is none, or if we have no key of a type that the client takes.
fn choose_signature(
    theirs: &SignatureAndHashAlgorithmVec,
    crypto: &CryptoContext,
) -> Option<SignatureAndHashAlgorithm> {
    let signature = crypto.signature_algorithm()?;
    let hashes = match crypto.private_key_default_hash_algorithm()? {
        HashAlgorithm::SHA384 => [HashAlgorithm::SHA384, HashAlgorithm::SHA256],
        _ => [HashAlgorithm::SHA256, HashAlgorithm::SHA384],
    };
    let ours = crypto.private_key_supported_hash_algorithms();
    hashes
        .into_iter()
        .filter(|hash| ours.contains(hash))
        .map(|hash| SignatureAndHashAlgorithm::new(hash, signature))
        .find(|algorithm| theirs.contains(algorithm))
}

/// The signature algorithms of the client that we have, for a CertificateRequest.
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
    use crate::dtls12::message::SignatureAlgorithm;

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
