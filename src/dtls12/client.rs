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
// If the server goes on with a session of an earlier connection, 3 is ServerHello, ChangeCipherSpec and
// Finished, and 4 only ChangeCipherSpec and Finished. Then there is no 5.
//
// If the server has a ticket for the client, NewSessionTicket comes before its ChangeCipherSpec.
//
// This implementation is a Sans-IO DTLS client.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem;
use core::time::Duration;

use arrayvec::ArrayVec;

use crate::Instant;
use crate::alert::{self, OF_EXTENSIONS, ReceivedAlert};
use crate::alpn;
use crate::auto::{Begun, HybridClientHello};
use crate::buffer::{Buf, ToBuf};
use crate::cached_info;
use crate::crypto::SrtpProfile;
use crate::dtls12::Server;
use crate::dtls12::auth::CertificateAuth;
use crate::dtls12::context::AuthMode;
use crate::dtls12::engine::Engine;
use crate::dtls12::message::CachedCertificateMessage;
use crate::dtls12::message::ClientCertificateType;
use crate::dtls12::message::MAX_CIPHER_SUITES;
use crate::dtls12::message::has_renegotiation_info;
use crate::dtls12::message::{
    Certificate, CertificateRequest, CipherSuiteVec, ClientHello, ClientKeyExchange,
};
use crate::dtls12::message::{ClientEcdhePskKeys, ClientPskKeys, ServerKeyExchangeParams};
use crate::dtls12::message::{CompressionMethod, ContentType, Cookie, CurveType};
use crate::dtls12::message::{
    EcdhParams, HashAlgorithm, SelectedTypes, ServerHello, ServerHelloDone, ServerKeyExchange,
};
use crate::dtls12::message::{ExtensionType, KeyExchangeAlgorithm, MessageType, ProtocolVersion};
use crate::dtls12::message::{NewSessionTicket, Random, SessionId, SignatureAndHashAlgorithm};
use crate::dtls12::proof::{Accepted, Authenticated, Claim, Master, Trusted};
use crate::dtls12::resume::{self, Asked as AskedOfServer};
use crate::dtls12::secrets::{KeyTag, PreMaster, PreSharedKey, SharedSecret, start_exchange};
use crate::dtls12::step::{self, Failure, Hs};
use crate::session::{NewTicket, Peer, Session};
use crate::ticket;
use crate::types::MaxFragmentLength;
use crate::{
    Arc, CertificateError, Config, Credentials, CryptoError, Error, KeyingMaterial, Output,
};
use crate::{PskError, SecurityError, SeededRng, UnexpectedMessageError};

type Step = step::Step<State>;

type ExtensionTypes = ArrayVec<ExtensionType, { ExtensionType::supported().len() }>;

/// DTLS client
pub struct Client {
    /// Current client state.
    state: State,

    /// Engine in common between server and client.
    engine: Engine,

    /// Random unique data (with gmt timestamp). Used for signature checks.
    random: Option<Random>,

    /// Storage for extension data
    extension_data: Buf,

    /// Which of our protocols the two speak (RFC 7301).
    protocol: Option<usize>,

    /// What the server and we have proved to each other, if it is kept for other connections
    session: Option<Session>,

    /// Whether this connection goes on with a session of an earlier one
    is_resumed: bool,

    /// Server certificates, or its raw public key
    server_certificates: Vec<Buf>,

    /// Buffer for defragmenting handshakes
    defragment_buffer: Buf,

    /// The last now we seen
    last_now: Instant,

    /// Local events
    local_events: VecDeque<LocalEvent>,

    /// Data that is sent before we are connected.
    queued_data: Vec<Buf>,
}

#[derive(Debug)]
pub(crate) enum LocalEvent {
    PeerCert(usize),
    PeerRawPublicKey,
    Connected,
    /// In a box, so that all events are small, and a queue of them has little unused room.
    KeyingMaterial(Box<(KeyingMaterial, SrtpProfile)>),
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

    /// Create a client with raw public keys or certificates, and with a random source as above.
    pub fn with_credentials_and_seed(
        config: Arc<Config>,
        credentials: Credentials,
        seed: [u8; 32],
        now: Instant,
    ) -> Result<Client, Error> {
        let auth = CertificateAuth::with_credentials(credentials, &config)?;
        let rng = SeededRng::with_secret_seed(seed, config.crypto_provider().secure_random);
        let engine = Engine::with_rng(config, AuthMode::Certificate(Box::new(auth)), rng);
        Ok(Self::new_with_engine(engine, now))
    }

    pub(crate) fn new_with_engine(mut engine: Engine, now: Instant) -> Client {
        engine.set_client(true);
        let extension_data = engine.pop_buffer();

        Client {
            state: State::AwaitHello(AwaitHello::new()),
            engine,
            random: None,
            extension_data,
            protocol: None,
            session: None,
            is_resumed: false,
            server_certificates: Vec::with_capacity(3),
            defragment_buffer: Buf::new(),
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
        let auth =
            CertificateAuth::new(certificate, &config).expect("`Dtls::new_auto` has read the key");
        let auth = AuthMode::Certificate(Box::new(auth));
        let mut client = Self::new_with_engine(Engine::new(config, auth), now);
        let hello = &hybrid.handshake_fragment;
        client
            .engine
            .inject_hybrid_client_hello(hello, timers, next_number);
        client.random = Some(hybrid.random);
        if let State::AwaitHello(state) = &mut client.state {
            // It has gone already.
            state.is_due = false;
            state.asked_extensions = types_of(&hybrid);
            state.hybrid = Some(Hybrid {
                hello: hybrid,
                write: write_hybrid,
            });
        }
        client
    }

    pub fn into_server(self) -> Server {
        Server::new_with_engine(self.engine, self.last_now)
    }

    pub(crate) fn state_name(&self) -> &'static str {
        self.state.name()
    }

    pub fn is_closing(&self) -> bool {
        matches!(self.state, State::Closed(_)) && !self.is_closed()
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed(_))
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
        // RFC 5077, section 3.2: a ticket is of no more use if the server takes it and the handshake fails.
        let has_ticket = |session: &mut Session| !session.0.ticket.is_empty();
        if result.is_err()
            && self.engine.has_ended()
            && let Some(session) = self.session.take_if(has_ticket)
        {
            session.fail();
        }
        if self.engine.has_ended() {
            self.end();
        }
        self.drop_failed_session();
        result
    }

    fn end(&mut self) {
        self.state = match self.take_state() {
            State::Open(server) => State::Closed(Some(server)),
            State::Closed(server) => State::Closed(server),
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
        }
    }

    /// Without its state, the session is closed until it gets the next one.
    fn take_state(&mut self) -> State {
        mem::replace(&mut self.state, State::Closed(None))
    }

    #[inline(never)]
    fn take_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        // The client starts the handshake (RFC 5246, section 7.4.1.2), so nothing before that is an answer.
        if self.is_hello_due() {
            return Ok(());
        }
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
        match &self.state {
            State::Open(server) | State::Closed(Some(server)) => server.name(),
            _ => None,
        }
    }

    /// What another client can go on with, once the server has proved who it is.
    pub fn session(&self) -> Option<Session> {
        let has_finished = matches!(self.state, State::Open(_) | State::Closed(Some(_)));
        self.session.clone().filter(|_| has_finished)
    }

    pub fn is_resumed(&self) -> bool {
        self.is_resumed
    }

    /// Ask the server to go on with this session, if that is possible and the handshake has not begun.
    pub fn resume(&mut self, session: &Session) -> bool {
        let State::AwaitHello(hello) = &mut self.state else {
            return false;
        };
        if !hello.is_due || self.random.is_some() {
            return false;
        }
        let config = self.engine.config();
        let asked = AskedOfServer {
            server_name: asked_name(&self.engine),
            max_fragment_length: config.max_fragment_length(),
        };
        let claim = resume::claim(session, &asked, &self.engine, self.last_now);
        // With a ticket the ID is new and random, and only tells whether the server goes on (RFC 5077, section 3.4).
        let id = match session.0.ticket.is_empty() {
            true => Some(session.0.id),
            false => {
                let id = self.engine.rng.random::<32>();
                id.ok().and_then(|id| SessionId::try_new(&id).ok())
            }
        };
        hello.offer = claim.zip(id).map(|(claim, id)| {
            Box::new(Offer {
                session: session.clone(),
                id,
                claim,
                take: go_on_with,
            })
        });
        hello.offer.is_some()
    }

    /// It is due between two calls only before the first timeout.
    fn is_hello_due(&self) -> bool {
        matches!(&self.state, State::AwaitHello(hello) if hello.is_due)
    }

    /// The random of our hello, once there is one.
    pub fn client_random(&self) -> Option<Random> {
        self.random
    }

    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.engine.poll_alert()
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        if self.is_hello_due() {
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
                if matches!(self.state, State::Open(_)) && !self.queued_data.is_empty() =>
            {
                Output::Timeout(self.last_now)
            }
            Output::Timeout(when) => Output::Timeout(self.next_timeout(when)),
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

    /// Explicitly start the handshake process by sending a ClientHello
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
        if self.random.is_none() {
            self.random = Some(Random::new_with_time(now, &mut self.engine.rng)?);
        }
        let is_late = self.engine.handle_timeout(now)?;
        if let State::AwaitHello(hello) = &mut self.state {
            hello.is_due |= is_late && hello.newest_cookie.is_some();
        }
        self.make_progress()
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

    /// Send application data when the client is in the Running state
    ///
    /// This should only be called when the client is in the Running state,
    /// after the handshake is complete.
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

    /// End with a fatal alert. That of close_notify is no error.
    pub fn close_with_alert(&mut self, description: u8) -> Result<(), Error> {
        // RFC 6066, section 9: an alert of an extension only goes to who has sent an extended hello.
        let is_too_early =
            OF_EXTENSIONS.contains(&description) && matches!(self.state, State::AwaitHello(_));
        if description == 0 || is_too_early {
            return self.close();
        }
        alert::check_own(description, ProtocolVersion::DTLS1_2)?;
        if matches!(self.state, State::Closed(_)) {
            return Ok(());
        }
        // RFC 5246, section 7.2.2: nobody goes on with the session.
        if let State::AwaitHello(hello) = &self.state
            && !hello.is_due
            && let Some(offer) = &hello.offer
        {
            offer.session.fail();
        }
        if let Some(session) = self.session.take() {
            session.fail();
        }
        self.engine.refuse(description);
        self.end();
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
        if matches!(self.state, State::Closed(_)) {
            return Ok(());
        }
        if !matches!(self.state, State::Open(_)) {
            self.engine.cancel();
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
                State::Certificates(state) => state.next(self),
                State::AwaitKeyShare(hs) => hs.take_psk_key_share(self),
                State::AwaitDone(hs, exchanged) => hs.take_done(exchanged, self),
                State::AwaitFinished(state) => state.next(self),
                // These two stay as they are if there is no room to send.
                State::Finishing(state) => {
                    if let Err(error) = self.engine.send_flight() {
                        self.state = State::Finishing(state);
                        return Err(error);
                    }
                    let server = state.complete(self);
                    server.map(|server| Step::Ready(State::Open(server)))
                }
                State::Open(server) => {
                    self.state = State::Open(server);
                    return self.serve_application();
                }
                State::Closed(server) => {
                    self.state = State::Closed(server);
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

        match self.engine.send_queued_data(&mut self.queued_data) {
            // The rest goes once there is room.
            Ok(()) | Err(Error::TransmitQueueFull) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// What the client is at. A step takes its state by value and gives the next one, so a handshake that has
/// failed has no state to go on with.
pub enum State {
    AwaitHello(AwaitHello),
    Certificates(CertificateState),
    /// The share of the server, or only its hint, with a pre-shared key
    AwaitKeyShare(Hs),
    /// The end of the flight of the server, with a pre-shared key
    AwaitDone(Hs, Option<Exchanged>),
    AwaitFinished(AwaitFinished),
    Finishing(Finishing),
    Open(Authenticated),
    /// With what is known of the server, if the handshake was complete
    Closed(Option<Authenticated>),
}

/// Our hello has no ServerHello for an answer yet. The cookies are in boxes, as they are large, and each step
/// moves its state.
pub struct AwaitHello {
    /// Whether it still has to go, or has to go again with the newest cookie
    is_due: bool,

    /// The cookie in our last ClientHello. A server may do without one.
    cookie: Option<Box<Cookie>>,

    /// The cookie of the newest HelloVerifyRequest, if no ClientHello has it yet.
    newest_cookie: Option<Box<Cookie>>,

    /// Original auto-sense offer, retained for cookie retries.
    hybrid: Option<Hybrid>,

    /// The types of the extensions in our ClientHello that a server can answer
    asked_extensions: ExtensionTypes,

    /// The session that we ask the server to go on with
    offer: Option<Box<Offer>>,

    /// How many bytes our hello has without its ID, its cookie and its ticket
    hello_len: usize,
}

/// What the server can go on with.
struct Offer {
    session: Session,
    /// What our hello calls it, and the answer of a server that goes on with it
    id: SessionId,
    /// Who the server is, if it has the secret of the session
    claim: Claim,
    /// What comes after its hello. It is called through a pointer that only [`Client::resume`] has, so that a program
    /// that never resumes a session does not contain it.
    take: fn(Offer, Hs, &mut Client) -> Result<State, Failure>,
}

/// The hello of a client of both versions.
struct Hybrid {
    hello: Box<HybridClientHello>,
    /// How it is written with a cookie. It is called through a pointer that only
    /// [`Client::new_from_hybrid`] has, so that a program with only
    /// [`Dtls12Client`](crate::Dtls12Client) does not contain it.
    write: fn(&mut HybridClientHello, Cookie, &Config, &mut Buf) -> ExtensionTypes,
}

/// What only a client with certificates or raw public keys waits for.
pub struct CertificateState {
    hs: Hs,
    step: CertificateStep,
}

pub enum CertificateStep {
    /// The certificate of the server
    Certificate(Agreed),
    /// Its share, signed with the key of the certificate
    KeyShare(Accepted),
    /// Whether it asks for our certificate
    Request(Trusted, Exchanged),
    /// The end of its flight
    Done(Trusted, Exchanged, Asked),
}

/// What a server has answered about certificates.
#[derive(Clone, Copy)]
pub struct Agreed {
    /// The types that it has selected
    types: SelectedTypes,
    /// Whether only the fingerprint of its certificate comes
    is_cached: bool,
    /// Whether it takes a URL in place of our certificate
    takes_url: bool,
}

/// What the share of the server has given us.
pub struct Exchanged {
    /// Ours, which still has to go
    public_key: Vec<u8>,
    secret: SharedSecret,
}

/// What a server has said about our certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// It has not asked for one.
    Nothing,
    /// It has asked for something that we do not have.
    NothingFits,
    /// We have what it has asked for, and sign with this hash.
    Sign(HashAlgorithm),
}

/// There are keys, and all that is left to come is ChangeCipherSpec and Finished.
pub struct AwaitFinished {
    hs: Hs,
    master: Master,
    claim: Claim,
    /// The session that the two go on with. Then our own Finished comes after that of the server, and it has
    /// gone already otherwise
    resumed: Option<Session>,
    /// Whether a ticket comes before ChangeCipherSpec
    awaits_ticket: bool,
    /// That ticket, if it is of use
    ticket: Option<NewTicket>,
    /// Whether ChangeCipherSpec has come, so that only what is protected is read
    reads_protected: bool,
}

/// All of the server is right. The handshake is over once all that we have to say has gone.
pub struct Finishing {
    hs: Hs,
    master: Master,
    server: Authenticated,
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            State::AwaitHello(state) if state.is_due => "SendClientHello",
            State::AwaitHello(_) => "AwaitServerHello",
            State::Certificates(state) => match state.step {
                CertificateStep::Certificate(..) => "AwaitCertificate",
                CertificateStep::KeyShare(_) => "AwaitServerKeyExchange",
                CertificateStep::Request(..) => "AwaitCertificateRequest",
                CertificateStep::Done(..) => "AwaitServerHelloDone",
            },
            State::AwaitKeyShare(_) => "AwaitServerKeyExchange",
            State::AwaitDone(..) => "AwaitServerHelloDone",
            State::AwaitFinished(state) if !state.reads_protected => "AwaitChangeCipherSpec",
            State::AwaitFinished(_) => "AwaitFinished",
            State::Finishing(_) => "CompleteHandshake",
            State::Open(_) => "AwaitApplicationData",
            State::Closed(_) => "Closed",
        }
    }
}

impl AwaitHello {
    fn new() -> Self {
        AwaitHello {
            is_due: true,
            cookie: None,
            newest_cookie: None,
            hybrid: None,
            asked_extensions: ArrayVec::new(),
            offer: None,
            hello_len: 0,
        }
    }

    #[inline(never)]
    fn next(mut self, client: &mut Client) -> Result<Step, Failure> {
        loop {
            if self.is_due {
                self.send(client)?;
            }
            if let Some(state) = self.take_server_hello(client)? {
                return Ok(Step::Ready(state));
            }
            if !self.is_due {
                return Ok(Step::Waiting(State::AwaitHello(self)));
            }
        }
    }

    #[inline(never)]
    fn send(&mut self, client: &mut Client) -> Result<(), Error> {
        let had_cookie = self.cookie.is_some();
        if let Some(newest) = self.newest_cookie.take() {
            self.cookie = Some(newest);
        }
        self.is_due = false;
        let cookie = self.cookie.as_deref();
        let cookie = cookie.copied().unwrap_or_else(Cookie::empty);
        // unwrap: is ok because we set the random in handle_timeout
        let random = client.random.unwrap();

        // The session can have become too old since the application gave it. Each hello after the first has the same
        // one (RFC 6347, section 4.2.1).
        if self.cookie.is_none() {
            let lifetime = client.engine.config().session_lifetime();
            let now = client.last_now;
            self.offer
                .take_if(|offer| !offer.session.is_alive(now, lifetime));
        }
        // Determine flight number: 1 for initial CH, 3 for the one with a cookie. Another cookie keeps
        // the timer and the retries that are left.
        match &self.cookie {
            None => client.engine.flight_begin(1),
            Some(_) if !had_cookie => client.engine.flight_begin(3),
            Some(_) => client.engine.flight_replace(),
        }

        client.engine.create_client_hello(|body, engine| {
            if let Some(Hybrid { hello, write }) = &mut self.hybrid {
                self.asked_extensions = write(hello, cookie, engine.config(), body);
                return Ok(());
            }
            loop {
                let offer = self.offer.as_ref();
                let session_id = offer.map_or_else(SessionId::empty, |offer| offer.id);
                // RFC 5077, section 3.2: it is empty if we have none and would take one.
                let keeps = engine.config().keep_session();
                let ticket = offer.map(|offer| &offer.session.0.ticket[..]);
                let ticket = ticket.filter(|ticket| !ticket.is_empty());
                let ticket = ticket.or(keeps.then_some(&[]));
                let ticket_len = ticket.map_or(0, <[u8]>::len);
                handshake_create_client_hello(
                    body,
                    engine,
                    (session_id, ticket),
                    cookie,
                    random,
                    &mut client.extension_data,
                    &mut self.asked_extensions,
                )?;
                self.hello_len = body.len() - session_id.len() - cookie.len() - ticket_len;
                // A server that keeps nothing before the cookie takes no fragments (RFC 6347, section 4.2.1). The
                // hello can be longer than when the ticket came, or the datagrams shorter.
                if ticket::fits(engine.config().mtu(), self.hello_len, ticket_len) {
                    return Ok(());
                }
                // A session saves more than a certificate that is known. Without either, this is as short as it gets.
                let auth = engine.crypto_context_mut().certificate_auth_mut();
                if !auth.is_some_and(CertificateAuth::leave_out_cached_info) {
                    if ticket_len == 0 {
                        return Ok(());
                    }
                    self.offer = None;
                }
                body.clear();
            }
        })
    }

    /// Answer the newest HelloVerifyRequest (RFC 6347, section 4.2.1): the first of the handshake at once,
    /// and a later one with the next timeout, as the server may be answering our last hello already.
    ///
    /// Its version does not count, and says nothing about that of the ServerHello (the same section).
    fn answer_verify_request(&mut self, client: &mut Client) {
        let Some(request) = client.engine.next_verify_request() else {
            return;
        };

        debug!(
            "Received HelloVerifyRequest with cookie length: {}",
            request.cookie.len()
        );
        let is_new = self.cookie.as_deref() != Some(&request.cookie);
        self.newest_cookie = is_new.then(|| Box::new(request.cookie));
        self.is_due = self.cookie.is_none();
    }

    /// `None` if it has not come yet.
    #[inline(never)]
    fn take_server_hello(&mut self, client: &mut Client) -> Result<Option<State>, Failure> {
        let body = &mut client.defragment_buffer;
        let Some(server_hello) = client.engine.next_handshake::<ServerHello>(body)? else {
            self.answer_verify_request(client);
            return Ok(None);
        };
        client.engine.ignore_verify_requests();

        debug!(
            "Received ServerHello with cipher suite: {:?}",
            server_hello.cipher_suite
        );

        // Enforce DTLS version
        if server_hello.server_version != ProtocolVersion::DTLS1_2 {
            let version = server_hello.server_version;
            return Err(SecurityError::UnsupportedServerVersion(version).into());
        }

        // RFC 8446, section 4.1.3: a hybrid ClientHello offers DTLS 1.3, so a server that has it takes it.
        if self.hybrid.is_some() && server_hello.random.is_downgrade() {
            return Err(SecurityError::Downgrade.into());
        }

        // Enforce Null compression only
        if server_hello.compression_method != CompressionMethod::Null {
            let method = server_hello.compression_method;
            return Err(SecurityError::UnsupportedServerCompression(method).into());
        }

        // Enforce cipher suite is known and allowed
        let cs = server_hello.cipher_suite;
        if cs.is_unknown() {
            return Err(SecurityError::ServerSelectedUnknownCipherSuite.into());
        }

        // Enforce cipher suite is compatible with our private key and allowed by config
        let crypto = client.engine.crypto_context();
        if !crypto.is_cipher_suite_compatible(cs) {
            return Err(SecurityError::ServerSelectedIncompatibleCipherSuite(cs).into());
        }

        // A hybrid ClientHello offers none with CBC, whatever the config names.
        let is_offered = self.hybrid.is_none() || !cs.is_cbc();
        if !is_offered || !client.engine.is_cipher_suite_allowed(cs) {
            return Err(SecurityError::ServerSelectedDisallowedCipherSuite(cs).into());
        }

        // Note: we keep offered suites local; we don't enforce echo here
        client.engine.set_cipher_suite(cs);

        let Some(extensions) = &server_hello.extensions else {
            return Err(Error::IncompleteServerHello.into());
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
        let selected = server_hello.srtp_profile();
        // RFC 5764, section 4.1: it goes with certificates, so a client with a pre-shared key has not offered it.
        if cs.is_psk() && selected.is_some() {
            return Err(SecurityError::UnexpectedUseSrtpExtension.into());
        }
        let config = client.engine.config();
        config.validate_use_srtp(selected.is_some())?;
        let mut srtp_profile = None;
        if let Some(profile) = selected {
            let profile = profile.ok_or(SecurityError::ServerMustSelectOneSrtpProfile)?;
            let profile = profile.into();
            config.validate_srtp_profile(profile)?;
            if server_hello.has_srtp_mki() {
                return Err(SecurityError::ServerSelectedUnofferedSrtpMki.into());
            }
            srtp_profile = Some(profile);
        }

        // Without extended master secret, in DTLS1.2 a security attack
        // reusing the same master secret is possible.
        if !extended_master_secret {
            return Err(SecurityError::ExtendedMasterSecretNotNegotiated.into());
        }

        // RFC 5246, section 7.4.1.4
        let asked = &self.asked_extensions;
        if let Some(extension) = server_hello.unasked_extension(&client.defragment_buffer, asked) {
            return Err(SecurityError::UnaskedExtension(extension.as_u16()).into());
        }

        // RFC 6066, section 3: it says that the server has used the name, and no more.
        let mut named = extensions.iter();
        let named = named.find(|ext| ext.extension_type == ExtensionType::ServerName);
        if named.is_some_and(|ext| !ext.extension_data_range.is_empty()) {
            let error = UnexpectedMessageError::MalformedHandshake;
            return Err(Error::UnexpectedMessage(error).into());
        }

        // RFC 6066, section 5
        let mut with_url = extensions.iter();
        let with_url =
            with_url.find(|ext| ext.extension_type == ExtensionType::ClientCertificateUrl);
        if with_url.is_some_and(|ext| !ext.extension_data_range.is_empty()) {
            let error = UnexpectedMessageError::MalformedHandshake;
            return Err(Error::UnexpectedMessage(error).into());
        }
        let takes_url = with_url.is_some();

        // RFC 5077, section 3.2
        let mut with_ticket = extensions.iter();
        let with_ticket =
            with_ticket.find(|ext| ext.extension_type == ExtensionType::SessionTicket);
        if with_ticket.is_some_and(|ext| !ext.extension_data_range.is_empty()) {
            let error = UnexpectedMessageError::MalformedHandshake;
            return Err(Error::UnexpectedMessage(error).into());
        }
        // RFC 7924, section 4
        let mut cached = extensions.iter();
        let cached = cached
            .find(|ext| ext.extension_type == ExtensionType::CachedInfo)
            .map(|ext| ext.extension_data(&client.defragment_buffer));
        let is_cached = cached.map(cached_info::check_answer).transpose()?.is_some();

        let mtu = client.engine.config().mtu();
        // The next hello leaves out what we know if the ticket has no room beside it.
        let auth = client.engine.crypto_context().certificate_auth();
        let known_len = auth.map_or(0, CertificateAuth::cached_info_len);
        let ticket_room = with_ticket.map(|_| ticket::room(mtu, self.hello_len - known_len));

        // RFC 6066, section 4: the server repeats the value, or leaves the extension out.
        if let Some(value) = server_hello.max_fragment_length() {
            let asked = client.engine.config().max_fragment_length();
            let size = asked.filter(|size| size.as_u8() == value);
            let size = size.ok_or(SecurityError::WrongMaxFragmentLength(value))?;
            client.engine.agree_on(size);
        }

        // RFC 7301, section 3.1, and RFC 9325, section 3.8
        let chosen = extensions
            .iter()
            .find(|ext| ext.extension_type == ExtensionType::ApplicationLayerProtocolNegotiation)
            .map(|ext| ext.extension_data(&client.defragment_buffer));
        let protocols = client.engine.config().alpn_protocols();
        let chosen = chosen.map(|data| alpn::chosen(protocols, data));
        client.protocol = chosen.transpose()?;

        let has_info = has_renegotiation_info(extensions, &client.defragment_buffer)?;
        if !has_info && client.engine.config().require_renegotiation_info() {
            return Err(SecurityError::RenegotiationInfoNotAcknowledged.into());
        }

        if server_hello.lacks_uncompressed_points() {
            return Err(SecurityError::UncompressedPointFormatMissing.into());
        }

        if let Some(profile) = srtp_profile {
            debug!("Negotiated SRTP profile: {:?}", profile);
        }
        trace!("Extended Master Secret enabled");

        let hs = Hs {
            suite: cs,
            // unwrap: is ok because the server has answered our hello
            client_random: client.random.unwrap(),
            server_random: server_hello.random,
            srtp_profile,
            is_kept: client.engine.config().keep_session() && !cs.is_cbc(),
            has_signed: false,
            session_id: server_hello.session_id,
            ticket_room,
        };
        // The server goes on with our session if it repeats the ID (RFC 5246, section 7.4.1.3).
        let offer = self.offer.take();
        let offer = offer.filter(|offer| offer.id == server_hello.session_id);
        // RFC 7924, section 4.1: it is about the Certificate message.
        if is_cached && (offer.is_some() || cs.is_psk()) {
            return Err(SecurityError::WrongCachedInfo.into());
        }
        if let Some(offer) = offer {
            return (offer.take)(*offer, hs, client).map(Some);
        }
        // PSK suites skip Certificate; go directly to ServerKeyExchange
        Ok(Some(if cs.is_psk() {
            client.engine.run_transcript([]);
            State::AwaitKeyShare(hs)
        } else {
            let step = CertificateStep::Certificate(Agreed {
                types: server_hello.certificate_types(),
                is_cached,
                takes_url,
            });
            State::Certificates(CertificateState { hs, step })
        }))
    }
}

/// The server goes on with our session, so its ChangeCipherSpec and Finished come next.
fn go_on_with(offer: Offer, hs: Hs, client: &mut Client) -> Result<State, Failure> {
    let Offer { session, claim, .. } = offer;
    client.session = Some(session.clone());
    // RFC 5246, section 7.4.1.3
    if hs.suite != session.0.suite {
        return Err(SecurityError::ServerSelectedDisallowedCipherSuite(hs.suite).into());
    }
    // RFC 5764, section 4.1: both sides have shown a certificate in the session, or there is no SRTP.
    if hs.srtp_profile.is_some() && session.0.own.is_none() {
        return Err(SecurityError::SrtpWithoutCertificates.into());
    }
    // RFC 6066: the server says nothing about the size (section 1.1), and that of the session applies (section 4).
    // Some servers repeat it.
    let size = session.0.max_fragment_length;
    let told = client.engine.max_fragment_length();
    if let Some(told) = told.filter(|told| size != Some(*told)) {
        return Err(SecurityError::WrongMaxFragmentLength(told.as_u8()).into());
    }
    if let Some(size) = size {
        client.engine.agree_on(size);
    }
    client.engine.run_transcript([]);
    let master = Master::resume(&session, &hs, &mut client.engine)?;
    debug!("The server goes on with our session");
    Ok(State::AwaitFinished(AwaitFinished {
        resumed: Some(session),
        ..AwaitFinished::new(hs, master, claim)
    }))
}

/// The states that only a client with certificates or raw public keys comes to.
///
/// They are called through a pointer that only [`CertificateAuth`] has. So a program that makes
/// none, as with [`Dtls12Client::new`](crate::Dtls12Client::new), does not contain them.
pub type CertificateStates = fn(CertificateState, &mut Client) -> Result<Step, Failure>;

pub(super) fn certificate_states(
    state: CertificateState,
    client: &mut Client,
) -> Result<Step, Failure> {
    let CertificateState { hs, step } = state;
    match step {
        CertificateStep::Certificate(agreed) => take_certificate(hs, agreed, client),
        CertificateStep::KeyShare(server) => take_signed_key_share(hs, server, client),
        CertificateStep::Request(server, exchanged) => take_request(hs, server, exchanged, client),
        CertificateStep::Done(server, exchanged, asked) => {
            answer_with_certificate(hs, server, exchanged, asked, client)
        }
    }
}

impl CertificateState {
    fn next(self, client: &mut Client) -> Result<Step, Failure> {
        let auth = client.engine.crypto_context().certificate_auth();
        let auth = auth.ok_or(CryptoError::NoPrivateKeyConfigured)?;
        (auth.client_states)(self, client)
    }
}

impl CertificateStep {
    fn ready(self, hs: Hs) -> Step {
        Step::Ready(State::Certificates(CertificateState { hs, step: self }))
    }

    fn waiting(self, hs: Hs) -> Step {
        Step::Waiting(State::Certificates(CertificateState { hs, step: self }))
    }
}

fn take_certificate(hs: Hs, agreed: Agreed, client: &mut Client) -> Result<Step, Failure> {
    // The type that the server selected says how to read its Certificate message.
    if let Some(auth) = client.engine.crypto_context_mut().certificate_auth_mut()
        && auth.peer_type().is_none()
    {
        let taken = auth.take_server_choice(agreed.types);
        taken.map_err(|refusal| refusal.error)?;
        auth.set_takes_url(agreed.takes_url);
    }
    // Only now it is known which key signs for us.
    let crypto = client.engine.crypto_context();
    let signed = crypto.private_key_supported_hash_algorithms();
    client.engine.run_transcript(signed);

    let has_come = match agreed.is_cached {
        true => take_cached_chain(client)?,
        false => take_chain(client)?,
    };
    if !has_come {
        return Ok(CertificateStep::Certificate(agreed).waiting(hs));
    }

    // Ask whether to trust the server. That it has the private key is checked next.
    let offered = client.engine.crypto_context().signature_algorithms();
    let server = Accepted::verify(offered, &client.server_certificates, &client.engine)?;
    Ok(CertificateStep::KeyShare(server).ready(hs))
}

/// The Certificate message of a server that only says which of the certificates or keys that we know it has. `false`
/// if it has not come yet.
fn take_cached_chain(client: &mut Client) -> Result<bool, Failure> {
    let body = &mut client.defragment_buffer;
    let message = client
        .engine
        .next_handshake::<CachedCertificateMessage>(body)?;
    let Some(CachedCertificateMessage { hash }) = message else {
        return Ok(false);
    };
    let auth = client.engine.crypto_context().certificate_auth();
    let shown = auth.and_then(CertificateAuth::peer_type);
    let shown = shown.ok_or(SecurityError::WrongCachedInfo)?;
    let config = client.engine.config();
    let (cached, provider) = (config.cached_certificates(), config.crypto_provider());
    let known = cached_info::find(cached, shown, &body[hash], provider)?;
    debug!("The server has a certificate or key that we know");
    let chain = known.shown().iter().cloned();
    client.server_certificates = chain.map(Vec::to_buf).collect();
    Ok(true)
}

/// A whole Certificate message. `false` if it has not come yet.
fn take_chain(client: &mut Client) -> Result<bool, Failure> {
    let body = &mut client.defragment_buffer;
    let Some(certificate) = client.engine.next_handshake::<Certificate>(body)? else {
        return Ok(false);
    };

    if certificate.is_too_long {
        return Err(CertificateError::ChainTooLong.into());
    }
    if certificate.certificate_list.is_empty() {
        return Err(CertificateError::NoServerCertificateReceived.into());
    }
    debug!(
        "Received Certificate message with {} certificate(s)",
        certificate.certificate_list.len()
    );

    // Convert ASN.1 certificates to byte arrays
    for (i, range) in certificate.certificate_list.iter().enumerate() {
        let cert_data = &client.defragment_buffer[range.0.clone()];
        trace!("Certificate #{} size: {} bytes", i + 1, cert_data.len());
        client.server_certificates.push(cert_data.to_buf());
    }
    Ok(true)
}

fn take_signed_key_share(hs: Hs, server: Accepted, client: &mut Client) -> Result<Step, Failure> {
    let body = &mut client.defragment_buffer;
    let Some(message) = client.engine.next_handshake::<ServerKeyExchange>(body)? else {
        return Ok(CertificateStep::KeyShare(server).waiting(hs));
    };
    let Some(signed) = message.signature() else {
        // We do not support anonymous key exchange
        let error = UnexpectedMessageError::ServerKeyExchangeWithoutSignature;
        return Err(Error::UnexpectedMessage(error).into());
    };
    let ServerKeyExchangeParams::Ecdh(share) = &message.params else {
        let error = UnexpectedMessageError::PskServerKeyExchangeInEcdhePath;
        return Err(Error::UnexpectedMessage(error).into());
    };
    check_group(share, &client.engine)?;

    // The message begins with the share, and its public key is the last of it.
    let params = &body[..share.public_key_range.end];
    let certificates = &client.server_certificates;
    let has_key =
        server.check_key_share(&hs, params, signed, certificates, &client.engine, body)?;
    trace!(
        "ServerKeyExchange signature verified: {:?}",
        signed.algorithm
    );
    let exchanged = take_key_share(share, body, &mut client.engine)?;

    Ok(CertificateStep::Request(server.trust(has_key), exchanged).ready(hs))
}

fn take_request(
    hs: Hs,
    server: Trusted,
    exchanged: Exchanged,
    client: &mut Client,
) -> Result<Step, Failure> {
    let done = MessageType::ServerHelloDone;
    if client.engine.has_complete_handshake(done) {
        return Ok(CertificateStep::Done(server, exchanged, Asked::Nothing).ready(hs));
    }

    let body = &mut client.defragment_buffer;
    let Some(request) = client.engine.next_handshake::<CertificateRequest>(body)? else {
        return Ok(CertificateStep::Request(server, exchanged).waiting(hs));
    };

    // The hash that goes with the curve of our key, or another that the server lists and the key can
    // sign with (RFC 5246, section 7.4.8).
    let crypto = client.engine.crypto_context();
    let own = crypto.private_key_default_hash_algorithm();
    let mut usable = crypto.private_key_supported_hash_algorithms();
    usable.retain(|hash| request.supports_hash_algorithm(*hash));
    // All our keys are for ECDSA.
    let ecdsa = ClientCertificateType::ECDSA_SIGN;
    if !request.certificate_types.contains(&ecdsa) {
        usable.clear();
    }
    // RFC 5246, sections 7.4.4 and 7.4.6
    if let Some(auth) = crypto.certificate_auth()
        && auth.shows_certificate()
        && let Err(error) = auth.check_chain(request.listed(body), client.engine.config())
    {
        debug!("The server cannot check our certificate: {}", error);
        usable.clear();
    }
    let own = own.filter(|own| usable.contains(own));
    let hash = own.or(usable.first().copied());
    debug!(
        "Received CertificateRequest; hash of our signature, if we have what it asks for: {:?}",
        hash
    );

    let asked = hash.map_or(Asked::NothingFits, Asked::Sign);
    Ok(CertificateStep::Done(server, exchanged, asked).ready(hs))
}

/// The flight of the server ends here. Ours has our certificate, if it has asked for one.
fn answer_with_certificate(
    hs: Hs,
    server: Trusted,
    exchanged: Exchanged,
    asked: Asked,
    client: &mut Client,
) -> Result<Step, Failure> {
    let body = &mut client.defragment_buffer;
    let Some(ServerHelloDone) = client.engine.next_handshake(body)? else {
        return Ok(CertificateStep::Done(server, exchanged, asked).waiting(hs));
    };
    trace!("Received ServerHelloDone");
    let hash = match asked {
        Asked::Sign(hash) => Some(hash),
        // RFC 5764, section 4.1: both sides show one.
        _ if hs.srtp_profile.is_some() => {
            return Err(SecurityError::SrtpWithoutCertificates.into());
        }
        Asked::Nothing | Asked::NothingFits => None,
    };
    client.engine.keep_transcript(hash);

    // Send the server certificate or key as an event
    let has_raw_public_key = client.engine.crypto_context().peer_has_raw_public_key();
    let count = client.server_certificates.len();
    let events = LocalEvent::of_peer(count, has_raw_public_key);
    client.local_events.extend(events);

    let engine = &mut client.engine;
    engine.flight_begin(5);
    if asked != Asked::Nothing {
        debug!("Sending Certificate");
        // If nothing that we have fits, the list is empty, and the server decides what that means (RFC 5246,
        // section 7.4.6).
        let is_empty = asked == Asked::NothingFits;
        let auth = engine.crypto_context().certificate_auth();
        let url = auth.and_then(|auth| auth.certificate_url(engine.config()));
        let kind = match url.is_some() && !is_empty {
            true => MessageType::CertificateUrl,
            false => MessageType::Certificate,
        };
        engine.create_handshake(kind, |body, engine| {
            handshake_create_certificate(body, engine, is_empty)
        })?;
    }
    let master = hs.send_key_share(exchanged, engine)?;
    if let Some(hash) = hash {
        debug!("Sending CertificateVerify");
        engine.create_handshake(MessageType::CertificateVerify, |body, engine| {
            handshake_create_certificate_verify(body, engine, hash)
        })?;
        engine.keep_transcript(None);
    }
    let hs = Hs {
        has_signed: hash.is_some(),
        ..hs
    };
    let state = hs.send_finished(master, Claim::Certificate(server), engine)?;
    Ok(Step::Ready(state))
}

impl Hs {
    /// Take the share of a server that has the pre-shared key.
    ///
    /// The message always has an identity hint, which is only informational: we don't use it for PSK lookup
    /// currently. With ECDHE it has the ECDH parameters too. They are unsigned: the PSK is mixed into the
    /// pre-master secret, so a peer without it cannot produce a valid Finished (RFC 5489). Without ECDHE,
    /// a server that has no hint leaves the message out (RFC 4279, section 2).
    #[inline(never)]
    fn take_psk_key_share(self, client: &mut Client) -> Result<Step, Failure> {
        let algorithm = self.suite.as_key_exchange_algorithm();
        let has_ecdhe = algorithm == KeyExchangeAlgorithm::ECDHE_PSK;
        let done = MessageType::ServerHelloDone;
        if !has_ecdhe && client.engine.has_complete_handshake(done) {
            return Ok(Step::Ready(State::AwaitDone(self, None)));
        }

        let body = &mut client.defragment_buffer;
        let Some(message) = client.engine.next_handshake::<ServerKeyExchange>(body)? else {
            return Ok(Step::Waiting(State::AwaitKeyShare(self)));
        };
        let exchanged = match message.params {
            ServerKeyExchangeParams::EcdhePsk(params) if has_ecdhe => {
                check_group(&params.ecdh, &client.engine)?;
                Some(take_key_share(&params.ecdh, body, &mut client.engine)?)
            }
            ServerKeyExchangeParams::Psk(_) if !has_ecdhe => None,
            _ => {
                return Err(Error::UnexpectedMessage(match has_ecdhe {
                    true => UnexpectedMessageError::ServerKeyExchangeNotEcdhePsk,
                    false => UnexpectedMessageError::EcdheServerKeyExchangeInPskPath,
                })
                .into());
            }
        };

        // PSK has no CertificateRequest
        Ok(Step::Ready(State::AwaitDone(self, exchanged)))
    }

    /// The flight of a server that has the pre-shared key ends here, and ours goes.
    #[inline(never)]
    fn take_done(self, exchanged: Option<Exchanged>, client: &mut Client) -> Result<Step, Failure> {
        let body = &mut client.defragment_buffer;
        let Some(ServerHelloDone) = client.engine.next_handshake(body)? else {
            return Ok(Step::Waiting(State::AwaitDone(self, exchanged)));
        };
        trace!("Received ServerHelloDone");
        let engine = &mut client.engine;
        engine.flight_begin(5);
        let (master, tag) = self.send_identity(exchanged, engine)?;
        let state = self.send_finished(master, Claim::SharedKey(tag), engine)?;
        Ok(Step::Ready(state))
    }

    /// Send our share, and make the keys, as all that they are made of is there then.
    fn send_key_share(&self, exchanged: Exchanged, engine: &mut Engine) -> Result<Master, Error> {
        trace!("Sending ClientKeyExchange");
        engine.create_handshake(MessageType::ClientKeyExchange, |body, _| {
            ClientKeyExchange::serialize_from_bytes(&exchanged.public_key, body);
            Ok(())
        })?;
        Master::derive(self, PreMaster::of_ecdhe(exchanged.secret), engine)
    }

    /// The same with a pre-shared key: name it, and with ECDHE send our share too.
    fn send_identity(
        &self,
        exchanged: Option<Exchanged>,
        engine: &mut Engine,
    ) -> Result<(Master, Option<KeyTag>), Error> {
        let (identity, key) = resolve_psk(engine.config())?;
        trace!("Sending ClientKeyExchange");
        engine.create_handshake(MessageType::ClientKeyExchange, |body, _| {
            match &exchanged {
                Some(Exchanged { public_key, .. }) => {
                    ClientEcdhePskKeys::serialize_from_bytes(&identity, public_key, body);
                }
                None => ClientPskKeys::serialize_from_bytes(&identity, body),
            }
            Ok(())
        })?;
        let tag = resume::tag(&key, self, engine)?;
        let shared = exchanged.map(|exchanged| exchanged.secret);
        let master = Master::derive(self, PreMaster::of_psk(key, shared)?, engine)?;
        Ok((master, tag))
    }

    /// Our flight ends with ChangeCipherSpec and Finished.
    fn send_finished(
        self,
        master: Master,
        claim: Claim,
        engine: &mut Engine,
    ) -> Result<State, Error> {
        self.write_finished(&master, engine)?;
        Ok(State::AwaitFinished(AwaitFinished::new(
            self, master, claim,
        )))
    }

    fn write_finished(&self, master: &Master, engine: &mut Engine) -> Result<(), Error> {
        trace!("Sending ChangeCipherSpec and Finished");
        engine.create_change_cipher_spec();
        engine.create_handshake(MessageType::Finished, |body, engine| {
            let verify_data = master.verify_data(true /* client */, self, engine)?;
            body.extend_from_slice(&verify_data);
            Ok(())
        })
    }
}

impl AwaitFinished {
    fn new(hs: Hs, master: Master, claim: Claim) -> Self {
        AwaitFinished {
            awaits_ticket: hs.ticket_room.is_some(),
            ticket: None,
            hs,
            master,
            claim,
            resumed: None,
            reads_protected: false,
        }
    }

    #[inline(never)]
    fn next(mut self, client: &mut Client) -> Result<Step, Failure> {
        if self.awaits_ticket {
            let body = &mut client.defragment_buffer;
            let Some(new) = client.engine.next_handshake::<NewSessionTicket>(body)? else {
                return Ok(Step::Waiting(State::AwaitFinished(self)));
            };
            self.awaits_ticket = false;
            // A longer one could not go to the server in one datagram.
            let room = self.hs.ticket_room.unwrap_or(0);
            if (1..=room).contains(&new.ticket.len()) {
                let lifetime = Duration::from_secs(new.lifetime_hint.into());
                self.ticket = Some(NewTicket {
                    ticket: body[new.ticket].to_vec(),
                    ends: match lifetime.is_zero() {
                        true => None,
                        false => client.last_now.checked_add(lifetime),
                    },
                });
            }
        }
        if !self.reads_protected {
            if !client.engine.has_change_cipher_spec() {
                return Ok(Step::Waiting(State::AwaitFinished(self)));
            }
            // Expect every record to be decrypted from now on.
            trace!("Received ChangeCipherSpec; enabling peer encryption");
            client.engine.enable_peer_encryption()?;
            self.reads_protected = true;
        }
        // Finished comes next. A ticket that comes now is wrong (RFC 5077, section 3.3). One in plaintext was
        // forgotten just now: anybody can send that, and one datagram must not end the handshake (RFC 6347, section
        // 4.1.2.7). A protected one is of the server, and is refused.
        let body = &mut client.defragment_buffer;
        let right = self
            .master
            .check_finished(&self.hs, &mut client.engine, body)?;
        let Some(right) = right else {
            return Ok(Step::Waiting(State::AwaitFinished(self)));
        };
        let peer = match &self.resumed {
            None => self.claim.peer(&client.server_certificates, &client.engine),
            Some(_) => None,
        };
        let server = self.claim.settle(right)?;
        client.is_resumed = self.resumed.is_some();
        client.session = match self.resumed {
            Some(session) => {
                // Our flight is the last one. The application sees what the server has shown once.
                if let Peer::Shown { is_raw, chain } = &session.0.peer {
                    client.server_certificates = chain.iter().cloned().map(Vec::to_buf).collect();
                    let events = LocalEvent::of_peer(chain.len(), *is_raw);
                    client.local_events.extend(events);
                }
                client.engine.flight_begin(5);
                self.hs.write_finished(&self.master, &mut client.engine)?;
                // The new ticket takes the place of the one that we have sent (RFC 5077, section 3.3).
                Some(match self.ticket {
                    Some(new) => session.renew(new)?,
                    None => session,
                })
            }
            None => {
                let name = asked_name(&client.engine).map(Into::into);
                let now = client.last_now;
                let kept = resume::keep(&self.hs, &self.master, peer, name, &client.engine, now)?;
                match (kept, self.ticket) {
                    // RFC 5077, section 3.4: there is no ID then.
                    (Some(mut kept), Some(new)) => {
                        kept.id = SessionId::empty();
                        kept.ticket = new.ticket;
                        kept.ticket_ends = new.ends;
                        Some(Session(Arc::new(kept)))
                    }
                    (Some(kept), None) if !kept.id.is_empty() => Some(Session(Arc::new(kept))),
                    _ => None,
                }
            }
        };
        Ok(Step::Ready(State::Finishing(Finishing {
            hs: self.hs,
            master: self.master,
            server,
        })))
    }
}

impl Finishing {
    #[inline(never)]
    fn complete(self, client: &mut Client) -> Result<Authenticated, Failure> {
        // The Finished of the server says that it has our flight, unless ours came after it.
        client
            .engine
            .flight_stop_resend_timers(client.is_resumed, client.last_now);

        let srtp_keys = self.master.srtp_keys(&self.hs, &mut client.engine)?;
        client.local_events.push_back(LocalEvent::Connected);
        if let Some(keys) = srtp_keys {
            let event = LocalEvent::KeyingMaterial(Box::new(keys));
            client.local_events.push_back(event);
        }

        client.engine.release_application_data();
        debug!("Handshake complete; ready for application data");
        Ok(self.server)
    }
}

/// The server that our hello asks for.
fn asked_name(engine: &Engine) -> Option<&str> {
    let auth = engine.crypto_context().certificate_auth();
    let own = auth.and_then(CertificateAuth::server_name);
    own.or(engine.config().server_name())
}

fn handshake_create_client_hello(
    body: &mut Buf,
    engine: &mut Engine,
    (session_id, ticket): (SessionId, Option<&[u8]>),
    cookie: Cookie,
    random: Random,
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

    // A hello has at least one (RFC 5246, section 7.4.1.2). The config can have some of DTLS 1.3 alone.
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
    let extra = auth.map_or(&[][..], |auth| auth.client_hello_extensions());

    // Create ClientHello with all required extensions
    let client_hello = ClientHello::new(
        client_version,
        random,
        session_id,
        cookie,
        cipher_suites,
        compression_methods,
    )
    .with_extensions(extension_data, engine.config(), extra, ticket);

    client_hello.serialize(extension_data, body);
    let extensions = client_hello.extensions.iter();
    let types = extensions.map(|ext| ext.extension_type);
    *asked_extensions = types.filter(can_be_answered).collect();
    Ok(())
}

fn write_hybrid(
    hello: &mut HybridClientHello,
    cookie: Cookie,
    config: &Config,
    body: &mut Buf,
) -> ExtensionTypes {
    hello.set_legacy_cookie(cookie, config);
    hello.serialize(body);
    types_of(hello)
}

/// What the hello of a client of both versions asks for.
fn types_of(hello: &HybridClientHello) -> ExtensionTypes {
    hello
        .extension_types()
        .map(ExtensionType::from_u16)
        .filter(can_be_answered)
        .collect()
}

/// Whether a ServerHello can have an extension that we sent. What we take in a signature is no question (RFC
/// 5246, section 7.4.1.4.1, and RFC 8446, section 4.2).
fn can_be_answered(kind: &ExtensionType) -> bool {
    let for_messages = ExtensionType::SignatureAlgorithms;
    let lists = [for_messages, ExtensionType::SignatureAlgorithmsCert];
    !lists.contains(kind)
}

/// Check that the server-chosen group is one the client was configured to offer.
fn check_group(share: &EcdhParams, engine: &Engine) -> Result<(), Error> {
    // Only named curves are currently supported
    if share.curve_type != CurveType::NamedCurve {
        return Err(SecurityError::UnsupportedKeyExchangeAlgorithm.into());
    }
    let group = share.named_group;
    if !engine.config().kx_groups().any(|g| g.name() == group) {
        return Err(CryptoError::UnsupportedEcdheNamedGroup(group).into());
    }
    Ok(())
}

/// Make our own share, and the secret that both give.
fn take_key_share(
    share: &EcdhParams,
    body: &[u8],
    engine: &mut Engine,
) -> Result<Exchanged, Failure> {
    let theirs = &body[share.public_key_range.clone()];
    let ours = start_exchange(share.named_group, engine)?;
    let public_key = ours.pub_key().to_vec();
    let secret = SharedSecret::new(ours, theirs).map_err(Failure::of_key_share)?;
    Ok(Exchanged { public_key, secret })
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
    let auth = crypto.certificate_auth();
    // RFC 6066, section 5
    if let Some(url) = auth.and_then(|auth| auth.certificate_url(engine.config())) {
        url.serialize(body);
        return Ok(());
    }
    crypto
        .serialize_certificate(body)
        .map_err(Error::CryptoError)
}

/// Our identity, and the key that the application has for it.
///
/// Without a key it is an error, and there is no ClientKeyExchange.
fn resolve_psk(config: &Config) -> Result<(Vec<u8>, PreSharedKey), PskError> {
    let identity = config
        .psk_identity()
        .ok_or(PskError::NoPskIdentityConfigured)?;
    let key = config
        .psk_resolver()
        .ok_or(PskError::NoPskResolverConfigured)?
        .resolve(identity)
        .and_then(PreSharedKey::new)
        .ok_or(PskError::ResolverReturnedNoKey)?;
    Ok((identity.to_vec(), key))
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

    /// Keys that nobody has taken yet go with the session, if that has failed (RFC 5246, section 7.2.2).
    pub fn outlives_failure(&self) -> bool {
        !matches!(self, LocalEvent::KeyingMaterial(..))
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
            LocalEvent::KeyingMaterial(keys) => {
                let (keys, profile) = *keys;
                Ok(Output::KeyingMaterial(keys, profile))
            }
        }
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::dtls12::message::Dtls12CipherSuite;

    /// So none has much room that nobody writes, which could then have what is on the stack.
    #[test]
    fn an_event_is_small() {
        assert!(size_of::<LocalEvent>() <= 2 * size_of::<usize>());
    }

    #[cfg(feature = "rcgen")]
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
        let auth = CertificateAuth::new(cert, &config).expect("a certificate");
        let engine = Engine::new(config, AuthMode::Certificate(Box::new(auth)));
        let mut client = Client::new_with_engine(engine, Instant::now());
        client.handle_timeout(Instant::now()).expect("start client");
        // It selects AES-128-GCM.
        let hello = server_hello(&[0, 23, 0, 0, 0, 14, 0, 5, 0, 2, 0, 7, 0]);
        let result = client.handle_packet(&hello);
        assert_eq!(result, Err(Error::SecurityError(expected)));
    }

    /// The ServerHello of a server with a certificate, which has these extensions
    #[cfg(feature = "rcgen")]
    fn server_hello(extensions: &[u8]) -> Vec<u8> {
        let suite = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0; 32]);
        body.push(0); // session_id
        body.extend_from_slice(&suite.as_u16().to_be_bytes());
        body.push(0); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        epoch0_handshake_packet(MessageType::ServerHello, 0, &body)
    }

    #[cfg(feature = "rcgen")]
    #[test]
    fn empty_server_certificate_is_certificate_error() {
        let cert =
            crate::certificate::generate_self_signed_certificate().expect("client certificate");
        let config = Arc::new(Config::default());
        let auth = CertificateAuth::new(cert, &config).expect("a certificate");
        let engine = Engine::new(config, AuthMode::Certificate(Box::new(auth)));
        let mut client = Client::new_with_engine(engine, Instant::now());
        client.handle_timeout(Instant::now()).expect("start client");
        let hello = server_hello(&[0, 23, 0, 0, 0xff, 1, 0, 1, 0]);
        client.handle_packet(&hello).expect("ServerHello");

        let mut empty = epoch0_handshake_packet(MessageType::Certificate, 1, &[0, 0, 0]);
        empty[10] = 1; // The second record
        let none = CertificateError::NoServerCertificateReceived;
        assert_eq!(client.handle_packet(&empty), Err(none.into()));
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
                if client.state_name() == "AwaitChangeCipherSpec" {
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
        let mut auth = CertificateAuth::new(certificate(), &config).expect("a certificate");
        auth.client_states = states;
        let auth = AuthMode::Certificate(Box::new(auth));
        let mut client = Client::new_with_engine(Engine::new(Arc::clone(&config), auth), now);
        let mut server = Server::new(config, certificate(), now).expect("a certificate");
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
        fn no_proof(state: CertificateState, client: &mut Client) -> Result<Step, Failure> {
            let CertificateState { hs, step } = state;
            let CertificateStep::Done(server, exchanged, _) = step else {
                return certificate_states(CertificateState { hs, step }, client);
            };
            let engine = &mut client.engine;
            let done = engine.next_handshake::<ServerHelloDone>(&mut client.defragment_buffer);
            if done?.is_none() {
                let step = CertificateStep::Done(server, exchanged, Asked::Nothing);
                return Ok(step.waiting(hs));
            }
            // The certificate itself goes.
            engine.flight_begin(5);
            engine.create_handshake(MessageType::Certificate, |body, engine| {
                handshake_create_certificate(body, engine, false)
            })?;
            let master = hs.send_key_share(exchanged, engine)?;
            let state = hs.send_finished(master, Claim::Certificate(server), engine)?;
            Ok(Step::Ready(state))
        }
        fn no_certificate(state: CertificateState, client: &mut Client) -> Result<Step, Failure> {
            let CertificateState { hs, step } = state;
            let step = match step {
                CertificateStep::Done(server, exchanged, _) => {
                    CertificateStep::Done(server, exchanged, Asked::Nothing)
                }
                step => step,
            };
            certificate_states(CertificateState { hs, step }, client)
        }

        let (client, server) = handshake_with_client(certificate_states);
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
