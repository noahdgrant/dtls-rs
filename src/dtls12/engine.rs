use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::time::Duration;

use arrayvec::ArrayVec;

use crate::Instant;
use crate::alert::{AlertQueue, ReceivedAlert};
use crate::buffer::{Buf, BufferPool};
use crate::client_hello::{refuse_hello, verify_request};
use crate::crypto::Digest;
use crate::dtls12::context::{AuthMode, CryptoContext};
use crate::dtls12::message::HelloVerifyRequest;
use crate::dtls12::message::{ContentType, Cookie, Dtls12CipherSuite, Form};
use crate::dtls12::message::{HashAlgorithm, Header, Message, MessageType, ProtocolVersion};
use crate::failure;
use crate::flight::Flight;
use crate::queue::QueueTx;
use crate::reassembly::{Fragment, Reassembly, Seen};
use crate::records::has_record;
use crate::records::{Datagram, HEADER_LEN, Next, Protection, Records, RecvEpoch, SendEpoch};
use crate::sync::Arc;
use crate::timer::{HandshakeTimers, Timeout, deadline};
use crate::transcript::Transcript;
use crate::types::{MaxFragmentLength, Sequence};
use crate::{Config, CryptoError, Error, Output, SecurityError, SeededRng, UnexpectedMessageError};

/// Of RFC 5246, section 7.2.
const DECRYPT_ERROR: u8 = 51;
const NO_RENEGOTIATION: u8 = 100;
const CLOSE_NOTIFY: u8 = 0;

/// Levels of RFC 5246, section 7.2.
const WARNING: u8 = 1;
const FATAL: u8 = 2;

/// The last flight with a ClientHello.
const LAST_HELLO_FLIGHT: u8 = 3;

/// How long whoever has sent the last flight answers a Finished that comes again: twice the maximum segment
/// lifetime of TCP (RFC 6347, section 4.2.4), which is 2 minutes (RFC 793, section 3.3).
const LAST_FLIGHT_TIME: Duration = Duration::from_secs(2 * 2 * 60);

// Using debug_ignore_primary since CryptoContext doesn't implement Debug
pub struct Engine {
    config: Arc<Config>,

    /// Seedable random number generator for deterministic testing
    pub(crate) rng: SeededRng,

    /// Pool of buffers
    buffers_free: BufferPool,

    /// Reads and makes records.
    records: Records,

    /// What reads the records of the peer once its ChangeCipherSpec has come.
    peer_epoch: Option<RecvEpoch>,

    /// The records of the newest datagram whose keys were not there yet.
    waiting: Option<Buf>,

    /// The record number of the last ClientHello that has come, or of its last fragment.
    hello_number: u64,

    /// Which flight of the handshake we have sent last.
    flight_no: u8,

    /// How much of the peer has been read in the handshake, in bytes, without the alerts that anyone
    /// can forge.
    handshake_bytes: usize,

    /// Handshake messages of the peer that are not whole, or not awaited yet.
    handshakes: Reassembly,

    /// The newest HelloVerifyRequest, for a client that has no ServerHello yet. `None` in all others.
    ///
    /// It has a place of its own, as its number says nothing: a server that keeps nothing may give each
    /// the same, and the ServerHello can have it too.
    verify_requests: Option<Reassembly>,

    /// The record number that our last ClientHello began with. A HelloVerifyRequest with a lower one
    /// answers a hello before it.
    hello_from: u64,

    /// Whether a ChangeCipherSpec has come. Anyone can send it, so it only counts once there are keys.
    has_change_cipher_spec: bool,

    /// Data that the application has not taken, of a record each.
    app_data: VecDeque<Buf>,

    /// Queue of outgoing packets.
    queue_tx: QueueTx,

    /// The cipher suite in use. Set by ServerHello.
    cipher_suite: Option<Dtls12CipherSuite>,

    /// Cryptographic context for handling encryption/decryption
    pub(crate) crypto_context: CryptoContext,

    /// Whether the remote peer has enabled encryption
    peer_encryption_enabled: bool,

    /// Whether this engine is for a client (true) or server (false)
    is_client: bool,

    /// Next handshake message sequence number for sending
    next_handshake_seq_no: u16,

    /// The handshake messages of both sides, for Finished and CertificateVerify.
    transcript: Transcript,

    /// Our last flight, to send it again.
    flight: Flight,

    /// When our last flight goes, if it is the last of the handshake. This wakes nobody.
    last_flight_ends: Timeout,

    timers: HandshakeTimers,

    /// Cooldown for duplicate-triggered resends of the current flight.
    /// Disabled allows a resend; Unarmed and Armed suppress it. Expiry only
    /// allows another duplicate response, including after periodic retries stop.
    flight_dupe_timeout: Timeout,

    /// Whether we are ready to release application data from poll_output.
    release_app_data: bool,

    /// Whether a profile for SRTP was agreed on.
    has_srtp: bool,

    /// Whether a close_notify alert has been received from the peer.
    close_notify_received: bool,

    /// Whether [`Output::CloseNotify`] has already been emitted.
    close_notify_reported: bool,

    /// Whether [`Output::NewHandshakeDue`] has already been emitted.
    new_handshake_reported: bool,

    /// Whether this is a server that no ClientHello with its cookie has come to yet.
    awaits_cookie: bool,

    /// Whether a datagram with our ChangeCipherSpec has gone.
    has_changed_cipher_spec: bool,

    /// Whether we have sent close_notify.
    has_closed: bool,

    /// Whether the peer has asked for a renegotiation, and has not been told that there is none.
    owes_no_renegotiation: bool,

    /// Whether a protected record of the peer was right, which only the other end of this handshake can send.
    has_opened: bool,

    /// Whether the session is over. Nothing is read or sent by itself then.
    has_ended: bool,

    /// Whether the peer has closed with a close_notify that is fatal.
    closed_as_fatal: bool,

    /// Alerts of the peer that the application has not taken.
    alerts: AlertQueue,

    /// What a server knows of the Finished of a client with a pre-shared key.
    psk_finished: PskFinished,
}

/// The Finished shows that a client has the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PskFinished {
    /// There is no such client, or its Finished was right.
    NotExpected,
    Awaited,
    /// What came did not authenticate. The right one can still come.
    Refused,
}

enum PollOutput<'a> {
    Data(&'a [u8]),
    BufferTooSmall { needed: usize },
    None(&'a mut [u8]),
}

/// How many records of a session may fail authentication, unless the configuration says it.
fn failure_limit(suite: Dtls12CipherSuite) -> u64 {
    match suite {
        Dtls12CipherSuite::PSK_AES128_CCM_8 | Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8 => {
            1 << 32
        }
        _ => 1 << 36,
    }
}

/// After how many records of ours a new handshake is due at the latest.
fn encryption_limit(suite: Dtls12CipherSuite) -> u64 {
    match suite {
        // RFC 9325, section 4.4: 2^24.5.
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
        | Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384 => 23_726_566,
        // RFC 9147, appendices B.1 and B.3, which are for DTLS 1.3.
        Dtls12CipherSuite::PSK_AES128_CCM_8 | Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8 => {
            1 << 23
        }
        // No RFC has a number for the others.
        _ => u64::MAX,
    }
}

/// Whether one of the records in a datagram of ours has this type.
fn has_record_of(mut datagram: &[u8], kind: ContentType) -> bool {
    while let Some((header, rest)) = datagram.split_first_chunk::<HEADER_LEN>() {
        if header[0] == kind.as_u8() {
            return true;
        }
        let len = usize::from(u16::from_be_bytes([header[11], header[12]]));
        datagram = rest.get(len..).unwrap_or_default();
    }
    false
}

impl Engine {
    pub fn new(config: Arc<Config>, auth: AuthMode) -> Self {
        let rng = SeededRng::new(config.rng_seed(), config.crypto_provider().secure_random);
        Self::with_rng(config, auth, rng)
    }

    /// With a random source that is not that of the configuration.
    pub fn with_rng(config: Arc<Config>, auth: AuthMode, mut rng: SeededRng) -> Self {
        let timers = HandshakeTimers::new(&config, &mut rng);

        let crypto_context = CryptoContext::new(auth, Arc::clone(&config));
        let buffers_free = BufferPool::new(config.max_queue_rx_bytes());
        let handshakes = Reassembly::new(config.max_queue_rx_bytes());
        let queue_tx = QueueTx::new();

        Self {
            config,
            rng,
            buffers_free,
            records: Records::new(ProtocolVersion::DTLS1_2),
            peer_epoch: None,
            waiting: None,
            hello_number: 0,
            flight_no: 0,
            handshake_bytes: 0,
            handshakes,
            verify_requests: None,
            hello_from: 0,
            has_change_cipher_spec: false,
            app_data: VecDeque::new(),
            queue_tx,
            cipher_suite: None,
            crypto_context,
            peer_encryption_enabled: false,
            is_client: false,
            next_handshake_seq_no: 0,
            transcript: Transcript::new(),
            flight: Flight::default(),
            last_flight_ends: Timeout::Disabled,
            timers,
            flight_dupe_timeout: Timeout::Disabled,
            release_app_data: false,
            has_srtp: false,
            close_notify_received: false,
            close_notify_reported: false,
            new_handshake_reported: false,
            awaits_cookie: false,
            has_changed_cipher_spec: false,
            has_closed: false,
            owes_no_renegotiation: false,
            has_opened: false,
            has_ended: false,
            closed_as_fatal: false,
            alerts: AlertQueue::default(),
            psk_finished: PskFinished::NotExpected,
        }
    }

    pub fn is_client(&self) -> bool {
        self.is_client
    }

    pub fn set_client(&mut self, is_client: bool) {
        self.is_client = is_client;
        self.awaits_cookie = !is_client && self.config.use_server_cookie();
        self.verify_requests = is_client.then(|| Reassembly::new(self.config.max_queue_rx_bytes()));
    }

    /// The time for the handshake begins again.
    pub fn restart_handshake(&mut self, now: Instant) {
        self.timers.restart_handshake(now);
    }

    pub fn set_handshake_deadline(&mut self, deadline: Timeout) {
        self.timers.set_handshake_deadline(deadline);
    }

    /// Restore an already emitted hybrid ClientHello and its outstanding timers.
    pub fn inject_hybrid_client_hello(
        &mut self,
        message: &[u8],
        timers: HandshakeTimers,
        next_number: u64,
    ) {
        self.timers = timers;
        self.flight_no = 1;
        self.transcript.add(message);
        let hello = MessageType::ClientHello.as_u8();
        self.flight.push(0, hello, 0, &message[Header::LEN..]);
        self.flight.mark_sent();
        self.next_handshake_seq_no = 1;
        self.records.answer_as(next_number);
    }

    /// Whether a handshake message of the peer was taken, or a part of one.
    pub fn has_input(&self) -> bool {
        !self.handshakes.is_unused()
    }

    /// Go on where a server is that has answered the hellos before this message with
    /// HelloVerifyRequests, and has kept nothing.
    pub fn continue_after_verify_requests(&mut self, message_seq: u16) {
        self.handshakes.start_at(message_seq);
        self.next_handshake_seq_no = message_seq;
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Is the given cipher suite allowed by configuration
    pub fn is_cipher_suite_allowed(&self, suite: Dtls12CipherSuite) -> bool {
        self.config
            .dtls12_cipher_suites()
            .any(|cs| cs.suite() == suite)
    }

    /// Get a reference to the crypto context
    pub fn crypto_context(&self) -> &CryptoContext {
        &self.crypto_context
    }

    /// Get a mutable reference to the crypto context
    pub fn crypto_context_mut(&mut self) -> &mut CryptoContext {
        &mut self.crypto_context
    }

    /// Begin to read a datagram of the peer, or drop it if a handshake would read too much with it.
    pub fn begin_datagram(&mut self, packet: &[u8]) -> Option<Datagram> {
        if !self.release_app_data {
            let most = self.config.max_handshake_bytes();
            let mut handshake_bytes = self.handshake_bytes.saturating_add(packet.len());
            // A hello without a cookie leaves no state (RFC 6347, section 4.2.1), so it counts alone. Parts
            // that are too many give way to what comes next.
            if self.awaits_cookie && (self.handshakes.memory() == 0 || handshake_bytes > most) {
                self.handshakes.forget_parts();
                handshake_bytes = packet.len();
            }
            if handshake_bytes > most {
                debug!("Discarding packet: too much for a handshake");
                return None;
            }
            self.handshake_bytes = handshake_bytes;
        }
        Some(self.datagram(packet))
    }

    fn datagram(&mut self, packet: &[u8]) -> Datagram {
        let mut bytes = self.pop_buffer();
        bytes.reserve_exact(packet.len());
        bytes.extend_from_slice(packet);
        Datagram::new(bytes)
    }

    /// End a datagram. Gives the one that has waited for its keys, once they are there.
    pub fn next_datagram(&mut self, read: Datagram) -> Option<Datagram> {
        self.push_buffer(read.into_buffer());
        if !self.records.is_reading(1) {
            return None;
        }
        let waiting = self.waiting.take()?;
        Some(self.datagram(&waiting))
    }

    /// Take the next record of a datagram. False if there is none.
    ///
    /// The states have to run after each record, as it can lead to the keys of the next.
    pub fn take_record(&mut self, datagram: &mut Datagram, now: Instant) -> Result<bool, Error> {
        if self.has_ended {
            return Ok(false);
        }
        let record = loop {
            match self.records.next(datagram) {
                Ok(Next::Record(record)) => break record,
                Ok(Next::Refused(kind)) => self.note_refused_record(kind),
                Ok(Next::End) => {
                    // Before the cookie there is no handshake whose keys it could wait for.
                    let early = datagram.take_early().filter(|_| !self.awaits_cookie);
                    if let Some(early) = early {
                        self.keep_waiting(early);
                    }
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        };
        let number = record.number;
        let epoch = number.epoch;
        self.has_opened |= epoch != 0;
        let content = record.content;
        match record.kind {
            ContentType::ChangeCipherSpec => {
                // RFC 5246, section 7.1: it is a single byte with the value 1.
                // Before the cookie it can belong to nothing (RFC 6347, section 4.2.1).
                self.has_change_cipher_spec |= content == [1] && !self.awaits_cookie;
            }
            ContentType::Alert => {
                if epoch == 0 {
                    // Or anyone could use up what the peer may send.
                    let len = HEADER_LEN + content.len();
                    self.handshake_bytes = self.handshake_bytes.saturating_sub(len);
                }
                self.take_alert(epoch, content)?;
            }
            ContentType::Handshake => {
                self.take_fragments(number, content, now)?;
                self.limit_waiting();
            }
            ContentType::ApplicationData => {
                // It does not say that the peer has our last flight (RFC 6347, section 4.2.4).
                let has_room = self.app_data.len() < self.config.max_queue_rx();
                if has_room && !self.close_notify_received {
                    let mut data = self.pop_buffer();
                    data.reserve_exact(content.len());
                    data.extend_from_slice(content);
                    self.app_data.push_back(data);
                }
            }
            // RFC 5246, section 6. It is protected: in plaintext it can be of anybody, and the records have dropped it
            // like any other that is not valid (RFC 6347, section 4.1.2.7).
            kind if !self.close_notify_received => {
                let error = UnexpectedMessageError::UnknownRecordType(kind.as_u8());
                return Err(Error::UnexpectedMessage(error));
            }
            _ => {}
        }
        Ok(true)
    }

    /// Keep these records of a datagram until their keys are there, in place of what waits already.
    fn keep_waiting(&mut self, early: Buf) {
        self.waiting = Some(early);
        self.limit_waiting();
    }

    /// What waits for its keys only has the room that the handshake messages leave.
    fn limit_waiting(&mut self) {
        let used = self.handshakes.memory();
        let has_room =
            |waiting: &mut Buf| used + waiting.memory() <= self.config.max_queue_rx_bytes();
        self.waiting.take_if(|waiting| !has_room(waiting));
    }

    /// Until the client has proved that it has the key, a handshake record that does not authenticate is
    /// what a Finished with another key looks like. Data can be of the session that it had before.
    ///
    /// The record is dropped as any other, and the handshake waits on (RFC 6347, section 4.1.2.1). See
    /// [`Self::fail`] for when it waits in vain.
    fn note_refused_record(&mut self, kind: Option<ContentType>) {
        if kind == Some(ContentType::Handshake) && self.psk_finished == PskFinished::Awaited {
            self.psk_finished = PskFinished::Refused;
        }
    }

    /// End the session for this error, with the alert that belongs to it. The peer that ended the session
    /// itself gets none, and neither does one that is silent.
    pub fn fail(&mut self, error: Error) -> Error {
        if matches!(error, Error::TransmitQueueFull) {
            // There will be room again for what is left of our flight.
            return error;
        }
        let alert = match error {
            // The key of the client is wrong, or nobody knows its identity. It is not told which (RFC 7925,
            // section 6, and RFC 4279, section 2).
            Error::Timeout(_) if self.psk_finished == PskFinished::Refused => Some(DECRYPT_ERROR),
            _ => failure::alert(&error, ProtocolVersion::DTLS1_2),
        };
        match alert {
            Some(description) => self.end_session(description, error),
            // No fatal alert has gone (RFC 5246, section 7.2.1).
            None if matches!(error, Error::Timeout(_)) => {
                self.cancel();
                error
            }
            None => {
                self.abort();
                error
            }
        }
    }

    /// End the session for this error, and tell the peer, unless we have said that we send nothing more.
    /// The first error does so, and nothing after it takes its alert away.
    pub fn end_session(&mut self, description: u8, error: Error) -> Error {
        self.end_with(FATAL, description);
        error
    }

    /// End a handshake with a close_notify (RFC 5246, section 7.2.1). Before one has begun there is nobody to tell:
    /// a server keeps nothing of a client then (RFC 6347, section 4.2.1).
    pub fn cancel(&mut self) {
        match self.flight_no {
            0 => self.abort(),
            _ => self.end_with(WARNING, CLOSE_NOTIFY),
        }
    }

    /// End the session with a fatal alert that the application has chosen (RFC 5246, section 7.2.2), or without one as
    /// in [`Self::cancel`].
    pub fn refuse(&mut self, description: u8) {
        match self.flight_no {
            0 => self.abort(),
            _ => self.end_with(FATAL, description),
        }
    }

    /// Nothing else that waits goes any more.
    fn end_with(&mut self, level: u8, description: u8) {
        if self.has_ended {
            return;
        }
        if self.has_closed {
            // The queue can have our close_notify.
            self.end();
            return;
        }
        self.queue_tx.clear();
        self.end_last_flight();
        // Once our ChangeCipherSpec has gone, the peer reads nothing else (RFC 5246, section 7.1). One that
        // was still in the queue is lost.
        let epoch = u16::from(self.has_changed_cipher_spec);
        let told = self.create_record(ContentType::Alert, epoch, |body| {
            body.push(level);
            body.push(description);
        });
        if let Err(error) = told {
            debug!("No alert for the end of the session: {}", error);
        }
        // Only now, as the alert needs the keys.
        self.end();
    }

    /// Whether the session is over, as [`Self::abort`] or an error has ended it.
    pub fn has_ended(&self) -> bool {
        self.has_ended
    }

    /// Whether nothing can go on with this session any more, as it has failed or its peer has sent a fatal alert
    /// (RFC 5246, sections 7.2 and 7.2.2). Only the peer that the session is of can have keys that open a record,
    /// so nobody else can bring this about.
    pub fn session_has_failed(&self) -> bool {
        self.has_opened && (self.has_ended || self.closed_as_fatal)
    }

    /// Our close_notify is the last that we send.
    pub fn note_closed(&mut self) {
        self.has_closed = true;
        self.forget_keys();
    }

    /// Forget the keys that nothing needs any more. Of a session that has failed that is all of them (RFC 5246,
    /// section 7.2.2).
    ///
    /// After our close_notify we may have to send the last flight again (RFC 6347, section 4.2.4). The
    /// peer is read until it closes too.
    fn forget_keys(&mut self) {
        let may_send = !self.has_closed || !self.flight.is_empty();
        if may_send && !self.has_ended {
            return;
        }
        self.records.forget_send_keys();
        if self.has_ended || self.close_notify_received {
            self.records.forget_read_keys();
            self.peer_epoch = None;
        }
    }

    fn take_alert(&mut self, epoch: u16, content: &[u8]) -> Result<(), Error> {
        let [level, description, ..] = *content else {
            return Ok(());
        };
        let is_fatal = level == FATAL;
        let is_protected = epoch != 0;
        if is_protected && self.have_both_closed() {
            // What comes after the closure alerts is ignored (RFC 5246, section 7.2.1).
            return Ok(());
        }
        self.alerts
            .push(ReceivedAlert::new(level, description, is_protected));

        if is_protected && description == CLOSE_NOTIFY {
            self.close_notify_received = true;
            self.closed_as_fatal = is_fatal;
            self.forget_keys();
            return Ok(());
        }
        // Anyone can send one that is not protected. Once there are keys it never counts, and before that
        // the application can want the same.
        let counts = is_protected
            || !self.peer_encryption_enabled && !self.config.ignore_unprotected_alerts();
        if counts && description == CLOSE_NOTIFY && !self.awaits_cookie {
            // RFC 5246, section 7.2.1: it is answered, and ends the handshake at once.
            self.close_notify_received = true;
            self.cancel();
            return Ok(());
        }
        if counts && is_fatal {
            let alert = SecurityError::FatalAlert { description };
            return Err(alert.into());
        }
        Ok(())
    }

    /// A server that has not accepted a cookie keeps no state for a client (RFC 6347, section 4.2.1), so a
    /// ClientHello with a number that is not awaited begins anew, and all else is dropped. False if this is
    /// to be dropped.
    fn begin_with_hello(&mut self, fragment: &Fragment<'_>) -> bool {
        let is_hello = fragment.kind == MessageType::ClientHello.as_u8();
        // The answer to the last number has the same one, and nothing can follow it.
        if !is_hello || fragment.seq == u16::MAX {
            return false;
        }
        let is_other = !self.handshakes.awaits(fragment.seq);
        if fragment.is_sound() && fragment.offset == 0 && is_other {
            self.continue_after_verify_requests(fragment.seq);
        }
        true
    }

    /// The client has shown a cookie, now or before this server was made. Of what has been read so far, only
    /// this many bytes of its hello count for the handshake.
    pub fn stop_awaiting_cookie(&mut self, hello_bytes: usize) {
        self.awaits_cookie = false;
        self.handshake_bytes = hello_bytes;
    }

    /// Answer the ClientHello that was read last with this cookie, and forget the hello. Nothing sends the
    /// answer again (RFC 6347, section 3.2.1): a client that has lost it sends its hello again, which has an
    /// answer of its own.
    pub fn send_verify_request(&mut self, cookie: Cookie) -> Result<(), Error> {
        let seq = self.handshakes.accepted();
        let request = verify_request(seq, cookie);
        let sent = self.create_record(ContentType::Handshake, 0, |record| {
            record.extend_from_slice(&request);
        });
        self.forget_hello();
        match sent {
            // Like one that is lost.
            Err(Error::TransmitQueueFull) => Ok(()),
            sent => sent,
        }
    }

    /// Tell the client why the ClientHello that was read last is refused, and forget the hello.
    pub fn refuse_hello(&mut self, error: &SecurityError) {
        let alert = refuse_hello(error, self.records.next_plain());
        self.queue_tx.push_answer(&alert, &self.config);
        self.forget_hello();
    }

    fn forget_hello(&mut self) {
        // The next hello with the cookie has the next number. Neither this hello nor its answer is in the
        // transcript (RFC 6347, section 4.2.1). None has the last number, see `begin_with_hello`.
        let seq = self.handshakes.accepted();
        self.transcript = Transcript::new();
        self.continue_after_verify_requests(seq.saturating_add(1));
    }

    pub fn awaits_cookie(&self) -> bool {
        self.awaits_cookie
    }

    /// The next record is the answer to the ClientHello that has come, so it has its number (RFC 6347,
    /// section 4.2.1).
    pub fn answer_client_hello(&mut self) {
        self.records.answer_as(self.hello_number);
    }

    /// Take the handshake messages in a record, or parts of them. What is after the last that can be read
    /// is dropped.
    fn take_fragments(
        &mut self,
        number: Sequence,
        mut content: &[u8],
        now: Instant,
    ) -> Result<(), Error> {
        while let Some((fragment, rest)) = Fragment::split(content) {
            content = rest;
            self.take_fragment(number, &fragment, now)?;
        }
        Ok(())
    }

    fn take_fragment(
        &mut self,
        number: Sequence,
        fragment: &Fragment<'_>,
        now: Instant,
    ) -> Result<(), Error> {
        let epoch = number.epoch;
        let msg_type = MessageType::from_u8(fragment.kind);
        // So is this, but a peer that has not got our last flight still asks for it with an old message.
        let is_new = self.handshakes.is_new(fragment.seq);
        if self.have_both_closed() && is_new {
            return Ok(());
        }
        if self.release_app_data && self.asks_to_renegotiate(msg_type, fragment) {
            // Nothing in plaintext gets here any more. Nothing of this is kept, and what begins it stands
            // for all of it.
            self.owes_no_renegotiation |= fragment.offset == 0;
            return Ok(());
        }
        if msg_type == MessageType::HelloRequest {
            // It is no part of a handshake, and may be ignored (RFC 5246, section 7.4.1.1).
            return Ok(());
        }
        if self.is_client && msg_type == MessageType::HelloVerifyRequest && epoch == 0 {
            return self.take_verify_request(number.sequence_number, fragment);
        }
        if self.awaits_cookie && !self.begin_with_hello(fragment) {
            return Ok(());
        }
        let is_awaited = self.handshakes.awaits(fragment.seq);
        match self.handshakes.insert(epoch, fragment)? {
            Seen::Old if self.asks_for_flight(epoch, fragment) => self.flight_resend_on_dupe(),
            // No message begins or belongs to another handshake but those above.
            Seen::Kept if self.release_app_data => Err(Error::RenegotiationAttempt),
            Seen::Kept if msg_type == MessageType::ClientHello && is_awaited => {
                if !self.is_client {
                    // Our answer has the number of the record, whatever else is in that.
                    self.hello_number = number.sequence_number;
                    self.timers.start_handshake(now);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Whether this is of the message with which the peer begins another handshake (RFC 5246, sections
    /// 7.4.1.1 and 7.4.1.2). A part that cannot be right is not.
    fn asks_to_renegotiate(&self, msg_type: MessageType, fragment: &Fragment<'_>) -> bool {
        let first = match self.is_client {
            true => MessageType::HelloRequest,
            false => MessageType::ClientHello,
        };
        msg_type == first && fragment.is_sound()
    }

    /// Tell a peer that has asked for a renegotiation that there is none. The session goes on (RFC 5246,
    /// section 7.2.2, and RFC 7925, section 17).
    ///
    /// It only goes when nothing else waits, so however often the peer asks, one is there at most.
    fn send_no_renegotiation(&mut self) {
        if !self.owes_no_renegotiation || !self.queue_tx.is_empty() {
            return;
        }
        self.owes_no_renegotiation = false;
        if self.has_closed || self.has_ended {
            return;
        }
        let told = self.create_record(ContentType::Alert, 1, |body| {
            body.push(WARNING);
            body.push(NO_RENEGOTIATION);
        });
        if let Err(error) = told {
            // Like one that is lost.
            debug!(
                "The peer is not told that there is no renegotiation: {}",
                error
            );
        }
    }

    /// Take a HelloVerifyRequest, or a part of one, whatever its number.
    ///
    /// Only what is newest is kept. After the ServerHello all are ignored. One has the record number of
    /// the hello that it answers (RFC 6347, section 4.2.1), so one for a hello before our last is dropped.
    fn take_verify_request(
        &mut self,
        record_number: u64,
        fragment: &Fragment<'_>,
    ) -> Result<(), Error> {
        let Some(requests) = &mut self.verify_requests else {
            return Ok(());
        };
        if fragment.total > HelloVerifyRequest::MAX_LEN || record_number < self.hello_from {
            return Ok(());
        }
        if !requests.awaits(fragment.seq) {
            requests.start_at(fragment.seq);
        }
        requests.insert(0, fragment).map(|_| ())
    }

    /// The HelloVerifyRequest that has come, once it is whole. One that cannot be read is dropped.
    pub fn next_verify_request(&mut self) -> Option<HelloVerifyRequest> {
        let requests = self.verify_requests.as_mut()?;
        let request = match HelloVerifyRequest::parse(&requests.peek()?.body) {
            Ok(([], request)) => Some(request),
            _ => None,
        };
        requests.discard();
        request
    }

    /// Take no HelloVerifyRequest from now on, as the ServerHello has come.
    pub fn ignore_verify_requests(&mut self) {
        self.verify_requests = None;
    }

    /// Whether a fragment that has come before says that the peer waits for our flight.
    ///
    /// It sends its own again then, and only the first fragment of the last message counts.
    fn asks_for_flight(&self, epoch: u16, fragment: &Fragment<'_>) -> bool {
        let msg_type = MessageType::from_u8(fragment.kind);
        let ends_flight = matches!(
            msg_type,
            MessageType::ClientHello           // flights 1 and 3
                | MessageType::ServerHelloDone // flight 4
                | MessageType::Finished // flights 5 and 6
        );
        // After the handshake only the peer itself can ask for our last flight, as long as it may not
        // have it (RFC 6347, section 4.2.4).
        let may_ask = !self.release_app_data || epoch > 0 && msg_type == MessageType::Finished;
        fragment.offset == 0 && ends_flight && may_ask
    }

    /// True if the current flight goes again because the peer has not answered it in time.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<bool, Error> {
        if let Timeout::Armed(deadline) = self.flight_dupe_timeout
            && now >= deadline
        {
            self.flight_dupe_timeout = Timeout::Disabled;
        }
        if let Timeout::Armed(deadline) = self.last_flight_ends
            && now >= deadline
        {
            self.end_last_flight();
        }
        let is_late = self
            .timers
            .handle_timeout(now, &mut self.rng)
            .map_err(Error::Timeout)?;
        if is_late {
            self.flight_resend("flight timeout")?;
            self.flight_dupe_timeout = Timeout::Unarmed;
        }

        Ok(is_late)
    }

    /// The next message is the Finished of a client with a pre-shared key, whether we know its identity or
    /// not.
    pub fn await_psk_finished(&mut self) {
        self.psk_finished = PskFinished::Awaited;
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8], now: Instant) -> Output<'a> {
        let buf = match self.poll_app_data(buf) {
            PollOutput::Data(p) => return Output::ApplicationData(p),
            PollOutput::BufferTooSmall { needed } => return Output::BufferTooSmall { needed },
            PollOutput::None(b) => b,
        };

        self.send_no_renegotiation();
        match self.poll_packet_tx(buf) {
            PollOutput::Data(p) => {
                if self.is_client {
                    self.timers.start_handshake(now);
                }
                self.timers.flight_sent(now);
                if self.flight_dupe_timeout == Timeout::Unarmed {
                    let quiet = self.timers.quiet_time();
                    self.flight_dupe_timeout = Timeout::Armed(deadline(now, quiet));
                }
                return Output::Packet(p);
            }
            PollOutput::BufferTooSmall { needed } => return Output::BufferTooSmall { needed },
            PollOutput::None(_) => {}
        }

        if self.close_notify_received && !self.close_notify_reported {
            self.close_notify_reported = true;
            return Output::CloseNotify;
        }

        if self.is_new_handshake_due() {
            self.new_handshake_reported = true;
            return Output::NewHandshakeDue;
        }

        let next_timeout = self.poll_timeout(now);

        Output::Timeout(next_timeout)
    }

    fn poll_app_data<'a>(&mut self, buf: &'a mut [u8]) -> PollOutput<'a> {
        if !self.release_app_data {
            return PollOutput::None(buf);
        }

        let Some(data) = self.app_data.pop_front() else {
            return PollOutput::None(buf);
        };
        let len = data.len();

        if len > buf.len() {
            self.app_data.push_front(data);
            return PollOutput::BufferTooSmall { needed: len };
        }

        buf[..len].copy_from_slice(&data);
        self.push_buffer(data);

        PollOutput::Data(&buf[..len])
    }

    fn poll_packet_tx<'a>(&mut self, buf: &'a mut [u8]) -> PollOutput<'a> {
        let Some(p) = self.queue_tx.front() else {
            return PollOutput::None(buf);
        };

        if p.len() > buf.len() {
            return PollOutput::BufferTooSmall { needed: p.len() };
        }

        let p = self
            .queue_tx
            .pop_front()
            .expect("queue front checked above");
        self.has_changed_cipher_spec |= has_record_of(&p, ContentType::ChangeCipherSpec);
        let len = p.len();
        buf[..len].copy_from_slice(&p);

        PollOutput::Data(&buf[..len])
    }

    fn poll_timeout(&self, now: Instant) -> Instant {
        if self.flight.is_due() {
            // It waits for room, and the queue is empty now.
            return now;
        }
        let timeout = self.timers.poll_timeout(now);
        match self.flight_dupe_timeout {
            Timeout::Armed(deadline) => timeout.min(deadline),
            _ => timeout,
        }
    }

    pub fn flight_begin(&mut self, flight_no: u8) {
        debug!("Begin flight {}", flight_no);
        self.timers.begin_flight(&mut self.rng);
        self.flight.clear();
        self.flight_no = flight_no;
        // Hellos are not cut smaller: see `flight_resend`.
        let resends = match flight_no {
            ..=LAST_HELLO_FLIGHT => 0,
            _ => self.timers.resends(),
        };
        self.queue_tx.begin_flight(resends, &self.config);
        self.flight_dupe_timeout = Timeout::Disabled;
        // A server that awaits the Finished only gets to its next flight with the right one, and no record
        // after that can be a wrong one.
        self.psk_finished = PskFinished::NotExpected;
    }

    /// Send another flight in place of the current one, with its timer and what is left of its retries.
    pub fn flight_replace(&mut self) {
        self.queue_tx.clear();
        self.flight.clear();
    }

    /// The handshake is over, so nothing goes again by itself.
    ///
    /// Whoever has got the last flight does not need its own any more. Whoever has sent it does not know whether
    /// the peer has it. That is the server, or the client if it goes on with a session (RFC 6347, section 4.2.4).
    pub fn flight_stop_resend_timers(&mut self, sent_last: bool, now: Instant) {
        debug!("Stop connect and flight timeouts");
        self.timers.stop();
        // The last flight only goes when the peer asks for it, and what was lost before says nothing of when.
        self.timers.forget_loss();
        if sent_last {
            self.last_flight_ends = Timeout::Armed(deadline(now, LAST_FLIGHT_TIME));
        } else {
            self.end_last_flight();
        }
    }

    /// Nobody asks for our flight any more: it was not the last, the peer had the time to ask, or the session is over.
    fn end_last_flight(&mut self) {
        self.flight.clear();
        self.flight_dupe_timeout = Timeout::Disabled;
        self.last_flight_ends = Timeout::Disabled;
        self.forget_keys();
    }

    fn flight_resend_on_dupe(&mut self) -> Result<(), Error> {
        // What comes again soon after our flight has gone again asks for the same.
        if self.flight_dupe_timeout != Timeout::Disabled || self.flight.is_empty() {
            return Ok(());
        }

        // It goes again however often it has gone by itself (RFC 6347, section 4.2.4). Each time it is quiet for
        // longer, so who asks without an end gets few answers.
        if !self.timers.answer_repeat(&mut self.rng) {
            return Ok(());
        }

        self.flight_resend("dupe triggers resend")?;
        self.flight_dupe_timeout = Timeout::Unarmed;
        Ok(())
    }

    fn flight_resend(&mut self, reason: &str) -> Result<(), Error> {
        debug!("Resending flight due to {}", reason);

        if !self.release_app_data {
            // What is still there is of the same flight.
            self.queue_tx.clear();
        }
        // A server that keeps nothing before it has checked the cookie cannot put a ClientHello together,
        // so that is never cut smaller.
        let can_be_smaller = self.flight_no > LAST_HELLO_FLIGHT;
        let has_gone = !self.flight.is_due();
        self.queue_tx.count_resend(&self.config, can_be_smaller);
        self.flight.send_again();
        loop {
            match self.send_flight() {
                Err(Error::CryptoError(CryptoError::SendSequenceNumberExhausted { epoch: 0 }))
                    if has_gone =>
                {
                    // Like one that is lost.
                    self.flight.mark_lost(0);
                }
                result => return result,
            }
        }
    }

    /// Make the datagrams with what is due of our flight.
    ///
    /// The states call this once they wait for the peer. It is not left to [`Self::poll_output`], as that
    /// cannot return an error.
    pub fn send_flight(&mut self) -> Result<(), Error> {
        self.queue_tx.send(
            &mut self.flight,
            &mut self.records,
            &self.config,
            &mut self.rng,
            &mut self.buffers_free,
            &mut |_, _| {},
        )
    }

    /// Whether the awaited handshake message is whole, whatever its type.
    pub fn has_awaited_handshake(&self) -> bool {
        self.handshakes.peek().is_some()
    }

    /// Whether the awaited handshake message is whole, and of this type.
    pub fn has_complete_handshake(&self, wanted: MessageType) -> bool {
        let message = self.handshakes.peek();
        message.is_some_and(|message| message.kind == wanted.as_u8())
    }

    /// The awaited handshake message, once it is whole. Its body goes to `body`.
    ///
    /// It is added to the transcript. One of another type ends the handshake. One that cannot be read ends
    /// it if the peer has protected it. If not, somebody else may have sent it: it is dropped, and the
    /// same number is awaited again.
    pub fn next_handshake<M: Message>(&mut self, body: &mut Buf) -> Result<Option<M>, Error> {
        let Some(message) = self.handshakes.peek() else {
            return Ok(None);
        };
        if message.kind != M::TYPE.as_u8() {
            return Err(self.refuse_other_type(M::TYPE));
        }
        let form = Form {
            cipher_suite: self.cipher_suite,
            has_raw_public_key: self.crypto_context.peer_has_raw_public_key(),
        };
        match M::read_whole(&message.body, form) {
            Ok(message) => {
                self.accept_handshake(M::TYPE, body);
                Ok(Some(message))
            }
            Err(error) => {
                debug!("Discarding {:?}: {error}", M::TYPE);
                self.refuse_form().map(|()| None)
            }
        }
    }

    // These three are not in `next_handshake`, as there is one of that for each type.

    #[inline(never)]
    fn refuse_other_type(&self, _wanted: MessageType) -> Error {
        debug!(
            "Expected {_wanted:?} and got {:?}",
            self.handshakes
                .peek()
                .map(|message| MessageType::from_u8(message.kind))
        );
        Error::UnexpectedMessage(crate::UnexpectedMessageError::HandshakeOutOfOrder)
    }

    #[inline(never)]
    fn refuse_form(&mut self) -> Result<(), Error> {
        if self.peer_encryption_enabled {
            return Err(Error::UnexpectedMessage(
                crate::UnexpectedMessageError::MalformedHandshake,
            ));
        }
        self.handshakes.discard();
        Ok(())
    }

    #[inline(never)]
    fn accept_handshake(&mut self, msg_type: MessageType, body: &mut Buf) {
        let message = self.handshakes.accept();
        // As if it had come in one fragment (RFC 6347, section 4.2.6).
        let header = Header::of_whole(msg_type, message.seq, message.body.len());
        *body = message.body;
        self.transcript.add(&header.to_bytes());
        self.transcript.add(body);
    }

    /// A profile for SRTP was agreed on.
    pub fn use_srtp(&mut self) {
        self.has_srtp = true;
    }

    /// Whether the peer protects what comes next, if there are keys.
    pub fn has_change_cipher_spec(&self) -> bool {
        self.has_change_cipher_spec
    }

    /// Send a record that never goes again. It goes after our flight.
    pub fn create_record<F>(
        &mut self,
        content_type: ContentType,
        epoch: u16,
        f: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf),
    {
        self.send_flight()?;

        let mut fragment = self.buffers_free.pop();
        f(&mut fragment);

        // With SRTP a datagram has one record of application data at most (RFC 5764, section 4.1).
        let is_only_one = self.has_srtp && content_type == ContentType::ApplicationData;
        let can_append = self.queue_tx.back().is_some_and(|datagram| {
            if is_only_one && has_record(datagram, content_type) {
                return false;
            }
            let room = self.config.mtu().saturating_sub(datagram.len());
            let most = self.records.max_content(epoch, room);
            most.is_some_and(|most| fragment.len() <= most)
        });
        if !can_append && self.queue_tx.len() >= self.config.max_queue_tx() {
            return Err(self.queue_tx.full(&self.config));
        }

        if can_append {
            let datagram = self.queue_tx.back_mut().expect("there is one to append to");
            self.records
                .seal(epoch, content_type, &[&fragment], &mut self.rng, datagram)?;
        } else {
            let mut datagram = self.buffers_free.pop();
            self.records.seal(
                epoch,
                content_type,
                &[&fragment],
                &mut self.rng,
                &mut datagram,
            )?;
            self.queue_tx.push_back(datagram);
        }

        self.buffers_free.push(fragment);

        Ok(())
    }

    /// Add our ChangeCipherSpec to the flight.
    pub fn create_change_cipher_spec(&mut self) {
        self.flight.push_change_cipher_spec();
    }

    /// Create a ClientHello, with which the handshake begins anew.
    ///
    /// The hellos before it and their answers are not in the transcript (RFC 6347, section 4.2.1). The
    /// answer has its number (section 4.2.2).
    pub fn create_client_hello<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        self.transcript = Transcript::new();
        self.hello_from = self.records.next_plain().sequence_number;
        self.handshakes.start_at(self.next_handshake_seq_no);
        self.create_handshake(MessageType::ClientHello, f)
    }

    /// Add a handshake message to our flight and to the transcript.
    pub fn create_handshake<F>(&mut self, msg_type: MessageType, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        let mut body = self.buffers_free.pop();
        f(&mut body, self)?;

        let message_seq = self.next_handshake_seq_no;
        self.next_handshake_seq_no = message_seq.checked_add(1).ok_or(Error::InvalidState(
            crate::InvalidStateError::NoHandshakeNumberLeft,
        ))?;
        // As if it went in one fragment (RFC 6347, section 4.2.6).
        let header = Header::of_whole(msg_type, message_seq, body.len());
        self.transcript.add(&header.to_bytes());
        self.transcript.add(&body);

        self.flight
            .push(msg_type.epoch(), msg_type.as_u8(), message_seq, &body);
        self.buffers_free.push(body);
        Ok(())
    }

    /// The handshake is over: release application data from the incoming queue
    pub fn release_application_data(&mut self) {
        // Finished was the last that needed it.
        self.transcript.keep(&[]);
        self.records.read_only_alerts_in_plaintext();
        self.rng.renew();
        self.release_app_data = true;
    }

    /// Take the oldest alert of the peer that nobody has taken.
    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.alerts.pop()
    }

    /// Whether a close_notify alert has been received from the peer.
    pub fn close_notify_received(&self) -> bool {
        self.close_notify_received
    }

    /// Whether we have sent as many records as our key is for, and nobody has been told (RFC 9325,
    /// section 4.4). Once the session has ended there is no key.
    fn is_new_handshake_due(&self) -> bool {
        self.release_app_data
            && !self.has_closed
            && !self.new_handshake_reported
            && self.records.sent(1) >= self.most_to_send()
    }

    /// The limit of the suite, or less if the configuration says so.
    fn most_to_send(&self) -> u64 {
        let limit = self.cipher_suite.map_or(u64::MAX, encryption_limit);
        self.config.aead_encryption_limit().min(limit)
    }

    fn have_both_closed(&self) -> bool {
        self.has_closed && self.close_notify_received
    }

    /// Whether a received close_notify still needs to be surfaced.
    pub fn close_notify_pending(&self) -> bool {
        self.close_notify_received && !self.close_notify_reported
    }

    /// Whether close-related output remains to be polled.
    pub fn has_pending_close_output(&self) -> bool {
        !self.queue_tx.is_empty() || self.close_notify_pending()
    }

    /// The most data for a record of at most this size (RFC 6347, section 4.1.1.1). `None` without keys, or if not
    /// even an empty one fits.
    pub fn max_data_in(&self, datagram: usize) -> Option<usize> {
        let most = self.records.max_content(1, datagram)?;
        Some(most.min(self.most_data()))
    }

    /// Our datagrams have at most this size from now on. What has gone of a handshake was too large if this is less,
    /// so it goes again at once (RFC 6347, section 4.1.1.1). A ClientHello does not: see [`Self::flight_resend`].
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        let is_less = mtu < self.config.mtu();
        self.config = Arc::new(self.config.with_mtu(mtu)?);
        let is_in_handshake = !self.release_app_data && !self.has_ended;
        if is_less && is_in_handshake && self.flight_no > LAST_HELLO_FLIGHT {
            self.queue_tx.clear();
            self.flight.send_again();
            return match self.send_flight() {
                // The rest goes once there is room.
                Err(Error::TransmitQueueFull) => Ok(()),
                sent => sent,
            };
        }
        Ok(())
    }

    /// The two have agreed on a size for the records (RFC 6066, section 4).
    pub fn agree_on(&mut self, size: MaxFragmentLength) {
        self.records.agree_on(size);
    }

    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.records.agreed_size()
    }

    /// The most data of the application for a record. A client keeps to the size that it asks for from the start,
    /// as it does not know yet whether the server agrees.
    pub fn most_data(&self) -> usize {
        let asked = self.config.max_fragment_length();
        let asked = asked.filter(|_| self.is_client);
        asked.map_or(self.records.most_content(), MaxFragmentLength::bytes)
    }

    /// Send what the application gave us before the end of the handshake, in its order. What has no room
    /// stays, which is the error [`Error::TransmitQueueFull`]. What is too large for the client, which a server
    /// did not know before its hello, is left out.
    pub fn send_queued_data(&mut self, queued: &mut Vec<Buf>) -> Result<(), Error> {
        let mut count = 0;
        let mut result = Ok(());
        for data in queued.iter() {
            if data.len() > self.most_data() {
                warn!("Leaving out data that is too large for the records of this session");
                count += 1;
                continue;
            }
            result = self.send_data(data);
            if result.is_err() {
                break;
            }
            count += 1;
        }
        queued.drain(..count);
        result
    }

    pub fn send_data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.create_record(ContentType::ApplicationData, 1, |body| {
            body.extend_from_slice(data);
        })
    }

    /// Discard the data that waits to go out (RFC 5246, section 7.2.1).
    ///
    /// The last flight is no such data. It goes again, if the peer may not have it.
    pub fn discard_pending_writes(&mut self) -> Result<(), Error> {
        if self.queue_tx.is_empty() {
            return Ok(());
        }
        self.queue_tx.clear();
        self.flight_resend("close_notify")
    }

    /// Abort the connection: flush all queued output, retransmission state, and
    /// disable timers so that no further packets are emitted.
    pub fn abort(&mut self) {
        self.queue_tx.clear();
        self.end();
    }

    /// The session is over, and nothing goes any more but what is in the queue.
    fn end(&mut self) {
        self.has_ended = true;
        self.rng.renew();
        // With it the keys go.
        self.end_last_flight();
        self.timers.stop();
    }

    /// Take a buffer that is given back soon with [`Self::push_buffer`].
    ///
    /// A buffer that was used before can be as large as the largest datagram, which a peer that
    /// nobody has authenticated chose. So what is kept goes in a [`Buf::new`].
    pub(crate) fn pop_buffer(&mut self) -> Buf {
        self.buffers_free.pop()
    }

    /// Return a buffer to the buffer pool
    pub(crate) fn push_buffer(&mut self, buf: Buf) {
        self.buffers_free.push(buf);
    }

    /// The cipher suite is known, and so are the hashes that a CertificateVerify can have. From now on
    /// only the state of these hashes is kept, and no message.
    pub fn run_transcript(&mut self, signed: impl IntoIterator<Item = HashAlgorithm>) {
        let suite = self.cipher_suite.map(|suite| suite.hash_algorithm());
        let provider = self.config.crypto_provider().hash_provider;
        self.transcript
            .run(suite.into_iter().chain(signed), provider);
    }

    /// Of the hashes that a CertificateVerify could have, only this one is still needed, if any.
    pub fn keep_transcript(&mut self, signed: Option<HashAlgorithm>) {
        let suite = self.cipher_suite.map(|suite| suite.hash_algorithm());
        let needed: ArrayVec<_, 2> = suite.into_iter().chain(signed).collect();
        self.transcript.keep(&needed);
    }

    /// Each hash of all messages so far.
    pub fn transcript_digests(&self) -> impl Iterator<Item = Digest> {
        self.transcript.digests()
    }

    /// The hash of all messages so far.
    pub fn transcript_digest(&self, algorithm: HashAlgorithm) -> Result<Digest, CryptoError> {
        let digest = self.transcript.digest(algorithm);
        digest.ok_or(CryptoError::UnsupportedHash(algorithm))
    }

    pub fn set_cipher_suite(&mut self, cipher_suite: Dtls12CipherSuite) {
        self.cipher_suite = Some(cipher_suite);
    }

    /// Protect what we send in epoch 1. Read that of the peer after its ChangeCipherSpec.
    pub fn set_keys(&mut self, [client, server]: [Box<dyn Protection>; 2]) -> Result<(), Error> {
        let (ours, theirs) = match self.is_client {
            true => (client, server),
            false => (server, client),
        };
        let limit = self.config.authentication_failure_limit();
        let limit = limit.unwrap_or_else(|| match self.cipher_suite {
            Some(suite) => failure_limit(suite),
            None => 0,
        });
        self.records
            .start_sending(SendEpoch::new(1, u64::MAX, ours))?;
        self.peer_epoch = Some(RecvEpoch::new(1, limit, theirs));
        Ok(())
    }

    /// Decrypt what comes in epoch 1, and take no handshake message of epoch 0 from now on.
    pub fn enable_peer_encryption(&mut self) -> Result<(), Error> {
        debug!("Peer encryption enabled");
        self.peer_encryption_enabled = true;
        if let Some(epoch) = self.peer_epoch.take() {
            self.records.start_reading(epoch)?;
        }
        self.handshakes.raise(1);
        Ok(())
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::dtls12::message::{Finished, ServerHello, ServerHelloDone};

    fn poll_packets(engine: &mut Engine, now: Instant) -> (usize, Instant) {
        let mut packets = 0;
        let mut output = [0; 2048];
        loop {
            match engine.poll_output(&mut output, now) {
                Output::Packet(_) => packets += 1,
                Output::Timeout(deadline) => return (packets, deadline),
                _ => panic!("unexpected engine output"),
            }
        }
    }

    fn try_to_give(engine: &mut Engine, packet: &[u8]) -> Result<(), Error> {
        let mut datagram = engine.begin_datagram(packet).expect("no limit of bytes");
        while engine.take_record(&mut datagram, Instant::now())? {}
        Ok(())
    }

    fn give(engine: &mut Engine, packet: &[u8]) {
        try_to_give(engine, packet).expect("take or drop a packet");
    }

    /// A record of epoch 0.
    fn record(content_type: ContentType, content: &[u8]) -> Vec<u8> {
        let mut record = vec![content_type.as_u8(), 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1];
        record.extend_from_slice(&(content.len() as u16).to_be_bytes());
        record.extend_from_slice(content);
        record
    }

    fn message(msg_type: MessageType, seq: u16, body: &[u8]) -> Vec<u8> {
        let len = body.len() as u8;
        let mut message = vec![msg_type.as_u8(), 0, 0, len];
        message.extend_from_slice(&seq.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0, 0, len]);
        message.extend_from_slice(body);
        message
    }

    fn duplicate_handshake(seq: u16) -> Vec<u8> {
        let done = message(MessageType::ServerHelloDone, seq, &[]);
        record(ContentType::Handshake, &done)
    }

    /// The client sends its Finished again, protected.
    fn repeat_finished(engine: &mut Engine) {
        let finished = message(MessageType::Finished, 2, &[0; 12]);
        engine
            .take_fragments(Sequence::new(1), &finished, Instant::now())
            .expect("take a repeated Finished");
    }

    fn resend_engine(now: Instant) -> Engine {
        let config = Config::builder()
            .dangerously_set_rng_seed(42)
            .build()
            .expect("valid config");
        let mut engine = Engine::new(Arc::new(config), AuthMode::Psk);
        engine.continue_after_verify_requests(3);
        engine.flight_begin(4);
        engine.create_change_cipher_spec();
        engine.send_flight().expect("send a flight");
        assert_eq!(poll_packets(&mut engine, now).0, 1);
        engine.handle_timeout(now).expect("arm flight timer");
        assert_eq!(poll_packets(&mut engine, now).0, 0);
        engine
    }

    #[test]
    fn ordered_datagrams_can_arrive_out_of_order() {
        let now = Instant::now();
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.continue_after_verify_requests(2);
        let later = [duplicate_handshake(3), duplicate_handshake(4)].concat();
        give(&mut engine, &later);
        assert_eq!(poll_packets(&mut engine, now).0, 0);
        assert!(!engine.has_complete_handshake(MessageType::ServerHelloDone));
        give(&mut engine, &duplicate_handshake(2));
        assert_eq!(poll_packets(&mut engine, now).0, 0);

        let mut body = Buf::new();
        for seq in 2..=4 {
            let ServerHelloDone = engine
                .next_handshake(&mut body)
                .expect("reassemble in message order")
                .expect("expected sequence is now available");
            assert_eq!(engine.handshakes.accepted(), seq);
            assert_eq!(poll_packets(&mut engine, now).0, 0);
        }
    }

    /// As the documentation of the configuration says.
    #[test]
    fn a_session_takes_more_forged_records_without_ccm() {
        for suite in Dtls12CipherSuite::supported() {
            let is_ccm = format!("{suite:?}").contains("CCM");
            let expected = if is_ccm { 1 << 32 } else { 1 << 36 };
            assert_eq!(failure_limit(*suite), expected, "{suite:?}");
        }
    }

    /// RFC 9325, section 4.4, and RFC 9147, appendices B.1 and B.3.
    #[test]
    fn a_new_handshake_is_due_at_the_limit_of_the_suite_or_the_lower_setting() {
        for suite in Dtls12CipherSuite::supported() {
            let name = format!("{suite:?}");
            let limit = match () {
                () if name.contains("GCM") => 23_726_566,
                () if name.contains("CCM") => 1 << 23,
                () => u64::MAX,
            };
            for setting in [1, 1 << 23, 23_726_566, u64::MAX] {
                let config = Config::builder().aead_encryption_limit(setting).build();
                let mut engine = Engine::new(Arc::new(config.expect("config")), AuthMode::Psk);
                engine.set_cipher_suite(*suite);
                assert_eq!(engine.most_to_send(), setting.min(limit), "{name}");
            }
        }
    }

    /// RFC 6347, section 4.2.1.
    #[test]
    fn nothing_of_a_handshake_is_kept_before_the_cookie() {
        let mut ciphertext = record(ContentType::Handshake, &[7; 300]);
        ciphertext[4] = 1;
        let change = record(ContentType::ChangeCipherSpec, &[1]);
        for awaits_cookie in [true, false] {
            let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
            engine.set_client(false);
            if !awaits_cookie {
                engine.stop_awaiting_cookie(0);
            }
            give(&mut engine, &ciphertext);
            give(&mut engine, &change);
            assert_eq!(engine.waiting.is_none(), awaits_cookie);
            assert_eq!(engine.has_change_cipher_spec(), !awaits_cookie);
        }
    }

    /// The messages may come before what waits for its keys, or after it.
    #[test]
    fn what_waits_for_its_keys_makes_way_for_messages() {
        const LIMIT: usize = 4000;
        let config = Config::builder().max_queue_rx_bytes(LIMIT).build();
        let mut engine = Engine::new(Arc::new(config.expect("valid config")), AuthMode::Psk);
        let mut ciphertext = record(ContentType::Handshake, &[7; 3000]);
        ciphertext[4] = 1;
        give(&mut engine, &ciphertext);
        for seq in 1..=8 {
            let used = engine.handshakes.memory();
            let waiting = engine.waiting.as_ref().map_or(0, Buf::memory);
            assert!(used + waiting <= LIMIT, "{used} and {waiting}");
            assert_eq!(waiting > 0, used < 1000, "{used} and {waiting}");
            let later = message(MessageType::ServerHelloDone, seq, &[0; 200]);
            give(&mut engine, &record(ContentType::Handshake, &later));
        }
        assert!(engine.waiting.is_none());
    }

    #[test]
    fn duplicate_resend_restarts_backoff_and_suppresses_other_old_messages() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        let initial_deadline = poll_packets(&mut engine, now).1;
        let resend_at = initial_deadline - Duration::from_millis(1);
        engine.handle_timeout(resend_at).expect("advance time");
        assert_eq!(poll_packets(&mut engine, resend_at).0, 0);

        give(&mut engine, &duplicate_handshake(1));
        let (packets, deadline) = poll_packets(&mut engine, resend_at);
        assert_eq!(packets, 1);
        assert_eq!(deadline, resend_at + engine.timers.rto());
        engine
            .handle_timeout(resend_at)
            .expect("resend backoff remains armed");
        assert_eq!(poll_packets(&mut engine, resend_at), (0, deadline));
        assert!(deadline > initial_deadline + Duration::from_secs(1));

        for seq in [1, 2, 1, 2] {
            give(&mut engine, &duplicate_handshake(seq));
            assert_eq!(poll_packets(&mut engine, resend_at), (0, deadline));
        }
        engine
            .handle_timeout(initial_deadline)
            .expect("old deadline is cancelled");
        assert_eq!(poll_packets(&mut engine, initial_deadline), (0, deadline));
        engine
            .handle_timeout(deadline)
            .expect("retry at new deadline");
        let (packets, next_deadline) = poll_packets(&mut engine, deadline);
        assert_eq!(packets, 1);
        assert!(next_deadline - deadline > deadline - resend_at);
        give(&mut engine, &duplicate_handshake(2));
        assert_eq!(poll_packets(&mut engine, deadline), (0, next_deadline));

        engine.flight_begin(6);
        engine.create_change_cipher_spec();
        engine.send_flight().expect("send another flight");
        assert_eq!(poll_packets(&mut engine, deadline).0, 1);
        give(&mut engine, &duplicate_handshake(2));
        assert_eq!(poll_packets(&mut engine, deadline).0, 1);
    }

    #[test]
    fn final_flight_duplicates_back_off_without_periodic_retransmissions() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        engine.flight_stop_resend_timers(true, now);
        engine.release_application_data();
        poll_packets(&mut engine, now);

        repeat_finished(&mut engine);
        let (packets, deadline) = poll_packets(&mut engine, now);
        assert_eq!(packets, 1);
        assert_eq!(deadline, now + engine.timers.quiet_time());
        engine
            .handle_timeout(now)
            .expect("final-flight cooldown remains armed");
        assert_eq!(poll_packets(&mut engine, now), (0, deadline));
        assert!(deadline < now + Duration::from_secs(10));
        repeat_finished(&mut engine);
        assert_eq!(poll_packets(&mut engine, now), (0, deadline));

        engine.handle_timeout(deadline).expect("expire cooldown");
        assert_eq!(poll_packets(&mut engine, deadline).0, 0);
        repeat_finished(&mut engine);
        let (packets, next_deadline) = poll_packets(&mut engine, deadline);
        assert_eq!(packets, 1);
        assert_eq!(next_deadline, deadline + engine.timers.quiet_time());
        engine
            .handle_timeout(deadline)
            .expect("longer cooldown remains armed");
        assert_eq!(poll_packets(&mut engine, deadline), (0, next_deadline));
        assert!(next_deadline - deadline > deadline - now);
    }

    #[test]
    fn only_a_protected_finished_asks_for_the_last_flight() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        engine.flight_stop_resend_timers(true, now);
        engine.release_application_data();
        let finished = message(MessageType::Finished, 2, &[0; 12]);
        give(&mut engine, &record(ContentType::Handshake, &finished));
        give(&mut engine, &duplicate_handshake(2));
        let key_exchange = message(MessageType::ClientKeyExchange, 1, &[0; 12]);
        engine
            .take_fragments(Sequence::new(1), &key_exchange, now)
            .expect("take a repeated message");
        assert_eq!(poll_packets(&mut engine, now).0, 0);

        repeat_finished(&mut engine);
        assert_eq!(poll_packets(&mut engine, now).0, 1);
    }

    /// Of a repeated message, the first fragment asks for our flight and the others do not.
    #[test]
    fn a_repeated_message_asks_for_our_flight_once() {
        let now = Instant::now();
        let fragment = |offset: u8| {
            let mut fragment = message(MessageType::ClientHello, 1, &[0; 10]);
            fragment[3] = 20;
            fragment[8] = offset;
            record(ContentType::Handshake, &fragment)
        };
        let mut engine = resend_engine(now);
        give(&mut engine, &fragment(10));
        assert_eq!(poll_packets(&mut engine, now).0, 0);
        give(&mut engine, &fragment(0));
        assert_eq!(poll_packets(&mut engine, now).0, 1);
    }

    #[test]
    fn only_the_last_message_of_a_flight_asks_for_ours() {
        let now = Instant::now();
        for kind in 1..=u8::MAX {
            let mut engine = resend_engine(now);
            let kind = MessageType::from_u8(kind);
            give(
                &mut engine,
                &record(ContentType::Handshake, &message(kind, 0, &[0])),
            );
            let ends_flight = [
                MessageType::ClientHello,
                MessageType::ServerHelloDone,
                MessageType::Finished,
            ]
            .contains(&kind);
            let packets = poll_packets(&mut engine, now).0;
            assert_eq!(packets, usize::from(ends_flight), "{kind:?}");
        }
    }

    #[test]
    fn a_malformed_change_cipher_spec_does_not_count() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        for body in [&[][..], &[0], &[2], &[1, 1], &[1; 500]] {
            give(&mut engine, &record(ContentType::ChangeCipherSpec, body));
            assert!(!engine.has_change_cipher_spec(), "{body:?}");
        }
        give(&mut engine, &record(ContentType::ChangeCipherSpec, &[1]));
        assert!(engine.has_change_cipher_spec());
    }

    #[test]
    fn a_plaintext_message_that_cannot_be_read_is_as_if_it_never_came() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        let done = MessageType::ServerHelloDone;
        let mut body = Buf::new();
        let wrong = record(ContentType::Handshake, &message(done, 0, &[1, 2]));
        give(&mut engine, &wrong);
        assert!(engine.next_handshake::<ServerHelloDone>(&mut body) == Ok(None));
        assert!(matches!(&engine.transcript, Transcript::Text(text) if text.is_empty()));

        give(&mut engine, &duplicate_handshake(0));
        assert!(engine.next_handshake(&mut body) == Ok(Some(ServerHelloDone)));
        let whole = message(done, 0, &[]);
        assert!(matches!(&engine.transcript, Transcript::Text(text) if **text == whole[..]));
    }

    #[test]
    fn a_protected_message_that_cannot_be_read_is_an_error() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.enable_peer_encryption().expect("a new epoch");
        let done = MessageType::ServerHelloDone;
        engine
            .take_fragments(Sequence::new(1), &message(done, 0, &[1, 2]), Instant::now())
            .expect("it is whole");
        assert!(matches!(
            engine.next_handshake::<ServerHelloDone>(&mut Buf::new()),
            Err(Error::UnexpectedMessage(
                crate::UnexpectedMessageError::MalformedHandshake
            ))
        ));
    }

    #[test]
    fn a_message_of_another_type_is_an_error_and_a_hello_request_is_ignored() {
        let done = MessageType::ServerHelloDone;
        let verify = MessageType::HelloVerifyRequest;
        for (is_client, seq, other) in [(true, 0, done), (false, 1, verify)] {
            let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
            engine.set_client(is_client);
            engine.stop_awaiting_cookie(0);
            engine.handshakes.start_at(seq);
            let request = message(MessageType::HelloRequest, seq, &[]);
            give(&mut engine, &record(ContentType::Handshake, &request));
            let mut body = Buf::new();
            assert!(engine.next_handshake::<ServerHello>(&mut body) == Ok(None));
            let other = message(other, seq, &[]);
            give(&mut engine, &record(ContentType::Handshake, &other));
            assert!(matches!(
                engine.next_handshake::<ServerHello>(&mut body),
                Err(Error::UnexpectedMessage(
                    crate::UnexpectedMessageError::HandshakeOutOfOrder
                ))
            ));
        }
    }

    #[test]
    fn a_protected_verify_request_is_an_error() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.set_client(true);
        engine.handshakes.start_at(1);
        engine.enable_peer_encryption().expect("a new epoch");
        let request = message(MessageType::HelloVerifyRequest, 1, &[]);
        engine
            .take_fragments(Sequence::new(1), &request, Instant::now())
            .expect("it is whole");
        assert!(matches!(
            engine.next_handshake::<Finished>(&mut Buf::new()),
            Err(Error::UnexpectedMessage(
                crate::UnexpectedMessageError::HandshakeOutOfOrder
            ))
        ));
    }

    /// Each hello without a cookie takes a number of both sides.
    #[test]
    fn the_numbers_of_messages_do_not_overflow() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.continue_after_verify_requests(u16::MAX - 1);
        let mut send = || engine.create_handshake(MessageType::HelloVerifyRequest, |_, _| Ok(()));
        assert_eq!(send(), Ok(()));
        let error = crate::InvalidStateError::NoHandshakeNumberLeft;
        assert_eq!(send(), Err(Error::InvalidState(error)));
    }

    /// RFC 6347, section 4.1.1.1. A ClientHello stays as it is, or a server that keeps nothing before the
    /// cookie could not read it.
    #[test]
    fn a_flight_is_cut_smaller_after_two_resends_but_no_hello() {
        const WHOLE: usize = 13 + 12 + 900;
        for (flight_no, smaller) in [(1, WHOLE), (3, WHOLE), (4, 508), (5, 508)] {
            let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
            engine.flight_begin(flight_no);
            engine.flight.push(0, 1, 0, &[7; 900]);
            engine.send_flight().expect("send it");
            for largest in [WHOLE, WHOLE, WHOLE, smaller, smaller] {
                let sizes = engine.queue_tx.iter().map(|datagram| datagram.len());
                assert_eq!(sizes.max(), Some(largest), "{flight_no}");
                engine.flight_resend("test").expect("send it again");
            }
        }
    }

    /// RFC 6347, section 4.2.4.1, has the wait go on from one flight to the next, and with it goes what is known of
    /// the path.
    #[test]
    fn a_flight_after_hellos_without_an_answer_is_cut_smaller() {
        const WHOLE: usize = 13 + 12 + 900;
        for (flight_no, resends, largest) in [
            (5, 0, WHOLE),
            (5, 2, WHOLE),
            (5, 3, 508),
            (5, 4, 508),
            (3, 4, WHOLE),
        ] {
            let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
            let mut now = Instant::now();
            engine.flight_begin(1);
            engine.flight.push(0, 1, 0, &[7; 900]);
            engine.send_flight().expect("send it");
            for _ in 0..resends {
                now = poll_packets(&mut engine, now).1;
                assert_eq!(engine.handle_timeout(now), Ok(true));
            }
            poll_packets(&mut engine, now);
            engine.flight_begin(flight_no);
            engine.flight.push(0, 1, 1, &[7; 900]);
            engine.send_flight().expect("send the next one");
            let sizes = engine.queue_tx.iter().map(|datagram| datagram.len());
            assert_eq!(sizes.max(), Some(largest), "{flight_no}, {resends}");
        }
    }

    #[test]
    fn duplicate_cooldown_starts_when_resend_is_emitted() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        engine.flight_stop_resend_timers(true, now);
        engine.release_application_data();
        repeat_finished(&mut engine);
        assert!(matches!(
            engine.poll_output(&mut [], now),
            Output::BufferTooSmall { .. }
        ));

        let emitted_at = now + Duration::from_secs(10);
        engine
            .handle_timeout(emitted_at)
            .expect("unsent resend has no cooldown");
        assert_eq!(engine.flight_dupe_timeout, Timeout::Unarmed);
        let (packets, deadline) = poll_packets(&mut engine, emitted_at);
        assert_eq!(packets, 1);
        assert_eq!(deadline, emitted_at + engine.timers.quiet_time());
        repeat_finished(&mut engine);
        assert_eq!(poll_packets(&mut engine, emitted_at), (0, deadline));
    }

    /// Without a number for its ChangeCipherSpec, the peer cannot read the rest (RFC 6347, section 4.1).
    #[test]
    fn a_flight_that_has_never_gone_is_not_lost() {
        let config = |max_queue_tx| {
            let config = Config::builder().max_queue_tx(max_queue_tx).build();
            Arc::new(config.expect("valid config"))
        };
        let mut engine = Engine::new(config(0), AuthMode::Psk);
        engine.records.answer_as(1 << 48);
        engine.flight_begin(6);
        engine.create_change_cipher_spec();
        assert_eq!(engine.send_flight(), Err(Error::TransmitQueueFull));
        engine.config = config(10);
        let exhausted = CryptoError::SendSequenceNumberExhausted { epoch: 0 };
        assert_eq!(engine.flight_resend("a test"), Err(exhausted.into()));
    }

    #[test]
    fn timing_resend_queue_failure_is_fatal() {
        let now = Instant::now();
        let config = Arc::new(
            Config::builder()
                .dangerously_set_rng_seed(42)
                .build()
                .expect("valid config"),
        );
        let mut engine = Engine::new(config, AuthMode::Psk);
        engine.flight_begin(1);
        engine.create_change_cipher_spec();
        engine.send_flight().expect("queue original flight");
        let mut buffer = [0; 64];
        assert!(matches!(
            engine.poll_output(&mut buffer, now),
            Output::Packet(_)
        ));
        let Output::Timeout(retry_at) = engine.poll_output(&mut buffer, now) else {
            panic!("expected flight timer");
        };
        engine.config = Arc::new(
            Config::builder()
                .max_queue_tx(0)
                .build()
                .expect("inject exhausted transmit capacity"),
        );
        assert_eq!(
            engine.handle_timeout(retry_at),
            Err(Error::TransmitQueueFull)
        );
    }
}
