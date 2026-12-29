use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem;
use core::time::Duration;

use super::queue::QueueTx;
use crate::Instant;
use crate::alert::{AlertQueue, ReceivedAlert};
use crate::buffer::{Buf, BufferPool, TmpBuf};
use crate::client_hello::refuse_version;
use crate::crypto::{Aad, Iv, Nonce};
use crate::dtls12::context::{AuthMode, CryptoContext};
use crate::dtls12::incoming::{Datagram, Record, RecordHandler};
use crate::dtls12::message::HelloVerifyRequest;
use crate::dtls12::message::{Body, HashAlgorithm, Header, MessageType, ProtocolVersion, Sequence};
use crate::dtls12::message::{ContentType, DTLSRecord, Dtls12CipherSuite, Handshake};
use crate::error::bounded_error_len;
use crate::reassembly::{Fragment, Reassembly, Seen};
use crate::sync::Arc;
use crate::timer::{HandshakeTimers, Timeout, deadline};
use crate::window::ReplayWindow;
use crate::{Config, Error, Output, SeededRng};

/// A server tells a client that its Finished does not fit the pre-shared key only when a whole number
/// of these has passed since the ClientKeyExchange came. The resolver runs in between, and may take
/// another time for an identity that it knows. That does not show in the time of the alert as long as
/// the resolver, and what the server computes with the key, are done within one step. It also lets the
/// right Finished arrive after one that somebody has forged.
const DECRYPT_ERROR_STEP: Duration = Duration::from_millis(100);

/// Of RFC 5246, section 7.2.
const DECRYPT_ERROR: u8 = 51;

// Using debug_ignore_primary since CryptoContext doesn't implement Debug
pub struct Engine {
    config: Arc<Config>,

    /// Seedable random number generator for deterministic testing
    pub(crate) rng: SeededRng,

    /// Pool of buffers
    buffers_free: BufferPool,

    /// Counters for sending DTLSRecord during epoch 0.
    ///
    /// This is kept separate since resends might force us to
    /// "go back" to these sequence number even if we technically
    /// progressed to epoch 1.
    sequence_epoch_0: Sequence,

    /// Counters for epoch 1 and beyond.
    sequence_epoch_n: Sequence,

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

    /// Records with data that the application has not taken. All of them were decrypted.
    app_data: VecDeque<Record>,

    /// Queue of outgoing packets.
    queue_tx: QueueTx,

    /// The cipher suite in use. Set by ServerHello.
    cipher_suite: Option<Dtls12CipherSuite>,

    /// Per-record explicit nonce length, cached from the provider suite at
    /// `set_cipher_suite` time. 0 for ChaCha20-Poly1305, 8 for AES-GCM, and
    /// the 16 bytes of the IV for CBC.
    explicit_nonce_len: usize,

    /// Minimum length of a protected record's encrypted fragment, cached from
    /// the provider suite. See
    /// [`crate::crypto::SupportedDtls12CipherSuite::min_protected_fragment_len`].
    /// For AEAD suites this is `explicit_nonce + tag`; used both to reject
    /// short incoming records and to size outgoing record overhead. For CBC
    /// suites it is the most that a record can add, with a block of padding.
    min_protected_fragment_len: usize,

    /// Cryptographic context for handling encryption/decryption
    pub(crate) crypto_context: CryptoContext,

    /// Whether the remote peer has enabled encryption
    peer_encryption_enabled: bool,

    /// Whether this engine is for a client (true) or server (false)
    is_client: bool,

    /// Next handshake message sequence number for sending
    next_handshake_seq_no: u16,

    /// Handshakes collected for hash computation.
    ///
    /// NB: pub(crate) because we need to sign it in client.rs
    pub(crate) transcript: Buf,

    /// Anti-replay window state (per current epoch)
    replay: ReplayWindow,

    /// The records that have been sent in the current flight.
    flight_saved_records: Vec<Entry>,

    timers: HandshakeTimers,

    /// Cooldown for duplicate-triggered resends of the current flight.
    /// Disabled allows a resend; Unarmed and Armed suppress it. Expiry only
    /// allows another duplicate response, including after periodic retries stop.
    flight_dupe_timeout: Timeout,

    /// Whether we are ready to release application data from poll_output.
    release_app_data: bool,

    /// Whether we have confirmation that the peer completed the handshake, i.e.
    /// that the peer received our final flight. Once set, a repeated Finished no
    /// longer asks for that flight.
    ///
    /// This is set from two signals, each meaningful for one role:
    /// - the client stops its resend timer when it completes, which means the
    ///   server received our final flight (the client confirms at completion);
    /// - receiving authenticated application data, which means the peer is past
    ///   its handshake (the server's only proof the client received flight 6).
    peer_handshake_confirmed: bool,

    /// Whether a close_notify alert has been received from the peer.
    close_notify_received: bool,

    /// Whether [`Output::CloseNotify`] has already been emitted.
    close_notify_reported: bool,

    /// Alerts of the peer that the application has not taken.
    alerts: AlertQueue,

    /// When the ClientKeyExchange of a client with a pre-shared key came, before its key was looked
    /// for. `None` in all other handshakes.
    psk_lookup_began: Option<Instant>,

    /// When to send `decrypt_error` to a client with a pre-shared key. Unarmed
    /// once a Finished could not be decrypted, and armed when polled for output.
    decrypt_error_timeout: Timeout,
}

#[derive(Debug)]
struct Entry {
    content_type: ContentType,
    epoch: u16,
    fragment: Buf,
}

enum PollOutput<'a> {
    Data(&'a [u8]),
    BufferTooSmall { needed: usize },
    None(&'a mut [u8]),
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
        let mut buffers_free = BufferPool::new(config.max_queue_rx_bytes());
        let transcript = buffers_free.pop();
        let handshakes = Reassembly::new(config.max_queue_rx_bytes());

        Self {
            config,
            rng,
            buffers_free,
            sequence_epoch_0: Sequence::new(0),
            sequence_epoch_n: Sequence::new(1),
            handshake_bytes: 0,
            handshakes,
            verify_requests: None,
            hello_from: 0,
            has_change_cipher_spec: false,
            app_data: VecDeque::new(),
            queue_tx: QueueTx::new(),
            cipher_suite: None,
            explicit_nonce_len: 0,
            min_protected_fragment_len: 0,
            crypto_context,
            peer_encryption_enabled: false,
            is_client: false,
            next_handshake_seq_no: 0,
            transcript,
            replay: ReplayWindow::new(),
            flight_saved_records: Vec::new(),
            timers,
            flight_dupe_timeout: Timeout::Disabled,
            release_app_data: false,
            peer_handshake_confirmed: false,
            close_notify_received: false,
            close_notify_reported: false,
            alerts: AlertQueue::default(),
            psk_lookup_began: None,
            decrypt_error_timeout: Timeout::Disabled,
        }
    }

    pub fn set_client(&mut self, is_client: bool) {
        self.is_client = is_client;
        self.verify_requests = is_client.then(|| Reassembly::new(self.config.max_queue_rx_bytes()));
    }

    pub fn set_handshake_deadline(&mut self, deadline: Timeout) {
        self.timers.set_handshake_deadline(deadline);
    }

    /// Restore an already emitted hybrid ClientHello and its outstanding timers.
    pub fn inject_hybrid_client_hello(&mut self, fragment: &[u8], timers: HandshakeTimers) {
        self.timers = timers;
        self.transcript.extend_from_slice(fragment);
        let mut saved_fragment = self.pop_buffer();
        saved_fragment.extend_from_slice(fragment);
        self.flight_saved_records.push(Entry {
            content_type: ContentType::Handshake,
            epoch: 0,
            fragment: saved_fragment,
        });
        self.next_handshake_seq_no = 1;
        self.sequence_epoch_0.sequence_number += 1;
    }

    /// Whether a handshake message of the peer was taken, or a part of one.
    pub fn has_input(&self) -> bool {
        !self.handshakes.is_unused()
    }

    /// Go on where a server is that has answered the hellos before this message with
    /// HelloVerifyRequests, and has kept nothing.
    ///
    /// The ServerHello has the record sequence number of the hello (RFC 6347, section 4.2.1).
    pub fn continue_after_verify_requests(&mut self, message_seq: u16, record_seq: u64) {
        self.handshakes.start_at(message_seq);
        self.next_handshake_seq_no = message_seq;
        self.sequence_epoch_0.sequence_number = record_seq;
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Get a reference to the cipher suite
    pub fn cipher_suite(&self) -> Option<Dtls12CipherSuite> {
        self.cipher_suite
    }

    /// Minimum length of a protected record's encrypted fragment for the
    /// negotiated suite. See
    /// [`crate::crypto::SupportedDtls12CipherSuite::min_protected_fragment_len`].
    pub fn min_protected_fragment_len(&self) -> usize {
        self.min_protected_fragment_len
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
    pub fn begin_datagram<'a>(&mut self, packet: &'a [u8]) -> Option<Datagram<'a>> {
        if !self.release_app_data {
            let handshake_bytes = self.handshake_bytes.saturating_add(packet.len());
            if handshake_bytes > self.config.max_handshake_bytes() {
                debug!("Discarding packet: too much for a handshake");
                return None;
            }
            self.handshake_bytes = handshake_bytes;
        }
        Some(Datagram::new(packet))
    }

    /// Take the next record of a datagram. False if there is none.
    ///
    /// The states have to run after each record, as it can lead to the keys of the next.
    pub fn take_record(
        &mut self,
        datagram: &mut Datagram<'_>,
        now: Instant,
    ) -> Result<bool, Error> {
        let Some(record) = datagram.next_record(self) else {
            return Ok(false);
        };
        let content = record.content();
        let sequence = record.sequence();
        let epoch = sequence.epoch;
        let result = match record.content_type() {
            ContentType::ChangeCipherSpec => {
                // RFC 5246, section 7.1: it is a single byte with the value 1.
                self.has_change_cipher_spec |= content == [1];
                Ok(())
            }
            ContentType::Alert => {
                if epoch == 0 {
                    // Or anyone could use up what the peer may send.
                    self.handshake_bytes = self.handshake_bytes.saturating_sub(record.len());
                }
                self.take_alert(epoch, content)
            }
            ContentType::Handshake => self.take_fragments(sequence, content, now),
            ContentType::ApplicationData => {
                let has_room = self.app_data.len() < self.config.max_queue_rx();
                if has_room && !self.close_notify_received {
                    self.app_data.push_back(record);
                    return Ok(true);
                }
                Ok(())
            }
            _ => Ok(()),
        };
        self.push_buffer(record.into_buffer());
        result.map(|()| true)
    }

    fn take_alert(&mut self, epoch: u16, content: &[u8]) -> Result<(), Error> {
        let [level, description, ..] = *content else {
            return Ok(());
        };
        let is_protected = epoch != 0;
        self.alerts
            .push(ReceivedAlert::new(level, description, is_protected));

        if is_protected && description == 0 {
            self.close_notify_received = true;
            return Ok(());
        }
        // Anyone can send one that is not protected. Once there are keys it never counts, and before that
        // the application can want the same.
        let counts = is_protected
            || !self.peer_encryption_enabled && !self.config.ignore_unprotected_alerts();
        if counts && level == 2 {
            let alert = crate::SecurityError::FatalAlert { description };
            return Err(Error::SecurityError(alert));
        }
        Ok(())
    }

    /// Take the handshake messages in a record, or parts of them. What is after the last that can be read
    /// is dropped.
    fn take_fragments(
        &mut self,
        sequence: Sequence,
        mut content: &[u8],
        now: Instant,
    ) -> Result<(), Error> {
        while let Some((fragment, rest)) = Fragment::split(content) {
            content = rest;
            self.take_fragment(sequence, &fragment, now)?;
        }
        Ok(())
    }

    fn take_fragment(
        &mut self,
        sequence: Sequence,
        fragment: &Fragment<'_>,
        now: Instant,
    ) -> Result<(), Error> {
        let epoch = sequence.epoch;
        let msg_type = MessageType::from_u8(fragment.kind);
        if msg_type == MessageType::HelloRequest {
            // It is no part of a handshake, and may be ignored (RFC 5246, section 7.4.1.1).
            return Ok(());
        }
        if self.is_client && msg_type == MessageType::HelloVerifyRequest && epoch == 0 {
            return self.take_verify_request(sequence.sequence_number, fragment);
        }
        let is_awaited = self.handshakes.awaits(fragment.seq);
        match self.handshakes.insert(epoch, fragment)? {
            Seen::Old if self.asks_for_flight(epoch, fragment) => self.flight_resend_on_dupe(),
            // There is no renegotiation.
            Seen::Kept if self.release_app_data => Err(Error::RenegotiationAttempt),
            Seen::Kept if msg_type == MessageType::ClientHello && is_awaited => {
                if !self.is_client {
                    self.timers.start_handshake(now);
                }
                Ok(())
            }
            _ => Ok(()),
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
        fragment.offset == 0 && ends_flight && may_ask && !self.peer_handshake_confirmed
    }

    /// True if the current flight goes again because the peer has not answered it in time.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<bool, Error> {
        if let Timeout::Armed(deadline) = self.flight_dupe_timeout
            && now >= deadline
        {
            self.flight_dupe_timeout = Timeout::Disabled;
        }
        let is_late = self
            .timers
            .handle_timeout(now, &mut self.rng)
            .map_err(Error::Timeout)?;
        if is_late {
            self.flight_resend("flight timeout")?;
            self.flight_dupe_timeout = Timeout::Unarmed;
        }
        if let Timeout::Armed(deadline) = self.decrypt_error_timeout
            && now >= deadline
        {
            self.send_decrypt_error()?;
        }

        Ok(is_late)
    }

    /// A server is about to look for the key of a client, whose ClientKeyExchange came at this time.
    pub fn note_psk_lookup(&mut self, now: Instant) {
        self.psk_lookup_began = Some(now);
    }

    /// Tell a client that its Finished does not fit the pre-shared key: RFC 7925, section 6, and RFC
    /// 4279, section 2. It is the same for an identity that nobody knows and for a wrong key.
    ///
    /// The handshake does not end by this, as anyone can have forged that Finished (RFC 6347, section
    /// 4.1.2.7). If the client sends another wrong one it is told again (section 4.2.7).
    fn send_decrypt_error(&mut self) -> Result<(), Error> {
        self.decrypt_error_timeout = Timeout::Disabled;
        // The client has answered our flight, so there is no use in sending that again.
        self.timers.stop_flight();
        self.flight_clear_resends();
        match self.create_record(ContentType::Alert, 0, false, |body| {
            body.push(2); // fatal
            body.push(DECRYPT_ERROR);
        }) {
            // Like one that is lost.
            Err(Error::TransmitQueueFull) => Ok(()),
            result => result,
        }
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8], now: Instant) -> Output<'a> {
        let buf = match self.poll_app_data(buf) {
            PollOutput::Data(p) => return Output::ApplicationData(p),
            PollOutput::BufferTooSmall { needed } => return Output::BufferTooSmall { needed },
            PollOutput::None(b) => b,
        };

        match self.poll_packet_tx(buf) {
            PollOutput::Data(p) => {
                if self.is_client {
                    self.timers.start_handshake(now);
                }
                self.timers.flight_sent(now);
                if self.flight_dupe_timeout == Timeout::Unarmed {
                    self.flight_dupe_timeout = Timeout::Armed(deadline(now, self.timers.rto()));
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

        if self.decrypt_error_timeout == Timeout::Unarmed
            && let Some(began) = self.psk_lookup_began
        {
            let step = DECRYPT_ERROR_STEP.as_nanos();
            let into_step = now.saturating_duration_since(began).as_nanos() % step;
            // Less than a step, which is far less than 2^64 nanoseconds.
            let left = Duration::from_nanos((step - into_step) as u64);
            self.decrypt_error_timeout = Timeout::Armed(deadline(now, left));
        }

        let next_timeout = self.poll_timeout(now);

        Output::Timeout(next_timeout)
    }

    fn poll_app_data<'a>(&mut self, buf: &'a mut [u8]) -> PollOutput<'a> {
        if !self.release_app_data {
            return PollOutput::None(buf);
        }

        let Some(record) = self.app_data.pop_front() else {
            return PollOutput::None(buf);
        };
        let content = record.content();
        let len = content.len();

        if len > buf.len() {
            self.app_data.push_front(record);
            return PollOutput::BufferTooSmall { needed: len };
        }

        buf[..len].copy_from_slice(content);
        self.push_buffer(record.into_buffer());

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
        let len = p.len();
        buf[..len].copy_from_slice(&p);

        PollOutput::Data(&buf[..len])
    }

    fn poll_timeout(&self, now: Instant) -> Instant {
        [self.flight_dupe_timeout, self.decrypt_error_timeout]
            .into_iter()
            .fold(
                self.timers.poll_timeout(now),
                |timeout, other| match other {
                    Timeout::Armed(deadline) => timeout.min(deadline),
                    _ => timeout,
                },
            )
    }

    pub fn flight_begin(&mut self, flight_no: u8) {
        debug!("Begin flight {}", flight_no);
        self.timers.begin_flight(&mut self.rng);
        self.flight_clear_resends();
        self.flight_dupe_timeout = Timeout::Disabled;
        // A server only gets to its next flight with the right Finished.
        self.decrypt_error_timeout = Timeout::Disabled;
    }

    /// Send another flight in place of the current one, with its timer and what is left of its retries.
    pub fn flight_replace(&mut self) {
        self.queue_tx.clear();
        self.flight_clear_resends();
    }

    pub fn flight_stop_resend_timers(&mut self) {
        debug!("Stop connect and flight timeouts");
        self.timers.stop();

        // The client stops its resend timer only once it has received the
        // server's final flight, which proves the server received the client's
        // final flight — so the peer is confirmed. The server, by contrast,
        // stops its timer right after sending flight 6, before the client has
        // confirmed anything, so it must NOT confirm here (it relies on later
        // authenticated application data instead).
        if self.is_client {
            self.peer_handshake_confirmed = true;
            self.flight_dupe_timeout = Timeout::Disabled;
        }
    }

    fn flight_clear_resends(&mut self) {
        for entry in self.flight_saved_records.drain(..) {
            self.buffers_free.push(entry.fragment);
        }
    }

    fn flight_resend_on_dupe(&mut self) -> Result<(), Error> {
        // Rate-limit duplicate responses and avoid spending a retry when there
        // is no saved flight.
        if self.flight_dupe_timeout != Timeout::Disabled || self.flight_saved_records.is_empty() {
            return Ok(());
        }

        // Reserve a resend from the same budget used by timed retries, so
        // duplicates cannot bypass flight_retries. This also advances backoff,
        // but allows final-flight responses after local completion regardless
        // of budget (RFC 6347 section 4.2.4).
        let resend_requested = self.timers.request_resend(&mut self.rng);
        if !resend_requested {
            return Ok(());
        }

        self.flight_resend("dupe triggers resend")?;
        self.flight_dupe_timeout = Timeout::Unarmed;
        Ok(())
    }

    fn flight_resend(&mut self, reason: &str) -> Result<(), Error> {
        debug!("Resending flight due to {}", reason);

        let replace_pending_handshake_output = !self.release_app_data;

        if replace_pending_handshake_output {
            self.queue_tx.clear();
        }

        // For lifetime issues, we take the entries out of self
        let records = mem::take(&mut self.flight_saved_records);

        let mut result = Ok(());
        for (index, entry) in records.iter().enumerate() {
            result = self.create_record_inner(
                entry.content_type,
                entry.epoch,
                false,
                replace_pending_handshake_output && index == 0,
                |fragment| {
                    fragment.extend_from_slice(&entry.fragment);
                },
            );
            if result.is_err() {
                break;
            }
        }

        // Put the entries back into self
        self.flight_saved_records = records;

        result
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
    pub fn next_handshake(
        &mut self,
        wanted: MessageType,
        body: &mut Buf,
    ) -> Result<Option<Handshake>, Error> {
        let Some(message) = self.handshakes.peek() else {
            return Ok(None);
        };
        let msg_type = MessageType::from_u8(message.kind);
        if msg_type != wanted {
            debug!("Expected {wanted:?} and got {msg_type:?}");
            return Err(Error::UnexpectedMessage(
                crate::UnexpectedMessageError::HandshakeOutOfOrder,
            ));
        }
        let handshake = Handshake::from_body(
            msg_type,
            message.seq,
            &message.body,
            self.cipher_suite,
            self.crypto_context.peer_has_raw_public_key(),
        );
        let handshake = match handshake {
            Ok(handshake) => handshake,
            Err(_) if self.peer_encryption_enabled => {
                return Err(Error::UnexpectedMessage(
                    crate::UnexpectedMessageError::MalformedHandshake,
                ));
            }
            Err(error) => {
                debug!("Discarding {msg_type:?}: {error}");
                self.handshakes.discard();
                return Ok(None);
            }
        };

        *body = self.handshakes.accept().body;
        // As if it had come in one fragment (RFC 6347, section 4.2.6).
        self.transcript
            .reserve_exact(Handshake::HEADER_LEN + body.len());
        let whole = Handshake {
            header: handshake.header,
            body: Body::Fragment(0..body.len()),
        };
        whole.serialize(body, &mut self.transcript);
        Ok(Some(handshake))
    }

    /// Whether the peer protects what comes next, if there are keys.
    pub fn has_change_cipher_spec(&self) -> bool {
        self.has_change_cipher_spec
    }

    /// Create a DTLS record and serialize it into a buffer
    pub fn create_record<F>(
        &mut self,
        content_type: ContentType,
        epoch: u16,
        save_fragment: bool,
        f: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf),
    {
        self.create_record_inner(content_type, epoch, save_fragment, false, f)
    }

    fn create_record_inner<F>(
        &mut self,
        content_type: ContentType,
        epoch: u16,
        save_fragment: bool,
        force_new_datagram: bool,
        f: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf),
    {
        let maybe_suite = if epoch >= 1 {
            Some(self.cipher_suite().ok_or(Error::InvalidState(
                crate::InvalidStateError::NoCipherSuiteSelected,
            ))?)
        } else {
            None
        };

        // Prepare the plaintext fragment
        let mut fragment = self.buffers_free.pop();

        // Let the caller fill the fragment (plaintext)
        f(&mut fragment);

        // Use this as a marker to know whether we are to record fragments for resends.
        if save_fragment {
            let mut clone = self.buffers_free.pop();
            clone.extend_from_slice(&fragment);
            // A reused buffer may be large, and this is kept for the whole flight.
            clone.shrink_to_fit();
            self.flight_saved_records.push(Entry {
                content_type,
                epoch,
                fragment: clone,
            });
        }

        // Compute wire length of the record if serialized into a datagram.
        // Record header (13) + handshake/change/app data bytes + per-suite
        // protection overhead (if epoch >= 1). For AEAD suites the protection
        // overhead equals the min-protected-fragment-len. A CBC suite can add up
        // to 15 bytes less.
        let overhead = if maybe_suite.is_some() {
            self.min_protected_fragment_len()
        } else {
            0
        };
        let record_wire_len = DTLSRecord::HEADER_LEN + fragment.len() + overhead;

        // Decide whether to append to the existing last datagram or create a new one
        let can_append = self
            .queue_tx
            .back()
            .map(|b| !force_new_datagram && b.len() + record_wire_len <= self.config.mtu())
            .unwrap_or(false);

        // If we cannot append, ensure we have space for a new datagram
        if !can_append && self.queue_tx.len() >= self.config.max_queue_tx() {
            warn!(
                "Transmit queue full (max {}): {:?}",
                self.config.max_queue_tx(),
                self.queue_tx
            );
            return Err(Error::TransmitQueueFull);
        }

        // Sequence number to use for this record
        let sequence = if epoch == 0 {
            self.sequence_epoch_0
        } else {
            self.sequence_epoch_n
        };
        let length = fragment.len() as u16;

        // Handle encryption for epochs >= 1
        if epoch >= 1 && !self.encrypt_cbc(content_type, sequence, &mut fragment)? {
            let suite = maybe_suite.expect("cipher suite must be set for encrypted epochs");

            // Get the fixed part of the IV
            let iv = if self.is_client {
                self.crypto_context.get_client_write_iv()
            } else {
                self.crypto_context.get_server_write_iv()
            };

            let Some(iv) = iv else {
                return Err(Error::CryptoError(
                    crate::CryptoError::WriteIvNotAvailable {
                        is_client: self.is_client,
                    },
                ));
            };

            let explicit_nonce_len = self.explicit_nonce_len;
            let mut explicit_nonce = [0u8; DTLSRecord::EXPLICIT_NONCE_LEN];
            let seq64 = ((sequence.epoch as u64) << 48) | sequence.sequence_number;
            let nonce = match explicit_nonce_len {
                0 => Nonce::xor(iv.as_12_bytes(), seq64),
                DTLSRecord::EXPLICIT_NONCE_LEN => {
                    explicit_nonce = self.rng.random()?;
                    Nonce::new(iv, &explicit_nonce)
                }
                _ => {
                    return Err(Error::CryptoError(
                        crate::CryptoError::UnsupportedDtls12RecordIvLen {
                            len: bounded_error_len(explicit_nonce_len),
                            suite,
                        },
                    ));
                }
            };

            // DTLS 1.2 AEAD: AAD uses the plaintext length (DTLSCompressed.length).
            let aad = Aad::new_dtls12(content_type, sequence, length);

            // Encrypt the fragment in-place
            self.encrypt_data(&mut fragment, aad, nonce)?;
            let ctext_len = fragment.len();

            // For suites with a per-record nonce (e.g. AES-GCM), prefix it on the wire.
            if explicit_nonce_len > 0 {
                fragment.resize(explicit_nonce_len + ctext_len, 0);
                fragment.copy_within(0..ctext_len, explicit_nonce_len);
                fragment[..explicit_nonce_len]
                    .copy_from_slice(&explicit_nonce[..explicit_nonce_len]);
            }
        }

        // Build the record structure referencing the (possibly encrypted) fragment
        let record = DTLSRecord {
            content_type,
            version: ProtocolVersion::DTLS1_2,
            sequence,
            length: fragment.len() as u16,
            fragment_range: 0..fragment.len(),
        };

        // Increment the sequence number for the next transmission
        if epoch == 0 {
            self.sequence_epoch_0.sequence_number += 1;
        } else {
            self.sequence_epoch_n.sequence_number += 1;
        }

        // Serialize the record into the chosen datagram buffer
        if can_append {
            let last = self.queue_tx.back_mut().unwrap();
            record.serialize(&fragment, last);
        } else {
            let mut buffer = self.buffers_free.pop();
            buffer.clear();
            record.serialize(&fragment, &mut buffer);
            self.queue_tx.push_back(buffer);
        }

        // Return the fragment buffer to the pool
        self.buffers_free.push(fragment);

        Ok(())
    }

    /// Create a ClientHello, with which the handshake begins anew.
    ///
    /// The hellos before it and their answers are not in the transcript (RFC 6347, section 4.2.1). The
    /// answer has its number (section 4.2.2).
    pub fn create_client_hello<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        self.transcript.clear();
        self.hello_from = self.sequence_epoch_0.sequence_number;
        self.handshakes.start_at(self.next_handshake_seq_no);
        self.create_handshake(MessageType::ClientHello, f)
    }

    /// Create a handshake message and wrap it in a DTLS record
    pub fn create_handshake<F>(&mut self, msg_type: MessageType, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        // Get a buffer for the handshake body
        let mut body_buffer = self.buffers_free.pop();

        // Let the callback fill the handshake body
        f(&mut body_buffer, self)?;

        // Create the handshake header with the next sequence number
        let handshake_header = Header {
            msg_type,
            length: body_buffer.len() as u32,
            message_seq: self.next_handshake_seq_no,
            fragment_offset: 0,
            fragment_length: body_buffer.len() as u32,
        };

        let mut buffer_full = self.buffers_free.pop();
        {
            let handshake = Handshake {
                header: handshake_header,
                body: Body::Fragment(0..body_buffer.len()),
            };
            // Serialize with body_buffer as source
            handshake.serialize(&body_buffer, &mut buffer_full);
        }
        // A peer may have made the transcript large, so do not let it double.
        self.transcript.reserve_exact(buffer_full.len());
        self.transcript.extend_from_slice(&buffer_full);
        self.buffers_free.push(buffer_full);

        // Increment the sequence number for the next handshake message
        self.next_handshake_seq_no =
            self.next_handshake_seq_no
                .checked_add(1)
                .ok_or(Error::InvalidState(
                    crate::InvalidStateError::NoHandshakeNumberLeft,
                ))?;

        // We want to pack as much as possible into the outgoing datagram and
        // remain within the MTU. Fragment the handshake across records as needed.

        let epoch = msg_type.epoch();
        let total_len = body_buffer.len();
        let mut offset: usize = 0;

        // Handshake header is 12 bytes
        let handshake_header_len = 12usize;
        // Per-record protection overhead on the wire (for AEAD suites this is
        // explicit_nonce + tag). Used to size fragments to fit the MTU.
        let protection_overhead = if epoch >= 1 {
            self.cipher_suite().ok_or(Error::InvalidState(
                crate::InvalidStateError::NoCipherSuiteSelected,
            ))?;
            self.min_protected_fragment_len()
        } else {
            0
        };

        // At least one record must be created even if total_len == 0
        while offset < total_len || (total_len == 0 && offset == 0) {
            // How many bytes are already used in the current datagram (if any)?
            let already_used_in_current = self.queue_tx.back().map(|b| b.len()).unwrap_or(0);
            let available_in_current = self.config.mtu().saturating_sub(already_used_in_current);

            // Fixed overhead per handshake record on the wire:
            // DTLS record header + handshake header + protection overhead (if epoch >= 1)
            let fixed_overhead =
                DTLSRecord::HEADER_LEN + handshake_header_len + protection_overhead;

            // Prefer to pack into the current datagram. If the current one cannot fit even
            // the fixed overhead, we will start a fresh datagram and compute space again.
            let available_for_body = if available_in_current > fixed_overhead {
                // There is room for at least 1 byte of handshake body in the current datagram
                available_in_current - fixed_overhead
            } else {
                // Not enough space in the current datagram for any body bytes; start a fresh datagram
                self.config.mtu().saturating_sub(fixed_overhead)
            };

            // Remaining bytes from the handshake body we still need to send.
            let remaining_body_bytes = total_len.saturating_sub(offset);

            // For empty-body handshakes (e.g., ServerHelloDone), we still send a header-only record.
            let chunk_len = if total_len == 0 {
                0
            } else {
                remaining_body_bytes.min(available_for_body)
            };

            let frag_range = if chunk_len == 0 {
                0..0
            } else {
                offset..offset + chunk_len
            };

            let frag_handshake = Handshake {
                header: Header {
                    msg_type,
                    length: handshake_header.length,
                    message_seq: handshake_header.message_seq,
                    fragment_offset: offset as u32,
                    fragment_length: chunk_len as u32,
                },
                body: Body::Fragment(frag_range),
            };

            // Emit the record; packing into current datagram happens inside create_record
            self.create_record(ContentType::Handshake, epoch, true, |fragment| {
                // Serialize with body_buffer as source
                frag_handshake.serialize(&body_buffer, fragment);
            })?;

            if total_len == 0 {
                // Nothing more to send for empty-body handshake
                break;
            }

            offset += chunk_len;
        }

        // Return the buffer
        self.buffers_free.push(body_buffer);

        Ok(())
    }

    /// Release application data from the incoming queue
    pub fn release_application_data(&mut self) {
        self.release_app_data = true;
    }

    /// Whether the handshake was completed, so the peer is who it says.
    pub fn is_established(&self) -> bool {
        self.release_app_data
    }

    /// Take the oldest alert of the peer that nobody has taken.
    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.alerts.pop()
    }

    /// Whether a close_notify alert has been received from the peer.
    pub fn close_notify_received(&self) -> bool {
        self.close_notify_received
    }

    /// Whether a received close_notify still needs to be surfaced.
    pub fn close_notify_pending(&self) -> bool {
        self.close_notify_received && !self.close_notify_reported
    }

    /// Whether close-related output remains to be polled.
    pub fn has_pending_close_output(&self) -> bool {
        !self.queue_tx.is_empty() || self.close_notify_pending()
    }

    /// Discard all pending outgoing data.
    ///
    /// RFC 5246 §7.2.1: on receiving close_notify, discard any pending writes.
    pub fn discard_pending_writes(&mut self) {
        self.queue_tx.clear();
    }

    /// Abort the connection: flush all queued output, retransmission state, and
    /// disable timers so that no further packets are emitted.
    pub fn abort(&mut self) {
        self.queue_tx.clear();
        self.flight_saved_records.clear();
        self.flight_dupe_timeout = Timeout::Disabled;
        self.decrypt_error_timeout = Timeout::Disabled;
        self.timers.stop();
    }

    /// Abort the connection, and tell the peer why with a fatal alert.
    ///
    /// Only before our ChangeCipherSpec, as the alert goes in epoch 0.
    pub fn abort_with_alert(&mut self, description: u8) -> Result<(), Error> {
        self.abort();
        self.create_record(ContentType::Alert, 0, false, |body| {
            body.push(2); // fatal
            body.push(description);
        })
    }

    /// The same for a client that does not have DTLS 1.2, but this version.
    pub fn abort_with_version(&mut self, version: ProtocolVersion) {
        self.abort();
        let alert = refuse_version(version, self.sequence_epoch_0);
        let mut datagram = self.buffers_free.pop();
        datagram.extend_from_slice(&alert);
        self.queue_tx.push_back(datagram);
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

    /// Encrypt data appropriate for the role (client or server)
    fn encrypt_data(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), Error> {
        if self.is_client {
            self.crypto_context
                .encrypt_client_to_server(plaintext, aad, nonce)
                .map_err(Error::CryptoError)
        } else {
            self.crypto_context
                .encrypt_server_to_client(plaintext, aad, nonce)
                .map_err(Error::CryptoError)
        }
    }

    /// Protect the content of a record if the suite is one with CBC. False if it is not.
    #[cfg(feature = "cbc")]
    fn encrypt_cbc(
        &mut self,
        content_type: ContentType,
        sequence: Sequence,
        content: &mut Buf,
    ) -> Result<bool, Error> {
        let Some(cipher) = self.crypto_context.cbc_cipher(self.is_client) else {
            return Ok(false);
        };
        // The IV must be one that nobody can foresee (RFC 5246, section 6.2.3.2).
        cipher.encrypt(content_type, sequence, self.rng.random()?, content);
        Ok(true)
    }

    #[cfg(not(feature = "cbc"))]
    #[inline(always)]
    fn encrypt_cbc(&self, _: ContentType, _: Sequence, _: &mut Buf) -> Result<bool, Error> {
        Ok(false)
    }

    /// Decrypt data appropriate for the role (client or server)
    pub fn decrypt_data(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), Error> {
        if self.is_client {
            self.crypto_context
                .decrypt_server_to_client(ciphertext, aad, nonce)
                .map_err(Error::CryptoError)
        } else {
            self.crypto_context
                .decrypt_client_to_server(ciphertext, aad, nonce)
                .map_err(Error::CryptoError)
        }
    }

    /// Reset server handshake state after sending HelloVerifyRequest.
    ///
    /// Per RFC 6347 §4.2.2, the HelloVerifyRequest exchange is stateless. After sending
    /// HVR, the server expects a fresh ClientHello containing the cookie with message_seq=1.
    ///
    /// The message flow per RFC 6347 §4.2.2:
    ///   ClientHello (seq=0)  ------>
    ///                    <------  HelloVerifyRequest (seq=0)
    ///   ClientHello (seq=1)  ------>  (with cookie)
    ///                    <------  ServerHello (seq=1)
    pub fn reset_server_for_hello_verify_request(&mut self) {
        self.transcript.clear();
        // Note: Don't clear flight_saved_records here - the HelloVerifyRequest should
        // still be resendable via timeout until we receive the valid ClientHello with cookie.
        // The flight_begin(4) call when processing the cookie-bearing ClientHello will
        // clear the old records.
    }

    pub fn transcript_hash(&self, algorithm: HashAlgorithm, out: &mut Buf) {
        let mut hash = self.crypto_context.create_hash(algorithm);
        hash.update(&self.transcript);
        hash.clone_and_finalize(out);
    }

    pub fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    pub fn set_cipher_suite(&mut self, cipher_suite: Dtls12CipherSuite) {
        // Cache AEAD record parameters from the provider suite. The formula
        // (explicit_nonce + tag) lives on the suite trait; Engine just stores
        // the resolved values for hot-path access.
        let provider_suite = self
            .config
            .find_dtls12_cipher_suite(cipher_suite)
            .expect("cipher suite must be in provider");
        self.explicit_nonce_len = provider_suite.explicit_nonce_len();
        self.min_protected_fragment_len = provider_suite.min_protected_fragment_len();
        self.cipher_suite = Some(cipher_suite);
    }

    /// Decrypt what comes in epoch 1, and take no handshake message of epoch 0 from now on.
    pub fn enable_peer_encryption(&mut self) {
        debug!("Peer encryption enabled");
        self.peer_encryption_enabled = true;
        self.handshakes.raise(1);
    }

    fn peer_iv(&self) -> Iv {
        if self.is_client {
            self.crypto_context
                .get_server_write_iv()
                .expect("Server write IV not available - keys not derived yet")
        } else {
            self.crypto_context
                .get_client_write_iv()
                .expect("Client write IV not available - keys not derived yet")
        }
    }

    pub fn decryption_aad_and_nonce(&self, dtls: &DTLSRecord, buf: &[u8]) -> (Aad, Nonce) {
        // DTLS 1.2 AEAD: AAD uses the plaintext length. Recover plaintext length
        // from the record header by subtracting this suite's wire overhead.
        let plaintext_len = dtls
            .length
            .saturating_sub(self.min_protected_fragment_len() as u16);
        let aad = Aad::new_dtls12(dtls.content_type, dtls.sequence, plaintext_len);
        let iv = self.peer_iv();
        let seq64 = ((dtls.sequence.epoch as u64) << 48) | dtls.sequence.sequence_number;
        let nonce = match self.explicit_nonce_len {
            0 => Nonce::xor(iv.as_12_bytes(), seq64),
            DTLSRecord::EXPLICIT_NONCE_LEN => Nonce::new(iv, dtls.nonce(buf)),
            len => Nonce::new(iv, dtls.nonce_with_len(buf, len)),
        };
        (aad, nonce)
    }

    pub fn generate_verify_data(&mut self, is_client: bool) -> Result<[u8; 12], Error> {
        let Some(suite) = self.cipher_suite() else {
            return Err(Error::InvalidState(
                crate::InvalidStateError::NoCipherSuiteSelected,
            ));
        };
        let algorithm = suite.hash_algorithm();
        let mut handshake_hash = self.buffers_free.pop();
        self.transcript_hash(algorithm, &mut handshake_hash);

        let suite_hash = suite.hash_algorithm();
        let mut out = self.buffers_free.pop();
        let mut scratch = self.buffers_free.pop();
        let verify_data_vec = self
            .crypto_context()
            .generate_verify_data(
                &handshake_hash,
                is_client,
                suite_hash,
                &mut out,
                &mut scratch,
            )
            .map_err(Error::CryptoError)?;

        if verify_data_vec.len() != 12 {
            return Err(Error::CryptoError(
                crate::CryptoError::InvalidVerifyDataLength,
            ));
        }

        let mut verify_data = [0u8; 12];
        verify_data.copy_from_slice(&verify_data_vec);

        self.buffers_free.push(handshake_hash);
        self.buffers_free.push(out);
        self.buffers_free.push(scratch);

        Ok(verify_data)
    }
}

impl RecordHandler for Engine {
    fn pop_buffer(&mut self) -> Buf {
        Engine::pop_buffer(self)
    }

    fn push_buffer(&mut self, buffer: Buf) {
        Engine::push_buffer(self, buffer);
    }

    fn is_peer_encryption_enabled(&self) -> bool {
        self.peer_encryption_enabled
    }

    fn replay_check(&self, seq: Sequence) -> bool {
        // Only epoch 1 (encrypted) records reach here; epoch 0 records are
        // returned early by the DTLS 1.2 incoming parser.
        self.replay.check(seq.sequence_number)
    }

    fn replay_update(&mut self, seq: Sequence) {
        self.replay.update(seq.sequence_number);
    }

    fn note_decrypted_record(&mut self, content_type: ContentType) {
        // A decrypted (so authenticated) application-data record proves the peer
        // is past its handshake, which means it received our final flight. Once
        // that's known, a stale plaintext handshake (unauthenticated, replayable)
        // must no longer drive a courtesy flight retransmission. The client
        // confirms separately at its own completion (flight_stop_resend_timers).
        if content_type == ContentType::ApplicationData {
            self.peer_handshake_confirmed = true;
            self.flight_dupe_timeout = Timeout::Disabled;
        }
    }

    fn note_undecryptable_record(&mut self, content_type: ContentType) {
        // Until the client has proved that it has the key, this is what a Finished with another key
        // looks like. Data can be of the session that the client had before.
        if content_type == ContentType::Handshake
            && self.psk_lookup_began.is_some()
            && !self.release_app_data
            && self.decrypt_error_timeout == Timeout::Disabled
        {
            self.decrypt_error_timeout = Timeout::Unarmed;
        }
    }

    fn decryption_aad_and_nonce(&self, dtls: &DTLSRecord, buf: &[u8]) -> (Aad, Nonce) {
        Engine::decryption_aad_and_nonce(self, dtls, buf)
    }

    fn explicit_nonce_len(&self) -> usize {
        self.explicit_nonce_len
    }

    fn min_protected_fragment_len(&self) -> usize {
        self.min_protected_fragment_len
    }

    fn decrypt_data(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), Error> {
        Engine::decrypt_data(self, ciphertext, aad, nonce)
    }

    #[cfg(feature = "cbc")]
    fn decrypt_cbc(
        &self,
        content_type: ContentType,
        sequence: Sequence,
        fragment: &mut [u8],
    ) -> Option<Result<usize, Error>> {
        let cipher = self.crypto_context.cbc_cipher(!self.is_client)?;
        let result = cipher.decrypt(content_type, sequence, fragment);
        Some(result.map_err(Error::CryptoError))
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::time::Duration;

    use super::*;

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
        engine.continue_after_verify_requests(3, 0);
        engine.flight_begin(4);
        engine
            .create_record(ContentType::ChangeCipherSpec, 0, true, |buf| buf.push(1))
            .expect("save a flight");
        assert_eq!(poll_packets(&mut engine, now).0, 1);
        engine.handle_timeout(now).expect("arm flight timer");
        assert_eq!(poll_packets(&mut engine, now).0, 0);
        engine
    }

    #[test]
    fn ordered_datagrams_can_arrive_out_of_order() {
        let now = Instant::now();
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.continue_after_verify_requests(2, 0);
        let later = [duplicate_handshake(3), duplicate_handshake(4)].concat();
        give(&mut engine, &later);
        assert_eq!(poll_packets(&mut engine, now).0, 0);
        assert!(!engine.has_complete_handshake(MessageType::ServerHelloDone));
        give(&mut engine, &duplicate_handshake(2));
        assert_eq!(poll_packets(&mut engine, now).0, 0);

        let mut body = Buf::new();
        for seq in 2..=4 {
            let handshake = engine
                .next_handshake(MessageType::ServerHelloDone, &mut body)
                .expect("reassemble in message order")
                .expect("expected sequence is now available");
            assert_eq!(handshake.header.message_seq, seq);
            assert_eq!(poll_packets(&mut engine, now).0, 0);
        }
    }

    /// An engine whose next buffers are large, as a large datagram leaves them.
    fn engine_with_large_free_buffers() -> Engine {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        let mut buffers: Vec<Buf> = (0..4).map(|_| engine.pop_buffer()).collect();
        for mut buffer in buffers.drain(..) {
            buffer.extend_from_slice(&[0; 5000]);
            engine.push_buffer(buffer);
        }
        engine
    }

    #[test]
    fn saved_flight_does_not_keep_large_buffers() {
        let mut engine = engine_with_large_free_buffers();
        engine
            .create_record(ContentType::Handshake, 0, true, |body| body.push(7))
            .expect("save a record");
        assert_eq!(engine.flight_saved_records.len(), 1);
        assert!(engine.flight_saved_records[0].fragment.memory() < 500);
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
        engine
            .create_record(ContentType::ChangeCipherSpec, 0, true, |buf| buf.push(1))
            .expect("save new flight");
        assert_eq!(poll_packets(&mut engine, deadline).0, 1);
        give(&mut engine, &duplicate_handshake(2));
        assert_eq!(poll_packets(&mut engine, deadline).0, 1);
    }

    #[test]
    fn final_flight_duplicates_back_off_without_periodic_retransmissions() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        engine.flight_stop_resend_timers();
        engine.release_application_data();
        poll_packets(&mut engine, now);

        repeat_finished(&mut engine);
        let (packets, deadline) = poll_packets(&mut engine, now);
        assert_eq!(packets, 1);
        assert_eq!(deadline, now + engine.timers.rto());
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
        assert_eq!(next_deadline, deadline + engine.timers.rto());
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
        engine.flight_stop_resend_timers();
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
        assert!(engine.next_handshake(done, &mut body) == Ok(None));
        assert!(engine.transcript().is_empty());

        give(&mut engine, &duplicate_handshake(0));
        let taken = engine.next_handshake(done, &mut body).expect("read it");
        assert_eq!(taken.expect("the message").header.message_seq, 0);
        assert_eq!(engine.transcript(), message(done, 0, &[]));
    }

    #[test]
    fn a_protected_message_that_cannot_be_read_is_an_error() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.enable_peer_encryption();
        let done = MessageType::ServerHelloDone;
        engine
            .take_fragments(Sequence::new(1), &message(done, 0, &[1, 2]), Instant::now())
            .expect("it is whole");
        assert!(matches!(
            engine.next_handshake(done, &mut Buf::new()),
            Err(Error::UnexpectedMessage(
                crate::UnexpectedMessageError::MalformedHandshake
            ))
        ));
    }

    #[test]
    fn a_message_of_another_type_is_an_error_and_a_hello_request_is_ignored() {
        let wanted = MessageType::ServerHello;
        let done = MessageType::ServerHelloDone;
        let verify = MessageType::HelloVerifyRequest;
        for (is_client, seq, other) in [(true, 0, done), (false, 1, verify)] {
            let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
            engine.set_client(is_client);
            engine.handshakes.start_at(seq);
            let request = message(MessageType::HelloRequest, seq, &[]);
            give(&mut engine, &record(ContentType::Handshake, &request));
            let mut body = Buf::new();
            assert!(engine.next_handshake(wanted, &mut body) == Ok(None));
            let other = message(other, seq, &[]);
            give(&mut engine, &record(ContentType::Handshake, &other));
            assert!(matches!(
                engine.next_handshake(wanted, &mut body),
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
        engine.enable_peer_encryption();
        let request = message(MessageType::HelloVerifyRequest, 1, &[]);
        engine
            .take_fragments(Sequence::new(1), &request, Instant::now())
            .expect("it is whole");
        assert!(matches!(
            engine.next_handshake(MessageType::Finished, &mut Buf::new()),
            Err(Error::UnexpectedMessage(
                crate::UnexpectedMessageError::HandshakeOutOfOrder
            ))
        ));
    }

    /// Each hello without a cookie takes a number of both sides.
    #[test]
    fn the_numbers_of_messages_do_not_overflow() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.continue_after_verify_requests(u16::MAX - 1, 0);
        let mut send = || engine.create_handshake(MessageType::HelloVerifyRequest, |_, _| Ok(()));
        assert_eq!(send(), Ok(()));
        let error = crate::InvalidStateError::NoHandshakeNumberLeft;
        assert_eq!(send(), Err(Error::InvalidState(error)));
    }

    #[test]
    fn duplicate_cooldown_starts_when_resend_is_emitted() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        engine.flight_stop_resend_timers();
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
        assert_eq!(deadline, emitted_at + engine.timers.rto());
        repeat_finished(&mut engine);
        assert_eq!(poll_packets(&mut engine, emitted_at), (0, deadline));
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
        engine
            .create_record(ContentType::Handshake, 0, true, |fragment| fragment.push(1))
            .expect("queue original flight");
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
