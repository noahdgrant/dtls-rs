use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem;
use core::time::Duration;

use arrayvec::ArrayVec;

use super::queue::QueueTx;
use crate::Instant;
use crate::alert::{AlertQueue, ReceivedAlert};
use crate::buffer::{Buf, BufferPool, ToBuf};
use crate::crypto::HmacProvider;
use crate::crypto::SigningKey;
use crate::crypto::SupportedDtls13CipherSuite;
use crate::crypto::SupportedKxGroup;
use crate::crypto::prf_hkdf;
use crate::dtls13::message::Body;
use crate::dtls13::message::ContentType;
use crate::dtls13::message::Dtls13CipherSuite;
use crate::dtls13::message::Handshake;
use crate::dtls13::message::Header;
use crate::dtls13::message::KeyUpdateRequest;
use crate::dtls13::message::MessageType;
use crate::dtls13::message::ProtocolVersion;
use crate::dtls13::message::Sequence;
use crate::reassembly::{Fragment, Reassembly, Seen};
use crate::records::{self, Aead13, LAST_EPOCH, Next, Records, RecvEpoch, SendEpoch};
use crate::sync::Arc;
use crate::timer::{HandshakeTimers, Timeout, deadline};
use crate::types::{HashAlgorithm, Random};
use crate::{
    Config, CryptoError, DtlsCertificate, Error, InvalidStateError, Output, SecurityError,
    SeededRng, UnexpectedMessageError,
};

/// Bound record-number history retained in each saved record's pooled buffer.
const MAX_PREVIOUS_TRANSMISSIONS: usize = 32;

/// The epoch of the keys that protect the handshake.
const HANDSHAKE_EPOCH: u16 = 2;

/// The epoch of the first keys that protect data. A KeyUpdate leads to the next (RFC 9147, section 6.1).
const FIRST_DATA_EPOCH: u16 = 3;

// Alerts of RFC 8446, section 6, that do not end the connection at once.
const CLOSE_NOTIFY: u8 = 0;
const USER_CANCELED: u8 = 90;
// And some that do.
const UNEXPECTED_MESSAGE: u8 = 10;
const BAD_RECORD_MAC: u8 = 20;
const RECORD_OVERFLOW: u8 = 22;
const INTERNAL_ERROR: u8 = 80;

/// What the keys of an epoch may be used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyLimits {
    /// How many records may be protected with them.
    sent: u64,
    /// How many may fail authentication.
    refused: u64,
}

impl KeyLimits {
    /// RFC 9147, section 4.5.3, and RFC 8446, section 5.5.
    fn of(suite: Dtls13CipherSuite) -> Self {
        match suite {
            Dtls13CipherSuite::AES_128_GCM_SHA256 | Dtls13CipherSuite::AES_256_GCM_SHA384 => {
                KeyLimits {
                    sent: 23_726_566, // 2^24.5
                    refused: 1 << 36,
                }
            }
            // The numbers of the records end before the limit.
            Dtls13CipherSuite::CHACHA20_POLY1305_SHA256 => KeyLimits {
                sent: 1 << 48,
                refused: 1 << 36,
            },
            Dtls13CipherSuite::AES_128_CCM_SHA256 => KeyLimits {
                sent: 1 << 23,
                refused: 11_863_283, // 2^23.5
            },
            // AES-CCM with a short tag (appendix B.3). It has the lowest ones, so a suite that is not known
            // has them too.
            _ => KeyLimits {
                sent: 1 << 23,
                refused: 1 << 7,
            },
        }
    }
}

pub struct Engine {
    /// Configuration options.
    config: Arc<Config>,

    /// Saved certificate
    certificate: DtlsCertificate,

    /// Seedable random number generator for deterministic testing
    rng: SeededRng,

    /// Pool of buffers
    buffers_free: BufferPool,

    /// What is sent and read, record by record.
    records: Records,

    /// The epoch with the first data of the peer, until its Finished was checked. Nothing in it counts
    /// before that.
    peer_epoch: Option<RecvEpoch>,

    /// The records of the newest datagram whose keys were not there yet.
    waiting: Option<Buf>,

    /// Whether more can be read than when `waiting` was last tried.
    has_new_keys: bool,

    /// Handshake messages of the peer that are not whole, or not awaited yet.
    handshakes: Reassembly,

    /// Data that the application has not taken. All of it was decrypted.
    app_data: VecDeque<Buf>,

    /// Queue of outgoing packets.
    queue_tx: QueueTx,

    /// The cipher suite in use. Set by ServerHello.
    cipher_suite: Option<Dtls13CipherSuite>,

    /// The newest epoch that we send data in. It begins with 3, and a KeyUpdate leads to the next.
    app_send_epoch: u16,

    /// The traffic secret of that epoch, from which the next one comes.
    app_send_secret: Option<Buf>,

    /// The newest epoch in which the peer sends data, and its traffic secret.
    app_recv_secret: Option<(u16, Buf)>,

    /// Whether the remote peer has enabled encryption
    peer_encryption_enabled: bool,

    /// Signing key for CertificateVerify
    signing_key: Box<dyn SigningKey>,

    /// Whether this engine is for a client (true) or server (false)
    is_client: bool,

    /// Next handshake message sequence number for sending
    next_handshake_seq_no: u16,

    /// Handshakes collected for hash computation.
    /// TLS 1.3 transcript: msg_type(1) + length(3), no DTLS framing.
    pub(crate) transcript: Buf,

    /// Handshake records to acknowledge: the epoch and the sequence number of each. The peer never sends
    /// again what is acknowledged, so nothing of these was dropped (RFC 9147, section 7).
    received_record_numbers: ArrayVec<(u64, u64), 32>,

    /// Deadline for sending a handshake ACK (epoch 2).
    /// Set when we detect gaps or partial flights during handshake.
    handshake_ack_deadline: Option<Instant>,

    /// When true, the next record must start a fresh datagram instead of
    /// appending to the current last buffer in queue_tx.
    datagram_sealed: bool,

    /// The records that have been sent in the current flight.
    flight_saved_records: Vec<Entry>,

    timers: HandshakeTimers,

    /// Whether we are ready to release application data from poll_output.
    release_app_data: bool,

    /// Exporter master secret for TLS 1.3 exporters (RFC 8446 Section 7.5).
    exporter_master_secret: Option<Buf>,

    /// We begin a KeyUpdate once so many records were sent in the newest epoch.
    aead_encryption_threshold: u64,

    /// The newest epoch of the peer when we last asked it for new keys.
    asked_in_epoch: Option<u16>,

    /// A locally sent KeyUpdate is awaiting its ACK. Send keys are rotated only
    /// after that ACK arrives, so application data continues on the old epoch.
    key_update_in_flight: bool,

    /// The peer has asked for a KeyUpdate, which has to wait until it can go.
    owes_key_update: bool,

    /// Sequence number of the received close_notify alert, if any.
    /// Per RFC 9147 §5.10, any data with an epoch/sequence number pair
    /// after this must be discarded; earlier records are still valid.
    close_notify_sequence: Option<Sequence>,

    /// Whether [`Output::CloseNotify`] has already been emitted.
    close_notify_reported: bool,

    /// Whether we have sent close_notify.
    has_closed: bool,

    /// Whether the session is over. Nothing is sent by itself then.
    has_ended: bool,

    /// Alerts of the peer that the application has not taken.
    alerts: AlertQueue,
}

/// What was not read yet of a datagram, and what we owe the peer once it was.
pub struct Datagram {
    records: records::Datagram,
    owed: Owed,
}

#[derive(Default)]
struct Owed {
    /// The peer has asked for our flight. It gets that once, however often the datagram asks.
    has_flight: bool,
    /// It has messages that came before, which the peer wants to have acknowledged.
    needs_ack: bool,
}

#[derive(Debug)]
struct Entry {
    content_type: ContentType,
    epoch: u16,
    /// The number of the last record with it. `None` if there was no room to send one.
    send_seq: Option<u64>,
    fragment_len: usize,
    /// Payload followed by prior transmission sequence numbers (8 bytes each).
    fragment: Buf,
    acked: bool,
}

enum PollOutput<'a> {
    Data(&'a [u8]),
    BufferTooSmall { needed: usize },
    None(&'a mut [u8]),
}

impl Engine {
    pub fn new(config: Arc<Config>, certificate: DtlsCertificate) -> Self {
        let mut rng = SeededRng::new(config.rng_seed(), config.crypto_provider().secure_random);

        let timers = HandshakeTimers::new(&config, &mut rng);

        let signing_key = config
            .crypto_provider()
            .key_provider
            .load_private_key(&certificate.private_key)
            .expect("Failed to load private key");

        let mut buffers_free = BufferPool::new(config.max_queue_rx_bytes());
        let transcript = buffers_free.pop();
        let handshakes = Reassembly::new(config.max_queue_rx_bytes());

        Self {
            config,
            certificate,
            rng,
            buffers_free,
            records: Records::new(ProtocolVersion::DTLS1_3),
            peer_epoch: None,
            waiting: None,
            has_new_keys: false,
            handshakes,
            app_data: VecDeque::new(),
            queue_tx: QueueTx::new(),
            cipher_suite: None,
            app_send_epoch: FIRST_DATA_EPOCH,
            app_send_secret: None,
            app_recv_secret: None,
            peer_encryption_enabled: false,
            signing_key,
            is_client: false,
            next_handshake_seq_no: 0,
            transcript,
            received_record_numbers: ArrayVec::new(),
            handshake_ack_deadline: None,
            datagram_sealed: false,
            flight_saved_records: Vec::new(),
            timers,
            release_app_data: false,
            exporter_master_secret: None,
            aead_encryption_threshold: u64::MAX,
            asked_in_epoch: None,
            key_update_in_flight: false,
            owes_key_update: false,
            close_notify_sequence: None,
            close_notify_reported: false,
            has_closed: false,
            has_ended: false,
            alerts: AlertQueue::default(),
        }
    }

    pub fn into_fallback(self) -> (Arc<Config>, DtlsCertificate, Timeout) {
        (
            self.config,
            self.certificate,
            self.timers.handshake_deadline(),
        )
    }

    pub fn set_client(&mut self, is_client: bool) {
        self.is_client = is_client;
    }

    /// Inject a pre-built hybrid ClientHello into this engine.
    ///
    /// Inject the transcript and state from a hybrid ClientHello that was
    /// already sent on the wire by [`ClientPending`].
    ///
    /// Sets the transcript, advances the handshake sequence number to 1,
    /// and bumps the epoch-0 record sequence so subsequent records don't
    /// collide.  Does **not** enqueue the record for output — the hybrid
    /// CH was already transmitted. Retains its outstanding retry state.
    pub fn inject_hybrid_client_hello(
        &mut self,
        transcript_bytes: &[u8],
        fragment: &[u8],
        timers: HandshakeTimers,
    ) {
        self.timers = timers;
        self.transcript.extend_from_slice(transcript_bytes);
        let mut saved_fragment = self.pop_buffer();
        saved_fragment.extend_from_slice(fragment);
        self.flight_saved_records.push(Entry {
            content_type: ContentType::Handshake,
            epoch: 0,
            send_seq: Some(0),
            fragment_len: fragment.len(),
            fragment: saved_fragment,
            acked: false,
        });
        self.next_handshake_seq_no = 1;
        // It was record 0.
        self.records.answer_as(1);
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn cipher_suite(&self) -> Option<Dtls13CipherSuite> {
        self.cipher_suite
    }

    pub fn set_cipher_suite(&mut self, cipher_suite: Dtls13CipherSuite) {
        self.cipher_suite = Some(cipher_suite);
    }

    pub fn app_send_epoch(&self) -> u16 {
        self.app_send_epoch
    }

    /// Whether it is time for a KeyUpdate that asks for one of the peer, before a limit is reached (RFC
    /// 9147, section 4.5.3).
    pub fn wants_new_keys(&self) -> bool {
        if !self.can_update_keys() {
            return false;
        }
        let has_sent = self.records.sent(self.app_send_epoch) >= self.aead_encryption_threshold;
        // Only the peer changes the keys that it sends with. It is asked once for each.
        let peer_epoch = self.app_recv_secret.as_ref().map(|(epoch, _)| *epoch);
        let refused = peer_epoch.map_or(0, |epoch| self.records.refused(epoch));
        let has_refused = refused > self.key_limits().refused / 2;
        has_sent || has_refused && self.asked_in_epoch != peer_epoch
    }

    /// Whether a KeyUpdate can go now.
    ///
    /// Our last flight is sent again until it is acknowledged, whether it ends the handshake (RFC 9147,
    /// section 5.8.1) or is a KeyUpdate (section 8). So the next one waits for that. And there is none
    /// when no epoch or no number of a message is left.
    fn can_update_keys(&self) -> bool {
        let is_open = self.release_app_data && !self.has_closed && !self.has_ended;
        let is_left =
            next_epoch(self.app_send_epoch).is_ok() && self.next_handshake_seq_no != u16::MAX;
        is_open && is_left && !self.has_unacknowledged_flight()
    }

    /// An ACK of our own is saved too, but there is none for it.
    fn has_unacknowledged_flight(&self) -> bool {
        let mut saved = self.flight_saved_records.iter();
        saved.any(|entry| entry.content_type == ContentType::Handshake)
    }

    /// Send the KeyUpdate that the peer has asked for (RFC 8446, section 4.6.3). If it cannot go yet, it
    /// comes with the ACK that it waits for, and so before our next data with that.
    ///
    /// One of our own that is on its way is as good.
    pub fn answer_key_update(&mut self) -> Result<(), Error> {
        self.owes_key_update = !self.key_update_in_flight;
        self.send_owed_key_update()
    }

    fn send_owed_key_update(&mut self) -> Result<(), Error> {
        if !self.owes_key_update || !self.can_update_keys() {
            return Ok(());
        }
        self.owes_key_update = false;
        self.create_key_update(KeyUpdateRequest::UpdateNotRequested)
    }

    /// Those of the suite, or less if the configuration says so.
    fn key_limits(&self) -> KeyLimits {
        // Without a suite there are no keys.
        let suite = self.cipher_suite.unwrap_or(Dtls13CipherSuite::from_u16(0));
        let limits = KeyLimits::of(suite);
        let refused = self.config.authentication_failure_limit();
        KeyLimits {
            refused: refused.unwrap_or(u64::MAX).min(limits.refused),
            ..limits
        }
    }

    /// When to ask for new keys: far enough before the limit that the peer can acknowledge them.
    fn new_threshold(&mut self) -> u64 {
        let most = self.key_limits().sent / 2;
        let wanted = self.config.aead_encryption_limit().min(most);
        // The ACK for a KeyUpdate of the peer is a record too, and must not lead to another KeyUpdate.
        jittered_aead_threshold(wanted.max(2), &mut self.rng)
    }

    /// Whether the session is over, as [`Self::abort`] or an error has ended it.
    pub fn has_ended(&self) -> bool {
        self.has_ended
    }

    pub fn is_cipher_suite_allowed(&self, suite: Dtls13CipherSuite) -> bool {
        self.config
            .dtls13_cipher_suites()
            .any(|cs| cs.suite() == suite)
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate.certificate
    }

    pub fn signing_key(&mut self) -> &mut dyn SigningKey {
        &mut *self.signing_key
    }

    pub fn datagram(&mut self, packet: &[u8]) -> Datagram {
        let mut bytes = self.pop_buffer();
        bytes.reserve_exact(packet.len());
        bytes.extend_from_slice(packet);
        Datagram {
            records: records::Datagram::new(bytes),
            owed: Owed::default(),
        }
    }

    /// End a datagram. Gives the one that has waited for its keys, if there are new ones.
    pub fn next_datagram(&mut self, read: Datagram) -> Option<Datagram> {
        self.push_buffer(read.records.into_buffer());
        if !mem::take(&mut self.has_new_keys) {
            return None;
        }
        let waiting = self.waiting.take()?;
        Some(self.datagram(&waiting))
    }

    /// Take the next record of a datagram. False if there is none.
    ///
    /// The states have to run after each record, as it can lead to the keys of the next.
    pub fn take_record(&mut self, datagram: &mut Datagram, now: Instant) -> Result<bool, Error> {
        let Datagram { records, owed } = datagram;
        let record = loop {
            match self.records.next(records) {
                Ok(Next::Record(record)) => break record,
                // It counts as one that was lost (RFC 9147, section 4.5.2), also if it has waited.
                Ok(Next::Refused(_)) => {}
                Err(error) => {
                    let description = match error {
                        Error::SecurityError(SecurityError::RecordOverflow) => RECORD_OVERFLOW,
                        _ => BAD_RECORD_MAC,
                    };
                    return Err(self.end_session(description, error));
                }
                Ok(Next::End) => {
                    if let Some(early) = records.take_early() {
                        self.keep_waiting(early);
                    }
                    if mem::take(&mut owed.needs_ack) {
                        self.send_ack()?;
                    }
                    return Ok(false);
                }
            }
        };
        let number = record.number;
        let content = record.content;
        // RFC 9147, section 5.10: nothing after a close_notify counts.
        let is_after_close = self
            .close_notify_sequence
            .is_some_and(|close_notify| number > close_notify);
        // Only the peer itself can have made it (RFC 8446, sections 5.1 and 5.4).
        let must_have_content = matches!(record.kind, ContentType::Alert | ContentType::Handshake);
        let has_no_type = record.kind.as_u8() == 0;
        let is_empty = has_no_type || must_have_content && content.is_empty();
        match record.kind {
            _ if is_after_close => {}
            _ if is_empty && number.epoch > 0 => {
                let error = Error::UnexpectedMessage(UnexpectedMessageError::EmptyRecord);
                return Err(self.end_session(UNEXPECTED_MESSAGE, error));
            }
            ContentType::Alert => self.take_alert(number, content)?,
            ContentType::Ack => self.process_ack(number.epoch, content)?,
            ContentType::Handshake => {
                self.take_fragments(number, content, owed, now)?;
                self.limit_waiting();
            }
            // RFC 9147, section 6.1: the keys of a handshake protect no data.
            ContentType::ApplicationData
                if number.epoch >= FIRST_DATA_EPOCH
                    && self.app_data.len() < self.config.max_queue_rx() =>
            {
                let mut data = self.pop_buffer();
                data.reserve_exact(content.len());
                data.extend_from_slice(content);
                self.app_data.push_back(data);
            }
            _ => {}
        }
        Ok(true)
    }

    /// End the session for this error, and tell the peer, unless we have said that we send nothing more.
    /// The first error does so, and nothing after it takes its alert away.
    fn end_session(&mut self, description: u8, error: Error) -> Error {
        if self.has_ended {
            return error;
        }
        self.abort();
        if self.has_closed {
            return error;
        }
        let epoch = self.newest_send_epoch();
        let told = self.create_record(ContentType::Alert, epoch, false, |body| {
            body.push(2); // legacy level (ignored in DTLS 1.3)
            body.push(description);
        });
        if let Err(error) = told {
            debug!("No alert for the end of the session: {}", error);
        }
        error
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

    fn start_reading(&mut self, epoch: RecvEpoch) -> Result<(), Error> {
        self.records.start_reading(epoch)?;
        self.has_new_keys = true;
        Ok(())
    }

    /// Its level does not count (RFC 8446, section 6).
    fn take_alert(&mut self, sequence: Sequence, content: &[u8]) -> Result<(), Error> {
        let [level, description, ..] = *content else {
            return Ok(());
        };
        let is_protected = sequence.epoch != 0;
        self.alerts
            .push(ReceivedAlert::new(level, description, is_protected));

        // Anyone can send one that is not protected. Once there are keys it never counts, and before that
        // the application can want the same.
        let counts = is_protected
            || !self.peer_encryption_enabled && !self.config.ignore_unprotected_alerts();
        match description {
            _ if !counts => Ok(()),
            CLOSE_NOTIFY => {
                self.close_notify_sequence.get_or_insert(sequence);
                Ok(())
            }
            USER_CANCELED => Ok(()),
            description => Err(Error::SecurityError(crate::SecurityError::FatalAlert {
                description,
            })),
        }
    }

    /// Take the handshake messages in a record, or parts of them. What is after the last that can be read
    /// is dropped.
    fn take_fragments(
        &mut self,
        sequence: Sequence,
        mut content: &[u8],
        owed: &mut Owed,
        now: Instant,
    ) -> Result<(), Error> {
        let epoch = sequence.epoch;
        let mut has_dropped = content.is_empty();
        let mut has_old = false;
        while !content.is_empty() {
            let Some((fragment, rest)) = Fragment::split(content) else {
                has_dropped = true;
                break;
            };
            content = rest;
            match self.take_fragment(epoch, &fragment, now)? {
                Seen::Old => {
                    has_old = true;
                    if Self::asks_for_flight(&fragment) && !owed.has_flight {
                        owed.has_flight = true;
                        self.flight_resend_on_dupe()?;
                    }
                }
                Seen::Kept => {}
                Seen::Dropped => has_dropped = true,
            }
        }

        // An ACK covers the whole record. Records without keys get none: what came in them can still make
        // way for something else.
        let is_awaiting_ack = epoch >= FIRST_DATA_EPOCH || epoch > 0 && !self.release_app_data;
        if has_dropped || !is_awaiting_ack {
            return Ok(());
        }
        let number = (u64::from(epoch), sequence.sequence_number);
        if self.received_record_numbers.is_full() {
            // RFC 9147, section 7.1: those that were not acknowledged yet matter more. A flight can come
            // several times before its ACK, and each time under new numbers.
            self.received_record_numbers.remove(0);
        }
        self.received_record_numbers.push(number);
        // RFC 9147, section 7: the ACK of a message after the handshake may have been lost.
        owed.needs_ack |= has_old && self.release_app_data;
        Ok(())
    }

    fn take_fragment(
        &mut self,
        epoch: u16,
        fragment: &Fragment<'_>,
        now: Instant,
    ) -> Result<Seen, Error> {
        let msg_type = MessageType::from_u8(fragment.kind);
        let is_awaited = self.handshakes.awaits(fragment.seq);
        let seen = self.handshakes.insert(epoch, fragment)?;
        if seen != Seen::Kept {
            return Ok(seen);
        }
        let may_follow_handshake = msg_type == MessageType::KeyUpdate
            || self.is_client && msg_type == MessageType::NewSessionTicket;
        if self.release_app_data && !may_follow_handshake {
            // There is no renegotiation.
            return Err(Error::RenegotiationAttempt);
        }
        if !self.is_client && is_awaited && msg_type == MessageType::ClientHello {
            self.timers.start_handshake(now);
        }
        Ok(seen)
    }

    /// Whether a fragment that has come before says that the peer waits for our flight.
    ///
    /// It sends its own again then, and only the first fragment of the last message counts.
    fn asks_for_flight(fragment: &Fragment<'_>) -> bool {
        let msg_type = MessageType::from_u8(fragment.kind);
        let ends_flight = matches!(msg_type, MessageType::ClientHello | MessageType::Finished);
        fragment.offset == 0 && ends_flight
    }

    fn flight_resend_on_dupe(&mut self) -> Result<(), Error> {
        // The resend is of the same budget as the timed ones, so what comes again cannot get around
        // `flight_retries`.
        if self.flight_saved_records.is_empty() || !self.timers.request_resend(&mut self.rng) {
            return Ok(());
        }
        self.flight_resend("dupe triggers resend")
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        if self
            .timers
            .handle_timeout(now, &mut self.rng)
            .map_err(Error::Timeout)?
        {
            self.flight_resend("flight timeout")?;
        }

        // During handshake, schedule/flush ACKs to help peer with selective retransmission
        self.maybe_schedule_handshake_ack(now);
        self.maybe_flush_handshake_ack(now)?;

        Ok(())
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8], now: Instant) -> Output<'a> {
        let buf = match self.poll_app_data(buf) {
            PollOutput::Data(p) => return Output::ApplicationData(p),
            PollOutput::BufferTooSmall { needed } => return Output::BufferTooSmall { needed },
            PollOutput::None(b) => b,
        };

        self.maybe_schedule_handshake_ack(now);

        match self.poll_packet_tx(buf) {
            PollOutput::Data(p) => {
                if self.is_client {
                    self.timers.start_handshake(now);
                }
                self.timers.flight_sent(now);
                return Output::Packet(p);
            }
            PollOutput::BufferTooSmall { needed } => return Output::BufferTooSmall { needed },
            PollOutput::None(_) => {}
        }

        if self.close_notify_sequence.is_some() && !self.close_notify_reported {
            self.close_notify_reported = true;
            return Output::CloseNotify;
        }

        let next_timeout = self.poll_timeout(now);

        Output::Timeout(next_timeout)
    }

    fn poll_app_data<'a>(&mut self, buf: &'a mut [u8]) -> PollOutput<'a> {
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
        let len = p.len();
        buf[..len].copy_from_slice(&p);

        PollOutput::Data(&buf[..len])
    }

    /// Prevent subsequent records from being appended to the current last
    /// datagram in queue_tx. The next record will start a fresh datagram.
    fn seal_current_datagram(&mut self) {
        self.datagram_sealed = true;
    }

    fn poll_timeout(&self, now: Instant) -> Instant {
        let mut timeout = self.timers.poll_timeout(now);

        if let Some(deadline) = self.handshake_ack_deadline
            && deadline < timeout
        {
            timeout = deadline;
        }

        // One that only sends may have nothing else to wait for.
        if self.wants_new_keys() {
            timeout = now;
        }

        timeout
    }

    pub fn flight_begin(&mut self, flight_no: u8) {
        debug!("Begin flight {}", flight_no);
        self.timers.begin_flight(&mut self.rng);
        self.flight_clear_resends();
    }

    pub fn flight_stop_resend_timers(&mut self) {
        debug!("Stop flight timeout");
        self.timers.stop_flight();
    }

    fn flight_clear_resends(&mut self) {
        for entry in self.flight_saved_records.drain(..) {
            self.buffers_free.push(entry.fragment);
        }
    }

    pub fn flight_resend(&mut self, reason: &str) -> Result<(), Error> {
        debug!("Resending flight due to {}", reason);
        // Check before moving or sending the flight so exhaustion retains every
        // saved record and its history, including records already ACKed.
        if self.flight_saved_records.iter().any(|entry| {
            !entry.acked
                && entry.epoch > 0
                && entry.content_type == ContentType::Handshake
                && entry.fragment.len() - entry.fragment_len >= MAX_PREVIOUS_TRANSMISSIONS * 8
        }) {
            return Err(Error::TransmitHistoryFull);
        }
        let mut records = mem::take(&mut self.flight_saved_records);

        // Mark the current last datagram as "sealed" so resent records
        // go into fresh datagrams. Without this, can_append would pack
        // resent records into the same datagram as the original flight,
        // which causes duplicate handshake fragments at the receiver.
        self.seal_current_datagram();

        for entry in &mut records {
            // Selective retransmission: skip records that have been ACKed
            if entry.acked {
                continue;
            }

            let number =
                self.create_record(entry.content_type, entry.epoch, false, |fragment| {
                    fragment.extend_from_slice(entry.fragment());
                })?;
            // ACKs may name any transmission of a protected handshake
            // record (RFC 9147 section 7.2). ACK records themselves are
            // never ACKed and can be resent without retaining history.
            if entry.epoch > 0
                && entry.content_type == ContentType::Handshake
                && let Some(previous) = entry.send_seq
            {
                entry.fragment.extend_from_slice(&previous.to_be_bytes());
            }
            entry.send_seq = Some(number.sequence_number);
        }

        self.flight_saved_records = records;

        Ok(())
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
        self.take_handshake(wanted, body, false, true)
    }

    /// Like [`Self::next_handshake`], for a ClientHello that may be for DTLS 1.2: also if we have none of
    /// its cipher suites.
    pub(crate) fn next_client_hello_for_auto_sense(
        &mut self,
        body: &mut Buf,
    ) -> Result<Option<Handshake>, Error> {
        self.take_handshake(MessageType::ClientHello, body, true, true)
    }

    /// Like [`Self::next_handshake`], for a message after the handshake. No transcript has it, and another
    /// type is no error: its turn is later.
    pub fn next_handshake_no_transcript(
        &mut self,
        wanted: MessageType,
        body: &mut Buf,
    ) -> Result<Option<Handshake>, Error> {
        if !self.has_complete_handshake(wanted) {
            return Ok(None);
        }
        self.take_handshake(wanted, body, false, false)
    }

    fn take_handshake(
        &mut self,
        wanted: MessageType,
        body: &mut Buf,
        any_cipher_suites: bool,
        in_transcript: bool,
    ) -> Result<Option<Handshake>, Error> {
        let Some(message) = self.handshakes.peek() else {
            return Ok(None);
        };
        let msg_type = MessageType::from_u8(message.kind);
        if msg_type != wanted {
            debug!("Expected {wanted:?} and got {msg_type:?}");
            return Err(Error::UnexpectedMessage(
                UnexpectedMessageError::HandshakeOutOfOrder,
            ));
        }
        let handshake = Handshake::from_body(
            msg_type,
            message.seq,
            &message.body,
            self.cipher_suite,
            any_cipher_suites,
        );
        let handshake = match handshake {
            Ok(handshake) => handshake,
            Err(_) if self.peer_encryption_enabled => {
                return Err(Error::UnexpectedMessage(
                    UnexpectedMessageError::MalformedHandshake,
                ));
            }
            Err(error) => {
                debug!("Discarding {msg_type:?}: {error:?}");
                self.handshakes.discard();
                return Ok(None);
            }
        };

        *body = self.handshakes.accept().body;
        if in_transcript {
            // RFC 9147, section 5.2: without the fields that DTLS adds.
            self.transcript.reserve_exact(4 + body.len());
            self.transcript.push(msg_type.as_u8());
            let length = handshake.header.length.to_be_bytes();
            self.transcript.extend_from_slice(&length[1..]);
            self.transcript.extend_from_slice(body);
        }
        Ok(Some(handshake))
    }

    /// Await a message again that [`Self::next_handshake`] has given, as if it never came.
    ///
    /// `transcript_len` is the length of the transcript before it.
    pub fn await_again(&mut self, handshake: &Handshake, transcript_len: usize) {
        self.transcript.resize(transcript_len, 0);
        self.handshakes.start_at(handshake.header.message_seq);
    }

    /// Send a record in this epoch. With `save_fragment` it is a part of our flight. Gives its number.
    pub fn create_record<F>(
        &mut self,
        content_type: ContentType,
        epoch: u16,
        save_fragment: bool,
        f: F,
    ) -> Result<Sequence, Error>
    where
        F: FnOnce(&mut Buf),
    {
        let mut fragment = self.buffers_free.pop();
        f(&mut fragment);

        if save_fragment {
            let mut clone = self.buffers_free.pop();
            clone.extend_from_slice(&fragment);
            // A reused buffer may be large, and this is kept for the whole flight.
            clone.shrink_to_fit();
            self.flight_saved_records.push(Entry {
                content_type,
                epoch,
                send_seq: None,
                fragment_len: fragment.len(),
                fragment: clone,
                acked: false,
            });
        }

        let can_append = !self.datagram_sealed
            && self.queue_tx.back().is_some_and(|datagram| {
                let room = self.config.mtu().saturating_sub(datagram.len());
                let most = self.records.max_content(epoch, room);
                most.is_some_and(|most| fragment.len() <= most)
            });

        if !can_append && self.queue_tx.len() >= self.config.max_queue_tx() {
            warn!(
                "Transmit queue full (max {}): {:?}",
                self.config.max_queue_tx(),
                self.queue_tx
            );
            return Err(Error::TransmitQueueFull);
        }

        let mut datagram = match can_append {
            true => self.queue_tx.pop_back().expect("there is one to append to"),
            false => self.buffers_free.pop(),
        };
        let sealed = self.records.seal(
            epoch,
            content_type,
            &[&fragment],
            &mut self.rng,
            &mut datagram,
        );
        if can_append || sealed.is_ok() {
            self.queue_tx.push_back(datagram);
        }
        let number = match sealed {
            Err(error @ Error::SecurityError(SecurityError::EncryptionLimit))
                if content_type != ContentType::Alert =>
            {
                return Err(self.end_session(INTERNAL_ERROR, error));
            }
            sealed => sealed?,
        };
        self.datagram_sealed = false;
        self.buffers_free.push(fragment);

        if save_fragment && let Some(entry) = self.flight_saved_records.last_mut() {
            entry.send_seq = Some(number.sequence_number);
        }
        Ok(number)
    }

    /// The number for our next handshake message. They do not start again (RFC 9147, section 5.2), so
    /// this is an error when none is left.
    fn take_message_number(&mut self) -> Result<u16, Error> {
        let number = self.next_handshake_seq_no;
        self.next_handshake_seq_no = number.checked_add(1).ok_or(Error::InvalidState(
            InvalidStateError::NoHandshakeNumberLeft,
        ))?;
        Ok(number)
    }

    /// Create a handshake message and wrap it in a DTLS record.
    pub fn create_handshake<F>(&mut self, msg_type: MessageType, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        let mut body_buffer = self.buffers_free.pop();

        f(&mut body_buffer, self)?;

        let message_seq = self.take_message_number()?;
        let handshake_header = Header {
            msg_type,
            length: body_buffer.len() as u32,
            message_seq,
            fragment_offset: 0,
            fragment_length: body_buffer.len() as u32,
        };

        // Write TLS 1.3 transcript: msg_type(1) + length(3) + body (no DTLS framing)
        // A peer may have made the transcript large, so do not let it double.
        self.transcript.reserve_exact(4 + body_buffer.len());
        self.transcript.push(msg_type.as_u8());
        self.transcript
            .extend_from_slice(&handshake_header.length.to_be_bytes()[1..]);
        self.transcript
            .extend_from_slice(&body_buffer[..handshake_header.length as usize]);

        let epoch = epoch_for_message(msg_type);
        let total_len = body_buffer.len();
        let mut offset: usize = 0;

        // The most of a message that a record of at most this many bytes can have.
        let most_in = |records: &Records, room| {
            let most = records.max_content(epoch, room)?;
            most.checked_sub(Handshake::HEADER_LEN)
        };
        let mtu = self.config.mtu();
        let most_alone = most_in(&self.records, mtu)
            .ok_or(CryptoError::SendKeysNotAvailable { epoch })?
            .max(1);

        while offset < total_len || (total_len == 0 && offset == 0) {
            let used = self.queue_tx.back().map_or(0, |b| b.len());
            let available_for_body = most_in(&self.records, mtu.saturating_sub(used))
                .filter(|most| *most > 0)
                .unwrap_or(most_alone);

            let remaining_body_bytes = total_len.saturating_sub(offset);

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

            self.create_record(ContentType::Handshake, epoch, true, |fragment| {
                frag_handshake.serialize(&body_buffer, fragment);
            })?;

            if total_len == 0 {
                break;
            }

            offset += chunk_len;
        }

        self.buffers_free.push(body_buffer);

        Ok(())
    }

    /// The handshake is complete, for a client: it needs no more of what the server sends in it.
    pub fn release_application_data(&mut self) -> Result<(), Error> {
        self.release_application_data_retaining_handshake_keys()?;
        self.records.stop_reading(HANDSHAKE_EPOCH);
        // The server has all that it needs of them once it has our Finished.
        self.received_record_numbers.clear();
        Ok(())
    }

    /// The handshake is complete, and what the peer sends from now on is read. A server goes on to read
    /// the epoch of the handshake: its client sends Finished again if our ACK was lost.
    pub fn release_application_data_retaining_handshake_keys(&mut self) -> Result<(), Error> {
        self.release_app_data = true;
        self.handshakes.raise(FIRST_DATA_EPOCH);
        self.records.read_only_alerts_in_plaintext();
        if let Some(epoch) = self.peer_epoch.take() {
            self.start_reading(epoch)?;
        }
        self.timers.finish_handshake();
        Ok(())
    }

    /// Take the oldest alert of the peer that nobody has taken.
    pub fn poll_alert(&mut self) -> Option<ReceivedAlert> {
        self.alerts.pop()
    }

    /// Whether a close_notify alert has been received from the peer.
    pub fn close_notify_received(&self) -> bool {
        self.close_notify_sequence.is_some()
    }

    /// Whether a received close_notify still needs to be surfaced.
    pub fn close_notify_pending(&self) -> bool {
        self.close_notify_sequence.is_some() && !self.close_notify_reported
    }

    /// Whether close-related output remains to be polled.
    pub fn has_pending_close_output(&self) -> bool {
        !self.queue_tx.is_empty() || self.close_notify_pending()
    }

    /// Cancel in-flight retransmissions without clearing the transmit queue.
    /// Used by close() to stop retransmitting control records while still
    /// allowing the queued close_notify alert to be sent.
    pub fn cancel_flights(&mut self) {
        self.has_closed = true;
        self.flight_saved_records.clear();
        self.timers.stop();
        self.handshake_ack_deadline = None;
    }

    /// Abort the connection: flush all queued output, retransmission state, and
    /// disable timers so that no further packets are emitted.
    pub fn abort(&mut self) {
        self.has_ended = true;
        self.queue_tx.clear();
        self.flight_saved_records.clear();
        self.timers.stop();
        self.handshake_ack_deadline = None;
    }

    /// Send an ACK record listing received handshake record numbers.
    ///
    /// ACK format: record_numbers_length(2) + N * (epoch(8) + sequence(8))
    pub fn send_ack(&mut self) -> Result<(), Error> {
        self.send_ack_inner(false)
    }

    /// Acknowledge the last flight of a client, which is the answer to ours (RFC 9147, section 7.1).
    pub fn send_ack_retransmittable(&mut self) -> Result<(), Error> {
        self.flight_clear_resends();
        self.send_ack_inner(true)
    }

    fn send_ack_inner(&mut self, save_fragment: bool) -> Result<(), Error> {
        if self.received_record_numbers.is_empty() {
            return Ok(());
        }

        let mut entries = mem::take(&mut self.received_record_numbers);
        let epoch = self.newest_send_epoch();

        self.create_ack(epoch, save_fragment, &mut entries)
    }

    /// Of those with keys.
    fn newest_send_epoch(&self) -> u16 {
        match self.app_send_secret {
            Some(_) => self.app_send_epoch,
            None => HANDSHAKE_EPOCH,
        }
    }

    fn create_ack(
        &mut self,
        epoch: u16,
        save_fragment: bool,
        record_numbers: &mut [(u64, u64)],
    ) -> Result<(), Error> {
        // RFC 9147, section 7: in increasing order.
        record_numbers.sort_unstable();
        self.create_record(ContentType::Ack, epoch, save_fragment, |fragment| {
            // record_numbers_length: 2 bytes, value = record_numbers.len() * 16
            let len = (record_numbers.len() * 16) as u16;
            fragment.extend_from_slice(&len.to_be_bytes());
            for (epoch, seq) in record_numbers {
                fragment.extend_from_slice(&epoch.to_be_bytes());
                fragment.extend_from_slice(&seq.to_be_bytes());
            }
        })?;
        Ok(())
    }

    /// Process an ACK that came in this epoch, marking acknowledged flight entries.
    fn process_ack(&mut self, epoch: u16, ack_data: &[u8]) -> Result<(), Error> {
        if ack_data.len() < 2 {
            return Ok(());
        }

        let record_numbers_len = u16::from_be_bytes([ack_data[0], ack_data[1]]) as usize;
        let entries_data = &ack_data[2..];

        if entries_data.len() != record_numbers_len || !record_numbers_len.is_multiple_of(16) {
            return Ok(());
        }

        let num_entries = record_numbers_len / 16;
        for i in 0..num_entries {
            let offset = i * 16;
            if offset + 16 > entries_data.len() {
                break;
            }
            let ack_epoch = u64::from_be_bytes(
                // unwrap: bounds checked above
                entries_data[offset..offset + 8].try_into().unwrap(),
            );
            let ack_seq = u64::from_be_bytes(
                // unwrap: bounds checked above
                entries_data[offset + 8..offset + 16].try_into().unwrap(),
            );

            // RFC 9147, section 7: during the handshake an ACK has at least the epoch of the records that it
            // is for.
            if epoch < FIRST_DATA_EPOCH && ack_epoch > u64::from(epoch) {
                continue;
            }

            // Mark matching flight entries as acknowledged
            for entry in &mut self.flight_saved_records {
                if entry.epoch as u64 == ack_epoch && entry.was_sent_as(ack_seq) {
                    entry.acked = true;
                }
            }
        }

        // If all epoch-2 records in the flight are ACKed, stop retransmitting.
        // This happens when the peer ACKs our handshake flight.
        let has_epoch2 = self.flight_saved_records.iter().any(|e| e.epoch == 2);
        let all_epoch2_acked = self
            .flight_saved_records
            .iter()
            .filter(|e| e.epoch == 2)
            .all(|e| e.acked);
        if has_epoch2 && all_epoch2_acked {
            debug!("Handshake flight ACKed; stopping retransmission");
            self.timers.stop_flight();
            self.flight_clear_resends();
        }

        // Rotate send keys only after the peer ACKs our KeyUpdate. Until then,
        // application data continues on the old/current application epoch.
        if self.key_update_in_flight
            && !self.flight_saved_records.is_empty()
            && self.flight_saved_records.iter().all(|e| e.acked)
        {
            debug!("KeyUpdate ACKed; rotating send keys");
            self.update_send_keys()?;
            self.key_update_in_flight = false;
            self.flight_clear_resends();
            self.timers.stop_flight();
        }

        self.send_owed_key_update()
    }

    // =========================================================================
    // Handshake ACK Scheduling (RFC 9147 Section 7)
    // =========================================================================

    /// Whether we're in the DTLS 1.3 handshake phase where ACK scheduling applies.
    ///
    /// True when handshake keys are installed but application keys are not yet.
    /// This corresponds to the client receiving the server's encrypted flight.
    fn handshake_in_progress(&self) -> bool {
        !self.has_ended
            && self.records.is_reading(HANDSHAKE_EPOCH)
            && self.app_send_secret.is_none()
    }

    /// Schedule a handshake ACK if we detect gaps or partial flights.
    fn maybe_schedule_handshake_ack(&mut self, now: Instant) {
        if !self.handshake_in_progress() {
            self.handshake_ack_deadline = None;
            return;
        }

        if self.handshake_ack_deadline.is_some() {
            return;
        }

        if !self.handshakes.is_incomplete() {
            return;
        }

        // If we detect a gap (missing fragments/messages), send ACK immediately.
        // Otherwise, use RTO/4 delay to allow piggybacking on the next flight.
        let delay = if self.handshakes.has_gap() {
            Duration::from_millis(0)
        } else {
            self.timers.rto() / 4
        };

        self.handshake_ack_deadline = Some(deadline(now, delay));
    }

    /// Flush a scheduled handshake ACK if the deadline has passed.
    fn maybe_flush_handshake_ack(&mut self, now: Instant) -> Result<(), Error> {
        let Some(ack_at) = self.handshake_ack_deadline else {
            return Ok(());
        };

        if now < ack_at {
            return Ok(());
        }

        // A gap keeps `maybe_schedule_handshake_ack` wanting a zero-delay ACK.
        // After we flush one, wait RTO/4 before arming another so poll/handle_timeout
        // cannot busy-loop sending ACKs with the clock stuck.
        self.handshake_ack_deadline = self
            .handshakes
            .has_gap()
            .then(|| deadline(now, self.timers.rto() / 4));

        // All of them have epoch 2, as there are no later keys yet.
        if !self.handshake_in_progress() || self.received_record_numbers.is_empty() {
            return Ok(());
        }
        let mut record_numbers = self.received_record_numbers.clone();
        self.create_ack(2, false, &mut record_numbers)
    }

    /// Pop a buffer from the buffer pool for temporary use
    pub(crate) fn pop_buffer(&mut self) -> Buf {
        self.buffers_free.pop()
    }

    /// Return a buffer to the buffer pool
    pub(crate) fn push_buffer(&mut self, buf: Buf) {
        self.buffers_free.push(buf);
    }

    // =========================================================================
    // Key Schedule
    // =========================================================================

    fn hmac(&self) -> &dyn HmacProvider {
        self.config.crypto_provider().hmac_provider
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        // unwrap: cipher_suite must be set before key schedule operations
        self.cipher_suite.unwrap().hash_algorithm()
    }

    fn suite_provider(&self) -> &'static dyn SupportedDtls13CipherSuite {
        let suite = self.cipher_suite.unwrap();
        *self
            .config
            .crypto_provider()
            .dtls13_cipher_suites
            .iter()
            .find(|cs| cs.suite() == suite)
            .expect("cipher suite not found in provider")
    }

    /// Derive the early secret: HKDF-Extract(0, 0) [no PSK support]
    pub fn derive_early_secret(&mut self) -> Result<Buf, Error> {
        let hash = self.hash_algorithm();
        let hash_len = hash.output_len();
        let zeros = [0u8; 48];
        let zeros = &zeros[..hash_len];
        let mut early_secret = self.buffers_free.pop();
        prf_hkdf::hkdf_extract(self.hmac(), hash, zeros, zeros, &mut early_secret)
            .map_err(Error::CryptoError)?;
        Ok(early_secret)
    }

    /// Derive handshake secrets from ECDHE shared secret + transcript hash through ServerHello.
    ///
    /// Returns (client_handshake_traffic_secret, server_handshake_traffic_secret, handshake_secret)
    pub fn derive_handshake_secrets(
        &mut self,
        shared_secret: &[u8],
    ) -> Result<(Buf, Buf, Buf), Error> {
        // Call derive_early_secret first (needs &mut self) before borrowing hmac
        let early_secret = self.derive_early_secret()?;
        let mut handshake_secret = self.buffers_free.pop();
        let mut c_hs_traffic = self.buffers_free.pop();
        let mut s_hs_traffic = self.buffers_free.pop();

        let hash = self.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = self.hmac();

        // Derive-Secret(early_secret, "derived", "")
        let empty_hash = self.transcript_hash_of(b"");
        let mut derived = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &early_secret,
            b"derived",
            &empty_hash,
            &mut derived,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // handshake_secret = HKDF-Extract(derived, shared_secret)
        prf_hkdf::hkdf_extract(hmac, hash, &derived, shared_secret, &mut handshake_secret)
            .map_err(Error::CryptoError)?;

        // Get transcript hash up to and including ServerHello
        let mut transcript_hash = Buf::new();
        self.transcript_hash(&mut transcript_hash);

        // client_handshake_traffic_secret
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &handshake_secret,
            b"c hs traffic",
            &transcript_hash,
            &mut c_hs_traffic,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // server_handshake_traffic_secret
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &handshake_secret,
            b"s hs traffic",
            &transcript_hash,
            &mut s_hs_traffic,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        self.buffers_free.push(early_secret);
        Ok((c_hs_traffic, s_hs_traffic, handshake_secret))
    }

    /// Install handshake keys (epoch 2) from the traffic secrets.
    pub fn install_handshake_keys(
        &mut self,
        client_traffic_secret: &Buf,
        server_traffic_secret: &Buf,
    ) -> Result<(), Error> {
        let (send_secret, recv_secret) = if self.is_client {
            (client_traffic_secret, server_traffic_secret)
        } else {
            (server_traffic_secret, client_traffic_secret)
        };

        let ours = self.protection(send_secret)?;
        let theirs = self.protection(recv_secret)?;
        let KeyLimits { sent, refused } = self.key_limits();
        self.records
            .start_sending(SendEpoch::new(HANDSHAKE_EPOCH, sent, ours))?;
        self.start_reading(RecvEpoch::new(HANDSHAKE_EPOCH, refused, theirs))?;

        Ok(())
    }

    /// Derive application secrets from transcript hash through server Finished.
    ///
    /// Returns (client_app_traffic_secret, server_app_traffic_secret)
    pub fn derive_application_secrets(
        &mut self,
        handshake_secret: &[u8],
    ) -> Result<(Buf, Buf), Error> {
        let mut exp_master = self.buffers_free.pop();
        let mut c_ap_traffic = self.buffers_free.pop();
        let mut s_ap_traffic = self.buffers_free.pop();
        let hash = self.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = self.hmac();

        // Derive-Secret(handshake_secret, "derived", "")
        let empty_hash = self.transcript_hash_of(b"");
        let mut derived = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            handshake_secret,
            b"derived",
            &empty_hash,
            &mut derived,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // master_secret = HKDF-Extract(derived, 0)
        let zeros = [0u8; 48];
        let zeros = &zeros[..hash_len];
        let mut master_secret = Buf::new();
        prf_hkdf::hkdf_extract(hmac, hash, &derived, zeros, &mut master_secret)
            .map_err(Error::CryptoError)?;

        // Get transcript hash up to and including server Finished
        let mut transcript_hash = Buf::new();
        self.transcript_hash(&mut transcript_hash);

        // exporter_master_secret = Derive-Secret(master_secret, "exp master", transcript_hash)
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &master_secret,
            b"exp master",
            &transcript_hash,
            &mut exp_master,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // client_application_traffic_secret_0
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &master_secret,
            b"c ap traffic",
            &transcript_hash,
            &mut c_ap_traffic,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // server_application_traffic_secret_0
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &master_secret,
            b"s ap traffic",
            &transcript_hash,
            &mut s_ap_traffic,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // Store exporter master secret (deferred to avoid borrow conflict with hmac)
        self.exporter_master_secret = Some(exp_master);

        Ok((c_ap_traffic, s_ap_traffic))
    }

    /// Install application keys (epoch 3) from the traffic secrets. What the peer sends with them is read
    /// once the handshake is complete.
    pub fn install_application_keys(
        &mut self,
        client_traffic_secret: &Buf,
        server_traffic_secret: &Buf,
    ) -> Result<(), Error> {
        let (send_secret, recv_secret) = if self.is_client {
            (client_traffic_secret, server_traffic_secret)
        } else {
            (server_traffic_secret, client_traffic_secret)
        };

        let ours = self.protection(send_secret)?;
        let theirs = self.protection(recv_secret)?;
        let KeyLimits { sent, refused } = self.key_limits();
        self.records
            .start_sending(SendEpoch::new(FIRST_DATA_EPOCH, sent, ours))?;
        self.peer_epoch = Some(RecvEpoch::new(FIRST_DATA_EPOCH, refused, theirs));
        self.app_send_epoch = FIRST_DATA_EPOCH;
        self.aead_encryption_threshold = self.new_threshold();
        self.app_send_secret = Some(send_secret.to_buf());
        self.app_recv_secret = Some((FIRST_DATA_EPOCH, recv_secret.to_buf()));

        Ok(())
    }

    /// Derive the next application traffic secret from the current one.
    /// Per RFC 8446 Section 7.2: application_traffic_secret_N+1 =
    ///   HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", Hash.length)
    fn derive_next_traffic_secret(&self, current: &Buf) -> Result<Buf, Error> {
        let hash = self.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = self.hmac();

        let mut next = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            current,
            b"traffic upd",
            &[],
            &mut next,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        Ok(next)
    }

    /// Send with the next keys, and no more with those from before.
    fn update_send_keys(&mut self) -> Result<(), Error> {
        let current = self.app_send_secret.as_ref().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoCurrentAppSendKeysForKeyUpdate,
        ))?;
        let next = next_epoch(self.app_send_epoch)?;
        let next_secret = self.derive_next_traffic_secret(current)?;
        let ours = self.protection(&next_secret)?;

        let limit = self.key_limits().sent;
        self.records
            .start_sending(SendEpoch::new(next, limit, ours))?;
        self.records.stop_sending(self.app_send_epoch);
        self.app_send_epoch = next;
        self.app_send_secret = Some(next_secret);
        self.aead_encryption_threshold = self.new_threshold();

        debug!("Send keys updated to epoch {}", self.app_send_epoch);

        Ok(())
    }

    /// Read what the peer sends with its next keys, and what is late of the epochs before.
    pub fn update_recv_keys(&mut self) -> Result<(), Error> {
        let (epoch, current) = self.app_recv_secret.as_ref().ok_or(Error::InvalidState(
            crate::InvalidStateError::NoCurrentAppRecvKeysForKeyUpdate,
        ))?;
        let epoch = match next_epoch(*epoch) {
            Ok(epoch) => epoch,
            // We cannot follow. Its messages have hardly more numbers than there are epochs.
            Err(error) => return Err(self.end_session(INTERNAL_ERROR, error)),
        };
        let next_secret = self.derive_next_traffic_secret(current)?;
        let theirs = self.protection(&next_secret)?;

        // What is late is of the epoch before: the peer has the ACK of its last KeyUpdate before it sends
        // another.
        let over = epoch - 2;
        if over >= FIRST_DATA_EPOCH {
            self.records.stop_reading(over);
        }
        // A client may send its Finished again until then. The new epoch has the same bits in a header.
        if epoch == HANDSHAKE_EPOCH + 4 {
            self.records.stop_reading(HANDSHAKE_EPOCH);
        }
        let limit = self.key_limits().refused;
        self.start_reading(RecvEpoch::new(epoch, limit, theirs))?;
        self.app_recv_secret = Some((epoch, next_secret));

        debug!("Recv keys updated to epoch {}", epoch);

        Ok(())
    }

    /// Create and send a KeyUpdate handshake message.
    ///
    /// Arms the flight timer for retransmission. The KeyUpdate is sent on
    /// the current app epoch. Send keys rotate only after its ACK arrives.
    ///
    /// There is none when [`Self::can_update_keys`] says no.
    pub fn create_key_update(&mut self, request: KeyUpdateRequest) -> Result<(), Error> {
        if !self.can_update_keys() {
            debug!("No KeyUpdate can go now");
            return Ok(());
        }

        // Set up retransmission
        self.timers.begin_flight(&mut self.rng);
        self.flight_clear_resends();

        let msg_seq = self.take_message_number()?;

        let epoch = self.app_send_epoch;

        // Also if there is no room for it now: then the timer sends it.
        self.key_update_in_flight = true;
        if request == KeyUpdateRequest::UpdateRequested {
            self.asked_in_epoch = self.app_recv_secret.as_ref().map(|(epoch, _)| *epoch);
        }

        // Build the handshake message manually (12-byte DTLS header + 1-byte body)
        self.create_record(ContentType::Handshake, epoch, true, |fragment| {
            // DTLS handshake header (12 bytes):
            // msg_type(1) + length(3) + message_seq(2) + fragment_offset(3) + fragment_length(3)
            fragment.push(MessageType::KeyUpdate.as_u8());
            fragment.extend_from_slice(&1u32.to_be_bytes()[1..]); // length = 1
            fragment.extend_from_slice(&msg_seq.to_be_bytes()); // message_seq
            fragment.extend_from_slice(&0u32.to_be_bytes()[1..]); // fragment_offset = 0
            fragment.extend_from_slice(&1u32.to_be_bytes()[1..]); // fragment_length = 1
            // Body: 1 byte
            fragment.push(request.as_u8());
        })?;

        debug!(
            "KeyUpdate sent (request={:?}) on epoch {}, awaiting ACK before rotating send keys",
            request, epoch
        );

        Ok(())
    }

    /// What protects the records of an epoch, with the keys from this traffic secret (RFC 8446, section
    /// 7.3, and RFC 9147, section 4.2.3).
    fn protection(&self, traffic_secret: &Buf) -> Result<Box<Aead13>, Error> {
        let hash = self.hash_algorithm();
        let suite = self.suite_provider();
        let hmac = self.hmac();

        // key = HKDF-Expand-Label(secret, "key", "", key_length)
        let mut key = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            traffic_secret,
            b"key",
            &[],
            &mut key,
            suite.key_len(),
        )
        .map_err(Error::CryptoError)?;

        // iv = HKDF-Expand-Label(secret, "iv", "", iv_length)
        let mut iv_buf = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            traffic_secret,
            b"iv",
            &[],
            &mut iv_buf,
            suite.iv_len(),
        )
        .map_err(Error::CryptoError)?;

        let mut sn_key = Buf::new();
        // sn_key = HKDF-Expand-Label(secret, "sn", "", key_length)
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            traffic_secret,
            b"sn",
            &[],
            &mut sn_key,
            suite.key_len(),
        )
        .map_err(Error::CryptoError)?;

        let cipher = suite.create_cipher(&key).map_err(Error::CryptoError)?;

        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_buf);

        Ok(Box::new(Aead13::new(suite, cipher, iv, sn_key)))
    }

    /// Compute verify_data for Finished messages.
    ///
    /// finished_key = HKDF-Expand-Label(traffic_secret, "finished", "", Hash.len)
    /// verify_data = HMAC(finished_key, transcript_hash)
    ///
    /// We use `hkdf_extract(salt=finished_key, IKM=transcript_hash)` to compute
    /// the HMAC because HKDF-Extract is defined as HMAC-Hash(salt, IKM) (RFC 5869
    /// §2.2). This gives us a generic HMAC that works for any hash algorithm
    /// (SHA-256, SHA-384) without needing a separate per-algorithm HMAC API.
    pub fn compute_verify_data(&self, traffic_secret: &[u8]) -> Result<Buf, Error> {
        let hash = self.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = self.hmac();

        // finished_key = HKDF-Expand-Label(secret, "finished", "", Hash.len)
        let mut finished_key = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            traffic_secret,
            b"finished",
            &[],
            &mut finished_key,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        let mut transcript_hash = Buf::new();
        self.transcript_hash(&mut transcript_hash);

        // HMAC(finished_key, transcript_hash) via HKDF-Extract(salt=key, IKM=data)
        let mut verify_data = Buf::new();
        prf_hkdf::hkdf_extract(
            hmac,
            hash,
            &finished_key,
            &transcript_hash,
            &mut verify_data,
        )
        .map_err(Error::CryptoError)?;

        Ok(verify_data)
    }

    // =========================================================================
    // Transcript Management
    // =========================================================================

    pub fn transcript_hash(&self, out: &mut Buf) {
        let hash = self.hash_algorithm();
        let mut ctx = self
            .config
            .crypto_provider()
            .hash_provider
            .create_hash(hash)
            // The configuration was only made with it.
            .expect("the hash of a cipher suite");
        ctx.update(&self.transcript);
        ctx.clone_and_finalize(out);
    }

    /// Compute transcript hash of arbitrary data (e.g. empty for "derived" label).
    fn transcript_hash_of(&self, data: &[u8]) -> Buf {
        let hash = self.hash_algorithm();
        let mut ctx = self
            .config
            .crypto_provider()
            .hash_provider
            .create_hash(hash)
            // The configuration was only made with it.
            .expect("the hash of a cipher suite");
        ctx.update(data);
        let mut out = Buf::new();
        ctx.clone_and_finalize(&mut out);
        out
    }

    /// Replace transcript with message_hash for HelloRetryRequest.
    ///
    /// Per RFC 8446 Section 4.4.1: Hash replaces transcript with
    /// message_hash = 0xFE || 00 00 Hash.length || Hash(CH1)
    ///
    /// `split_at` is the byte offset that separates the portion to hash (CH1)
    /// from the tail to preserve (HRR bytes appended by next_handshake).
    /// The transcript becomes: message_hash(CH1) || transcript[split_at..].
    pub fn replace_transcript_with_message_hash(&mut self, split_at: usize) {
        let hash = self.hash_algorithm();
        let mut hash_ctx = self
            .config
            .crypto_provider()
            .hash_provider
            .create_hash(hash)
            // The configuration was only made with it.
            .expect("the hash of a cipher suite");
        hash_ctx.update(&self.transcript[..split_at]);
        let mut hash_value = Buf::new();
        hash_ctx.clone_and_finalize(&mut hash_value);

        // Build new transcript: message_hash || tail
        let mut new_transcript = self.buffers_free.pop();
        // message_hash construct: msg_type=0xFE, length(3)=hash_len
        new_transcript.push(0xFE);
        let hash_len = hash_value.len() as u32;
        new_transcript.extend_from_slice(&hash_len.to_be_bytes()[1..]);
        new_transcript.extend_from_slice(&hash_value);
        // Append the preserved tail (HRR bytes)
        new_transcript.extend_from_slice(&self.transcript[split_at..]);

        let old = mem::replace(&mut self.transcript, new_transcript);
        self.buffers_free.push(old);
    }

    // =========================================================================
    // Peer Encryption Management
    // =========================================================================

    /// From now on the peer protects what it sends.
    pub fn enable_peer_encryption(&mut self) {
        debug!("Peer encryption enabled");
        self.peer_encryption_enabled = true;
        self.handshakes.raise(HANDSHAKE_EPOCH);
    }

    // =========================================================================
    // Key Exchange Helpers
    // =========================================================================

    pub fn find_kx_group(
        &self,
        group: crate::types::NamedGroup,
    ) -> Option<&'static dyn SupportedKxGroup> {
        self.config.kx_groups().find(|g| g.name() == group)
    }

    // =========================================================================
    // Signature Verification
    // =========================================================================

    pub fn verify_signature(
        &self,
        cert_der: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: HashAlgorithm,
        sig_alg: crate::types::SignatureAlgorithm,
    ) -> Result<(), Error> {
        let provider = self.config.crypto_provider();
        let digest = provider.digest(hash_alg, data)?;
        provider
            .signature_verification
            .verify_signature(cert_der, &digest, signature, sig_alg)
            .map_err(Error::CryptoError)
    }

    // =========================================================================
    // Extract SRTP Keying Material
    // =========================================================================

    pub fn extract_srtp_keying_material(
        &self,
        profile: crate::crypto::SrtpProfile,
    ) -> Result<(ArrayVec<u8, 88>, crate::crypto::SrtpProfile), Error> {
        let hash = self.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = self.hmac();

        let exp_master = self
            .exporter_master_secret
            .as_ref()
            .ok_or(Error::CryptoError(
                CryptoError::ExporterMasterSecretNotDerived,
            ))?;

        let total_len = profile.keying_material_len();

        // RFC 8446 Section 7.5:
        // 1. derived_secret = Derive-Secret(exporter_master_secret, label, "")
        let empty_hash = self.transcript_hash_of(b"");
        let mut derived = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            exp_master,
            b"EXTRACTOR-dtls_srtp",
            &empty_hash,
            &mut derived,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // 2. result = HKDF-Expand-Label(derived_secret, "exporter", Hash(context), length)
        let context_hash = self.transcript_hash_of(b"");
        let mut keying_material_buf = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &derived,
            b"exporter",
            &context_hash,
            &mut keying_material_buf,
            total_len,
        )
        .map_err(Error::CryptoError)?;

        let mut keying_material = ArrayVec::new();
        for &b in keying_material_buf.iter().take(total_len) {
            keying_material.push(b);
        }

        Ok((keying_material, profile))
    }

    pub fn random(&mut self) -> Result<Random, CryptoError> {
        Random::new(&mut self.rng)
    }

    pub fn random_arr<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        self.rng.random()
    }

    pub fn seeded_random_arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.rng.seeded_bytes()
    }
}

impl Entry {
    fn fragment(&self) -> &[u8] {
        &self.fragment[..self.fragment_len]
    }

    fn was_sent_as(&self, seq: u64) -> bool {
        self.send_seq == Some(seq)
            || self.fragment[self.fragment_len..]
                .as_chunks::<8>()
                .0
                .iter()
                .any(|previous| *previous == seq.to_be_bytes())
    }
}

// =========================================================================
// Helper Functions
// =========================================================================

/// The epoch after this one, if there is one: they do not start again (RFC 9147, section 8).
fn next_epoch(epoch: u16) -> Result<u16, Error> {
    let next = epoch.checked_add(1).filter(|next| *next <= LAST_EPOCH);
    next.ok_or(CryptoError::NoEpochLeft.into())
}

/// Pick a random AEAD encryption threshold in `[3/4 * limit, limit]`.
///
/// Jittering prevents both sides from triggering KeyUpdate simultaneously
/// when they share the same configured limit.
fn jittered_aead_threshold(limit: u64, rng: &mut SeededRng) -> u64 {
    let quarter = limit / 4;
    if quarter == 0 {
        return limit;
    }
    let offset: u64 = rng.jitter_u64() % (quarter + 1);
    limit - quarter + offset
}

/// Determine the epoch for a handshake message type.
///
/// In DTLS 1.3, ClientHello and ServerHello are sent as plaintext (epoch 0).
/// All other handshake messages are encrypted (epoch 2).
fn epoch_for_message(msg_type: MessageType) -> u16 {
    match msg_type {
        MessageType::ClientHello | MessageType::ServerHello => 0,
        _ => 2,
    }
}

#[cfg(all(
    test,
    feature = "rcgen",
    any(feature = "aws-lc-rs", feature = "rust-crypto")
))]
mod tests {
    use super::*;

    use crate::certificate::generate_self_signed_certificate;

    impl Engine {
        /// Take all records of a datagram, without the states.
        pub fn take_datagram(&mut self, packet: &[u8]) -> Result<(), Error> {
            let mut datagram = self.datagram(packet);
            while self.take_record(&mut datagram, Instant::now())? {}
            Ok(())
        }

        pub fn is_reading(&self, epoch: u16) -> bool {
            self.records.is_reading(epoch)
        }

        /// An engine after the handshake. All of them have the same keys.
        pub fn connected() -> Engine {
            protected_test_engine()
        }

        /// Leave this many records for the keys of an epoch, by the limit of their suite.
        pub fn leave_records(&mut self, epoch: u16, left: u64) {
            let limit = KeyLimits::of(Dtls13CipherSuite::AES_128_GCM_SHA256).sent;
            self.records.set_sent(epoch, limit - left);
        }
    }

    fn test_engine() -> Engine {
        let cert = generate_self_signed_certificate().expect("gen cert");
        let config = Arc::new(Config::builder().build().expect("build config"));
        Engine::new(config, cert)
    }

    /// An engine whose next buffers are large, as a large datagram leaves them.
    fn engine_with_large_free_buffers() -> Engine {
        let cert = generate_self_signed_certificate().expect("gen cert");
        let mut engine = Engine::new(Arc::new(Config::default()), cert);
        let mut buffers: Vec<Buf> = (0..4).map(|_| engine.pop_buffer()).collect();
        for mut buffer in buffers.drain(..) {
            buffer.extend_from_slice(&[0; 5000]);
            engine.push_buffer(buffer);
        }
        engine
    }

    /// The messages may come before what waits for its keys, or after it.
    #[test]
    fn what_waits_for_its_keys_makes_way_for_messages() {
        const LIMIT: usize = 4000;
        let cert = generate_self_signed_certificate().expect("gen cert");
        let config = Config::builder().max_queue_rx_bytes(LIMIT).build();
        let mut engine = Engine::new(Arc::new(config.expect("valid config")), cert);
        let ciphertext = [
            &[
                0x2e,
                0,
                0,
                3000u16.to_be_bytes()[0],
                3000u16.to_be_bytes()[1],
            ][..],
            &[7; 3000],
        ]
        .concat();
        engine.take_datagram(&ciphertext).expect("keep it");
        for seq in 1..=8 {
            let used = engine.handshakes.memory();
            let waiting = engine.waiting.as_ref().map_or(0, Buf::memory);
            assert!(used + waiting <= LIMIT, "{used} and {waiting}");
            assert_eq!(waiting > 0, used < 1000, "{used} and {waiting}");
            let later = whole(MessageType::Certificate, seq, &[0; 200]);
            let mut sender = test_engine();
            sender
                .create_record(ContentType::Handshake, 0, false, |out| {
                    out.push(later.kind);
                    out.extend_from_slice(&200u32.to_be_bytes()[1..]); // length
                    out.extend_from_slice(&later.seq.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes()[1..]); // fragment offset
                    out.extend_from_slice(&200u32.to_be_bytes()[1..]); // fragment length
                    out.extend_from_slice(later.bytes);
                })
                .expect("a record");
            for packet in engine_packets(&mut sender, Instant::now()) {
                engine.take_datagram(&packet).expect("keep the message");
            }
        }
        assert!(engine.waiting.is_none());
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
    fn own_message_does_not_double_a_large_transcript() {
        let cert = generate_self_signed_certificate().expect("gen cert");
        let mut engine = Engine::new(Arc::new(Config::default()), cert);
        engine.transcript.reserve_exact(10_000);
        engine.transcript.extend_from_slice(&[0; 10_000]);
        engine
            .create_handshake(MessageType::ClientHello, |body, _| {
                body.extend_from_slice(&[7; 100]);
                Ok(())
            })
            .expect("create message");
        assert_eq!(engine.transcript.len(), 10_104);
        assert!(engine.transcript.memory() < 10_500);
    }

    #[test]
    fn timing_resend_queue_failure_is_fatal() {
        let now = Instant::now();
        let certificate = generate_self_signed_certificate().expect("certificate");
        let config = Arc::new(
            Config::builder()
                .dangerously_set_rng_seed(42)
                .build()
                .expect("valid config"),
        );
        let mut engine = Engine::new(config, certificate);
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

    #[test]
    fn handshake_ack_with_pending_gap_schedules_next_ack_in_the_future() {
        let now = Instant::now();
        let mut engine = test_engine();
        engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);
        let mut secret = Buf::new();
        secret.extend_from_slice(&[0x42; 32]);
        engine
            .install_handshake_keys(&secret, &secret)
            .expect("install handshake keys");

        // The message before it is missing.
        let seen = engine
            .handshakes
            .insert(2, &whole(MessageType::Certificate, 1, &[0; 9]));
        assert_eq!(seen, Ok(Seen::Kept));
        engine.received_record_numbers.push((2, 7));
        engine.handshake_ack_deadline = Some(now);

        engine
            .maybe_flush_handshake_ack(now)
            .expect("flush handshake ACK");

        assert_eq!(
            engine.handshake_ack_deadline,
            Some(deadline(now, engine.timers.rto() / 4))
        );
        assert!(engine.handshake_ack_deadline > Some(now));
        assert_eq!(engine_packets(&mut engine, now).len(), 1);
        engine.handle_timeout(now).expect("no other ACK yet");
        assert!(engine_packets(&mut engine, now).is_empty());
    }

    fn whole(msg_type: MessageType, seq: u16, body: &[u8]) -> Fragment<'_> {
        Fragment {
            kind: msg_type.as_u8(),
            seq,
            total: body.len(),
            offset: 0,
            bytes: body,
        }
    }

    /// A record of these messages after the handshake, each with a body of one byte.
    fn send_messages(sender: &mut Engine, messages: &[(MessageType, u16)]) {
        let epoch = sender.app_send_epoch();
        sender
            .create_record(ContentType::Handshake, epoch, false, |fragment| {
                for (msg_type, seq) in messages {
                    fragment.push(msg_type.as_u8());
                    fragment.extend_from_slice(&1u32.to_be_bytes()[1..]); // length
                    fragment.extend_from_slice(&seq.to_be_bytes());
                    fragment.extend_from_slice(&0u32.to_be_bytes()[1..]); // fragment offset
                    fragment.extend_from_slice(&1u32.to_be_bytes()[1..]); // fragment length
                    fragment.push(0);
                }
            })
            .expect("a record of messages");
    }

    /// Issue 3: `derive_handshake_secrets` must return the handshake_secret
    /// alongside the traffic secrets, eliminating the need for a separate
    /// `derive_handshake_secret` method.
    #[test]
    fn derive_handshake_secrets_returns_handshake_secret() {
        let mut engine = test_engine();
        engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);

        // Simulate some transcript content (normally built during handshake)
        engine
            .transcript
            .extend_from_slice(b"dummy transcript for test");

        let shared_secret = [0x42u8; 32];

        // derive_handshake_secrets returns a 3-tuple:
        //   (client_hs_traffic, server_hs_traffic, handshake_secret)
        let (c_hs_traffic, _s_hs_traffic, handshake_secret) =
            engine.derive_handshake_secrets(&shared_secret).unwrap();

        // Verify the handshake_secret can reproduce the same c_hs_traffic
        let hash = engine.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = engine.hmac();

        let mut transcript_hash = Buf::new();
        engine.transcript_hash(&mut transcript_hash);

        let mut c_hs_manual = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &handshake_secret,
            b"c hs traffic",
            &transcript_hash,
            &mut c_hs_manual,
            hash_len,
        )
        .expect("hkdf_expand_label_dtls13");

        assert_eq!(
            c_hs_manual.as_ref(),
            c_hs_traffic.as_ref(),
            "handshake_secret from derive_handshake_secrets() must reproduce \
             the same traffic secrets"
        );
    }

    /// Issue 4: `derive_early_secret` must use the buffer pool.
    ///
    /// `derive_early_secret` takes `&mut self` and allocates its output buffer
    /// via `self.buffers_free.pop()`, reusing pooled allocations instead of
    /// creating a fresh `Buf::new()`.
    #[test]
    fn derive_early_secret_uses_buffer_pool() {
        let mut engine = test_engine();
        engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);

        // Pre-fill the pool with a buffer that has allocated capacity.
        // BufferPool::push clears contents but retains the allocation.
        let mut marked = engine.pop_buffer();
        marked.extend_from_slice(&[0xAA; 256]);
        engine.buffers_free.push(marked);

        // derive_early_secret takes &mut self and uses the buffer pool.
        let early_secret = engine.derive_early_secret().unwrap();

        // The returned buffer should have pooled capacity (>= 256),
        // not 0 from Buf::new().
        assert!(
            early_secret.into_vec().capacity() >= 256,
            "derive_early_secret must use the buffer pool, returning a buffer with pooled capacity"
        );
    }

    #[test]
    fn the_newest_record_is_always_in_the_ack_list() {
        let mut sender = protected_test_engine();
        let mut peer = protected_test_engine();
        let numbers: ArrayVec<(u64, u64), 32> = (100..132).map(|seq| (3, seq)).collect();
        assert!(numbers.is_full());
        peer.received_record_numbers = numbers.clone();
        send_messages(&mut sender, &[(MessageType::KeyUpdate, 0)]);
        for packet in engine_packets(&mut sender, Instant::now()) {
            peer.take_datagram(&packet).expect("take the KeyUpdate");
        }
        assert_eq!(peer.received_record_numbers[..31], numbers[1..]);
        assert_eq!(peer.received_record_numbers.last(), Some(&(3, 0)));
    }

    #[test]
    fn ack_tracking_ignores_non_handshake_records_in_coalesced_datagram() {
        let mut sender = protected_test_engine();
        let mut peer = protected_test_engine();
        send_messages(&mut sender, &[(MessageType::KeyUpdate, 0)]);
        sender
            .create_record(ContentType::ApplicationData, 3, false, |body| body.push(1))
            .expect("data in the same datagram");
        let packets = engine_packets(&mut sender, Instant::now());
        assert_eq!(packets.len(), 1);
        peer.take_datagram(&packets[0]).expect("take the datagram");
        assert_eq!(peer.app_data.len(), 1);
        assert_eq!(peer.received_record_numbers.as_slice(), [(3, 0)]);
    }

    #[test]
    fn malformed_ack_record_number_vector_is_ignored() {
        let mut engine = test_engine();
        let fragment = engine.pop_buffer();
        engine.flight_saved_records.push(Entry {
            content_type: ContentType::Handshake,
            epoch: 2,
            send_seq: Some(7),
            fragment_len: fragment.len(),
            fragment,
            acked: false,
        });

        let mut malformed_ack = Vec::new();
        malformed_ack.extend_from_slice(&17u16.to_be_bytes());
        malformed_ack.extend_from_slice(&2u64.to_be_bytes());
        malformed_ack.extend_from_slice(&7u64.to_be_bytes());
        malformed_ack.push(0);

        engine.process_ack(2, &malformed_ack).unwrap();

        assert!(
            !engine.flight_saved_records[0].acked,
            "malformed ACK vector length must not partially acknowledge records"
        );
    }

    fn protected_test_engine() -> Engine {
        let mut engine = test_engine();
        engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);
        let mut secret = Buf::new();
        secret.extend_from_slice(&[0x42; 32]);
        engine
            .install_handshake_keys(&secret, &secret)
            .expect("handshake keys");
        engine
            .install_application_keys(&secret, &secret)
            .expect("application keys");
        engine.enable_peer_encryption();
        engine.release_application_data().expect("a new epoch");
        engine.flight_stop_resend_timers();
        engine
    }

    /// RFC 9147, section 8: the last epoch stays, and all that is sent in it is protected.
    #[test]
    fn there_is_no_key_update_after_the_last_epoch() {
        let mut engine = protected_test_engine();
        engine.app_send_epoch = LAST_EPOCH - 1;
        engine.update_send_keys().expect("the last keys");
        assert_eq!(engine.app_send_epoch(), LAST_EPOCH);

        // It has sent enough for one, and does not ask to be called for it.
        engine.leave_records(LAST_EPOCH, 10);
        let now = Instant::now();
        assert!(engine.poll_timeout(now) > now);
        for request in [
            KeyUpdateRequest::UpdateRequested,
            KeyUpdateRequest::UpdateNotRequested,
        ] {
            engine.create_key_update(request).expect("none is made");
            assert!(!engine.key_update_in_flight);
        }
        assert!(engine_packets(&mut engine, Instant::now()).is_empty());

        let updated = engine.update_send_keys();
        assert_eq!(updated, Err(CryptoError::NoEpochLeft.into()));
        assert_eq!(engine.app_send_epoch(), LAST_EPOCH);
        let sent = engine.create_record(ContentType::ApplicationData, LAST_EPOCH, false, |body| {
            body.extend_from_slice(b"some data");
        });
        assert_eq!(sent.expect("a record").epoch, LAST_EPOCH);
        let packets = engine_packets(&mut engine, Instant::now());
        assert_eq!(packets.len(), 1);
        assert!(!packets[0].windows(9).any(|bytes| bytes == b"some data"));
        assert!(!engine.has_ended());
    }

    /// RFC 9147, section 8. However often the peer changes its keys, we keep no more of them.
    #[test]
    fn keys_from_before_key_updates_go() {
        let mut engine = protected_test_engine();
        let read = |engine: &Engine| {
            let epochs = (0..=50).filter(|epoch| engine.records.is_reading(*epoch));
            epochs.collect::<Vec<u16>>()
        };
        assert_eq!(read(&engine), [0, 3]);
        for _ in 0..40 {
            engine.update_recv_keys().expect("new keys");
            engine.update_send_keys().expect("new keys");
        }
        assert_eq!(read(&engine), [0, 42, 43]);

        let sends = |epoch: &u16| {
            let sent = engine.create_record(ContentType::ApplicationData, *epoch, false, |_| {});
            sent.is_ok()
        };
        let epochs: Vec<u16> = (FIRST_DATA_EPOCH..=50).filter(sends).collect();
        assert_eq!(epochs, [43]);
    }

    /// A server reads the epoch of the handshake until a new one has the same bits in its header (RFC
    /// 9147, section 4.2.2).
    #[test]
    fn a_server_reads_the_epoch_of_the_handshake_until_epoch_6() {
        let mut engine = protected_test_engine();
        engine.records = Records::new(ProtocolVersion::DTLS1_3);
        for epoch in [HANDSHAKE_EPOCH, FIRST_DATA_EPOCH] {
            let keys = engine.protection(&[7; 32].to_buf());
            let epoch = RecvEpoch::new(epoch, 9, keys.expect("keys"));
            engine.start_reading(epoch).expect("a new epoch");
        }
        for expected in [&[2, 3, 4][..], &[2, 4, 5], &[5, 6], &[6, 7]] {
            engine.update_recv_keys().expect("new keys");
            let is_read = |epoch: &u16| engine.records.is_reading(*epoch);
            assert_eq!((1..20).filter(is_read).collect::<Vec<u16>>(), expected);
        }
    }

    /// RFC 9147, section 4.5.3 and appendix B, and RFC 8446, section 5.5.
    #[test]
    fn keys_have_the_limits_of_their_suite() {
        const AES_GCM: (u64, u64) = (23_726_566, 1 << 36);
        for (suite, expected) in [
            (Dtls13CipherSuite::AES_128_GCM_SHA256, AES_GCM),
            (Dtls13CipherSuite::AES_256_GCM_SHA384, AES_GCM),
            (
                Dtls13CipherSuite::CHACHA20_POLY1305_SHA256,
                (1 << 48, 1 << 36),
            ),
            (Dtls13CipherSuite::AES_128_CCM_SHA256, (1 << 23, 11_863_283)),
            (Dtls13CipherSuite::AES_128_CCM_8_SHA256, (1 << 23, 1 << 7)),
            (Dtls13CipherSuite::from_u16(0x1399), (1 << 23, 1 << 7)),
        ] {
            let KeyLimits { sent, refused } = KeyLimits::of(suite);
            assert_eq!((sent, refused), expected, "{suite:?}");
        }
    }

    /// However high the setting is, there is time for the ACK of a KeyUpdate.
    #[test]
    fn new_keys_are_asked_for_at_half_of_the_limit() {
        let mut engine = protected_test_engine();
        let half = KeyLimits::of(Dtls13CipherSuite::AES_128_GCM_SHA256).sent / 2;
        for (setting, most) in [(u64::MAX, half), (half + 1, half), (1000, 1000)] {
            let config = Config::builder().aead_encryption_limit(setting).build();
            engine.config = Arc::new(config.expect("a config"));
            engine.update_send_keys().expect("new keys");
            let range = most * 3 / 4..=most;
            assert!(range.contains(&engine.aead_encryption_threshold));
        }
    }

    /// RFC 9147, section 4.5.3: the keys of the handshake have a limit too, and so have the first keys for
    /// data and those after a KeyUpdate.
    #[test]
    fn all_keys_have_the_limit_of_their_suite() {
        for epoch in [HANDSHAKE_EPOCH, FIRST_DATA_EPOCH, FIRST_DATA_EPOCH + 1] {
            let mut engine = protected_test_engine();
            if epoch > FIRST_DATA_EPOCH {
                engine.update_send_keys().expect("the next keys");
            }
            engine.leave_records(epoch, 2);
            let mut send = || engine.create_record(ContentType::Handshake, epoch, false, |_| {});
            assert!(send().is_ok(), "{epoch}");
            let at_limit = SecurityError::EncryptionLimit;
            assert_eq!(send(), Err(at_limit.into()), "{epoch}");
        }
    }

    /// RFC 9147, section 4.5.3: with a KeyUpdate that is not acknowledged there are no new keys.
    #[test]
    fn the_session_ends_at_the_limit_of_its_keys() {
        for kind in [
            ContentType::ApplicationData,
            ContentType::Ack,
            ContentType::Handshake,
        ] {
            let mut engine = protected_test_engine();
            let keys = |engine: &Engine| engine.protection(&[7; 32].to_buf()).expect("keys");
            let ours = SendEpoch::new(4, 3, keys(&engine));
            engine.records.start_sending(ours).expect("a new epoch");
            engine.app_send_epoch = 4;
            let send =
                |engine: &mut Engine| engine.create_record(kind, 4, false, |body| body.push(7));
            assert!(send(&mut engine).is_ok() && send(&mut engine).is_ok());
            let at_limit = Error::from(SecurityError::EncryptionLimit);
            assert_eq!(send(&mut engine), Err(at_limit.clone()));
            assert!(engine.has_ended());
            // The alert stays, whatever else is tried.
            assert_eq!(send(&mut engine), Err(at_limit));

            let packets = engine_packets(&mut engine, Instant::now());
            let [packet] = &packets[..] else {
                panic!("one alert, and not {packets:?}");
            };
            let mut reader = Records::new(ProtocolVersion::DTLS1_3);
            let theirs = RecvEpoch::new(4, 0, keys(&engine));
            reader.start_reading(theirs).expect("a new epoch");
            let mut datagram = records::Datagram::new(packet.as_slice().to_buf());
            let next = reader.next(&mut datagram);
            let Ok(Next::Record(alert)) = next else {
                panic!("an alert, and not {next:?}");
            };
            assert_eq!(alert.kind, ContentType::Alert);
            assert_eq!(alert.content, [2, INTERNAL_ERROR]);
        }
    }

    #[test]
    fn a_key_update_of_the_peer_after_the_last_epoch_ends_the_session() {
        let mut engine = protected_test_engine();
        let (epoch, _) = engine.app_recv_secret.as_mut().expect("a secret");
        *epoch = LAST_EPOCH - 1;
        engine.update_recv_keys().expect("the last keys");
        assert!(engine.records.is_reading(LAST_EPOCH) && !engine.has_ended());

        let updated = engine.update_recv_keys();
        assert_eq!(updated, Err(CryptoError::NoEpochLeft.into()));
        assert!(engine.has_ended());
        let packets = engine_packets(&mut engine, Instant::now());
        assert_eq!(packets.len(), 1, "an alert");
    }

    /// RFC 8446, section 4.6.3: what a peer asks for is a KeyUpdate before our next data, and one of our own
    /// that waits for its ACK is that.
    #[test]
    fn a_key_update_on_its_way_is_also_the_answer() {
        let mut engine = protected_test_engine();
        let request = KeyUpdateRequest::UpdateRequested;
        engine.create_key_update(request).expect("a KeyUpdate");
        assert_eq!(engine_packets(&mut engine, Instant::now()).len(), 1);
        engine.answer_key_update().expect("no other one");
        engine.process_ack(3, &ack_for(&[(3, 0)])).expect("an ACK");
        assert_eq!(engine.app_send_epoch(), 4);
        assert!(!engine.key_update_in_flight);
        assert!(engine_packets(&mut engine, Instant::now()).is_empty());
    }

    /// RFC 9147, section 5.2: each message has the next number.
    #[test]
    fn the_numbers_of_messages_do_not_start_again() {
        let mut engine = protected_test_engine();
        engine.next_handshake_seq_no = u16::MAX - 1;
        let request = KeyUpdateRequest::UpdateNotRequested;
        engine.create_key_update(request).expect("the last one");
        assert!(engine.key_update_in_flight);
        assert_eq!(engine_packets(&mut engine, Instant::now()).len(), 1);
        engine.process_ack(3, &ack_for(&[(3, 0)])).expect("an ACK");
        assert!(!engine.key_update_in_flight);

        engine.create_key_update(request).expect("none is made");
        assert!(engine_packets(&mut engine, Instant::now()).is_empty());
        for _ in 0..2 {
            let made = engine.create_handshake(MessageType::Finished, |_, _| Ok(()));
            let expected = Error::InvalidState(InvalidStateError::NoHandshakeNumberLeft);
            assert_eq!(made, Err(expected));
        }
        assert!(engine_packets(&mut engine, Instant::now()).is_empty());
    }

    fn engine_packets(engine: &mut Engine, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut buffer = [0; 2048];
        loop {
            match engine.poll_output(&mut buffer, now) {
                Output::Packet(packet) => packets.push(packet.to_vec()),
                Output::Timeout(_) => return packets,
                output => panic!("unexpected output: {output:?}"),
            }
        }
    }

    /// The last number of each record of the flight.
    fn sent_as(engine: &Engine) -> Vec<u64> {
        let records = engine.flight_saved_records.iter();
        records.filter_map(|entry| entry.send_seq).collect()
    }

    fn ack_for(records: &[(u64, u64)]) -> Vec<u8> {
        let mut ack = Vec::new();
        ack.extend_from_slice(&((records.len() * 16) as u16).to_be_bytes());
        for (epoch, seq) in records {
            ack.extend_from_slice(&epoch.to_be_bytes());
            ack.extend_from_slice(&seq.to_be_bytes());
        }
        ack
    }

    #[test]
    fn ack_matches_mixed_transmissions_and_preserves_selective_retransmission() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        engine.flight_begin(5);
        for n in 0..3 {
            engine
                .create_record(ContentType::Handshake, 2, true, |fragment| fragment.push(n))
                .expect("save flight record");
        }
        engine_packets(&mut engine, now);
        engine
            .flight_resend("first retransmission")
            .expect("resend flight");
        engine_packets(&mut engine, now);
        engine
            .flight_resend("second retransmission")
            .expect("resend flight");
        engine_packets(&mut engine, now);

        engine
            .process_ack(3, &ack_for(&[(3, 0), (2, 100)]))
            .expect("unrelated ACK");
        assert!(engine.flight_saved_records.iter().all(|entry| !entry.acked));
        // Acknowledge the first record's original send and the second's latest send.
        engine
            .process_ack(3, &ack_for(&[(2, 0), (2, 7)]))
            .expect("mixed ACK");
        let acked: Vec<_> = engine
            .flight_saved_records
            .iter()
            .map(|entry| entry.acked)
            .collect();
        assert_eq!(acked, [true, true, false]);
        assert!(engine.timers.poll_timeout(now) < now + Duration::from_secs(60));

        engine
            .flight_resend("selective retransmission")
            .expect("resend unACKed record");
        assert_eq!(
            sent_as(&engine),
            [6, 7, 9],
            "only the third record must be resent"
        );
        engine_packets(&mut engine, now);
        // Acknowledge the third record's intermediate transmission after another resend.
        engine
            .process_ack(3, &ack_for(&[(2, 5)]))
            .expect("intermediate ACK");
        assert!(engine.flight_saved_records.is_empty());
        assert!(engine.timers.poll_timeout(now) > now + Duration::from_secs(60));
    }

    #[test]
    fn duplicate_key_update_does_not_ack_discarded_new_update() {
        let now = Instant::now();
        let mut sender = protected_test_engine();
        let mut peer = protected_test_engine();
        sender
            .create_key_update(KeyUpdateRequest::UpdateNotRequested)
            .expect("send first update");
        for packet in engine_packets(&mut sender, now) {
            peer.take_datagram(&packet).expect("receive first update");
            engine_packets(&mut peer, now);
        }
        let mut buffer = Buf::new();
        assert!(
            peer.next_handshake_no_transcript(MessageType::KeyUpdate, &mut buffer)
                .expect("parse first update")
                .is_some()
        );
        peer.update_recv_keys().expect("rotate receive keys");
        peer.send_ack().expect("ACK first update");
        let first_ack = engine_packets(&mut peer, now);

        // A retry can already be queued when the original ACK arrives. Bundle
        // that old retry with a new update sent after the ACK permits it.
        sender.flight_resend("queued retry").expect("resend update");
        let mut coalesced = engine_packets(&mut sender, now).concat();
        for packet in first_ack {
            sender.take_datagram(&packet).expect("receive first ACK");
            engine_packets(&mut sender, now);
        }
        assert_eq!(sender.app_send_epoch(), 4);
        sender
            .create_key_update(KeyUpdateRequest::UpdateNotRequested)
            .expect("send second update");
        coalesced.extend(engine_packets(&mut sender, now).concat());

        peer.take_datagram(&coalesced)
            .expect("receive old and new updates together");
        for packet in engine_packets(&mut peer, now) {
            sender
                .take_datagram(&packet)
                .expect("receive duplicate ACK");
            engine_packets(&mut sender, now);
        }
        assert!(
            sender.key_update_in_flight || peer.has_complete_handshake(MessageType::KeyUpdate),
            "ACK must not retire a fresh KeyUpdate that the receiver discarded"
        );
    }

    #[test]
    fn full_queue_does_not_ack_fresh_message_beside_old_ticket() {
        assert!(acks_fresh_update_beside_old_ticket(false, 3));
        assert!(
            !acks_fresh_update_beside_old_ticket(true, 3),
            "ACK must not retire a fresh KeyUpdate that the receiver dropped"
        );
        // There is always room for the awaited one.
        assert!(acks_fresh_update_beside_old_ticket(true, 1));
    }

    /// Whether a client ACKs a record that carries a processed ticket and a
    /// fresh KeyUpdate.
    fn acks_fresh_update_beside_old_ticket(queue_is_full: bool, update_seq: u16) -> bool {
        let now = Instant::now();
        let mut sender = protected_test_engine();
        let mut peer = protected_test_engine();
        peer.set_client(true);
        peer.handshakes.start_at(1);
        if queue_is_full {
            // All that messages may have that are not awaited.
            let body = vec![0; peer.config.max_queue_rx_bytes() / 2 - 100];
            let ticket = whole(MessageType::NewSessionTicket, 2, &body);
            assert_eq!(peer.handshakes.insert(3, &ticket), Ok(Seen::Kept));
        }
        let old_and_fresh = [
            (MessageType::NewSessionTicket, 0),
            (MessageType::KeyUpdate, update_seq),
        ];
        send_messages(&mut sender, &old_and_fresh);
        let packet = engine_packets(&mut sender, now).concat();
        peer.take_datagram(&packet)
            .expect("receive old ticket and fresh update");
        let acked = !engine_packets(&mut peer, now).is_empty();

        let mut buffer = Buf::new();
        for seq in 1..update_seq {
            send_messages(&mut sender, &[(MessageType::NewSessionTicket, seq)]);
            let ticket = engine_packets(&mut sender, now).concat();
            peer.take_datagram(&ticket).expect("receive ticket");
            while peer
                .next_handshake_no_transcript(MessageType::NewSessionTicket, &mut buffer)
                .expect("read ticket")
                .is_some()
            {}
        }
        let retained = peer.has_complete_handshake(MessageType::KeyUpdate);
        assert_eq!(acked, retained, "an ACK is for what was kept");
        acked
    }

    #[test]
    fn reordered_update_beside_old_ticket_is_retained_if_acked() {
        // Tickets 1 through 8 are still in transit.
        assert!(acks_fresh_update_beside_old_ticket(false, 9));
        // More of them are never waited for at once.
        assert!(!acks_fresh_update_beside_old_ticket(false, 10));
    }

    fn key_update_ack_after_retransmission(lost: bool) {
        let now = Instant::now();
        let mut sender = protected_test_engine();
        let mut peer = protected_test_engine();
        sender
            .create_key_update(KeyUpdateRequest::UpdateNotRequested)
            .expect("send KeyUpdate");
        sender.handle_timeout(now).expect("arm KeyUpdate timer");
        for packet in engine_packets(&mut sender, now) {
            peer.take_datagram(&packet).expect("receive KeyUpdate");
            engine_packets(&mut peer, now);
        }
        let mut buffer = Buf::new();
        assert!(
            peer.next_handshake_no_transcript(MessageType::KeyUpdate, &mut buffer)
                .expect("parse KeyUpdate")
                .is_some()
        );
        peer.update_recv_keys().expect("rotate peer receive keys");
        peer.send_ack_retransmittable()
            .expect("ACK original KeyUpdate");
        let original_ack = engine_packets(&mut peer, now);
        assert!(!original_ack.is_empty());

        sender
            .handle_timeout(now + Duration::from_secs(2))
            .expect("first KeyUpdate resend");
        assert!(!engine_packets(&mut sender, now + Duration::from_secs(2)).is_empty());
        let later = now + Duration::from_secs(7);
        sender
            .handle_timeout(later)
            .expect("second KeyUpdate resend");
        let retransmission = engine_packets(&mut sender, later);
        assert!(!retransmission.is_empty());
        let ack = if lost {
            for packet in retransmission {
                peer.take_datagram(&packet)
                    .expect("receive retransmitted KeyUpdate");
                engine_packets(&mut peer, later);
            }
            // Model a peer repeating the original ACK after the first copy was lost.
            peer.flight_resend("repeat KeyUpdate ACK")
                .expect("resend saved ACK");
            let replies = engine_packets(&mut peer, later);
            assert!(!replies.is_empty(), "peer must retransmit its saved ACK");
            replies
        } else {
            original_ack
        };
        for packet in ack {
            sender
                .take_datagram(&packet)
                .expect("receive KeyUpdate ACK");
            engine_packets(&mut sender, later);
        }

        assert!(
            !sender.key_update_in_flight,
            "earlier transmission must be ACKed"
        );
        assert_eq!(
            sender.app_send_epoch(),
            4,
            "ACK must rotate send keys exactly once"
        );
        assert!(sender.flight_saved_records.is_empty());
        let future = now + Duration::from_secs(120);
        sender.handle_timeout(future).expect("stay connected");
        assert!(engine_packets(&mut sender, future).is_empty());

        sender
            .create_record(ContentType::ApplicationData, 4, false, |fragment| {
                fragment.extend_from_slice(b"updated keys");
            })
            .expect("send on updated epoch");
        for packet in engine_packets(&mut sender, future) {
            peer.take_datagram(&packet).expect("decrypt updated epoch");
            let mut buffer = [0; 2048];
            assert!(matches!(
                peer.poll_output(&mut buffer, future),
                Output::ApplicationData(b"updated keys")
            ));
            assert!(engine_packets(&mut peer, future).is_empty());
        }
    }

    #[test]
    fn key_update_accepts_late_ack_for_original_transmission() {
        key_update_ack_after_retransmission(false);
    }

    #[test]
    fn key_update_recovers_after_lost_ack() {
        key_update_ack_after_retransmission(true);
    }

    #[test]
    fn exhausted_transmission_history_preserves_flight_and_accepts_old_ack() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        engine.flight_begin(5);
        engine
            .create_record(ContentType::Handshake, 2, true, |fragment| fragment.push(0))
            .expect("save flight record");
        engine_packets(&mut engine, now);
        for _ in 0..MAX_PREVIOUS_TRANSMISSIONS {
            engine
                .flight_resend("fill history")
                .expect("resend within capacity");
            engine_packets(&mut engine, now);
        }
        engine
            .create_record(ContentType::Handshake, 2, true, |fragment| fragment.push(1))
            .expect("save another flight record");
        engine_packets(&mut engine, now);
        // Put the record with room first: no partial resend may precede the error.
        engine.flight_saved_records.swap(0, 1);
        assert_eq!(sent_as(&engine), [33, 32]);
        assert_eq!(
            engine.flight_resend("history full"),
            Err(Error::TransmitHistoryFull)
        );
        assert_eq!(sent_as(&engine), [33, 32]);
        assert!(engine_packets(&mut engine, now).is_empty());
        assert_eq!(engine.flight_saved_records.len(), 2);

        engine
            .process_ack(3, &ack_for(&[(2, 0)]))
            .expect("ACK oldest transmission");
        assert!(engine.flight_saved_records[1].acked);
        engine
            .flight_resend("skip ACKed full history")
            .expect("resend remaining record");
        assert_eq!(sent_as(&engine), [34, 32]);
        engine_packets(&mut engine, now);
        engine
            .process_ack(3, &ack_for(&[(2, 34)]))
            .expect("ACK remaining record");
        assert!(engine.flight_saved_records.is_empty());
        assert!(engine.timers.poll_timeout(now) > now + Duration::from_secs(60));
    }

    #[test]
    fn plaintext_and_ack_retransmissions_do_not_exhaust_history() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        engine
            .create_record(ContentType::Handshake, 0, true, |fragment| fragment.push(0))
            .expect("save plaintext record");
        engine
            .create_record(ContentType::Ack, 3, true, |fragment| {
                fragment.extend_from_slice(&[0, 0]);
            })
            .expect("save ACK record");
        engine_packets(&mut engine, now);
        for _ in 0..MAX_PREVIOUS_TRANSMISSIONS + 2 {
            engine
                .flight_resend("duplicate triggers resend")
                .expect("unbounded ACK resend");
            engine_packets(&mut engine, now);
        }
        assert!(
            engine
                .flight_saved_records
                .iter()
                .all(|entry| entry.fragment.len() == entry.fragment_len)
        );
    }
}
