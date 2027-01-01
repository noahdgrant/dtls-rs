use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem;
use core::time::Duration;

use arrayvec::ArrayVec;

use crate::Instant;
use crate::alert::{AlertQueue, ReceivedAlert};
use crate::buffer::{Buf, BufferPool, ToBuf};
use crate::client_hello::refuse_hello;
use crate::crypto::Digest;
use crate::crypto::HmacProvider;
use crate::crypto::SigningKey;
use crate::crypto::SupportedDtls13CipherSuite;
use crate::crypto::SupportedKxGroup;
use crate::crypto::prf_hkdf;
use crate::dtls13::message::ContentType;
use crate::dtls13::message::Dtls13CipherSuite;
use crate::dtls13::message::Handshake;
use crate::dtls13::message::KeyUpdateRequest;
use crate::dtls13::message::MessageType;
use crate::dtls13::message::ProtocolVersion;
use crate::dtls13::message::Sequence;
use crate::failure::{self, ILLEGAL_PARAMETER, INTERNAL_ERROR};
use crate::flight::{Flight, Sent};
use crate::queue::QueueTx;
use crate::reassembly::{FRAGMENT_HEADER_LEN, Fragment, Reassembly, Seen};
use crate::records::{
    self, Aead13, HEADER_LEN, LAST_EPOCH, MAX_CONTENT, Next, Records, RecvEpoch, SendEpoch,
};
use crate::sync::Arc;
use crate::timer::{HandshakeTimers, Timeout, deadline};
use crate::transcript::Transcript;
use crate::types::{HashAlgorithm, MaxFragmentLength, Random, SignatureAlgorithm, SignatureScheme};
use crate::{
    Config, CryptoError, DtlsCertificate, Error, InvalidStateError, Output, SecurityError,
    SeededRng, TimeoutError, UnexpectedMessageError,
};

/// A full queue is no error for what can go later.
pub fn done_if_full(result: Result<(), Error>) -> Result<(), Error> {
    match result {
        Err(Error::TransmitQueueFull) => Ok(()),
        result => result,
    }
}

/// The epoch of the keys that protect the handshake.
const HANDSHAKE_EPOCH: u16 = 2;

/// How long a server answers a Finished that comes again: twice the maximum segment lifetime of TCP
/// (RFC 9147, section 5.8.1), which is 2 minutes (RFC 9293, section 3.4.1).
const LAST_FLIGHT_TIME: Duration = Duration::from_secs(2 * 2 * 60);

/// The epoch of the first keys that protect data. A KeyUpdate leads to the next (RFC 9147, section 6.1).
const FIRST_DATA_EPOCH: u16 = 3;

// Alerts of RFC 8446, section 6, that do not end the connection at once.
const CLOSE_NOTIFY: u8 = 0;
const USER_CANCELED: u8 = 90;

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

    /// Whether we have sent an ACK since the peer protects what it sends.
    has_acknowledged: bool,

    /// Whether this is a server that no ClientHello with its cookie has come to yet.
    awaits_cookie: bool,

    /// Whether this is a server that takes a ClientHello of DTLS 1.2 too, until it has the cookie.
    takes_dtls12: bool,

    /// The record number of the last fragment of the ClientHello that is awaited, or was.
    hello_number: u64,

    /// Whether an ACK has sent the rest of our flight since its timer ran out last.
    has_sent_rest: bool,

    /// Signing key for CertificateVerify
    signing_key: Box<dyn SigningKey>,

    /// Whether this engine is for a client (true) or server (false)
    is_client: bool,

    /// Next handshake message sequence number for sending
    next_handshake_seq_no: u16,

    transcript: Transcript,

    /// Handshake records to acknowledge: the epoch and the sequence number of each. The peer never sends
    /// again what is acknowledged, so nothing of these was dropped (RFC 9147, section 7). There are never
    /// more than fit in a datagram.
    received_record_numbers: ArrayVec<(u64, u64), 32>,

    /// Deadline for sending a handshake ACK (epoch 2).
    /// Set when we detect gaps or partial flights during handshake.
    handshake_ack_deadline: Option<Instant>,

    /// Our last flight, to send it again.
    flight: Flight,

    /// Which record had which piece of it.
    sent: Sent,

    /// When a server stops reading the epoch of the handshake. This wakes nobody.
    handshake_epoch_ends: Timeout,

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

    /// The peer has asked for a KeyUpdate, and ours has not gone since.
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
    /// It has an ACK for only a part of our flight.
    has_ack_for_part: bool,
}

impl Datagram {
    /// The records behind those that were read.
    pub fn rest(&self) -> &[u8] {
        self.records.rest()
    }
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
        crate::own_chain::check_key_usage(&certificate.certificate)
            .unwrap_or_else(|e| panic!("certificate: {e}"));

        let buffers_free = BufferPool::new(config.max_queue_rx_bytes());
        let handshakes = Reassembly::new(config.max_queue_rx_bytes());
        let queue_tx = QueueTx::new();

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
            queue_tx,
            cipher_suite: None,
            app_send_epoch: FIRST_DATA_EPOCH,
            app_send_secret: None,
            app_recv_secret: None,
            peer_encryption_enabled: false,
            has_acknowledged: false,
            awaits_cookie: false,
            takes_dtls12: false,
            hello_number: 0,
            has_sent_rest: false,
            signing_key,
            is_client: false,
            next_handshake_seq_no: 0,
            transcript: Transcript::new(),
            received_record_numbers: ArrayVec::new(),
            handshake_ack_deadline: None,
            flight: Flight::default(),
            sent: Sent::default(),
            handshake_epoch_ends: Timeout::Disabled,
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
        self.awaits_cookie = !is_client && self.config.use_server_cookie();
    }

    pub fn set_takes_dtls12(&mut self, takes_dtls12: bool) {
        self.takes_dtls12 = takes_dtls12;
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
        fragment: &[u8],
        timers: HandshakeTimers,
        next_number: u64,
    ) {
        self.timers = timers;
        // Without the fields that DTLS adds (RFC 9147, section 5.2).
        self.transcript.add(&fragment[..4]);
        self.transcript.add(&fragment[12..]);
        let hello = MessageType::ClientHello.as_u8();
        self.flight
            .push(0, hello, 0, &fragment[Handshake::HEADER_LEN..]);
        self.flight.mark_sent();
        self.next_handshake_seq_no = 1;
        self.records.answer_as(next_number);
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

    /// Whether it is time for a KeyUpdate, before a limit is reached (RFC 9147, section 4.5.3).
    ///
    /// None begins once the peer has sent close_notify, as it sends nothing more, and so no ACK (RFC 8446,
    /// section 6.1). Data goes on until the keys are at their limit.
    pub fn wants_new_keys(&self) -> bool {
        if !self.can_update_keys() || self.close_notify_received() {
            return false;
        }
        let has_sent = self.records.sent(self.app_send_epoch) >= self.aead_encryption_threshold;
        // Only the peer changes the keys that it sends with.
        let refused = self
            .peer_epoch()
            .map_or(0, |epoch| self.records.refused(epoch));
        let has_refused = refused > self.key_limits().refused / 2;
        has_sent || has_refused && !self.awaits_new_keys()
    }

    /// The epoch of the newest keys of the peer.
    fn peer_epoch(&self) -> Option<u16> {
        self.app_recv_secret.as_ref().map(|(epoch, _)| *epoch)
    }

    /// Whether we have asked the peer for a KeyUpdate, and none has come since. Until then we must not ask
    /// again (RFC 9846, section 4.7.3).
    fn awaits_new_keys(&self) -> bool {
        self.asked_in_epoch.is_some() && self.asked_in_epoch == self.peer_epoch()
    }

    /// Change our keys, and ask the peer to change its own if that is not asked already.
    pub fn begin_key_update(&mut self) -> Result<(), Error> {
        let request = match self.awaits_new_keys() {
            true => KeyUpdateRequest::UpdateNotRequested,
            false => KeyUpdateRequest::UpdateRequested,
        };
        self.create_key_update(request)
    }

    /// Whether a KeyUpdate can go now: not before the last one is acknowledged (RFC 9147, section 8), and
    /// not when no epoch or no number of a message is left.
    fn can_update_keys(&self) -> bool {
        let is_open = self.release_app_data && !self.has_closed && !self.has_ended;
        let is_left =
            next_epoch(self.app_send_epoch).is_ok() && self.next_handshake_seq_no != u16::MAX;
        is_open && is_left && !self.key_update_in_flight
    }

    /// Send the KeyUpdate that the peer has asked for (RFC 9846, section 4.7.3).
    ///
    /// One of our own that waits for its ACK is no answer, as the peer may have had it before it asked. Until
    /// that ACK no other may go, and data goes on with the old keys (RFC 9147, section 8). The answer is then
    /// the first that goes.
    pub fn answer_key_update(&mut self) -> Result<(), Error> {
        self.owes_key_update = true;
        self.send_owed_key_update()
    }

    /// One answer is enough for all requests until then. None goes when [`Self::can_update_keys`] says no
    /// for good.
    fn send_owed_key_update(&mut self) -> Result<(), Error> {
        if self.key_update_in_flight || !mem::take(&mut self.owes_key_update) {
            return Ok(());
        }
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

    /// The signature schemes that we can check, which are all that we list.
    pub fn signature_schemes(&self) -> ArrayVec<SignatureScheme, 2> {
        SignatureScheme::supported_by(self.config.crypto_provider())
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate.certificate
    }

    /// The scheme of our signatures (RFC 8446, section 4.2.3). `None` if there is none for our key.
    pub fn signing_scheme(&mut self) -> Option<SignatureScheme> {
        match (
            self.signing_key.algorithm(),
            self.signing_key.hash_algorithm(),
        ) {
            (SignatureAlgorithm::ECDSA, HashAlgorithm::SHA256) => {
                Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
            }
            (SignatureAlgorithm::ECDSA, HashAlgorithm::SHA384) => {
                Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
            }
            (SignatureAlgorithm::RSA, HashAlgorithm::SHA256) => {
                Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
            }
            _ => None,
        }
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
                Err(error) => return Err(error),
                Ok(Next::End) => {
                    // Before the cookie there is no handshake whose keys it could wait for.
                    let early = records.take_early().filter(|_| !self.awaits_cookie);
                    if let Some(early) = early {
                        self.keep_waiting(early);
                    }
                    if mem::take(&mut owed.needs_ack) {
                        self.send_ack()?;
                    }
                    // Not before, as a full queue ends the datagram.
                    if mem::take(&mut owed.has_ack_for_part) {
                        self.send_rest()?;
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
                return Err(Error::UnexpectedMessage(
                    UnexpectedMessageError::EmptyRecord,
                ));
            }
            ContentType::Alert => self.take_alert(number, content)?,
            ContentType::Ack => owed.has_ack_for_part |= self.process_ack(number.epoch, content)?,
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
    pub fn end_session(&mut self, description: u8, error: Error) -> Error {
        if self.has_ended {
            return error;
        }
        self.abort();
        if self.has_closed {
            return error;
        }
        let epoch = self.alert_epoch();
        let told = self.create_record(ContentType::Alert, epoch, |body| {
            body.push(2); // legacy level (ignored in DTLS 1.3)
            body.push(description);
        });
        if let Err(error) = told {
            debug!("No alert for the end of the session: {}", error);
        }
        error
    }

    /// End the session for this error, with the alert that belongs to it. The peer that ended the session
    /// itself gets none, and neither does one that is silent.
    pub fn fail(&mut self, error: Error) -> Error {
        // DTLS 1.2 has the hello then, or there will be room again for what is left of our flight.
        let goes_on = matches!(error, Error::Dtls12Fallback | Error::TransmitQueueFull);
        if goes_on {
            return error;
        }
        match failure::alert(&error, ProtocolVersion::DTLS1_3) {
            Some(description) => self.end_session(description, error),
            None => {
                self.abort();
                error
            }
        }
    }

    /// The key exchange cannot go on. A share that is no key is the fault of the peer (RFC 8446, sections
    /// 4.2.8 and 6), and the same error is of its certificate elsewhere.
    pub fn refuse_key_share(&mut self, error: CryptoError) -> Error {
        match error {
            CryptoError::InvalidPublicKey(_) => self.end_session(ILLEGAL_PARAMETER, error.into()),
            _ => error.into(),
        }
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
            match self.take_fragment(sequence, &fragment, now)? {
                Seen::Old => {
                    has_old = true;
                    // After the handshake it asks for an ACK.
                    let asks_for_flight =
                        Self::asks_for_flight(&fragment) && !self.release_app_data;
                    if asks_for_flight && !owed.has_flight {
                        owed.has_flight = true;
                        self.flight_resend_on_dupe()?;
                    }
                }
                Seen::Kept => {}
                Seen::Dropped => has_dropped = true,
            }
        }

        // An ACK covers the whole record.
        if has_dropped {
            return Ok(());
        }
        if epoch == 0 {
            self.keep_number_of_hello(sequence);
            return Ok(());
        }
        // RFC 9147, section 7.1: the flight of a server is acknowledged by the one that answers it, and not
        // while it comes in. No flight answers the last one of a client.
        if self.received_record_numbers.len() >= self.most_in_ack() && !self.awaits_flight() {
            self.send_ack()?;
        }
        if self.received_record_numbers.len() >= self.most_in_ack() {
            // None has gone. RFC 9147, section 7.1: those that were not acknowledged yet matter more. A
            // flight can come several times before its ACK, and each time under new numbers.
            self.received_record_numbers.remove(0);
        }
        let number = (u64::from(epoch), sequence.sequence_number);
        self.received_record_numbers.push(number);
        // RFC 9147, section 7: the ACK of the last flight, or of a message after it, may have been lost.
        owed.needs_ack |= has_old && self.release_app_data;
        Ok(())
    }

    /// The ACK for a ServerHello names the records that it came in. There is none before we have read it, and
    /// from then on it is true for each of them, also if somebody else has sent one.
    fn keep_number_of_hello(&mut self, sequence: Sequence) {
        if self.peer_encryption_enabled {
            // Anyone can send these now.
            return;
        }
        if self.received_record_numbers.is_full() {
            self.received_record_numbers.remove(0);
        }
        self.received_record_numbers
            .push((0, sequence.sequence_number));
    }

    fn take_fragment(
        &mut self,
        number: Sequence,
        fragment: &Fragment<'_>,
        now: Instant,
    ) -> Result<Seen, Error> {
        let epoch = number.epoch;
        let msg_type = MessageType::from_u8(fragment.kind);
        if self.awaits_cookie && !self.begin_with_hello(fragment) {
            return Ok(Seen::Dropped);
        }
        let is_awaited = self.handshakes.awaits(fragment.seq);
        let seen = self.handshakes.insert(epoch, fragment)?;
        if seen != Seen::Kept {
            return Ok(seen);
        }
        if !self.is_client && epoch == HANDSHAKE_EPOCH && !self.release_app_data {
            // The client answers once it has all of our flight (RFC 9147, section 7.1).
            self.flight_stop_resend_timers();
            self.flight_clear_resends();
        }
        let may_follow_handshake = msg_type == MessageType::KeyUpdate
            || self.is_client && msg_type == MessageType::NewSessionTicket;
        if self.release_app_data && !may_follow_handshake {
            // There is no renegotiation.
            return Err(Error::RenegotiationAttempt);
        }
        if !self.is_client && is_awaited && msg_type == MessageType::ClientHello {
            self.hello_number = number.sequence_number;
            self.timers.start_handshake(now);
        }
        Ok(seen)
    }

    /// Whether a fragment can be of a first ClientHello or of the one with the cookie, whose numbers are 0
    /// and 1. As nothing is kept of a hello that was answered, either can come at any time.
    ///
    /// One of DTLS 1.2 has the number of the last HelloVerifyRequest plus one (RFC 6347, section 4.2.2). So it
    /// can have any but the last, whose answer nothing could follow.
    fn begin_with_hello(&mut self, fragment: &Fragment<'_>) -> bool {
        let is_hello = fragment.kind == MessageType::ClientHello.as_u8();
        let last = if self.takes_dtls12 { u16::MAX - 1 } else { 1 };
        if !is_hello || fragment.seq > last || !fragment.is_sound() {
            return false;
        }
        if !self.handshakes.awaits(fragment.seq) {
            self.handshakes.go_to(fragment.seq);
        }
        true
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
        if self.flight.is_empty() || !self.timers.request_resend(&mut self.rng) {
            return Ok(());
        }
        self.flight_resend("dupe triggers resend")
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        match self.timers.handle_timeout(now, &mut self.rng) {
            Ok(true) => {
                self.has_sent_rest = false;
                self.flight_resend("flight timeout")?;
                if self.awaits_flight() {
                    self.create_ack()?;
                }
            }
            Ok(false) => {}
            // It may have our last flight, and only send no ACK any more.
            Err(TimeoutError::Handshake) if self.is_closing() => self.timers.stop_flight(),
            Err(error) => return Err(Error::Timeout(error)),
        }
        if let Timeout::Armed(end) = self.handshake_epoch_ends
            && now >= end
        {
            self.handshake_epoch_ends = Timeout::Disabled;
            self.records.stop_reading(HANDSHAKE_EPOCH);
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

    fn poll_timeout(&self, now: Instant) -> Instant {
        let mut timeout = self.timers.poll_timeout(now);

        if let Some(deadline) = self.handshake_ack_deadline
            && deadline < timeout
        {
            timeout = deadline;
        }

        // One that only sends may have nothing else to wait for. What is left of a flight has room now.
        if self.wants_new_keys() || self.flight.is_due() {
            timeout = now;
        }

        timeout
    }

    pub fn flight_begin(&mut self, flight_no: u8) {
        debug!("Begin flight {}", flight_no);
        self.timers.forget_loss();
        self.timers.begin_flight(&mut self.rng);
        self.flight_clear_resends();
        if !self.peer_encryption_enabled {
            // The numbers of a HelloRetryRequest
            self.received_record_numbers.clear();
        }
    }

    pub fn flight_stop_resend_timers(&mut self) {
        debug!("Stop flight timeout");
        self.timers.stop_flight();
    }

    fn flight_clear_resends(&mut self) {
        self.flight.clear();
        self.sent.clear();
        self.queue_tx.begin_flight(0, &self.config);
        self.has_sent_rest = false;
    }

    pub fn flight_resend(&mut self, reason: &str) -> Result<(), Error> {
        debug!("Resending flight due to {}", reason);
        if !self.flight.is_due() {
            self.queue_tx.count_resend(&self.config, true);
        }
        self.send_what_is_lacking()
    }

    fn send_what_is_lacking(&mut self) -> Result<(), Error> {
        // Start a new datagram. In one that still waits, the peer would get the same twice.
        self.queue_tx.begin_datagram();
        // What had no room goes first. If it did not, a short queue would only ever have the same beginning.
        if !self.flight.is_due() {
            if self.is_closing() {
                self.flight.send_once(self.app_send_epoch);
            }
            self.flight.send_again();
        }
        let has_more = self.flight.is_due();
        self.send_flight()?;
        if self.has_closed && has_more {
            // Without our Finished the peer could not read the first one.
            return done_if_full(self.send_close_notify());
        }
        Ok(())
    }

    /// Whether an end has sent close_notify after the handshake. Once the peer has, it sends no ACK for what
    /// comes to it from now on (RFC 8446, section 6.1). One from before can still arrive.
    fn is_closing(&self) -> bool {
        self.release_app_data && (self.has_closed || self.close_notify_received())
    }

    /// A KeyUpdate goes only once when an end has closed. What the peer lacks of the handshake goes again as
    /// before: without that it cannot read our data (RFC 9147, section 5.8.1).
    fn stop_timer_after_close(&mut self) {
        let has_more = self.flight.is_due() || self.flight.lacks(HANDSHAKE_EPOCH);
        if self.is_closing() && !has_more {
            self.timers.stop_flight();
        }
    }

    /// Make the datagrams with what is due of our flight. After an error the rest is still due.
    ///
    /// The states call this once they wait for the peer, so also after each record from it. It is not left to
    /// [`Self::poll_output`], as that cannot return an error.
    pub fn send_flight(&mut self) -> Result<(), Error> {
        let sent = &mut self.sent;
        let result = self.queue_tx.send(
            &mut self.flight,
            &mut self.records,
            &self.config,
            &mut self.rng,
            &mut self.buffers_free,
            &mut |number, piece| {
                // No ACK has to name a record without keys: see `process_ack`.
                if number.epoch > 0 {
                    sent.add(number, piece);
                }
            },
        );
        match result {
            Err(error @ Error::SecurityError(SecurityError::EncryptionLimit)) => {
                return Err(self.end_session(INTERNAL_ERROR, error));
            }
            result => result?,
        }
        self.stop_timer_after_close();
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
        self.take_handshake(wanted, body, true)
    }

    /// Like [`Self::next_handshake`], for a hello. The caller adds it to the transcript once it accepts it.
    pub fn next_hello(
        &mut self,
        wanted: MessageType,
        body: &mut Buf,
    ) -> Result<Option<Handshake>, Error> {
        self.take_handshake(wanted, body, false)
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
        self.take_handshake(wanted, body, false)
    }

    fn take_handshake(
        &mut self,
        wanted: MessageType,
        body: &mut Buf,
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
        let handshake =
            Handshake::from_body(msg_type, message.seq, &message.body, self.cipher_suite);
        let handshake = match handshake {
            Ok(handshake) => handshake,
            Err(_) if self.peer_encryption_enabled => {
                let error = Error::UnexpectedMessage(UnexpectedMessageError::MalformedHandshake);
                // RFC 8446, section 4.6.3: it can be read, and asks for something that there is not.
                if wanted == MessageType::KeyUpdate && message.body.len() == 1 {
                    return Err(self.end_session(ILLEGAL_PARAMETER, error));
                }
                return Err(error);
            }
            Err(error) => {
                debug!("Discarding {msg_type:?}: {error:?}");
                self.handshakes.discard();
                return Ok(None);
            }
        };

        *body = self.handshakes.accept().body;
        if in_transcript {
            self.add_to_transcript(msg_type, body);
        }
        Ok(Some(handshake))
    }

    /// Whether this is a server that no ClientHello with its cookie has come to yet.
    pub fn awaits_cookie(&self) -> bool {
        self.awaits_cookie
    }

    /// The last ClientHello in records for a server of DTLS 1.2, each in a datagram. They have the number of
    /// the one that it came in, as the answer is to have it too (RFC 6347, section 4.2.1).
    pub fn hello_for_dtls12(&self, seq: u16, body: &[u8]) -> Vec<Buf> {
        const MOST: usize = MAX_CONTENT - FRAGMENT_HEADER_LEN;
        let number = self.hello_number.to_be_bytes();
        let pieces = body.chunks(MOST).enumerate();
        let datagrams = pieces.map(|(at, bytes)| {
            let fragment = Fragment {
                kind: MessageType::ClientHello.as_u8(),
                seq,
                total: body.len(),
                offset: at * MOST,
                bytes,
            };
            let len = (FRAGMENT_HEADER_LEN + bytes.len()) as u16;
            let mut datagram = Buf::new();
            datagram.push(ContentType::Handshake.as_u8());
            datagram.extend_from_slice(&ProtocolVersion::DTLS1_2.as_u16().to_be_bytes());
            datagram.extend_from_slice(&[0, 0]); // epoch
            datagram.extend_from_slice(&number[2..]);
            datagram.extend_from_slice(&len.to_be_bytes());
            datagram.extend_from_slice(&fragment.header());
            datagram.extend_from_slice(bytes);
            datagram
        });
        datagrams.collect()
    }

    /// Answer a first ClientHello with this HelloRetryRequest, and forget both. Nothing sends the answer
    /// again (RFC 9147, section 3.1): a client that has lost it sends its hello again, which has an answer of
    /// its own.
    pub fn send_retry(&mut self, retry: &[u8]) -> Result<(), Error> {
        // There is always room for a part (see `ConfigBuilder::mtu`).
        let most = self.config.mtu() - HEADER_LEN - FRAGMENT_HEADER_LEN;
        for (at, bytes) in retry.chunks(most).enumerate() {
            let fragment = Fragment {
                kind: MessageType::ServerHello.as_u8(),
                seq: 0,
                total: retry.len(),
                offset: at * most,
                bytes,
            };
            self.send_and_forget(ContentType::Handshake, |record| {
                record.extend_from_slice(&fragment.header());
                record.extend_from_slice(bytes);
            })?;
        }
        Ok(())
    }

    /// Answer a ClientHello of DTLS 1.2 with this HelloVerifyRequest, and forget both. The record has the number
    /// of the one that the hello came in (RFC 6347, section 4.2.1), and our own go on as they were.
    pub fn send_verify_request(&mut self, request: &[u8]) -> Result<(), Error> {
        let next = self.records.next_plain().sequence_number;
        self.records.answer_as(self.hello_number);
        let sent = self.send_and_forget(ContentType::Handshake, |record| {
            record.extend_from_slice(request);
        });
        self.records.answer_as(next);
        sent
    }

    /// Tell a client why its ClientHello is refused. That is no end, as there is no handshake yet.
    pub fn refuse_hello(&mut self, error: &SecurityError) {
        let number = self.records.next_plain();
        let alert = refuse_hello(error, number);
        self.queue_tx.push_answer(&alert, &self.config);
        self.records.answer_as(number.sequence_number + 1);
    }

    /// The time for the handshake begins again.
    pub fn restart_handshake(&mut self, now: Instant) {
        self.timers.restart_handshake(now);
    }

    /// Without room it is like one that is lost.
    fn send_and_forget(
        &mut self,
        content_type: ContentType,
        write: impl FnOnce(&mut Buf),
    ) -> Result<(), Error> {
        done_if_full(self.create_record(content_type, 0, write).map(drop))
    }

    /// The client has shown its cookie. Go on where a server is that has sent this HelloRetryRequest for a
    /// ClientHello with this hash (RFC 8446, section 4.4.1).
    pub fn continue_after_retry(&mut self, hello: &Digest, retry: &[u8]) {
        self.awaits_cookie = false;
        self.next_handshake_seq_no = 1;
        self.transcript = Transcript::after_retry(hello);
        self.add_to_transcript(MessageType::ServerHello, retry);
    }

    /// Send a record that is not of our flight. It goes after that. Gives its number.
    pub fn create_record<F>(
        &mut self,
        content_type: ContentType,
        epoch: u16,
        f: F,
    ) -> Result<Sequence, Error>
    where
        F: FnOnce(&mut Buf),
    {
        self.send_flight()?;

        let mut fragment = self.buffers_free.pop();
        f(&mut fragment);

        let can_append = self.queue_tx.room(&self.config).is_some_and(|room| {
            let most = self.records.max_content(epoch, room);
            most.is_some_and(|most| fragment.len() <= most)
        });

        if !can_append && self.queue_tx.len() >= self.config.max_queue_tx() {
            return Err(self.queue_tx.full(&self.config));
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
            self.queue_tx.push(datagram);
        }
        let number = match sealed {
            Err(error @ Error::SecurityError(SecurityError::EncryptionLimit))
                if content_type != ContentType::Alert =>
            {
                return Err(self.end_session(INTERNAL_ERROR, error));
            }
            sealed => sealed?,
        };
        self.buffers_free.push(fragment);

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

    /// Add a handshake message to our flight and to the transcript.
    pub fn create_handshake<F>(&mut self, msg_type: MessageType, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        let mut body = self.buffers_free.pop();
        f(&mut body, self)?;
        let seq = self.take_message_number()?;

        self.add_to_transcript(msg_type, &body);

        self.flight
            .push(epoch_for_message(msg_type), msg_type.as_u8(), seq, &body);
        self.buffers_free.push(body);
        Ok(())
    }

    /// The handshake is complete, for a client: it needs no more of what the server sends in it.
    pub fn release_application_data(&mut self) -> Result<(), Error> {
        self.complete_handshake()?;
        self.records.stop_reading(HANDSHAKE_EPOCH);
        // The server has all that it needs of them once it has our Finished.
        self.received_record_numbers.clear();
        Ok(())
    }

    /// The handshake is complete, for a server: it sends nothing more in the epochs before.
    ///
    /// It goes on to read the one of the handshake for a while, as its client sends Finished again if our
    /// ACK was lost.
    pub fn release_application_data_retaining_handshake_keys(
        &mut self,
        now: Instant,
    ) -> Result<(), Error> {
        self.complete_handshake()?;
        self.records.stop_sending(0);
        self.records.stop_sending(HANDSHAKE_EPOCH);
        self.handshake_epoch_ends = Timeout::Armed(deadline(now, LAST_FLIGHT_TIME));
        Ok(())
    }

    /// What the peer sends from now on is read.
    fn complete_handshake(&mut self) -> Result<(), Error> {
        self.release_app_data = true;
        self.transcript.keep(&[]);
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

    /// Send close_notify, after which we send no data and no KeyUpdate (RFC 9147, section 5.10).
    ///
    /// Our last flight of the handshake still goes again until the peer has it (section 5.8.1).
    pub fn close(&mut self) -> Result<(), Error> {
        self.send_close_notify()?;
        self.has_closed = true;
        self.stop_timer_after_close();
        self.handshake_ack_deadline = None;
        Ok(())
    }

    fn send_close_notify(&mut self) -> Result<(), Error> {
        let sent = self.create_record(ContentType::Alert, self.app_send_epoch, |body| {
            body.push(1); // legacy level (ignored in DTLS 1.3)
            body.push(CLOSE_NOTIFY);
        });
        sent.map(drop)
    }

    /// Whether both ends have closed, and nothing of ours goes again.
    pub fn is_over(&self) -> bool {
        self.has_closed && self.close_notify_received() && !self.timers.has_flight()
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
    /// stays, which is the error [`Error::TransmitQueueFull`].
    pub fn send_queued_data(&mut self, queued: &mut Vec<Buf>) -> Result<(), Error> {
        let mut count = 0;
        let mut result = Ok(());
        for data in queued.iter() {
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
        let sent = self.create_record(ContentType::ApplicationData, self.app_send_epoch, |body| {
            body.extend_from_slice(data);
        });
        sent.map(drop)
    }

    /// The most data for a record of at most this size. `None` until data can go, or if not even an empty one fits.
    pub fn max_data_in(&self, datagram: usize) -> Option<usize> {
        self.app_send_secret.as_ref()?;
        let most = self.records.max_content(self.app_send_epoch, datagram)?;
        Some(most.min(self.most_data()))
    }

    /// Our datagrams have at most this size from now on.
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        self.config = Arc::new(self.config.with_mtu(mtu)?);
        Ok(())
    }

    /// Abort the connection: flush all queued output, retransmission state, and
    /// disable timers so that no further packets are emitted.
    pub fn abort(&mut self) {
        self.has_ended = true;
        self.queue_tx.clear();
        self.flight_clear_resends();
        self.timers.stop();
        self.handshake_ack_deadline = None;
    }

    /// Acknowledge what has come since the last time.
    ///
    /// A server also does so after its close_notify: a client sends its last flight again until it has the
    /// ACK (RFC 9147, section 5.8.1).
    pub fn send_ack(&mut self) -> Result<(), Error> {
        if self.create_ack()? {
            self.received_record_numbers.clear();
        }
        Ok(())
    }

    /// Whether there is an ACK now. If the queue is full, its numbers come with the next one. The peer sends
    /// its records again until then.
    ///
    /// A client that awaits the flight of the server has nothing else to send, and its timer goes on only
    /// with what is sent. So it always gets one, if need be without a number (RFC 9147, section 7.1).
    fn create_ack(&mut self) -> Result<bool, Error> {
        if self.received_record_numbers.is_empty() && !self.awaits_flight() {
            return Ok(false);
        }
        // Those that came before the keys can be more. The newest stay.
        let len = self.received_record_numbers.len();
        let excess = len.saturating_sub(self.most_in_ack());
        self.received_record_numbers.drain(..excess);
        let content = ack_of(&mut self.received_record_numbers);
        // RFC 9147, section 7: the highest that we have.
        let epoch = self.newest_send_epoch();
        let sent = self.create_record(ContentType::Ack, epoch, |body| {
            body.extend_from_slice(&content);
        });
        match sent {
            Err(Error::TransmitQueueFull) => Ok(false),
            sent => {
                self.has_acknowledged = true;
                sent.map(|_| true)
            }
        }
    }

    /// How many numbers an ACK has at most. It cannot be cut, so it has to fit in a datagram.
    fn most_in_ack(&self) -> usize {
        let mtu = self.config.mtu();
        let content = self.records.max_content(self.newest_send_epoch(), mtu);
        let numbers = content.unwrap_or(0).saturating_sub(2) / 16;
        numbers.clamp(1, self.received_record_numbers.capacity())
    }

    /// The newest epoch that the peer can read (RFC 8446, section 2).
    fn alert_epoch(&self) -> u16 {
        match self.app_send_secret {
            // The server reads this one until it has our Finished.
            Some(_) if self.is_client && !self.release_app_data => HANDSHAKE_EPOCH,
            // Our flight is not whole. None of it has gone, so the client has no keys.
            None if !self.is_client => 0,
            _ => self.newest_send_epoch(),
        }
    }

    /// Of those with keys, or the one in plaintext if there are none yet.
    fn newest_send_epoch(&self) -> u16 {
        match self.app_send_secret {
            Some(_) => self.app_send_epoch,
            None if self.records.is_sending(HANDSHAKE_EPOCH) => HANDSHAKE_EPOCH,
            None => 0,
        }
    }

    /// Take an ACK that came in this epoch, which has keys (RFC 9147, section 7.2). Whether it says something
    /// new, and only of a part of our flight.
    fn process_ack(&mut self, epoch: u16, ack: &[u8]) -> Result<bool, Error> {
        let Some((len, numbers)) = ack.split_first_chunk() else {
            return Ok(false);
        };
        let len = usize::from(u16::from_be_bytes(*len));
        if numbers.len() != len || !numbers.len().is_multiple_of(16) {
            return Ok(false);
        }
        let mut is_new = !self.is_client && self.flight.lacks(0);
        if !self.is_client {
            // A client with keys has the ServerHello, whichever transmission of it this names.
            self.flight.acknowledge_epoch(0);
        }

        for number in numbers.as_chunks::<16>().0 {
            let number = u128::from_be_bytes(*number);
            let (ack_epoch, number) = ((number >> 64) as u64, number as u64);
            // RFC 9147, section 7: during the handshake an ACK has at least the epoch of the records that it
            // is for.
            if epoch < FIRST_DATA_EPOCH && ack_epoch > u64::from(epoch) {
                continue;
            }
            if let Some(piece) = self.sent.take(ack_epoch, number) {
                is_new = true;
                self.flight.acknowledge(&piece);
                if ack_epoch >= u64::from(FIRST_DATA_EPOCH) {
                    // A server reads this epoch only after our Finished.
                    self.flight.acknowledge_epoch(HANDSHAKE_EPOCH);
                }
            }
        }

        if self.flight.is_empty() {
            return Ok(false);
        }
        if !self.flight.is_acknowledged() {
            return Ok(is_new);
        }
        debug!("The peer has our flight");
        self.timers.stop_flight();
        self.flight_clear_resends();
        if self.release_app_data {
            self.records.stop_sending(HANDSHAKE_EPOCH);
        }
        // Until now, data went on with the old keys (RFC 9147, section 8).
        if mem::take(&mut self.key_update_in_flight) {
            self.update_send_keys()?;
            // Without room for it now, it goes as soon as there is some.
            done_if_full(self.send_owed_key_update())?;
        }
        Ok(false)
    }

    /// RFC 9147, section 7.2: after an ACK for a part of our flight, the rest goes at once. That is no retry, as
    /// the peer is there. More ACKs can come while it is on its way, so it goes once, and then again when the
    /// timer runs out.
    ///
    /// While some of the flight still waits for room, that goes first, and this does not count. What has no
    /// room here is due, and goes as soon as there is some.
    fn send_rest(&mut self) -> Result<(), Error> {
        if self.has_sent_rest || self.flight.is_acknowledged() || self.flight.is_due() {
            return Ok(());
        }
        self.has_sent_rest = true;
        done_if_full(self.send_what_is_lacking())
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

    /// Whether we are a client that has the ServerHello, and not all that comes behind it. No flight of ours
    /// is on its way then, and an ACK goes in its place (RFC 9147, section 7.2).
    fn awaits_flight(&self) -> bool {
        self.is_client && self.handshake_in_progress()
    }

    /// Schedule a handshake ACK if we detect gaps or partial flights.
    fn maybe_schedule_handshake_ack(&mut self, now: Instant) {
        if !self.handshake_in_progress() {
            self.handshake_ack_deadline = None;
            return;
        }

        // Without the first one a server does not know that we have its ServerHello.
        let is_first = self.awaits_flight() && !self.has_acknowledged;
        let has_new_gap = is_first && self.handshakes.has_gap();
        if self.handshake_ack_deadline.is_some() && !has_new_gap {
            return;
        }

        if !is_first && !self.handshakes.is_incomplete() {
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

        if !self.handshake_in_progress() {
            return Ok(());
        }
        // The next one has these numbers too, as this one can be lost.
        self.create_ack().map(drop)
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
        let empty_hash = self.empty_hash()?;
        let mut derived = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &early_secret,
            b"derived",
            empty_hash.as_ref(),
            &mut derived,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // handshake_secret = HKDF-Extract(derived, shared_secret)
        prf_hkdf::hkdf_extract(hmac, hash, &derived, shared_secret, &mut handshake_secret)
            .map_err(Error::CryptoError)?;

        // Get transcript hash up to and including ServerHello
        let transcript_hash = self.transcript_hash()?;

        // client_handshake_traffic_secret
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &handshake_secret,
            b"c hs traffic",
            transcript_hash.as_ref(),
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
            transcript_hash.as_ref(),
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
        let empty_hash = self.empty_hash()?;
        let mut derived = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            handshake_secret,
            b"derived",
            empty_hash.as_ref(),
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
        let transcript_hash = self.transcript_hash()?;

        // exporter_master_secret = Derive-Secret(master_secret, "exp master", transcript_hash)
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &master_secret,
            b"exp master",
            transcript_hash.as_ref(),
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
            transcript_hash.as_ref(),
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
            transcript_hash.as_ref(),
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

        // Our last flight of the handshake may still be on its way. Then this one joins it, and both go again
        // until they are acknowledged. The retries begin anew, once for a session.
        self.timers.forget_loss();
        self.timers.begin_flight(&mut self.rng);

        let msg_seq = self.take_message_number()?;

        let epoch = self.app_send_epoch;

        // Also if there is no room for it now: then the timer sends it.
        self.key_update_in_flight = true;
        if request == KeyUpdateRequest::UpdateRequested {
            self.asked_in_epoch = self.peer_epoch();
        }

        let kind = MessageType::KeyUpdate.as_u8();
        self.flight.push(epoch, kind, msg_seq, &[request.as_u8()]);
        self.send_flight()?;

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

        let transcript_hash = self.transcript_hash()?;

        // HMAC(finished_key, transcript_hash) via HKDF-Extract(salt=key, IKM=data)
        let mut verify_data = Buf::new();
        prf_hkdf::hkdf_extract(
            hmac,
            hash,
            &finished_key,
            transcript_hash.as_ref(),
            &mut verify_data,
        )
        .map_err(Error::CryptoError)?;

        Ok(verify_data)
    }

    // =========================================================================
    // Transcript Management
    // =========================================================================

    /// Add a message, with the header of TLS 1.3 (RFC 9147, section 5.2).
    pub fn add_to_transcript(&mut self, msg_type: MessageType, body: &[u8]) {
        self.transcript.add_message(msg_type.as_u8(), body);
    }

    /// The cipher suite is known, and with it how to hash the messages.
    pub fn run_transcript(&mut self) {
        let provider = self.config.crypto_provider().hash_provider;
        self.transcript.run([self.hash_algorithm()], provider);
    }

    /// There is a HelloRetryRequest, so the hash of the first ClientHello takes its place.
    pub fn replace_first_hello(&mut self) -> Result<(), CryptoError> {
        let provider = self.config.crypto_provider().hash_provider;
        self.transcript
            .replace_with_hash(self.hash_algorithm(), provider)
    }

    /// The hash that stands for a first ClientHello with this body if this suite is chosen (RFC 8446, section
    /// 4.4.1).
    pub fn hash_of_hello(
        &self,
        body: &[u8],
        suite: Dtls13CipherSuite,
    ) -> Result<Digest, CryptoError> {
        let algorithm = suite.hash_algorithm();
        let provider = self.config.crypto_provider().hash_provider;
        let mut transcript = Transcript::new();
        transcript.add_message(MessageType::ClientHello.as_u8(), body);
        transcript.run([algorithm], provider);
        let digest = transcript.digest(algorithm);
        digest.ok_or(CryptoError::UnsupportedHash(algorithm))
    }

    /// The hash of all messages so far.
    pub fn transcript_hash(&self) -> Result<Digest, CryptoError> {
        let hash = self.hash_algorithm();
        let digest = self.transcript.digest(hash);
        digest.ok_or(CryptoError::UnsupportedHash(hash))
    }

    /// The hash of no message, which some secrets are derived with (RFC 8446, sections 7.1 and 7.5).
    fn empty_hash(&self) -> Result<Digest, CryptoError> {
        let provider = self.config.crypto_provider();
        provider.digest(self.hash_algorithm(), &[])
    }

    // =========================================================================
    // Peer Encryption Management
    // =========================================================================

    /// From now on the peer protects what it sends.
    pub fn enable_peer_encryption(&mut self) {
        debug!("Peer encryption enabled");
        self.peer_encryption_enabled = true;
        self.handshakes.raise(HANDSHAKE_EPOCH);
        if self.is_client {
            // RFC 9147, section 7.2: the ServerHello is the answer to the ClientHello, which does not go again.
            // Its timer goes on, for our ACK.
            self.flight_clear_resends();
            self.records.stop_sending(0);
        }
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
        let empty_hash = self.empty_hash()?;
        let mut derived = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            exp_master,
            b"EXTRACTOR-dtls_srtp",
            empty_hash.as_ref(),
            &mut derived,
            hash_len,
        )
        .map_err(Error::CryptoError)?;

        // 2. result = HKDF-Expand-Label(derived_secret, "exporter", Hash(context), length)
        let context_hash = self.empty_hash()?;
        let mut keying_material_buf = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &derived,
            b"exporter",
            context_hash.as_ref(),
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

// =========================================================================
// Helper Functions
// =========================================================================

/// The content of an ACK for these records, in increasing order (RFC 9147, section 7).
fn ack_of(record_numbers: &mut [(u64, u64)]) -> Buf {
    record_numbers.sort_unstable();
    let mut content = Buf::new();
    content.extend_from_slice(&((record_numbers.len() * 16) as u16).to_be_bytes());
    for (epoch, number) in record_numbers {
        content.extend_from_slice(&epoch.to_be_bytes());
        content.extend_from_slice(&number.to_be_bytes());
    }
    content
}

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
    use std::vec::Vec;

    use super::*;

    use crate::certificate::generate_self_signed_certificate;
    use crate::dtls13::message::Body;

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
                .create_record(ContentType::Handshake, 0, |out| {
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

    /// RFC 9147, section 5.1.
    #[test]
    fn nothing_waits_for_its_keys_before_the_cookie() {
        let ciphertext = [&[0x2e, 0, 0, 0, 100][..], &[7; 100]].concat();
        for awaits_cookie in [true, false] {
            let mut engine = test_engine();
            engine.set_client(false);
            engine.awaits_cookie = awaits_cookie;
            engine.take_datagram(&ciphertext).expect("drop or keep it");
            assert_eq!(engine.waiting.is_none(), awaits_cookie);
        }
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
        send_message(&mut engine, 0, 0);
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

        // One that finds no room is no error, and the next one has its numbers.
        let roomy = engine.config.clone();
        engine.config = Arc::new(Config::builder().max_queue_tx(0).build().expect("a config"));
        let next = engine.handshake_ack_deadline.expect("another ACK");
        assert_eq!(engine.handle_timeout(next), Ok(()));
        assert!(engine_packets(&mut engine, next).is_empty());
        engine.config = roomy;
        let next = engine.handshake_ack_deadline.expect("another ACK");
        engine.handle_timeout(next).expect("an ACK");
        assert_eq!(engine_packets(&mut engine, next).len(), 1);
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
        let epoch = sender.app_send_epoch;
        sender
            .create_record(ContentType::Handshake, epoch, |fragment| {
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
        engine.transcript.add(b"dummy transcript for test");
        engine.run_transcript();

        let shared_secret = [0x42u8; 32];

        // derive_handshake_secrets returns a 3-tuple:
        //   (client_hs_traffic, server_hs_traffic, handshake_secret)
        let (c_hs_traffic, _s_hs_traffic, handshake_secret) =
            engine.derive_handshake_secrets(&shared_secret).unwrap();

        // Verify the handshake_secret can reproduce the same c_hs_traffic
        let hash = engine.hash_algorithm();
        let hash_len = hash.output_len();
        let hmac = engine.hmac();

        let transcript_hash = engine.transcript_hash().expect("a hash");

        let mut c_hs_manual = Buf::new();
        prf_hkdf::hkdf_expand_label_dtls13(
            hmac,
            hash,
            &handshake_secret,
            b"c hs traffic",
            transcript_hash.as_ref(),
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
        let numbers: ArrayVec<(u64, u64), 32> = (100..132).map(|seq| (3, seq)).collect();
        assert!(numbers.is_full());
        for has_room in [true, false] {
            let mut sender = protected_test_engine();
            let mut peer = protected_test_engine();
            if !has_room {
                let config = Config::builder().max_queue_tx(1).build();
                peer.config = Arc::new(config.expect("a config"));
                peer.create_record(ContentType::ApplicationData, 3, |body| body.push(1))
                    .expect("room for one");
                peer.queue_tx.begin_datagram();
            }
            peer.received_record_numbers = numbers.clone();
            send_messages(&mut sender, &[(MessageType::KeyUpdate, 0)]);
            for packet in engine_packets(&mut sender, Instant::now()) {
                peer.take_datagram(&packet).expect("take the KeyUpdate");
            }
            // Those from before have gone in an ACK, if they could.
            assert_eq!(engine_packets(&mut peer, Instant::now()).len(), 1);
            let (newest, before) = peer.received_record_numbers.split_last().expect("some");
            assert_eq!(*newest, (3, 0));
            assert_eq!(before, if has_room { &[] } else { &numbers[1..] });
        }
    }

    /// RFC 9147, section 4.1: all but alerts is protected after the handshake, so nothing looks into the rest.
    #[test]
    fn only_alerts_are_read_in_plaintext_after_the_handshake() {
        for (kind, is_read) in [(ContentType::Handshake, false), (ContentType::Alert, true)] {
            let mut sender = test_engine();
            sender
                .create_record(kind, 0, |body| body.extend_from_slice(&[0; 12]))
                .expect("a record");
            let packet = engine_packets(&mut sender, Instant::now()).concat();
            let mut engine = protected_test_engine();
            let mut datagram = engine.datagram(&packet);
            let taken = engine.take_record(&mut datagram, Instant::now());
            assert_eq!(taken, Ok(is_read), "{kind:?}");
        }
    }

    /// Whether a record can go in this epoch.
    fn sends_in(engine: &mut Engine, epoch: u16) -> bool {
        match engine.create_record(ContentType::Alert, epoch, |body| body.push(1)) {
            Ok(_) => true,
            Err(error) => {
                assert_eq!(error, CryptoError::SendKeysNotAvailable { epoch }.into());
                false
            }
        }
    }

    /// No epoch is used once nothing can have to go in it any more.
    #[test]
    fn the_epochs_of_the_handshake_end() {
        let with_keys = || {
            let mut engine = test_engine();
            engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);
            let secret = [0x42; 32].as_slice().to_buf();
            let keys = engine.install_handshake_keys(&secret, &secret);
            keys.expect("handshake keys");
            let keys = engine.install_application_keys(&secret, &secret);
            keys.expect("application keys");
            engine
        };

        let mut server = with_keys();
        assert!([0, 2, 3].map(|epoch| sends_in(&mut server, epoch)) == [true; 3]);
        server
            .release_application_data_retaining_handshake_keys(Instant::now())
            .expect("a new epoch");
        let sends = [0, 2, 3].map(|epoch| sends_in(&mut server, epoch));
        assert_eq!(sends, [false, false, true]);

        let mut client = with_keys();
        client.set_client(true);
        client.flight_begin(1);
        assert!(sends_in(&mut client, 0));
        client.enable_peer_encryption();
        assert!(!sends_in(&mut client, 0));
        client.flight_begin(5);
        send_message(&mut client, 2, 0);
        client.release_application_data().expect("a new epoch");
        assert!(sends_in(&mut client, 2));
        client.process_ack(3, &ack_for(&[(2, 0)])).expect("an ACK");
        let sends = [0, 2, 3].map(|epoch| sends_in(&mut client, epoch));
        assert_eq!(sends, [false, false, true]);
    }

    #[test]
    fn ack_tracking_ignores_non_handshake_records_in_coalesced_datagram() {
        let mut sender = protected_test_engine();
        let mut peer = protected_test_engine();
        send_messages(&mut sender, &[(MessageType::KeyUpdate, 0)]);
        sender
            .create_record(ContentType::ApplicationData, 3, |body| body.push(1))
            .expect("data in the same datagram");
        let packets = engine_packets(&mut sender, Instant::now());
        assert_eq!(packets.len(), 1);
        peer.take_datagram(&packets[0]).expect("take the datagram");
        assert_eq!(peer.app_data.len(), 1);
        assert_eq!(peer.received_record_numbers.as_slice(), [(3, 0)]);
    }

    #[test]
    fn malformed_ack_record_number_vector_is_ignored() {
        let mut engine = protected_test_engine();
        send_message(&mut engine, 2, 0);
        let ack = ack_for(&[(2, 0)]);
        let mut longer = ack.clone();
        longer.push(0);
        // It says so too, but no record number has one byte.
        let mut with_a_part = longer.clone();
        with_a_part[1] += 1;
        for malformed in [&ack[..17], &longer, &with_a_part, &ack[..1], &[]] {
            engine.process_ack(2, malformed).expect("no error");
            assert_eq!(engine.flight.lacking(), [0], "{malformed:?}");
        }
        engine.process_ack(2, &ack).expect("an ACK");
        assert!(engine.flight.is_empty());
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
        assert_eq!(engine.app_send_epoch, LAST_EPOCH);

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
        assert_eq!(engine.app_send_epoch, LAST_EPOCH);
        let sent = engine.create_record(ContentType::ApplicationData, LAST_EPOCH, |body| {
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
            let sent = engine.create_record(ContentType::ApplicationData, *epoch, |_| {});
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
            let mut send = || engine.create_record(ContentType::Handshake, epoch, |_| {});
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
            let send = |engine: &mut Engine| engine.create_record(kind, 4, |body| body.push(7));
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

    /// Take the KeyUpdate that has come, and acknowledge it.
    fn take_key_update(engine: &mut Engine) -> KeyUpdateRequest {
        let mut buffer = Buf::new();
        let next = engine.next_handshake_no_transcript(MessageType::KeyUpdate, &mut buffer);
        let Some(Body::KeyUpdate(request)) = next.expect("a message").map(|next| next.body) else {
            panic!("a KeyUpdate");
        };
        engine.update_recv_keys().expect("the next keys");
        engine.send_ack().expect("an ACK");
        request
    }

    /// RFC 9846, section 4.7.3: the answer to a request is a KeyUpdate from after it. The peer has ours
    /// already when it asks, and only the ACK of that one is lost.
    #[test]
    fn a_request_is_answered_once_our_own_key_update_is_acknowledged() {
        let now = Instant::now();
        let (mut ours, mut peer) = (protected_test_engine(), protected_test_engine());
        let give = |packets: Vec<Vec<u8>>, to: &mut Engine| {
            for packet in packets {
                to.take_datagram(&packet).expect("take a datagram");
            }
        };
        ours.begin_key_update().expect("a KeyUpdate");
        ours.handle_timeout(now).expect("start the timer");
        give(engine_packets(&mut ours, now), &mut peer);
        take_key_update(&mut peer);
        assert_eq!(engine_packets(&mut peer, now).len(), 1, "the lost ACK");

        peer.create_key_update(KeyUpdateRequest::UpdateRequested)
            .expect("a request");
        give(engine_packets(&mut peer, now), &mut ours);
        let request = take_key_update(&mut ours);
        assert_eq!(request, KeyUpdateRequest::UpdateRequested);
        ours.answer_key_update().expect("not yet");
        give(engine_packets(&mut ours, now), &mut peer);
        assert!(!peer.has_complete_handshake(MessageType::KeyUpdate));

        // Ours goes again, and now its ACK comes.
        let later = now + Duration::from_secs(2);
        ours.handle_timeout(later).expect("send it again");
        give(engine_packets(&mut ours, later), &mut peer);
        give(engine_packets(&mut peer, later), &mut ours);
        assert_eq!(ours.app_send_epoch, 4);
        give(engine_packets(&mut ours, later), &mut peer);
        let answer = take_key_update(&mut peer);
        assert_eq!(answer, KeyUpdateRequest::UpdateNotRequested);

        // One is enough.
        give(engine_packets(&mut peer, later), &mut ours);
        assert_eq!(ours.app_send_epoch, 5);
        assert!(!ours.key_update_in_flight);
        assert!(engine_packets(&mut ours, later).is_empty());
    }

    /// RFC 9147, section 5.10: nothing goes after close_notify. RFC 9846, section 4.7.3: and nothing if no
    /// epoch is left.
    #[test]
    fn no_answer_goes_after_the_end_or_the_last_epoch() {
        for has_closed in [true, false] {
            let mut engine = protected_test_engine();
            if !has_closed {
                engine.app_send_epoch = LAST_EPOCH - 2;
                engine.update_send_keys().expect("the last keys but one");
            }
            let epoch = engine.app_send_epoch;
            engine.begin_key_update().expect("a KeyUpdate");
            engine.answer_key_update().expect("not yet");
            if has_closed {
                engine.close().expect("close_notify");
            }
            engine_packets(&mut engine, Instant::now());
            let acked = engine.process_ack(epoch, &ack_for(&[(epoch.into(), 0)]));
            acked.expect("an ACK");
            assert_eq!(engine.app_send_epoch, epoch + 1);
            assert!(!engine.key_update_in_flight);
            assert!(engine_packets(&mut engine, Instant::now()).is_empty());
        }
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

    /// Send a handshake message of one byte.
    fn send_message(engine: &mut Engine, epoch: u16, seq: u16) {
        let kind = MessageType::Certificate.as_u8();
        engine.flight.push(epoch, kind, seq, &[0]);
        engine.send_flight().expect("send a message");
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
            send_message(&mut engine, 2, n);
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
        assert_eq!(engine.flight.lacking(), [0, 1, 2]);
        // Acknowledge the first record's original send and the second's latest send.
        engine
            .process_ack(3, &ack_for(&[(2, 0), (2, 7)]))
            .expect("mixed ACK");
        assert_eq!(engine.flight.lacking(), [2]);
        assert!(engine.timers.poll_timeout(now) < now + Duration::from_secs(60));

        engine.send_rest().expect("room for the rest");
        assert_eq!(
            engine.sent.newest(),
            Some((9, 2)),
            "only the third message must be resent"
        );
        engine_packets(&mut engine, now);
        // Acknowledge the third record's intermediate transmission after another resend.
        engine
            .process_ack(3, &ack_for(&[(2, 5)]))
            .expect("intermediate ACK");
        assert!(engine.flight.is_empty());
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
        assert_eq!(sender.app_send_epoch, 4);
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
        peer.send_ack().expect("ACK original KeyUpdate");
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
            let mut replies = Vec::new();
            for packet in retransmission {
                peer.take_datagram(&packet)
                    .expect("receive retransmitted KeyUpdate");
                replies.extend(engine_packets(&mut peer, later));
            }
            assert!(!replies.is_empty(), "peer must acknowledge it again");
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
            sender.app_send_epoch, 4,
            "ACK must rotate send keys exactly once"
        );
        assert!(sender.flight.is_empty());
        let future = now + Duration::from_secs(120);
        sender.handle_timeout(future).expect("stay connected");
        assert!(engine_packets(&mut sender, future).is_empty());

        sender
            .create_record(ContentType::ApplicationData, 4, |fragment| {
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

    /// RFC 9147, section 7.2: a record is acknowledged if it is in any ACK. Then nothing is kept of them.
    #[test]
    fn a_flight_that_goes_often_can_be_acknowledged() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        engine.flight_begin(5);
        send_message(&mut engine, 2, 0);
        send_message(&mut engine, 2, 1);
        for _ in 0..100 {
            engine_packets(&mut engine, now);
            engine.flight_resend("once more").expect("a resend");
        }
        engine.process_ack(3, &ack_for(&[(2, 0)])).expect("an ACK");
        assert_eq!(engine.flight.lacking(), [1]);
        engine
            .process_ack(3, &ack_for(&[(2, 201)]))
            .expect("an ACK");
        assert!(engine.flight.is_empty());
        assert_eq!(engine.sent.len(), 0);
    }

    /// Take an ACK for a part of a flight. The lengths of the datagrams that go at once.
    fn rest_after(engine: &mut Engine, number: u64) -> Vec<usize> {
        let is_for_part = engine.process_ack(3, &ack_for(&[(2, number)]));
        assert_eq!(is_for_part, Ok(true));
        engine.send_rest().expect("no error");
        let packets = engine_packets(engine, Instant::now());
        packets.iter().map(Vec::len).collect()
    }

    /// RFC 9147, sections 4.4 and 7.2: an ACK says that the peer is there, so the rest is no try without an
    /// answer. Each flight has its own.
    #[test]
    fn the_rest_after_an_ack_keeps_its_size() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        // Three messages go three times in the first flight, and then two of them.
        for (first, seq) in [(0, 0), (11, 3)] {
            engine.flight_begin(5);
            send_message(&mut engine, 2, seq);
            send_message(&mut engine, 2, seq + 1);
            engine.flight.push(2, 11, seq + 2, &[7; 900]);
            engine.send_flight().expect("send it");
            for _ in 0..2 {
                engine_packets(&mut engine, now);
                engine.flight_resend("a timeout").expect("send it again");
            }
            engine_packets(&mut engine, now);
            let rest = rest_after(&mut engine, first);
            assert!(rest.len() == 1 && rest[0] > 900, "{rest:?}");
            assert_eq!(rest_after(&mut engine, first + 1), []);
        }
    }

    /// RFC 9147, section 7.2: what still waits for room is not all of the rest.
    #[test]
    fn an_ack_while_the_flight_waits_for_room_does_not_count() {
        let mut engine = protected_test_engine();
        let roomy = engine.config.clone();
        engine.config = Arc::new(Config::builder().max_queue_tx(1).build().expect("a config"));
        engine.flight_begin(5);
        for seq in 0..4 {
            engine.flight.push(2, 11, seq, &[7; 1000]);
        }
        for _ in 0..3 {
            assert_eq!(engine.send_flight(), Err(Error::TransmitQueueFull));
            engine_packets(&mut engine, Instant::now());
        }
        assert_eq!(rest_after(&mut engine, 0), []);
        engine.config = roomy;
        engine.send_flight().expect("room for the last");
        assert_eq!(engine_packets(&mut engine, Instant::now()).len(), 1);
        assert_eq!(rest_after(&mut engine, 1).len(), 2);
    }

    /// A client that has the ServerHello, and nothing of what comes behind it.
    fn waiting_client(config: crate::ConfigBuilder) -> Engine {
        let mut engine = test_engine();
        engine.config = Arc::new(config.build().expect("a config"));
        engine.set_client(true);
        engine.set_cipher_suite(Dtls13CipherSuite::AES_128_GCM_SHA256);
        engine.flight_begin(1);
        let mut secret = Buf::new();
        secret.extend_from_slice(&[0x42; 32]);
        let installed = engine.install_handshake_keys(&secret, &secret);
        installed.expect("handshake keys");
        engine
    }

    /// RFC 9147, section 7.1: an ACK has as many numbers as there is room for in a datagram, and the newest.
    #[test]
    fn an_ack_for_a_server_hello_fits_in_a_datagram() {
        for mtu in [150, 220, 400, 1150] {
            let mut engine = waiting_client(Config::builder().mtu(mtu));
            for sequence_number in 0..40 {
                engine.keep_number_of_hello(Sequence {
                    epoch: 0,
                    sequence_number,
                });
            }
            engine.enable_peer_encryption();
            assert_eq!(engine.create_ack(), Ok(true));
            let packets = engine_packets(&mut engine, Instant::now());
            assert!(packets.len() == 1 && packets[0].len() <= mtu);
            // The headers of a record in epoch 2 and of the ACK, the type and the tag.
            let count = ((mtu - 5 - 2 - 1 - 16) / 16).min(32) as u64;
            let newest: Vec<_> = (40 - count..40).map(|number| (0, number)).collect();
            assert_eq!(engine.received_record_numbers[..], newest);
        }
    }

    /// RFC 9147, section 7.1: the first ACK that has no room goes soon after.
    #[test]
    fn a_first_ack_without_room_comes_again() {
        let mut now = Instant::now();
        let mut engine = waiting_client(Config::builder().max_queue_tx(1));
        engine.enable_peer_encryption();
        engine.handle_timeout(now).expect("nothing yet");
        let other = engine.create_record(ContentType::Alert, 2, |body| body.push(1));
        other.expect("something that waits");
        engine.queue_tx.begin_datagram();
        now = engine.handshake_ack_deadline.expect("an ACK is due");
        engine.handle_timeout(now).expect("no room is no error");
        assert_eq!(engine_packets(&mut engine, now).len(), 1);
        now = engine.handshake_ack_deadline.expect("it is still due");
        engine.handle_timeout(now).expect("room for it");
        assert_eq!(engine_packets(&mut engine, now).len(), 1);
        assert_eq!(engine.handshake_ack_deadline, None);
    }

    /// What finds no room in the queue goes later, with the next record at the latest.
    #[test]
    fn an_error_in_a_resend_keeps_the_rest() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        engine.flight_begin(5);
        let kind = MessageType::Certificate.as_u8();
        for seq in 0..3 {
            engine.flight.push(2, kind, seq, &[0; 1000]);
        }
        engine.send_flight().expect("room for all");
        assert_eq!(engine_packets(&mut engine, now).len(), 3);

        let roomy = engine.config.clone();
        engine.config = Arc::new(Config::builder().max_queue_tx(1).build().expect("a config"));
        let resent = engine.flight_resend("a timeout");
        assert_eq!(resent, Err(Error::TransmitQueueFull));
        assert_eq!(engine.flight.lacking(), [0, 1, 2]);
        assert_eq!(engine_packets(&mut engine, now).len(), 1);

        engine.config = roomy;
        engine.send_flight().expect("room for the rest");
        assert_eq!(engine_packets(&mut engine, now).len(), 2);
        // Each of these had one of them.
        let ack = ack_for(&[(2, 3), (2, 4), (2, 5)]);
        engine.process_ack(3, &ack).expect("an ACK");
        assert!(engine.flight.is_empty());
    }

    /// RFC 9147, section 4.4.
    #[test]
    fn every_flight_is_cut_smaller_after_two_resends() {
        const FLIGHT_OF_FINISHED: u8 = 5;
        for (is_client, flight_no, epoch) in
            [(true, 1, 0), (true, FLIGHT_OF_FINISHED, 2), (false, 4, 0)]
        {
            let mut engine = protected_test_engine();
            engine.set_client(is_client);
            if flight_no == FLIGHT_OF_FINISHED {
                engine.enable_peer_encryption();
            }
            engine.flight_begin(flight_no);
            engine.flight.push(epoch, 1, 0, &[7; 900]);
            engine.send_flight().expect("send it");
            let header = if epoch == 0 { 13 } else { 5 + 1 + 16 };
            let whole = header + 12 + 900;
            for largest in [whole, whole, whole, 508, 508] {
                let packets = engine_packets(&mut engine, Instant::now());
                assert_eq!(packets.iter().map(Vec::len).max(), Some(largest));
                engine.flight_resend("test").expect("send it again");
            }
            // The next flight begins with the MTU again.
            engine_packets(&mut engine, Instant::now());
            engine.flight_begin(flight_no);
            engine.flight.push(epoch, 1, 1, &[7; 900]);
            engine.send_flight().expect("send it");
            assert_eq!(engine_packets(&mut engine, Instant::now())[0].len(), whole);
        }
    }

    /// RFC 9147, section 4.4: as there is no room for more of the smaller datagrams, all of the flight goes in
    /// larger ones. They are new ones too.
    #[test]
    fn a_flight_with_too_many_small_datagrams_goes_whole_in_new_ones() {
        const LEN: usize = 1800;
        let now = Instant::now();
        let mut engine = test_engine();
        engine.config = Arc::new(Config::builder().max_queue_tx(4).build().expect("a config"));
        engine.flight_begin(4);
        engine.flight.push(0, 1, 0, &[7; LEN]);
        engine.send_flight().expect("send it");
        for _ in 0..2 {
            engine_packets(&mut engine, now);
            engine.flight_resend("a timeout").expect("send it again");
        }
        engine_packets(&mut engine, now);
        let alert = engine.create_record(ContentType::Alert, 0, |body| {
            body.extend_from_slice(&[1, 0]);
        });
        alert.expect("an alert that waits");
        engine.flight_resend("a timeout").expect("send it again");
        let packets = engine_packets(&mut engine, now);
        assert_eq!(packets[0].len(), 13 + 2);
        let sent = packets[1..].iter().map(|packet| packet.len() - 13 - 12);
        assert_eq!((packets.len(), sent.sum()), (3, LEN));
    }

    /// The datagrams of a flight that goes again are new ones. In one that still waits, the peer would get
    /// the same twice, or none if it is lost.
    #[test]
    fn a_resend_begins_a_datagram() {
        let mut engine = protected_test_engine();
        send_message(&mut engine, 2, 0);
        engine.flight_resend("a timeout").expect("a resend");
        assert_eq!(engine_packets(&mut engine, Instant::now()).len(), 2);
    }

    /// RFC 9147, section 5.8.1: a timer that runs out before all of a flight has gone sends the rest first.
    #[test]
    fn a_resend_begins_with_what_had_no_room() {
        let now = Instant::now();
        let mut engine = test_engine();
        let config = Config::builder().mtu(200).max_queue_tx(1);
        engine.config = Arc::new(config.build().expect("a config"));
        engine.flight_begin(1);
        let kind = MessageType::ClientHello.as_u8();
        engine.flight.push(0, kind, 0, &[7; 400]);
        assert_eq!(engine.send_flight(), Err(Error::TransmitQueueFull));
        let first = engine_packets(&mut engine, now).remove(0);
        let full = engine.flight_resend("a timeout");
        assert_eq!(full, Err(Error::TransmitQueueFull));
        let second = engine_packets(&mut engine, now).remove(0);
        // Behind the header of the record, a fragment has its offset at 6 and its length at 9.
        assert_eq!(first[13 + 6..][..3], [0; 3]);
        assert_eq!(second[13 + 6..][..3], first[13 + 9..][..3]);
    }

    /// RFC 9147, section 7.1: the peer sends its records again until then.
    #[test]
    fn an_ack_that_finds_no_room_goes_with_the_next() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        engine.config = Arc::new(Config::builder().max_queue_tx(1).build().expect("a config"));
        engine.flight_begin(5);
        send_message(&mut engine, 2, 0);
        engine.queue_tx.begin_datagram();
        engine.received_record_numbers.push((2, 7));
        assert_eq!(engine.send_ack(), Ok(()));
        assert_eq!(engine_packets(&mut engine, now).len(), 1);
        for count in [1, 0] {
            engine.send_ack().expect("room for an ACK");
            assert_eq!(engine_packets(&mut engine, now).len(), count);
        }
    }

    /// An ACK under keys is only possible with the ServerHello. It says nothing of the rest.
    #[test]
    fn an_ack_with_keys_is_also_for_the_server_hello() {
        let mut engine = protected_test_engine();
        engine.set_client(false);
        for (epoch, seq) in [(0, 0), (2, 1), (2, 2)] {
            send_message(&mut engine, epoch, seq);
        }
        engine.process_ack(2, &ack_for(&[(2, 0)])).expect("an ACK");
        assert_eq!(engine.flight.lacking(), [2]);

        let mut client = protected_test_engine();
        client.set_client(true);
        send_message(&mut client, 0, 0);
        client.process_ack(2, &ack_for(&[(2, 0)])).expect("an ACK");
        assert_eq!(client.flight.lacking(), [0]);
    }

    #[test]
    fn plaintext_and_ack_retransmissions_do_not_exhaust_history() {
        let now = Instant::now();
        let mut engine = protected_test_engine();
        send_message(&mut engine, 0, 0);
        engine.received_record_numbers.push((2, 0));
        engine.send_ack().expect("an ACK");
        engine_packets(&mut engine, now);
        for _ in 0..100 {
            engine.flight_resend("a duplicate").expect("a resend");
            assert!(!engine_packets(&mut engine, now).is_empty());
        }
        assert_eq!(engine.sent.len(), 0);
    }
}
