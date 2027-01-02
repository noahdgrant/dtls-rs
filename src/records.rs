//! The record layer: where a record ends, epochs, numbers, keys, nonces and limits.
//!
//! [`Records::next`] gives one record of a datagram after the other, and [`Records::seal`] makes one.
//! What is in a record, and what the handshake is at, is for others to know.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;
use core::panic::{RefUnwindSafe, UnwindSafe};

use crate::buffer::{Buf, TmpBuf};
#[cfg(feature = "cbc")]
use crate::crypto::cbc::{CbcCipher, IV_LEN, MIN_FRAGMENT_LEN};
use crate::crypto::{Aad, Cipher, Dtls12CipherSuite, Iv, Nonce, SupportedDtls13CipherSuite};
use crate::error::bounded_error_len;
use crate::rng::SeededRng;
use crate::types::{ContentType, MaxFragmentLength, ProtocolVersion, Sequence};
use crate::window::ReplayWindow;
use crate::{CryptoError, Error, SecurityError};

/// Type, version, epoch, number and length.
pub const HEADER_LEN: usize = 13;

/// The most content that a record may have (RFC 5246, section 6.2.1, and RFC 8446, section 5.1).
pub const MAX_CONTENT: usize = 1 << 14;

/// The last number that a record can have.
const MAX_NUMBER: u64 = (1 << 48) - 1;

/// The last epoch that there can be. The one after it stands for records of no epoch.
pub const LAST_EPOCH: u16 = u16::MAX - 1;

// The bits of the first byte of a protected record of DTLS 1.3 (RFC 9147, section 4).
const FIXED_BITS: u8 = 0b1110_0000;
const PROTECTED_13: u8 = 0b0010_0000;
const HAS_CONNECTION_ID: u8 = 0b0001_0000;
const HAS_16_BIT_NUMBER: u8 = 0b0000_1000;
const HAS_LENGTH: u8 = 0b0000_0100;
const EPOCH_BITS: u8 = 0b0000_0011;

/// The first epoch of DTLS 1.3 that has keys, as there is no early data (RFC 9147, section 6.1).
const FIRST_EPOCH_13: u16 = 2;

/// Records of a datagram that may fail authentication before its rest is not read. It limits the work
/// for a datagram.
const MAX_REFUSED: u8 = 4;

/// The form of the records of one direction in one epoch, and what protects them.
///
/// Its nonces come from the numbers that it is given, so a number must not come twice.
pub trait Protection: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// The most content for which a record has at most `room` bytes. `None` if no record is that short.
    fn max_content(&self, room: usize) -> Option<usize>;

    /// Add a record with this content to `out`. After an error, `out` is as it was.
    fn seal(
        &mut self,
        number: Sequence,
        kind: ContentType,
        content: &[&[u8]],
        rng: &mut SeededRng,
        out: &mut Buf,
    ) -> Result<(), Error>;

    /// The number of a record within its epoch, which is likely near `expected`. `None` if the record is
    /// not of this form. Where numbers are hidden this may change the header.
    fn number(&self, expected: u64, record: &mut [u8]) -> Option<u64>;

    /// Whether a record hides its number. Then whether it is a repeated one shows only after it was
    /// opened (RFC 9147, section 4.5.1). Otherwise that is checked before (RFC 6347, section 4.1.2.6).
    fn hides_number(&self) -> bool;

    /// Open a record in place, and say where its content is.
    fn open(
        &mut self,
        number: Sequence,
        record: &mut [u8],
    ) -> Result<(ContentType, Range<usize>), Refused>;
}

/// Why a record was not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It does not authenticate. This counts against the limits.
    Forged,
    /// Its form shows that it is none, so no cipher has seen it.
    Malformed,
    /// It authenticates, and has more than a record of DTLS 1.3 may have.
    TooLong,
}

/// The records that we send in an epoch.
pub struct SendEpoch {
    epoch: u16,
    /// The number of the next record. An epoch with keys begins with 0, so as many were sent.
    next: u64,
    /// How many may be protected with its keys.
    limit: u64,
    protection: Box<dyn Protection>,
}

/// The records that the peer sends in an epoch.
pub struct RecvEpoch {
    epoch: u16,
    /// One more than the highest number so far.
    expected: u64,
    window: ReplayWindow,
    /// How many did not authenticate.
    refused: u64,
    limit: u64,
    /// Whether all but alerts is dropped by its header.
    has_only_alerts: bool,
    protection: Box<dyn Protection>,
}

/// The epochs that we send in and read, with their keys.
pub struct Records {
    send: Vec<SendEpoch>,
    /// The last epoch that we have begun to send in.
    newest_sent: u16,
    recv: Vec<RecvEpoch>,
    /// The last epoch that we have begun to read.
    newest: u16,
    /// The last epoch of the handshake. No record of a later one is early: the peer first sends one after
    /// we have acknowledged its KeyUpdate, and then we have the keys (RFC 9147, section 8).
    last_of_handshake: u16,
    is_13: bool,
    /// The size that the two have agreed on, if they have (RFC 6066, section 4).
    agreed_size: Option<MaxFragmentLength>,
}

/// What was not read yet of a datagram.
pub struct Datagram {
    bytes: Buf,
    at: usize,
    refused: u8,
    /// The records whose keys are not there yet.
    early: Buf,
}

/// A record that was read. In an epoch with keys it is authentic, and none before had its number.
#[derive(Debug)]
pub struct Opened<'a> {
    pub number: Sequence,
    pub kind: ContentType,
    pub content: &'a [u8],
}

/// What is next in a datagram.
#[derive(Debug)]
pub enum Next<'a> {
    Record(Opened<'a>),
    /// A record that does not authenticate. Its header, which anyone can have made, says what it is. In
    /// DTLS 1.3 that is hidden.
    Refused(Option<ContentType>),
    /// There is no more to read. Some records may have come too early: see [`Datagram::take_early`].
    End,
}

/// The first record of a datagram, in plaintext.
pub struct PlainRecord<'a> {
    pub kind: ContentType,
    pub number: u64,
    pub content: &'a [u8],
}

/// What the header says that is needed before there are keys.
struct Head {
    /// Of the whole record.
    len: usize,
    epoch: u16,
    /// Whether `epoch` is only the first that has the two bits in the header.
    is_unified: bool,
}

impl Records {
    /// With epoch 0, which has no protection.
    pub fn new(version: ProtocolVersion) -> Self {
        let is_13 = version == ProtocolVersion::DTLS1_3;
        Records {
            send: alloc::vec![SendEpoch::new(0, u64::MAX, Box::new(Plain { is_13 }))],
            recv: alloc::vec![RecvEpoch::new(0, u64::MAX, Box::new(Plain { is_13 }))],
            newest_sent: 0,
            newest: 0,
            // DTLS 1.2 has no renegotiation here, so no epoch follows the first that has keys.
            last_of_handshake: if is_13 { 3 } else { 1 },
            is_13,
            agreed_size: None,
        }
    }

    /// Give the next record in plaintext this number. The answer to a ClientHello has the number of
    /// the ClientHello (RFC 6347, section 4.2.1).
    pub fn answer_as(&mut self, number: u64) {
        if let Some(plain) = self.send.iter_mut().find(|e| e.epoch == 0) {
            plain.next = number;
        }
    }

    /// The two have agreed on this size (RFC 6066, section 4). It is for each record from now on, also those that
    /// have no protection.
    pub fn agree_on(&mut self, size: MaxFragmentLength) {
        self.agreed_size = Some(size);
    }

    pub fn agreed_size(&self) -> Option<MaxFragmentLength> {
        self.agreed_size
    }

    /// The most content that a record has.
    pub fn most_content(&self) -> usize {
        self.agreed_size
            .map_or(MAX_CONTENT, MaxFragmentLength::bytes)
    }

    /// What the next record in plaintext would be.
    pub fn next_plain(&self) -> Sequence {
        let plain = self.send.iter().find(|e| e.epoch == 0);
        Sequence {
            epoch: 0,
            sequence_number: plain.map_or(0, |e| e.next),
        }
    }

    /// It is an error if this is not a new epoch after all others that we have sent in, as each has other
    /// keys (RFC 9147, sections 4.2.1 and 8).
    pub fn start_sending(&mut self, epoch: SendEpoch) -> Result<(), Error> {
        if !(self.newest_sent + 1..=LAST_EPOCH).contains(&epoch.epoch) {
            return Err(CryptoError::NoEpochLeft.into());
        }
        self.newest_sent = epoch.epoch;
        self.send.push(epoch);
        Ok(())
    }

    /// Send nothing more in this epoch.
    pub fn stop_sending(&mut self, epoch: u16) {
        self.send.retain(|e| e.epoch != epoch);
    }

    /// It is an error if this is not a new epoch after all others that we have read, as with
    /// [`Self::start_sending`].
    pub fn start_reading(&mut self, epoch: RecvEpoch) -> Result<(), Error> {
        if !(self.newest + 1..=LAST_EPOCH).contains(&epoch.epoch) {
            return Err(CryptoError::NoEpochLeft.into());
        }
        self.newest = epoch.epoch;
        self.recv.push(epoch);
        Ok(())
    }

    /// Read nothing but alerts in plaintext from now on, as the handshake is over. All else is dropped by
    /// its header.
    ///
    /// They count for nothing, but a peer that has lost its keys can say so in no other way.
    pub fn read_only_alerts_in_plaintext(&mut self) {
        for plain in self.recv.iter_mut().filter(|e| e.epoch == 0) {
            plain.has_only_alerts = true;
        }
    }

    /// Drop all records of this epoch from now on.
    pub fn stop_reading(&mut self, epoch: u16) {
        self.recv.retain(|e| e.epoch != epoch);
    }

    /// Forget all keys that we send with. Without them nothing but plaintext can go.
    pub fn forget_send_keys(&mut self) {
        self.send.retain(|e| e.epoch == 0);
    }

    /// Forget all keys that we read with, and so drop all that is protected.
    pub fn forget_read_keys(&mut self) {
        self.recv.retain(|e| e.epoch == 0);
    }

    /// How many records we have sent in this epoch, if it has keys.
    pub fn sent(&self, epoch: u16) -> u64 {
        let sending = self.send.iter().find(|e| e.epoch == epoch);
        sending.map_or(0, |e| e.next)
    }

    /// As if this many records had been sent in this epoch, and read.
    #[cfg(all(
        test,
        feature = "rcgen",
        any(feature = "aws-lc-rs", feature = "rust-crypto")
    ))]
    pub fn set_sent(&mut self, epoch: u16, count: u64) {
        let sending = self.send.iter_mut().find(|e| e.epoch == epoch);
        sending.expect("an epoch that we send in").next = count;
        let reading = self.recv.iter_mut().filter(|e| e.epoch == epoch);
        reading.for_each(|e| e.expected = count);
    }

    /// How many records of this epoch did not authenticate.
    pub fn refused(&self, epoch: u16) -> u64 {
        let reading = self.recv.iter().find(|e| e.epoch == epoch);
        reading.map_or(0, |e| e.refused)
    }

    /// Whether the records of this epoch are read.
    pub fn is_reading(&self, epoch: u16) -> bool {
        self.recv.iter().any(|e| e.epoch == epoch)
    }

    pub fn is_sending(&self, epoch: u16) -> bool {
        self.send.iter().any(|e| e.epoch == epoch)
    }

    /// The most content for a record of at most `room` bytes. `None` if there is no room for one, or if
    /// we do not send in this epoch.
    pub fn max_content(&self, epoch: u16, room: usize) -> Option<usize> {
        let epoch = self.send.iter().find(|e| e.epoch == epoch)?;
        let most = epoch.protection.max_content(room)?;
        Some(most.min(self.most_content()))
    }

    /// Add a record to `out`. Its content is in pieces, which follow each other.
    pub fn seal(
        &mut self,
        epoch: u16,
        kind: ContentType,
        content: &[&[u8]],
        rng: &mut SeededRng,
        out: &mut Buf,
    ) -> Result<Sequence, Error> {
        let most = self.most_content();
        let Some(sending) = self.send.iter_mut().find(|e| e.epoch == epoch) else {
            return Err(CryptoError::SendKeysNotAvailable { epoch }.into());
        };
        if len_of(content) > most {
            return Err(Error::RecordTooLarge);
        }
        // Two records with one number would have one nonce, so none comes after the last (RFC 6347,
        // section 4.1).
        if sending.next > MAX_NUMBER {
            return Err(CryptoError::SendSequenceNumberExhausted { epoch }.into());
        }
        // Only an alert can be the last one, so that the peer hears why the session ends.
        let limit = match kind {
            ContentType::Alert => sending.limit,
            _ => sending.limit.saturating_sub(1),
        };
        if sending.next >= limit {
            return Err(SecurityError::EncryptionLimit.into());
        }
        let number = Sequence {
            epoch,
            sequence_number: sending.next,
        };
        sending.next += 1;
        sending.protection.seal(number, kind, content, rng, out)?;
        Ok(number)
    }

    /// Read the next record of a datagram.
    ///
    /// One that is repeated, too large, of an epoch that is over, or not of the form it should have is
    /// left out, and those after it count (RFC 6347, section 4.1.2.7, and RFC 9147, section 4.5.2). So do
    /// those after one that is too early, as records of a datagram can be of several epochs. It is
    /// an error if more records of the newest epoch than its limit do not authenticate, or if one does and is
    /// too large. An older epoch is over at its limit.
    pub fn next<'a>(&mut self, datagram: &'a mut Datagram) -> Result<Next<'a>, Error> {
        loop {
            if datagram.refused >= MAX_REFUSED {
                trace!("Discarding the rest of a datagram: too many records do not authenticate");
                return Ok(Next::End);
            }
            let head = match self.is_13 {
                true => Head::read_13(datagram.rest()),
                false => Head::read(datagram.rest()),
            };
            let Some(head) = head else {
                return Ok(Next::End);
            };
            // The newest that fits (RFC 9147, section 4.2.2).
            let mut newest_first = self.recv.iter_mut().rev();
            let Some(reading) = newest_first.find(|e| head.is_of(e.epoch)) else {
                if head.epoch > self.newest && head.epoch <= self.last_of_handshake {
                    datagram.keep_early(head.len);
                }
                datagram.at += head.len;
                continue;
            };
            let start = datagram.at;
            datagram.at += head.len;
            let record = &mut datagram.bytes[start..start + head.len];
            let claimed = (!head.is_unified).then(|| ContentType::from_u8(record[0]));
            let (number, kind, content) = match reading.open(record) {
                Ok(Some(opened)) => opened,
                Ok(None) | Err(Refused::Malformed) => {
                    trace!("Discarding record");
                    continue;
                }
                // The peer itself has made it (RFC 8446, section 5.2).
                Err(Refused::TooLong) => return Err(SecurityError::RecordOverflow.into()),
                Err(Refused::Forged) => {
                    trace!("Discarding record: it does not authenticate");
                    reading.refused += 1;
                    datagram.refused += 1;
                    if reading.refused > reading.limit {
                        let epoch = reading.epoch;
                        if epoch == self.newest {
                            return Err(SecurityError::AuthenticationFailureLimit.into());
                        }
                        // There are newer keys, so these can go (RFC 9147, section 4.5.3).
                        self.stop_reading(epoch);
                    }
                    return Ok(Next::Refused(claimed));
                }
            };
            if content.len() > self.most_content() {
                // The peer itself has made a protected one (RFC 6066, section 4). Anybody can make the others.
                if number.epoch != 0 {
                    return Err(SecurityError::RecordOverflow.into());
                }
                continue;
            }
            let content = &datagram.bytes[start + content.start..start + content.end];
            return Ok(Next::Record(Opened {
                number,
                kind,
                content,
            }));
        }
    }
}

impl SendEpoch {
    /// Up to `limit` records may be protected with its keys, of which the last is an alert.
    pub fn new(epoch: u16, limit: u64, protection: Box<dyn Protection>) -> Self {
        SendEpoch {
            epoch,
            next: 0,
            limit,
            protection,
        }
    }
}

impl RecvEpoch {
    /// Up to `limit` records may fail authentication.
    pub fn new(epoch: u16, limit: u64, protection: Box<dyn Protection>) -> Self {
        RecvEpoch {
            epoch,
            expected: 0,
            window: ReplayWindow::new(),
            refused: 0,
            limit,
            has_only_alerts: false,
            protection,
        }
    }

    /// Open a record. `None` if it is not of the form of this epoch, or came before.
    #[allow(clippy::type_complexity)]
    fn open(
        &mut self,
        record: &mut [u8],
    ) -> Result<Option<(Sequence, ContentType, Range<usize>)>, Refused> {
        if self.has_only_alerts && record[0] != ContentType::Alert.as_u8() {
            return Ok(None);
        }
        let Some(sequence_number) = self.protection.number(self.expected, record) else {
            return Ok(None);
        };
        // Nothing vouches for a number in plaintext. With a window, one that is too high would keep
        // the peer out.
        let has_window = self.epoch != 0;
        let is_new = !has_window || self.window.check(sequence_number);
        if !is_new && !self.protection.hides_number() {
            return Ok(None);
        }
        let number = Sequence {
            epoch: self.epoch,
            sequence_number,
        };
        let (kind, content) = self.protection.open(number, record)?;
        if !is_new {
            return Ok(None);
        }
        // Only now, as the record is authentic (RFC 6347, section 4.1.2.6).
        if has_window {
            self.window.update(sequence_number);
            self.expected = self.expected.max(sequence_number + 1);
        }
        Ok(Some((number, kind, content)))
    }
}

impl Datagram {
    pub fn new(bytes: Buf) -> Self {
        Datagram {
            bytes,
            at: 0,
            refused: 0,
            early: Buf::new(),
        }
    }

    /// The records that were not read.
    pub fn rest(&self) -> &[u8] {
        &self.bytes[self.at..]
    }

    /// Keep the next record, which has this length.
    fn keep_early(&mut self, len: usize) {
        if self.early.is_empty() {
            // Once, however many follow.
            self.early.reserve_exact(self.bytes.len() - self.at);
        }
        let record = &self.bytes[self.at..self.at + len];
        self.early.extend_from_slice(record);
    }

    /// The records whose keys were not there yet, as a datagram of its own.
    pub fn take_early(&mut self) -> Option<Buf> {
        let mut early = core::mem::take(&mut self.early);
        early.shrink_to_fit();
        (!early.is_empty()).then_some(early)
    }

    pub fn into_buffer(self) -> Buf {
        self.bytes
    }
}

impl Head {
    /// This is the only place that finds where a record ends. `None` if it is not whole.
    fn read(bytes: &[u8]) -> Option<Self> {
        let &[_, _, _, e0, e1, _, _, _, _, _, _, l0, l1] = bytes.first_chunk::<HEADER_LEN>()?;
        let len = HEADER_LEN + usize::from(u16::from_be_bytes([l0, l1]));
        let epoch = u16::from_be_bytes([e0, e1]);
        (bytes.len() >= len).then_some(Head {
            len,
            epoch,
            is_unified: false,
        })
    }

    /// The same for DTLS 1.3, where a protected record has another header (RFC 9147, section 4.1).
    fn read_13(bytes: &[u8]) -> Option<Self> {
        let flags = *bytes.first()?;
        if flags & FIXED_BITS != PROTECTED_13 {
            // Only epoch 0 has this form, so the others are dropped as if they were over.
            let head = Head::read(bytes)?;
            let epoch = if head.epoch == 0 { 0 } else { LAST_EPOCH + 1 };
            return Some(Head { epoch, ..head });
        }
        // We never ask for a Connection ID, so nobody can tell how long this one is.
        if flags & HAS_CONNECTION_ID != 0 {
            return None;
        }
        let header_len = unified_len(flags);
        let len = match flags & HAS_LENGTH {
            0 => bytes.len(),
            _ => {
                let len = bytes.get(..header_len)?.last_chunk()?;
                header_len + usize::from(u16::from_be_bytes(*len))
            }
        };
        let bits = u16::from(flags & EPOCH_BITS);
        // The number of epochs with other bits before the first that fits.
        let after_first = bits.wrapping_sub(FIRST_EPOCH_13) & u16::from(EPOCH_BITS);
        (bytes.len() >= len).then_some(Head {
            len,
            epoch: FIRST_EPOCH_13 + after_first,
            is_unified: true,
        })
    }

    /// Whether the record can be of this epoch.
    fn is_of(&self, epoch: u16) -> bool {
        match self.is_unified {
            true => epoch >= self.epoch && (epoch - self.epoch).is_multiple_of(4),
            false => epoch == self.epoch,
        }
    }
}

/// How long the header of a protected record of DTLS 1.3 is, without a Connection ID.
fn unified_len(flags: u8) -> usize {
    1 + number_len(flags) + if flags & HAS_LENGTH != 0 { 2 } else { 0 }
}

/// How many bytes of the number are in it.
fn number_len(flags: u8) -> usize {
    if flags & HAS_16_BIT_NUMBER != 0 { 2 } else { 1 }
}

/// The first record of a datagram, if it is one of epoch 0 in this version, and how long it is.
pub fn first_plain(datagram: &[u8], version: ProtocolVersion) -> Option<(PlainRecord<'_>, usize)> {
    let head = Head::read(datagram).filter(|head| head.epoch == 0)?;
    let record = &datagram[..head.len];
    let is_13 = version == ProtocolVersion::DTLS1_3;
    let kind = Plain { is_13 }.kind(record)?;
    let plain = PlainRecord {
        kind,
        number: number_of(record),
        content: &record[HEADER_LEN..],
    };
    (plain.content.len() <= MAX_CONTENT).then_some((plain, head.len))
}

/// The first record of a datagram that can be of either version, and what is after it.
pub fn split_first(datagram: &[u8]) -> Option<(&[u8], &[u8])> {
    let head = Head::read_13(datagram)?;
    Some(datagram.split_at(head.len))
}

/// Whether a datagram of DTLS 1.2 has a record of this type.
pub fn has_record(mut datagram: &[u8], kind: ContentType) -> bool {
    while let Some(head) = Head::read(datagram) {
        if datagram[0] == kind.as_u8() {
            return true;
        }
        datagram = &datagram[head.len..];
    }
    false
}

/// Add a header to `out`, of a record with `len` bytes behind it.
pub fn push_header(
    kind: ContentType,
    version: ProtocolVersion,
    number: Sequence,
    len: usize,
    out: &mut Buf,
) {
    out.push(kind.as_u8());
    version.serialize(out);
    out.extend_from_slice(&number.epoch.to_be_bytes());
    out.extend_from_slice(&number.sequence_number.to_be_bytes()[2..]);
    // The callers have at most 2^14 bytes of content, and what protects it adds far less than that.
    out.extend_from_slice(&(len as u16).to_be_bytes());
}

fn len_of(content: &[&[u8]]) -> usize {
    content.iter().map(|piece| piece.len()).sum()
}

/// The number in a header that is whole.
fn number_of(record: &[u8]) -> u64 {
    record[5..11]
        .iter()
        .fold(0, |number, byte| number << 8 | u64::from(*byte))
}

/// What is in a record of epoch 0 of DTLS 1.2. `None` if it cannot be there, or if the version does not
/// fit.
fn plain_kind(record: &[u8]) -> Option<ContentType> {
    let kind = ContentType::from_u8(record[0]);
    let is_known = matches!(
        kind,
        ContentType::ChangeCipherSpec | ContentType::Alert | ContentType::Handshake
    );
    // The version is agreed on in the hellos, and a ClientHello can have any minor version (RFC 5246,
    // appendix E.1).
    let version_fits = match record[1..3] {
        [0xfe, 0xff | 0xfd] => true,
        [0xfe, _] => kind == ContentType::Handshake,
        _ => false,
    };
    (is_known && version_fits).then_some(kind)
}

/// Epoch 0.
struct Plain {
    is_13: bool,
}

impl Plain {
    /// What is in a record. `None` if it cannot be there.
    fn kind(&self, record: &[u8]) -> Option<ContentType> {
        if !self.is_13 {
            return plain_kind(record);
        }
        // The version is ignored (RFC 9147, section 4). An ACK is never needed here: the answer to a flight
        // in plaintext stands for it.
        let kind = ContentType::from_u8(record[0]);
        matches!(kind, ContentType::Alert | ContentType::Handshake).then_some(kind)
    }
}

impl Protection for Plain {
    fn max_content(&self, room: usize) -> Option<usize> {
        room.checked_sub(HEADER_LEN)
    }

    fn seal(
        &mut self,
        number: Sequence,
        kind: ContentType,
        content: &[&[u8]],
        _rng: &mut SeededRng,
        out: &mut Buf,
    ) -> Result<(), Error> {
        // Data is always protected (RFC 9147, section 4.1, and RFC 6347, section 4.1).
        if kind == ContentType::ApplicationData {
            let epoch = number.epoch;
            return Err(CryptoError::SendKeysNotAvailable { epoch }.into());
        }
        push_header(kind, ProtocolVersion::DTLS1_2, number, len_of(content), out);
        content
            .iter()
            .for_each(|piece| out.extend_from_slice(piece));
        Ok(())
    }

    fn number(&self, _expected: u64, record: &mut [u8]) -> Option<u64> {
        self.kind(record).map(|_| number_of(record))
    }

    fn hides_number(&self) -> bool {
        false
    }

    fn open(
        &mut self,
        _number: Sequence,
        record: &mut [u8],
    ) -> Result<(ContentType, Range<usize>), Refused> {
        let kind = self.kind(record).ok_or(Refused::Malformed)?;
        Ok((kind, HEADER_LEN..record.len()))
    }
}

/// The number of a protected record. `None` if its header is none of such a record.
///
/// What is authenticated with a record has the version of DTLS 1.2 and not that of the header, so the
/// header has to be compared (RFC 6347, section 4.1). ChangeCipherSpec is in the epoch before the one
/// that it begins.
fn protected_number(record: &[u8]) -> Option<u64> {
    let version_fits = record[1..3] == [0xfe, 0xfd];
    let kind_fits = ContentType::from_u8(record[0]) != ContentType::ChangeCipherSpec;
    (version_fits && kind_fits).then(|| number_of(record))
}

/// Epoch and number, as eight bytes.
fn packed(number: Sequence) -> [u8; 8] {
    (u64::from(number.epoch) << 48 | number.sequence_number).to_be_bytes()
}

/// A suite with an AEAD (RFC 5246, section 6.2.3.3).
pub struct Aead12 {
    cipher: Box<dyn Cipher>,
    iv: Iv,
    /// How many bytes of the nonce are in the record.
    explicit_len: usize,
    tag_len: usize,
}

impl Aead12 {
    /// The nonce is `iv` and eight bytes that are in the record, or all of it comes from an `iv` of 12
    /// bytes and the number.
    pub fn new(
        suite: Dtls12CipherSuite,
        cipher: Box<dyn Cipher>,
        iv: &[u8],
        explicit_len: usize,
        tag_len: usize,
    ) -> Result<Self, CryptoError> {
        if !matches!((iv.len(), explicit_len), (4, 8) | (12, 0)) {
            return Err(CryptoError::UnsupportedDtls12RecordIvLen {
                len: bounded_error_len(explicit_len),
                suite,
            });
        }
        Ok(Aead12 {
            cipher,
            iv: Iv::new(iv),
            explicit_len,
            tag_len,
        })
    }

    /// `explicit` is in the record if it has a part of the nonce.
    fn nonce(&self, explicit: [u8; 8]) -> Nonce {
        match self.explicit_len {
            // RFC 7905, section 2
            0 => Nonce::xor(self.iv.as_12_bytes(), u64::from_be_bytes(explicit)),
            _ => Nonce::new(self.iv, &explicit),
        }
    }
}

impl Protection for Aead12 {
    fn max_content(&self, room: usize) -> Option<usize> {
        room.checked_sub(HEADER_LEN + self.explicit_len + self.tag_len)
    }

    fn seal(
        &mut self,
        number: Sequence,
        kind: ContentType,
        content: &[&[u8]],
        _rng: &mut SeededRng,
        out: &mut Buf,
    ) -> Result<(), Error> {
        let len = len_of(content);
        let mut text = Buf::new();
        text.reserve_exact(len + self.tag_len);
        content
            .iter()
            .for_each(|piece| text.extend_from_slice(piece));
        // No two records have one number, so no two have one nonce (RFC 5288, section 3).
        let explicit = packed(number);
        let nonce = self.nonce(explicit);
        let aad = Aad::new_dtls12(kind, number, len as u16);
        self.cipher.encrypt(&mut text, aad, nonce)?;

        let fragment_len = self.explicit_len + text.len();
        push_header(kind, ProtocolVersion::DTLS1_2, number, fragment_len, out);
        out.extend_from_slice(&explicit[..self.explicit_len]);
        out.extend_from_slice(&text);
        Ok(())
    }

    fn number(&self, _expected: u64, record: &mut [u8]) -> Option<u64> {
        protected_number(record)
    }

    fn hides_number(&self) -> bool {
        false
    }

    fn open(
        &mut self,
        number: Sequence,
        record: &mut [u8],
    ) -> Result<(ContentType, Range<usize>), Refused> {
        let kind = ContentType::from_u8(record[0]);
        let start = HEADER_LEN + self.explicit_len;
        if record.len() < start + self.tag_len {
            return Err(Refused::Malformed);
        }
        let len = record.len() - start - self.tag_len;
        // The peer may count in another way.
        let explicit = match record[HEADER_LEN..start].first_chunk() {
            Some(explicit) => *explicit,
            None => packed(number),
        };
        let nonce = self.nonce(explicit);
        let aad = Aad::new_dtls12(kind, number, len as u16);
        let mut text = TmpBuf::new(&mut record[start..]);
        match self.cipher.decrypt(&mut text, aad, nonce) {
            Ok(()) => Ok((kind, start..start + len)),
            Err(_) => Err(Refused::Forged),
        }
    }
}

/// A suite with CBC (RFC 5246, section 6.2.3.2).
#[cfg(feature = "cbc")]
pub struct Cbc12(CbcCipher);

#[cfg(feature = "cbc")]
impl Cbc12 {
    pub fn new(cipher: CbcCipher) -> Self {
        Cbc12(cipher)
    }
}

#[cfg(feature = "cbc")]
impl Protection for Cbc12 {
    fn max_content(&self, room: usize) -> Option<usize> {
        // The least fragment has a whole block of padding, of which one byte has to stay.
        const BLOCK_LEN: usize = 16;
        let more = room.checked_sub(HEADER_LEN + MIN_FRAGMENT_LEN)?;
        Some(more / BLOCK_LEN * BLOCK_LEN + BLOCK_LEN - 1)
    }

    fn seal(
        &mut self,
        number: Sequence,
        kind: ContentType,
        content: &[&[u8]],
        rng: &mut SeededRng,
        out: &mut Buf,
    ) -> Result<(), Error> {
        let mut text = Buf::new();
        text.reserve_exact(len_of(content) + MIN_FRAGMENT_LEN);
        content
            .iter()
            .for_each(|piece| text.extend_from_slice(piece));
        // The IV must be one that nobody can foresee (RFC 5246, section 6.2.3.2).
        let iv = rng.random()?;
        self.0.encrypt(kind, number, iv, &mut text);
        push_header(kind, ProtocolVersion::DTLS1_2, number, text.len(), out);
        out.extend_from_slice(&text);
        Ok(())
    }

    fn number(&self, _expected: u64, record: &mut [u8]) -> Option<u64> {
        protected_number(record)
    }

    fn hides_number(&self) -> bool {
        false
    }

    fn open(
        &mut self,
        number: Sequence,
        record: &mut [u8],
    ) -> Result<(ContentType, Range<usize>), Refused> {
        let kind = ContentType::from_u8(record[0]);
        let fragment = &mut record[HEADER_LEN..];
        if fragment.len() < MIN_FRAGMENT_LEN {
            return Err(Refused::Malformed);
        }
        let start = HEADER_LEN + IV_LEN;
        match self.0.decrypt(kind, number, fragment) {
            Ok(len) => Ok((kind, start..start + len)),
            Err(_) => Err(Refused::Forged),
        }
    }
}

/// A suite of DTLS 1.3 (RFC 9147, section 4).
pub struct Aead13 {
    suite: &'static dyn SupportedDtls13CipherSuite,
    cipher: Box<dyn Cipher>,
    iv: [u8; 12],
    /// It hides the numbers.
    number_key: Buf,
}

impl Aead13 {
    /// How much of the ciphertext the mask of a number comes from. No record has less.
    const SAMPLE_LEN: usize = 16;

    pub fn new(
        suite: &'static dyn SupportedDtls13CipherSuite,
        cipher: Box<dyn Cipher>,
        iv: [u8; 12],
        number_key: Buf,
    ) -> Self {
        Aead13 {
            suite,
            cipher,
            iv,
            number_key,
        }
    }

    /// Hide the number in a header, or show it again (RFC 9147, section 4.2.3).
    fn mask_number(&self, header: &mut [u8], sample: &[u8; Self::SAMPLE_LEN]) {
        let mask = self.suite.encrypt_sn(&self.number_key, sample);
        let number = &mut header[1..];
        number.iter_mut().zip(mask).for_each(|(byte, m)| *byte ^= m);
    }
}

impl Protection for Aead13 {
    fn max_content(&self, room: usize) -> Option<usize> {
        let header_len = unified_len(HAS_16_BIT_NUMBER | HAS_LENGTH);
        let ciphertext = room.checked_sub(header_len)?;
        // One byte is the type.
        let most = ciphertext.checked_sub(1 + self.suite.tag_len())?;
        (ciphertext >= Self::SAMPLE_LEN).then_some(most)
    }

    fn seal(
        &mut self,
        number: Sequence,
        kind: ContentType,
        content: &[&[u8]],
        _rng: &mut SeededRng,
        out: &mut Buf,
    ) -> Result<(), Error> {
        let tag_len = self.suite.tag_len();
        // What follows the type is padding (RFC 8446, section 5.2).
        let len = (len_of(content) + 1).max(Self::SAMPLE_LEN - tag_len);
        let mut text = Buf::new();
        text.reserve_exact(len + tag_len);
        content
            .iter()
            .for_each(|piece| text.extend_from_slice(piece));
        text.push(kind.as_u8());
        text.resize(len, 0);

        let flags = PROTECTED_13 | HAS_16_BIT_NUMBER | HAS_LENGTH;
        let [n0, n1] = (number.sequence_number as u16).to_be_bytes();
        // There are at most 2^14 bytes of content.
        let [l0, l1] = ((len + tag_len) as u16).to_be_bytes();
        let mut header = [flags | number.epoch as u8 & EPOCH_BITS, n0, n1, l0, l1];
        // No two records have one number, so no two have one nonce (RFC 8446, section 5.3).
        let nonce = Nonce::xor(&self.iv, number.sequence_number);
        self.cipher
            .encrypt(&mut text, Aad::new_dtls13(&header), nonce)?;

        if let Some(sample) = text.first_chunk() {
            self.mask_number(&mut header[..3], sample);
        }
        out.extend_from_slice(&header);
        out.extend_from_slice(&text);
        Ok(())
    }

    fn number(&self, expected: u64, record: &mut [u8]) -> Option<u64> {
        let flags = record[0];
        let (header, ciphertext) = record.split_at_mut_checked(unified_len(flags))?;
        let number = 1..1 + number_len(flags);
        self.mask_number(&mut header[..number.end], ciphertext.first_chunk()?);
        let low = header[number]
            .iter()
            .fold(0, |low, byte| low << 8 | u64::from(*byte));
        nearest(expected, low, 8 * number_len(flags) as u32)
    }

    fn hides_number(&self) -> bool {
        true
    }

    fn open(
        &mut self,
        number: Sequence,
        record: &mut [u8],
    ) -> Result<(ContentType, Range<usize>), Refused> {
        let start = unified_len(record[0]);
        let (header, ciphertext) = record
            .split_at_mut_checked(start)
            .ok_or(Refused::Malformed)?;
        let text_len = ciphertext
            .len()
            .checked_sub(self.suite.tag_len())
            .ok_or(Refused::Malformed)?;
        let nonce = Nonce::xor(&self.iv, number.sequence_number);
        // The header with the number that `number` has shown.
        let aad = Aad::new_dtls13(header);
        self.cipher
            .decrypt(&mut TmpBuf::new(ciphertext), aad, nonce)
            .map_err(|_| Refused::Forged)?;
        // The type is the last byte that is not padding. If there is none it is 0, which is no type (RFC
        // 8446, section 5.4).
        let text = &ciphertext[..text_len];
        // The type and the padding count (section 5.4).
        if text.len() > MAX_CONTENT + 1 {
            return Err(Refused::TooLong);
        }
        let len = text.iter().rposition(|byte| *byte != 0).unwrap_or(0);
        let kind = text.get(len).copied().unwrap_or(0);
        Ok((ContentType::from_u8(kind), start..start + len))
    }
}

/// The number that is nearest to `expected`, of those that end in these bits (RFC 9147, section 4.2.2).
/// `None` if it is none that a record can have.
fn nearest(expected: u64, low: u64, bits: u32) -> Option<u64> {
    let window = 1 << bits;
    let same_window = expected & !(window - 1) | low;
    let nearest = if same_window + window / 2 < expected {
        same_window + window
    } else if same_window > expected + window / 2 && same_window >= window {
        same_window - window
    } else {
        same_window
    };
    (nearest <= MAX_NUMBER).then_some(nearest)
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::sync::OnceLock;
    use std::vec;

    use super::*;
    use crate::crypto::{CryptoProvider, SupportedDtls12CipherSuite};
    use crate::types::{Dtls13CipherSuite, HashAlgorithm};
    use crate::{Config, CryptoOperation};

    const DATA: ContentType = ContentType::ApplicationData;
    const HANDSHAKE: ContentType = ContentType::Handshake;

    fn rng() -> SeededRng {
        SeededRng::seeded(4)
    }

    fn records_12() -> Records {
        Records::new(ProtocolVersion::DTLS1_2)
    }

    fn records_13() -> Records {
        Records::new(ProtocolVersion::DTLS1_3)
    }

    /// The first epoch with keys.
    fn first_keys(records: &Records) -> u16 {
        if records.is_13 { FIRST_EPOCH_13 } else { 1 }
    }

    /// Two record layers with the same keys of each form, to send in the first epoch and to read it.
    fn pairs() -> Vec<(String, Records, Records)> {
        let mut pairs = pairs_12();
        pairs.extend(pairs_13());
        pairs
    }

    fn pair(
        name: String,
        records: fn() -> Records,
        new: &dyn Fn() -> Box<dyn Protection>,
    ) -> (String, Records, Records) {
        let (mut sender, mut reader) = (records(), records());
        let epoch = first_keys(&sender);
        sender
            .start_sending(SendEpoch::new(epoch, u64::MAX, new()))
            .expect("a new epoch");
        reader
            .start_reading(RecvEpoch::new(epoch, u64::MAX, new()))
            .expect("a new epoch");
        (name, sender, reader)
    }

    fn pairs_12() -> Vec<(String, Records, Records)> {
        let config = Config::default();
        let suites = config.crypto_provider().cipher_suites.iter();
        #[allow(unused_mut)]
        let mut pairs: Vec<_> = suites
            .map(|suite| {
                let (_, key_len, iv_len) = suite.key_lengths();
                pair(format!("{:?}", suite.suite()), records_12, &|| {
                    let cipher = suite.create_cipher(&vec![7; key_len]).expect("a cipher");
                    let iv = vec![9; iv_len];
                    let lens = (suite.explicit_nonce_len(), suite.tag_len());
                    let form = Aead12::new(suite.suite(), cipher, &iv, lens.0, lens.1);
                    Box::new(form.expect("lengths that fit"))
                })
            })
            .collect();
        #[cfg(feature = "cbc")]
        for encrypts_then_macs in [false, true] {
            let name = format!("CBC, encrypt-then-MAC: {encrypts_then_macs}");
            pairs.push(pair(name, records_12, &|| {
                let cipher = CbcCipher::new(&[1; 32], &[2; 16], encrypts_then_macs);
                Box::new(Cbc12::new(cipher.expect("a cipher")))
            }));
        }
        pairs
    }

    fn pairs_13() -> Vec<(String, Records, Records)> {
        suites_13()
            .into_iter()
            .map(|suite| {
                pair(format!("{:?}", suite), records_13, &|| {
                    Box::new(form_13(suite, 7))
                })
            })
            .collect()
    }

    fn suites_13() -> Vec<&'static dyn SupportedDtls13CipherSuite> {
        let config = Config::default();
        let provider = config.crypto_provider();
        let ccm_8 = Ccm8::cipher_of(provider).map(|_| &Ccm8 as _);
        let suites = provider.dtls13_cipher_suites.iter().copied();
        suites.chain(ccm_8).collect()
    }

    fn form_13(suite: &'static dyn SupportedDtls13CipherSuite, key: u8) -> Aead13 {
        let cipher = suite.create_cipher(&vec![key; suite.key_len()]);
        let mut number_key = Buf::new();
        number_key.resize(suite.key_len(), key + 1);
        Aead13::new(suite, cipher.expect("a cipher"), [9; 12], number_key)
    }

    /// TLS_AES_128_CCM_8_SHA256, with the cipher of DTLS 1.2, which aws-lc-rs does not have. Its tag is
    /// shorter than what hides the number.
    #[derive(Debug)]
    struct Ccm8;

    impl Ccm8 {
        fn cipher_of(provider: &CryptoProvider) -> Option<&'static dyn SupportedDtls12CipherSuite> {
            let mut suites = provider.cipher_suites.iter().copied();
            suites.find(|s| s.suite() == Dtls12CipherSuite::PSK_AES128_CCM_8)
        }

        /// Both hide the number with AES-128.
        fn gcm() -> &'static dyn SupportedDtls13CipherSuite {
            static GCM: OnceLock<&dyn SupportedDtls13CipherSuite> = OnceLock::new();
            *GCM.get_or_init(|| {
                let config = Config::default();
                let mut suites = config.crypto_provider().dtls13_cipher_suites.iter();
                let gcm = suites.find(|s| s.suite() == Dtls13CipherSuite::AES_128_GCM_SHA256);
                *gcm.expect("AES-128-GCM")
            })
        }
    }

    impl SupportedDtls13CipherSuite for Ccm8 {
        fn suite(&self) -> Dtls13CipherSuite {
            Dtls13CipherSuite::from_u16(0x1305)
        }

        fn hash_algorithm(&self) -> HashAlgorithm {
            HashAlgorithm::SHA256
        }

        fn key_len(&self) -> usize {
            16
        }

        fn iv_len(&self) -> usize {
            12
        }

        fn tag_len(&self) -> usize {
            8
        }

        fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
            let config = Config::default();
            let ccm_8 = Self::cipher_of(config.crypto_provider());
            ccm_8.expect("AES-128-CCM-8").create_cipher(key)
        }

        fn encrypt_sn(&self, key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
            Self::gcm().encrypt_sn(key, sample)
        }
    }

    fn seal_as(sender: &mut Records, epoch: u16, kind: ContentType, content: &[u8]) -> Vec<u8> {
        let mut out = Buf::new();
        let sealed = sender.seal(epoch, kind, &[content], &mut rng(), &mut out);
        sealed.expect("a record");
        out.to_vec()
    }

    fn seal(sender: &mut Records, content: &[u8]) -> Vec<u8> {
        seal_as(sender, first_keys(sender), DATA, content)
    }

    /// Whether a datagram of one record waits for its keys.
    fn is_early(reader: &mut Records, record: &[u8]) -> bool {
        let mut datagram = datagram(record);
        while !matches!(reader.next(&mut datagram), Ok(Next::End)) {}
        datagram.take_early().is_some()
    }

    fn datagram(bytes: &[u8]) -> Datagram {
        let mut buffer = Buf::new();
        buffer.extend_from_slice(bytes);
        Datagram::new(buffer)
    }

    /// The numbers of all records that are read of a datagram, and what is in them.
    fn read(reader: &mut Records, bytes: &[u8]) -> Vec<(u16, u64, Vec<u8>)> {
        let mut datagram = datagram(bytes);
        let mut records = Vec::new();
        loop {
            match reader.next(&mut datagram).expect("no limit") {
                Next::Record(record) => records.push((
                    record.number.epoch,
                    record.number.sequence_number,
                    record.content.to_vec(),
                )),
                Next::Refused(_) => {}
                Next::End => return records,
            }
        }
    }

    fn plain(kind: ContentType, epoch: u16, number: u64, content: &[u8]) -> Vec<u8> {
        let sequence = Sequence {
            epoch,
            sequence_number: number,
        };
        let mut out = Buf::new();
        push_header(
            kind,
            ProtocolVersion::DTLS1_2,
            sequence,
            content.len(),
            &mut out,
        );
        out.extend_from_slice(content);
        out.to_vec()
    }

    fn refused(reader: &Records) -> u64 {
        reader.recv.last().expect("an epoch").refused
    }

    #[test]
    fn several_records_in_a_datagram_arrive() {
        for (name, mut sender, mut reader) in pairs() {
            let lens = [0, 1, 15, 16, 17, 500];
            let packet: Vec<u8> = lens
                .iter()
                .flat_map(|len| seal(&mut sender, &vec![b'x'; *len]))
                .collect();
            let arrived = read(&mut reader, &packet);
            let expected = (0..)
                .zip(lens)
                .map(|(at, len)| (first_keys(&reader), at, vec![b'x'; len]));
            assert_eq!(arrived, expected.collect::<Vec<_>>(), "{name}");
        }
    }

    #[test]
    fn the_pieces_of_a_content_follow_each_other() {
        for (name, mut sender, mut reader) in pairs() {
            for epoch in [0, first_keys(&sender)] {
                let mut out = Buf::new();
                let pieces: [&[u8]; 3] = [b"one", b"", b", two"];
                let sealed = sender.seal(epoch, HANDSHAKE, &pieces, &mut rng(), &mut out);
                sealed.expect("a record");
                let [(_, _, content)] = &read(&mut reader, &out)[..] else {
                    panic!("{name}: not one record");
                };
                assert_eq!(content, b"one, two", "{name}");
            }
        }
    }

    #[test]
    fn the_most_content_fills_the_room_and_no_more() {
        for (name, mut sender, _) in pairs() {
            for epoch in [0, first_keys(&sender)] {
                for room in 0..200 {
                    let len = |sender: &mut Records, content| {
                        seal_as(sender, epoch, HANDSHAKE, &vec![0; content]).len()
                    };
                    let most = sender.max_content(epoch, room);
                    let fits = most.is_none_or(|most| len(&mut sender, most) <= room);
                    let one_more = most.map_or(0, |most| most + 1);
                    assert!(fits && len(&mut sender, one_more) > room, "{name}, {room}");
                }
                assert_eq!(sender.max_content(epoch, usize::MAX), Some(MAX_CONTENT));
            }
            assert_eq!(sender.max_content(9, 1000), None);
        }
    }

    /// RFC 6347, section 4.1.2.6.
    #[test]
    fn a_repeated_record_is_dropped_before_its_mac_is_checked() {
        for (name, mut sender, mut reader) in pairs_12() {
            let mut record = seal(&mut sender, b"one record");
            assert_eq!(read(&mut reader, &record).len(), 1, "{name}");
            assert_eq!(read(&mut reader, &record).len(), 0, "{name}");
            *record.last_mut().expect("a byte") ^= 1;
            assert_eq!(read(&mut reader, &record).len(), 0, "{name}");
            assert_eq!(refused(&reader), 0, "{name}");
        }
    }

    #[test]
    fn every_changed_byte_is_noticed() {
        for (name, mut sender, mut reader) in pairs() {
            let mut record = seal(&mut sender, b"one record");
            for at in 0..record.len() {
                record[at] ^= 0x40;
                assert!(read(&mut reader, &record).is_empty(), "{name}, byte {at}");
                record[at] ^= 0x40;
            }
            assert_eq!(read(&mut reader, &record).len(), 1, "{name}");
        }
    }

    /// What is too short for its nonce, tag, IV or MAC was not opened, so it does not count.
    #[test]
    fn a_record_that_is_too_short_does_not_count_as_forged() {
        for (name, mut sender, mut reader) in pairs_12() {
            let least = seal(&mut sender, b"").len() - HEADER_LEN;
            for len in 0..least {
                let record = plain(DATA, 1, 7, &vec![0; len]);
                assert!(read(&mut reader, &record).is_empty());
                assert_eq!(refused(&reader), 0, "{name}, {len} bytes");
            }
            read(&mut reader, &plain(DATA, 1, 7, &vec![0; least]));
            assert_eq!(refused(&reader), 1, "{name}");
        }
    }

    #[derive(Debug)]
    struct FailingCipher;

    impl Cipher for FailingCipher {
        fn encrypt(&mut self, _: &mut Buf, _: Aad, _: Nonce) -> Result<(), CryptoError> {
            Err(CryptoError::OperationFailed(CryptoOperation::Encrypt))
        }

        fn decrypt(&mut self, _: &mut TmpBuf, _: Aad, _: Nonce) -> Result<(), CryptoError> {
            Err(CryptoError::OperationFailed(CryptoOperation::Decrypt))
        }
    }

    /// The cipher may have used the nonce (RFC 5288, section 3).
    #[test]
    fn a_number_is_used_up_when_the_cipher_fails() {
        let suite = Dtls12CipherSuite::PSK_AES128_CCM_8;
        let form = Aead12::new(suite, Box::new(FailingCipher), &[9; 4], 8, 8);
        let mut sender = records_12();
        sender
            .start_sending(SendEpoch::new(
                1,
                u64::MAX,
                Box::new(form.expect("lengths that fit")),
            ))
            .expect("a new epoch");
        for used in 1..=3 {
            let mut out = Buf::new();
            let sealed = sender.seal(1, DATA, &[b"x"], &mut rng(), &mut out);
            assert!(sealed.is_err() && out.is_empty());
            assert_eq!(sender.send[1].next, used);
        }
    }

    #[test]
    fn numbers_that_are_set_and_that_run_out() {
        for (name, mut sender, mut reader) in pairs() {
            sender.answer_as(77);
            assert_eq!(sender.next_plain().sequence_number, 77);
            let record = seal_as(&mut sender, 0, HANDSHAKE, b"x");
            assert_eq!(read(&mut reader, &record), [(0, 77, vec![b'x'])]);

            sender.answer_as(MAX_NUMBER);
            sender.send[1].next = MAX_NUMBER;
            reader.recv[1].expected = MAX_NUMBER;
            for epoch in [0, first_keys(&sender)] {
                let last = seal_as(&mut sender, epoch, HANDSHAKE, b"x");
                let expected = [(epoch, MAX_NUMBER, vec![b'x'])];
                assert_eq!(read(&mut reader, &last), expected, "{name}");
                let mut out = Buf::new();
                let sealed = sender.seal(epoch, HANDSHAKE, &[b"x"], &mut rng(), &mut out);
                let expected = CryptoError::SendSequenceNumberExhausted { epoch };
                assert_eq!(sealed, Err(expected.into()));
                assert!(out.is_empty());
            }
        }
    }

    /// RFC 9147, sections 4.2.1 and 8: an epoch is never there twice.
    #[test]
    fn epochs_do_not_start_again() {
        let suite = suites_13()[0];
        let form = || Box::new(form_13(suite, 7));
        let (mut sender, mut reader) = (records_13(), records_13());
        for (newest, others) in [
            (5, [0, 4, 5, LAST_EPOCH + 1]),
            (LAST_EPOCH, [0, 5, LAST_EPOCH, LAST_EPOCH + 1]),
        ] {
            let started = sender.start_sending(SendEpoch::new(newest, u64::MAX, form()));
            assert_eq!(started, Ok(()));
            reader
                .start_reading(RecvEpoch::new(newest, u64::MAX, form()))
                .expect("a new epoch");
            assert!(reader.is_reading(newest));
            // Not even once it is over.
            sender.stop_sending(newest);
            reader.stop_reading(newest);
            for epoch in others {
                let started = sender.start_sending(SendEpoch::new(epoch, u64::MAX, form()));
                assert_eq!(started, Err(CryptoError::NoEpochLeft.into()), "{epoch}");
                let started = reader.start_reading(RecvEpoch::new(epoch, u64::MAX, form()));
                assert_eq!(started, Err(CryptoError::NoEpochLeft.into()), "{epoch}");
            }
            assert_eq!((sender.send.len(), reader.recv.len()), (1, 1));
        }
    }

    /// RFC 9147, section 4.1, and RFC 6347, section 4.1.
    #[test]
    fn data_is_only_sent_with_keys() {
        for (name, mut sender, _) in pairs() {
            let mut out = Buf::new();
            let sealed = sender.seal(0, DATA, &[b"data"], &mut rng(), &mut out);
            let expected = CryptoError::SendKeysNotAvailable { epoch: 0 };
            assert_eq!(sealed, Err(expected.into()), "{name}");
            assert!(out.is_empty());
        }
    }

    #[test]
    fn a_datagram_waits_for_its_keys() {
        for (name, mut sender, mut reader) in pairs() {
            let keys = reader.recv.pop().expect("the epoch");
            reader.newest = 0;
            let first = seal_as(&mut sender, 0, HANDSHAKE, b"key exchange");
            let second = seal(&mut sender, b"finished");
            let third = seal(&mut sender, b"data");
            // Those with keys are read, wherever they are.
            let packet = [&second[..], &first, &third, &first].concat();
            let mut whole = datagram(&packet);
            for _ in 0..2 {
                let next = reader.next(&mut whole);
                let Ok(Next::Record(record)) = next else {
                    panic!("{name}: {next:?}");
                };
                assert_eq!(record.content, b"key exchange", "{name}");
            }
            assert!(matches!(reader.next(&mut whole), Ok(Next::End)), "{name}");
            let early = whole.take_early().expect("two records");
            assert_eq!(early[..], [&second[..], &third].concat());
            assert!(whole.take_early().is_none());

            reader.start_reading(keys).expect("a new epoch");
            let contents = read(&mut reader, &early).into_iter().map(|record| record.2);
            let expected = [&b"finished"[..], b"data"];
            assert_eq!(contents.collect::<Vec<_>>(), expected, "{name}");

            // An epoch that is over does not wait.
            reader.stop_reading(first_keys(&sender));
            assert!(!reader.is_reading(first_keys(&sender)));
            assert!(!is_early(&mut reader, &second));
        }
    }

    /// What authenticated in between does not count, and does not set the number back.
    #[test]
    fn four_forged_records_end_a_datagram() {
        for (name, mut sender, mut reader) in pairs() {
            let repeated = seal(&mut sender, b"repeated");
            assert_eq!(read(&mut reader, &repeated).len(), 1);
            let mut packet = repeated.repeat(4);
            for is_good in [true, false, true, false, false, false, true] {
                let mut record = seal(&mut sender, b"one record");
                *record.last_mut().expect("a byte") ^= u8::from(!is_good);
                packet.extend(record);
            }
            let numbers = |records: Vec<(u16, u64, _)>| records.iter().map(|r| r.1).collect();
            let numbers: Vec<u64> = numbers(read(&mut reader, &packet));
            assert_eq!(numbers, [1, 3], "{name}");
            assert_eq!(refused(&reader), 4, "{name}");
        }
    }

    #[test]
    fn a_limit_of_forged_records_is_for_the_whole_epoch() {
        for (name, mut sender, mut reader) in pairs() {
            reader.recv[1].limit = 5;
            let good = seal(&mut sender, b"good");
            let mut forged = seal(&mut sender, b"forged");
            *forged.last_mut().expect("a byte") ^= 1;
            for _ in 0..5 {
                let next = reader.next(&mut datagram(&forged)).map(|_| ());
                assert_eq!(next, Ok(()), "{name}");
            }
            assert_eq!(read(&mut reader, &good).len(), 1, "{name}");
            let next = reader.next(&mut datagram(&forged)).map(|_| ());
            let limit = SecurityError::AuthenticationFailureLimit;
            assert_eq!(next, Err(limit.into()), "{name}");
        }
    }

    /// RFC 9147, section 4.5.3: there are newer keys, so the session can go on without these.
    #[test]
    fn an_older_epoch_is_over_at_its_limit_of_forged_records() {
        let suite = suites_13()[0];
        let form = |epoch: u16| Box::new(form_13(suite, epoch as u8));
        let (mut sender, mut reader) = (records_13(), records_13());
        for epoch in [3, 4] {
            sender
                .start_sending(SendEpoch::new(epoch, u64::MAX, form(epoch)))
                .expect("a new epoch");
            reader
                .start_reading(RecvEpoch::new(epoch, 2, form(epoch)))
                .expect("a new epoch");
        }
        let good = [3, 4].map(|epoch| seal_as(&mut sender, epoch, DATA, b"good"));
        let mut forge = |epoch| {
            let mut forged = seal_as(&mut sender, epoch, DATA, b"forged");
            *forged.last_mut().expect("a byte") ^= 1;
            reader.next(&mut datagram(&forged)).map(|_| ())
        };
        let too_many = Err(SecurityError::AuthenticationFailureLimit.into());
        assert_eq!([(); 3].map(|_| forge(3)), [Ok(()), Ok(()), Ok(())]);
        assert_eq!([(); 3].map(|_| forge(4)), [Ok(()), Ok(()), too_many]);
        assert!(!reader.is_reading(3));
        assert!(read(&mut reader, &good[0]).is_empty());
        assert_eq!(read(&mut reader, &good[1]).len(), 1);
    }

    /// RFC 9147, section 4.5.3. The last record can only be an alert.
    #[test]
    fn the_keys_of_an_epoch_protect_no_more_records_than_their_limit() {
        for (name, mut sender, _) in pairs() {
            sender.send[1].limit = 5;
            let epoch = first_keys(&sender);
            let mut seal = |kind| {
                let mut out = Buf::new();
                let sealed = sender.seal(epoch, kind, &[&[2, 80]], &mut rng(), &mut out);
                assert_eq!(sealed.is_ok(), !out.is_empty(), "{name}");
                sealed.map(|number| number.sequence_number)
            };
            let first = seal(DATA).expect("a record");
            for number in 1..4 {
                assert_eq!(seal(DATA), Ok(first + number), "{name}");
            }
            let at_limit = Err(SecurityError::EncryptionLimit.into());
            assert_eq!(seal(DATA), at_limit, "{name}");
            assert_eq!(seal(HANDSHAKE), at_limit, "{name}");
            assert_eq!(seal(ContentType::Alert), Ok(first + 4), "{name}");
            assert_eq!(seal(ContentType::Alert), at_limit, "{name}");
        }
    }

    /// RFC 5246, section 6.2.1. One that is too long ends the session if the peer has made it.
    #[test]
    fn a_record_has_at_most_2_14_bytes_of_content() {
        for (name, mut sender, mut reader) in pairs() {
            for epoch in [0, first_keys(&sender)] {
                let most = vec![5; MAX_CONTENT];
                let record = seal_as(&mut sender, epoch, HANDSHAKE, &most);
                assert_eq!(read(&mut reader, &record)[0].2, most, "{name}");

                let more = [&most[..], &[5]].concat();
                let mut out = Buf::new();
                let sealed = sender.seal(epoch, HANDSHAKE, &[&more], &mut rng(), &mut out);
                assert_eq!(sealed, Err(Error::RecordTooLarge), "{name}");

                // Another sender could make it.
                let sending = &mut sender.send[usize::from(epoch != 0)];
                let number = Sequence {
                    epoch,
                    sequence_number: 50,
                };
                let content: &[&[u8]] = &[&more];
                let form = &mut sending.protection;
                let sealed = form.seal(number, HANDSHAKE, content, &mut rng(), &mut out);
                assert_eq!(sealed, Ok(()));
                let next = reader
                    .next(&mut datagram(&out))
                    .map(|next| matches!(next, Next::End));
                let expected = match epoch {
                    0 => Ok(true),
                    _ => Err(SecurityError::RecordOverflow.into()),
                };
                assert_eq!(next, expected, "{name}");
            }
            assert_eq!(refused(&reader), 0);
        }
    }

    /// RFC 5288, section 3, and RFC 6655, section 3.
    #[test]
    fn the_explicit_nonce_is_epoch_and_number() {
        let config = Config::default();
        let suites = config.crypto_provider().cipher_suites.iter();
        for (suite, (name, mut sender, _)) in suites.zip(pairs_12()) {
            if suite.explicit_nonce_len() == 0 {
                continue;
            }
            for number in 0..300 {
                let record = seal(&mut sender, b"the same");
                let expected = (1 << 48 | number as u64).to_be_bytes();
                assert_eq!(record[HEADER_LEN..][..8], expected, "{name}");
            }
        }
    }

    #[test]
    fn records_come_in_the_order_of_the_datagram() {
        // Their numbers do not have to be in order, nor to start at 0.
        let numbers = [4, 7, 5];
        let packet: Vec<u8> = numbers
            .iter()
            .flat_map(|number| plain(HANDSHAKE, 0, *number, &[*number as u8; 3]))
            .collect();
        let expected = numbers.map(|number| (0, number, vec![number as u8; 3]));
        assert_eq!(read(&mut records_12(), &packet), expected);
    }

    #[test]
    fn only_a_record_that_cannot_be_read_is_dropped() {
        let good = plain(HANDSHAKE, 0, 1, &[1]);
        let after = plain(ContentType::Alert, 0, 2, &[2, 40]);
        for (name, _, mut reader) in pairs_12() {
            for bad in [
                plain(DATA, 0, 9, &[0; 30]),      // never in plaintext
                plain(HANDSHAKE, 1, 9, &[0; 30]), // not authentic
                plain(HANDSHAKE, 1, 9, &[0; 5]),  // too short
                plain(HANDSHAKE, 2, 9, &[0; 30]), // there is no such epoch
                plain(ContentType::ChangeCipherSpec, 1, 9, &[1; 80]), // of the epoch before
            ] {
                let packet = [&good[..], &bad, &after].concat();
                let expected = [(0, 1, vec![1]), (0, 2, vec![2, 40])];
                assert_eq!(read(&mut reader, &packet), expected, "{name}");
            }
        }
    }

    /// It belongs to the epoch before the one it begins, even if the keys are right.
    #[test]
    fn a_protected_change_cipher_spec_is_dropped() {
        for (name, mut sender, mut reader) in pairs_12() {
            for (kind, is_taken) in [
                (ContentType::ChangeCipherSpec, false),
                (ContentType::Alert, true),
            ] {
                let record = seal_as(&mut sender, 1, kind, &[1]);
                let taken = read(&mut reader, &record).len();
                assert_eq!(taken, usize::from(is_taken), "{name}");
            }
            assert_eq!(refused(&reader), 0);
        }
    }

    #[test]
    fn records_before_one_that_is_cut_short_are_read() {
        let whole = plain(HANDSHAKE, 0, 1, &[0x11; 100]);
        for cut in 0..whole.len() {
            let packet = [&whole, &whole[..cut]].concat();
            assert_eq!(read(&mut records_12(), &packet).len(), 1, "{cut} bytes");
        }
    }

    /// RFC 6347, section 4.1: the epoch only rises with a ChangeCipherSpec.
    #[test]
    fn only_three_types_come_in_plaintext() {
        for kind in 0..=u8::MAX {
            let mut record = plain(HANDSHAKE, 0, 1, &[0xaa, 0xbb]);
            record[0] = kind;
            let is_taken = (20..=22).contains(&kind);
            assert_eq!(read(&mut records_12(), &record).len(), is_taken.into());
            let first = first_plain(&record, ProtocolVersion::DTLS1_2);
            assert_eq!(first.is_some(), is_taken);
        }
    }

    #[test]
    fn a_plaintext_record_has_a_version_of_dtls() {
        for (version, kind, is_taken) in [
            ([0xfe, 0xfd], ContentType::Alert, true),
            ([0xfe, 0xff], ContentType::Alert, true),
            ([0xfe, 0xfc], ContentType::Alert, false),
            ([0xfe, 0xfc], HANDSHAKE, true),
            ([0x03, 0x03], HANDSHAKE, false),
        ] {
            let mut record = plain(kind, 0, 1, &[2, 40]);
            record[1..3].copy_from_slice(&version);
            let taken = read(&mut records_12(), &record).len();
            assert_eq!(taken, usize::from(is_taken), "{version:x?} {kind:?}");
        }
    }

    /// Nothing vouches for the numbers in plaintext.
    #[test]
    fn plaintext_records_come_in_any_order() {
        let mut reader = records_12();
        for number in [MAX_NUMBER, 0, 0, 3] {
            let record = plain(HANDSHAKE, 0, number, b"x");
            assert_eq!(read(&mut reader, &record), [(0, number, vec![b'x'])]);
        }
    }

    #[test]
    fn only_alerts_are_read_in_plaintext_in_the_end() {
        for (name, mut sender, mut reader) in pairs() {
            reader.read_only_alerts_in_plaintext();
            let records = [HANDSHAKE, ContentType::ChangeCipherSpec, ContentType::Alert];
            let mut packet: Vec<u8> = records
                .iter()
                .flat_map(|kind| plain(*kind, 0, 7, &[kind.as_u8(), 0]))
                .collect();
            packet.extend(seal(&mut sender, b"data"));
            let expected = [
                (0, 7, vec![21, 0]),
                (first_keys(&reader), 0, b"data".to_vec()),
            ];
            assert_eq!(read(&mut reader, &packet), expected, "{name}");
        }
    }

    #[test]
    fn the_first_record_of_a_datagram_is_read_without_keys() {
        let hello = plain(HANDSHAKE, 0, 9, b"hello");
        let packet = [&hello[..], &plain(HANDSHAKE, 1, 0, b"more")].concat();
        let mut of_version_3 = hello.clone();
        of_version_3[1..3].copy_from_slice(&[3, 3]);
        let too_large = plain(HANDSHAKE, 0, 9, &vec![0; MAX_CONTENT + 1]);
        for version in [ProtocolVersion::DTLS1_2, ProtocolVersion::DTLS1_3] {
            let (first, len) = first_plain(&packet, version).expect("a record");
            assert_eq!((first.kind, first.number), (HANDSHAKE, 9));
            assert_eq!((first.content, len), (&b"hello"[..], hello.len()));
            for none in [&packet[len..], &hello[..len - 1], &too_large] {
                assert!(first_plain(none, version).is_none());
            }
            let is_13 = version == ProtocolVersion::DTLS1_3;
            assert_eq!(first_plain(&of_version_3, version).is_some(), is_13);
        }
    }

    /// A record of DTLS 1.3 with any header and padding, in epoch `flags & 3`.
    fn unusual_13(form: &mut Aead13, flags: u8, number: u64, inner: &[u8]) -> Vec<u8> {
        let len = (inner.len() + form.suite.tag_len()) as u16;
        let numbers = &number.to_be_bytes()[8 - number_len(flags)..];
        let mut header = [&[PROTECTED_13 | flags], numbers].concat();
        if flags & HAS_LENGTH != 0 {
            header.extend(len.to_be_bytes());
        }
        let mut text = Buf::new();
        text.extend_from_slice(inner);
        let (aad, nonce) = (Aad::new_dtls13(&header), Nonce::xor(&form.iv, number));
        let sealed = form.cipher.encrypt(&mut text, aad, nonce);
        sealed.expect("a ciphertext");
        let sample = text.first_chunk().expect("a sample");
        form.mask_number(&mut header[..1 + number_len(flags)], sample);
        [&header[..], &text].concat()
    }

    /// RFC 9147, section 4.5.1: whether it is a repeated one shows only in the number that is hidden.
    #[test]
    fn a_repeated_record_with_a_hidden_number_is_opened_and_dropped() {
        for (name, mut sender, mut reader) in pairs_13() {
            let mut record = seal(&mut sender, b"one record");
            assert_eq!(read(&mut reader, &record).len(), 1, "{name}");
            assert_eq!(read(&mut reader, &record).len(), 0, "{name}");
            assert_eq!(refused(&reader), 0, "{name}");
            *record.last_mut().expect("a byte") ^= 1;
            assert_eq!(read(&mut reader, &record).len(), 0, "{name}");
            assert_eq!(refused(&reader), 1, "{name}");
        }
    }

    /// RFC 9147, section 4: the length can only be left out in the last record of a datagram.
    #[test]
    fn a_protected_record_has_one_of_four_headers() {
        for suite in suites_13() {
            let mut form = form_13(suite, 7);
            for flags in [
                0,
                HAS_LENGTH,
                HAS_16_BIT_NUMBER,
                HAS_16_BIT_NUMBER | HAS_LENGTH,
            ] {
                let mut reader = records_13();
                reader
                    .start_reading(RecvEpoch::new(2, 0, Box::new(form_13(suite, 7))))
                    .expect("a new epoch");
                let inner = [&b"some content"[..], &[23]].concat();
                let packet: Vec<u8> = [HAS_LENGTH, flags, HAS_LENGTH]
                    .iter()
                    .zip(0..)
                    .flat_map(|(flags, at)| unusual_13(&mut form, 2 | flags, at, &inner))
                    .collect();
                // Without a length, the third is taken for a part of the second.
                let has_length = flags & HAS_LENGTH != 0;
                reader.recv[1].limit = u64::from(!has_length);
                let count = read(&mut reader, &packet).len();
                assert_eq!(
                    count,
                    if has_length { 3 } else { 1 },
                    "{suite:?}, {flags:b}"
                );

                let last = unusual_13(&mut form, 2 | flags, 7, &inner);
                let expected = [(2, 7, b"some content".to_vec())];
                assert_eq!(read(&mut reader, &last), expected, "{suite:?}, {flags:b}");
            }
        }
    }

    /// We never ask for one, so its length is not known, nor where the next record begins.
    #[test]
    fn nothing_is_read_after_a_connection_id() {
        for (name, mut sender, mut reader) in pairs_13() {
            let [first, mut with_id, after] = [(); 3].map(|()| seal(&mut sender, b"x"));
            with_id[0] |= HAS_CONNECTION_ID;
            let packet = [first, with_id, after].concat();
            assert_eq!(read(&mut reader, &packet), [(2, 0, vec![b'x'])], "{name}");
        }
    }

    #[test]
    fn protected_records_before_one_that_is_cut_short_are_read() {
        for (name, mut sender, mut reader) in pairs_13() {
            let cut_short = seal(&mut sender, b"cut short");
            for cut in 0..cut_short.len() {
                let packet = [&seal(&mut sender, b"whole"), &cut_short[..cut]].concat();
                assert_eq!(read(&mut reader, &packet).len(), 1, "{name}, {cut} bytes");
            }
            assert_eq!(refused(&reader), 0);
        }
    }

    /// RFC 9147, section 4.2.3: a shorter one has nothing to show its number with.
    #[test]
    fn a_protected_record_has_at_least_16_bytes_of_ciphertext() {
        let pairs = pairs_13();
        let has_ccm_8 = pairs.iter().any(|(name, ..)| name == "Ccm8");
        assert!(has_ccm_8 || cfg!(feature = "aws-lc-rs"));
        for (name, mut sender, mut reader) in pairs {
            for len in 0..=16u8 {
                let record = [&[0b0010_1110, 0, 7, 0, len][..], &[5; 16][..len.into()]].concat();
                assert!(read(&mut reader, &record).is_empty());
                assert_eq!(
                    refused(&reader),
                    u64::from(len == 16),
                    "{name}, {len} bytes"
                );
            }
            // A longer tag is enough, and otherwise there is padding.
            let least = if name == "Ccm8" { 16 } else { 1 + 16 };
            assert_eq!(seal(&mut sender, b"").len(), 5 + least, "{name}");
        }
    }

    /// RFC 8446, section 5.4.
    #[test]
    fn the_type_is_the_last_byte_that_is_not_padding() {
        for suite in suites_13() {
            let mut form = form_13(suite, 7);
            let mut reader = records_13();
            reader
                .start_reading(RecvEpoch::new(2, 0, Box::new(form_13(suite, 7))))
                .expect("a new epoch");
            let flags = 2 | HAS_LENGTH;
            for (number, inner, kind, len) in [
                (0, [&[1, 0, 22][..], &[0; 40]].concat(), HANDSHAKE, 2),
                (1, [&[0, 21][..], &[0; 9]].concat(), ContentType::Alert, 1),
                (2, [&[26][..], &[0; 9]].concat(), ContentType::Ack, 0),
                (3, vec![0; 20], ContentType::from_u8(0), 0),
            ] {
                let mut datagram = datagram(&unusual_13(&mut form, flags, number, &inner));
                let Ok(Next::Record(record)) = reader.next(&mut datagram) else {
                    panic!("{suite:?}: no record {number}");
                };
                assert_eq!((record.kind, record.content), (kind, &inner[..len]));
            }
        }
    }

    /// RFC 8446, section 5.4: the padding does not make a record larger than it may be.
    #[test]
    fn padding_counts_for_the_size_of_a_record() {
        for suite in suites_13() {
            let mut form = form_13(suite, 7);
            let mut reader = records_13();
            reader
                .start_reading(RecvEpoch::new(2, 0, Box::new(form_13(suite, 7))))
                .expect("a new epoch");
            for (number, len) in [(0, MAX_CONTENT + 1), (1, MAX_CONTENT + 2)] {
                let mut inner = vec![0; len];
                inner[..2].copy_from_slice(&[5, 23]);
                let packet = unusual_13(&mut form, 2 | HAS_LENGTH, number, &inner);
                let mut datagram = datagram(&packet);
                let next = reader.next(&mut datagram);
                let next = next.map(|next| matches!(next, Next::Record(one) if one.content == [5]));
                let expected = match number {
                    0 => Ok(true),
                    _ => Err(SecurityError::RecordOverflow.into()),
                };
                assert_eq!(next, expected, "{suite:?}, {len} bytes");
            }
        }
    }

    /// Calculated by another program, from RFC 9147, sections 4 and 4.2.3.
    #[test]
    fn a_record_of_dtls_13_has_known_bytes() {
        for (suite, expected) in [
            (
                Dtls13CipherSuite::AES_128_GCM_SHA256,
                "2f24e000161e04aef2c7820beb9c65c8c4a3aa1d271625c46e4c03",
            ),
            (
                Dtls13CipherSuite::CHACHA20_POLY1305_SHA256,
                "2f09ef0016a4db97b46e169d98ce8018ce297704ac22e03b1d66e6",
            ),
        ] {
            let mut suites = suites_13().into_iter();
            let form = suites.find(|s| s.suite() == suite).expect("the suite");
            let mut sender = records_13();
            sender
                .start_sending(SendEpoch::new(3, u64::MAX, Box::new(form_13(form, 7))))
                .expect("a new epoch");
            sender.send[1].next = 1;
            let record = seal_as(&mut sender, 3, DATA, b"hello");
            let hex: String = record.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hex, expected, "{suite:?}");
        }
    }

    /// Its type is hidden, so nobody knows what a record was that does not authenticate.
    #[test]
    fn a_forged_record_has_a_type_only_in_dtls_12() {
        for (name, mut sender, mut reader) in pairs() {
            let mut record = seal(&mut sender, b"one record");
            *record.last_mut().expect("a byte") ^= 1;
            let kind = (!sender.is_13).then_some(DATA);
            let next = reader.next(&mut datagram(&record)).map(|next| match next {
                Next::Refused(kind) => kind,
                next => panic!("{name}: {next:?}"),
            });
            assert_eq!(next, Ok(kind), "{name}");
        }
    }

    /// RFC 9147, section 4.2.2: the expected number is after the highest.
    #[test]
    fn a_late_record_does_not_set_the_number_back() {
        for (name, mut sender, mut reader) in pairs_13() {
            // The last is just less than half a window after the highest.
            for number in [30_000, 60_000, 59_990, 92_767] {
                sender.send[1].next = number;
                let record = seal(&mut sender, b"x");
                let expected = [(2, number, vec![b'x'])];
                assert_eq!(read(&mut reader, &record), expected, "{name}");
            }
        }
    }

    #[test]
    fn a_number_is_hidden() {
        for (name, mut sender, _) in pairs_13() {
            let shown = (0..200u16)
                .filter(|number| seal(&mut sender, b"x")[1..3] == number.to_be_bytes())
                .count();
            assert!(shown < 5, "{name}: {shown}");
        }
    }

    /// RFC 9147, section 4.2.2.
    #[test]
    fn a_number_is_the_nearest_with_its_bits() {
        for (expected, low, bits, number) in [
            (0, 0, 8, Some(0)),
            (0, 0xff, 8, Some(0xff)),
            (0x17f, 0xff, 8, Some(0x1ff)),
            (0x17f, 0x00, 8, Some(0x100)),
            (0x1f0, 0x05, 8, Some(0x205)),
            (0x205, 0xf0, 8, Some(0x1f0)),
            (0x20, 0xf0, 8, Some(0xf0)),
            (0xfff0, 0x0005, 16, Some(0x1_0005)),
            (0x1_0005, 0xfff0, 16, Some(0xfff0)),
            (MAX_NUMBER, 0xffff, 16, Some(MAX_NUMBER)),
            (MAX_NUMBER + 1, 0xffff, 16, Some(MAX_NUMBER)),
            (MAX_NUMBER, 0x0000, 16, None),
        ] {
            let name = format!("{low:#x} near {expected:#x}");
            assert_eq!(nearest(expected, low, bits), number, "{name}");
        }
    }

    #[test]
    fn numbers_go_on_after_those_in_the_header() {
        for (name, mut sender, mut reader) in pairs_13() {
            sender.send[1].next = 0x1_fff0;
            reader.recv[1].expected = 0x1_fff0;
            for number in 0x1_fff0..0x2_0010 {
                let record = seal(&mut sender, b"x");
                // Some are lost, also the one before 0x2_0000.
                if number % 2 != 0 {
                    continue;
                }
                let expected = [(2, number, vec![b'x'])];
                assert_eq!(read(&mut reader, &record), expected, "{name}");
            }
        }
    }

    /// RFC 9147, section 4.2.2. Each epoch has its own numbers.
    #[test]
    fn a_record_is_of_the_newest_epoch_with_its_two_bits() {
        let suite = suites_13()[0];
        let (mut sender, mut reader) = (records_13(), records_13());
        let form = |epoch: u16| Box::new(form_13(suite, epoch as u8));
        let mut old = Vec::new();
        for epoch in 2..=9 {
            sender
                .start_sending(SendEpoch::new(epoch, u64::MAX, form(epoch)))
                .expect("a new epoch");
            reader
                .start_reading(RecvEpoch::new(epoch, 9, form(epoch)))
                .expect("a new epoch");
            old.push(seal_as(&mut sender, epoch, DATA, b"late"));
            let record = seal_as(&mut sender, epoch, DATA, b"x");
            assert_eq!(read(&mut reader, &record), [(epoch, 1, vec![b'x'])]);
        }
        for (record, epoch) in old.iter().zip(2..) {
            let is_read = epoch >= 6;
            assert_eq!(
                read(&mut reader, record).len(),
                usize::from(is_read),
                "{epoch}"
            );
        }
        // The bits are of a newer epoch once that is there, and only then.
        reader.stop_reading(9);
        assert_eq!(read(&mut reader, &old[3]), [(5, 0, b"late".to_vec())]);

        sender.stop_sending(9);
        let sealed = sender.seal(9, DATA, &[b"x"], &mut rng(), &mut Buf::new());
        let expected = CryptoError::SendKeysNotAvailable { epoch: 9 };
        assert_eq!(sealed, Err(expected.into()));
    }

    /// After the handshake, no peer is ahead of us (RFC 9147, section 8).
    #[test]
    fn only_records_of_the_handshake_wait_for_keys() {
        let suite = suites_13()[0];
        let form = |epoch: u16| Box::new(form_13(suite, epoch as u8));
        let mut sender = records_13();
        (2..=6).for_each(|epoch| {
            sender
                .start_sending(SendEpoch::new(epoch, u64::MAX, form(epoch)))
                .expect("a new epoch")
        });
        let packets = [2, 3, 4, 5, 6].map(|epoch| seal_as(&mut sender, epoch, DATA, b"x"));
        let mut reader = records_13();
        for (begun, waiting) in [
            (0, [true, true, false, false, true]),
            (2, [false, true, false, false, false]),
            (3, [false; 5]),
            (4, [false; 5]),
        ] {
            if begun != 0 {
                reader
                    .start_reading(RecvEpoch::new(begun, u64::MAX, form(begun)))
                    .expect("a new epoch");
            }
            let waits = packets
                .each_ref()
                .map(|packet| is_early(&mut reader, packet));
            assert_eq!(waits, waiting, "in epoch {begun}");
        }
        // Those before the last that has begun do not wait either.
        reader.stop_reading(2);
        assert!(!is_early(&mut reader, &packets[0]));
    }

    /// RFC 9147, section 4.1.
    #[test]
    fn only_a_record_of_dtls_13_that_cannot_be_read_is_dropped() {
        let good = plain(HANDSHAKE, 0, 1, &[1]);
        let after = plain(ContentType::Alert, 0, 2, &[2, 40]);
        for (name, _, mut reader) in pairs_13() {
            for bad in [
                plain(DATA, 0, 9, &[0; 30]),
                plain(ContentType::ChangeCipherSpec, 0, 9, &[1]),
                plain(ContentType::Ack, 0, 9, &[0; 2]),
                // Epochs with keys have another header.
                plain(HANDSHAKE, 1, 9, &[0; 30]),
                plain(HANDSHAKE, 2, 9, &[0; 30]),
                plain(HANDSHAKE, 3, 9, &[0; 30]),
                [&[0b0010_1110, 0, 9, 0, 30][..], &[0; 30]].concat(),
                [&[0b0010_1101, 0, 9, 0, 30][..], &[0; 30]].concat(),
            ] {
                let packet = [&good[..], &bad, &after].concat();
                let expected = [(0, 1, vec![1]), (0, 2, vec![2, 40])];
                assert_eq!(read(&mut reader, &packet), expected, "{name}, {bad:?}");
                assert!(!is_early(&mut reader, &bad), "{name}, {bad:?}");
            }
        }
    }

    /// RFC 9147, section 4.
    #[test]
    fn the_version_of_a_plaintext_record_of_dtls_13_is_ignored() {
        for kind in 0..=u8::MAX {
            let mut record = plain(HANDSHAKE, 0, 1, &[0xaa, 0xbb]);
            record[0] = kind;
            record[1..3].copy_from_slice(&[kind, 3]);
            let is_taken = matches!(kind, 21 | 22);
            assert_eq!(read(&mut records_13(), &record).len(), is_taken.into());
        }
    }
}
