//! The record layer of DTLS 1.2: where a record ends, epochs, numbers, keys, nonces and limits.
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
use crate::crypto::{Aad, Cipher, Dtls12CipherSuite, Iv, Nonce};
use crate::error::bounded_error_len;
use crate::rng::SeededRng;
use crate::types::{ContentType, ProtocolVersion, Sequence};
use crate::window::ReplayWindow;
use crate::{CryptoError, Error, SecurityError};

/// Type, version, epoch, number and length.
pub const HEADER_LEN: usize = 13;

/// The most content that a record may have (RFC 5246, section 6.2.1).
pub const MAX_CONTENT: usize = 1 << 14;

/// The last number that a record can have.
const MAX_NUMBER: u64 = (1 << 48) - 1;

/// There is no renegotiation, so no epoch follows the first that has keys.
const LAST_EPOCH: u16 = 1;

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
}

/// The records that we send in an epoch.
pub struct SendEpoch {
    epoch: u16,
    next: u64,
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
    recv: Vec<RecvEpoch>,
    /// The last epoch that we have begun to read.
    newest: u16,
}

/// What was not read yet of a datagram.
pub struct Datagram {
    bytes: Buf,
    at: usize,
    refused: u8,
    /// Whether it came before its keys.
    pub has_waited: bool,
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
    /// A record that does not authenticate. Its header, which anyone can have made, says what it is.
    Refused(ContentType),
    /// The rest begins with a record whose keys are not there yet. See [`Datagram::rest`].
    TooEarly,
    /// There is no more to read.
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
}

impl Records {
    /// With epoch 0, which has no protection.
    pub fn new() -> Self {
        Records {
            send: alloc::vec![SendEpoch::new(0, Box::new(Plain))],
            recv: alloc::vec![RecvEpoch::new(0, u64::MAX, Box::new(Plain))],
            newest: 0,
        }
    }

    /// Give the next record in plaintext this number. The answer to a ClientHello has the number of
    /// the ClientHello (RFC 6347, section 4.2.1).
    pub fn answer_as(&mut self, number: u64) {
        if let Some(plain) = self.send.iter_mut().find(|e| e.epoch == 0) {
            plain.next = number;
        }
    }

    /// What the next record in plaintext would be.
    pub fn next_plain(&self) -> Sequence {
        let plain = self.send.iter().find(|e| e.epoch == 0);
        Sequence {
            epoch: 0,
            sequence_number: plain.map_or(0, |e| e.next),
        }
    }

    pub fn start_sending(&mut self, epoch: SendEpoch) {
        self.send.push(epoch);
    }

    pub fn start_reading(&mut self, epoch: RecvEpoch) {
        self.newest = self.newest.max(epoch.epoch);
        self.recv.push(epoch);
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

    /// Whether the records of this epoch are read.
    pub fn is_reading(&self, epoch: u16) -> bool {
        self.recv.iter().any(|e| e.epoch == epoch)
    }

    /// The most content for a record of at most `room` bytes. `None` if there is no room for one, or if
    /// we do not send in this epoch.
    pub fn max_content(&self, epoch: u16, room: usize) -> Option<usize> {
        let epoch = self.send.iter().find(|e| e.epoch == epoch)?;
        let most = epoch.protection.max_content(room)?;
        Some(most.min(MAX_CONTENT))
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
        let Some(sending) = self.send.iter_mut().find(|e| e.epoch == epoch) else {
            return Err(CryptoError::SendKeysNotAvailable { epoch }.into());
        };
        if len_of(content) > MAX_CONTENT {
            return Err(Error::RecordTooLarge);
        }
        // Two records with one number would have one nonce, so none comes after the last (RFC 6347,
        // section 4.1).
        if sending.next > MAX_NUMBER {
            return Err(CryptoError::SendSequenceNumberExhausted { epoch }.into());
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
    /// left out, and those after it count (RFC 6347, section 4.1.2.7). It is an error if more records of
    /// an epoch than its limit do not authenticate.
    pub fn next<'a>(&mut self, datagram: &'a mut Datagram) -> Result<Next<'a>, Error> {
        loop {
            if datagram.refused >= MAX_REFUSED {
                trace!("Discarding the rest of a datagram: too many records do not authenticate");
                return Ok(Next::End);
            }
            let Some(head) = Head::read(datagram.rest()) else {
                return Ok(Next::End);
            };
            let Some(reading) = self.recv.iter_mut().find(|e| e.epoch == head.epoch) else {
                if head.epoch > self.newest && head.epoch <= LAST_EPOCH {
                    return Ok(Next::TooEarly);
                }
                datagram.at += head.len;
                continue;
            };
            let start = datagram.at;
            datagram.at += head.len;
            let record = &mut datagram.bytes[start..start + head.len];
            let claimed = ContentType::from_u8(record[0]);
            let (number, kind, content) = match reading.open(record) {
                Ok(Some(opened)) => opened,
                Ok(None) | Err(Refused::Malformed) => {
                    trace!("Discarding record");
                    continue;
                }
                Err(Refused::Forged) => {
                    trace!("Discarding record: it does not authenticate");
                    reading.refused += 1;
                    if reading.refused > reading.limit {
                        return Err(SecurityError::AuthenticationFailureLimit.into());
                    }
                    datagram.refused += 1;
                    return Ok(Next::Refused(claimed));
                }
            };
            if content.len() > MAX_CONTENT {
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
    pub fn new(epoch: u16, protection: Box<dyn Protection>) -> Self {
        SendEpoch {
            epoch,
            next: 0,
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
            has_waited: false,
        }
    }

    /// The records that were not read.
    pub fn rest(&self) -> &[u8] {
        &self.bytes[self.at..]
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
        (bytes.len() >= len).then_some(Head { len, epoch })
    }
}

/// The first record of a datagram, if it is one of epoch 0, and how long it is.
pub fn first_plain(datagram: &[u8]) -> Option<(PlainRecord<'_>, usize)> {
    let head = Head::read(datagram).filter(|head| head.epoch == 0)?;
    let record = &datagram[..head.len];
    let kind = plain_kind(record)?;
    let plain = PlainRecord {
        kind,
        number: number_of(record),
        content: &record[HEADER_LEN..],
    };
    (plain.content.len() <= MAX_CONTENT).then_some((plain, head.len))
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

/// What is in a record of epoch 0. `None` if it cannot be there, or if the version does not fit.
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
struct Plain;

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
        push_header(kind, ProtocolVersion::DTLS1_2, number, len_of(content), out);
        content
            .iter()
            .for_each(|piece| out.extend_from_slice(piece));
        Ok(())
    }

    fn number(&self, _expected: u64, record: &mut [u8]) -> Option<u64> {
        plain_kind(record).map(|_| number_of(record))
    }

    fn hides_number(&self) -> bool {
        false
    }

    fn open(
        &mut self,
        _number: Sequence,
        record: &mut [u8],
    ) -> Result<(ContentType, Range<usize>), Refused> {
        let kind = plain_kind(record).ok_or(Refused::Malformed)?;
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

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::vec;

    use super::*;
    use crate::{Config, CryptoOperation};

    const DATA: ContentType = ContentType::ApplicationData;
    const HANDSHAKE: ContentType = ContentType::Handshake;

    fn rng() -> SeededRng {
        SeededRng::seeded(4)
    }

    /// Two record layers with the same keys of each form, to send in epoch 1 and to read it.
    fn pairs() -> Vec<(String, Records, Records)> {
        let pair = |name: String, new: &dyn Fn() -> Box<dyn Protection>| {
            let (mut sender, mut reader) = (Records::new(), Records::new());
            sender.start_sending(SendEpoch::new(1, new()));
            reader.start_reading(RecvEpoch::new(1, u64::MAX, new()));
            (name, sender, reader)
        };
        let config = Config::default();
        let suites = config.crypto_provider().cipher_suites.iter();
        #[allow(unused_mut)]
        let mut pairs: Vec<_> = suites
            .map(|suite| {
                let (_, key_len, iv_len) = suite.key_lengths();
                pair(format!("{:?}", suite.suite()), &|| {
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
            pairs.push(pair(name, &|| {
                let cipher = CbcCipher::new(&[1; 32], &[2; 16], encrypts_then_macs);
                Box::new(Cbc12::new(cipher.expect("a cipher")))
            }));
        }
        pairs
    }

    fn seal_as(sender: &mut Records, epoch: u16, kind: ContentType, content: &[u8]) -> Vec<u8> {
        let mut out = Buf::new();
        let sealed = sender.seal(epoch, kind, &[content], &mut rng(), &mut out);
        sealed.expect("a record");
        out.to_vec()
    }

    fn seal(sender: &mut Records, content: &[u8]) -> Vec<u8> {
        seal_as(sender, 1, DATA, content)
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
                Next::TooEarly | Next::End => return records,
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
        reader.recv.last().expect("epoch 1").refused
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
            let expected = (0..).zip(lens).map(|(at, len)| (1, at, vec![b'x'; len]));
            assert_eq!(arrived, expected.collect::<Vec<_>>(), "{name}");
        }
    }

    #[test]
    fn the_pieces_of_a_content_follow_each_other() {
        for (name, mut sender, mut reader) in pairs() {
            for epoch in [0, 1] {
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
            for epoch in [0, 1] {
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
            assert_eq!(sender.max_content(2, 1000), None);
        }
    }

    /// RFC 6347, section 4.1.2.6.
    #[test]
    fn a_repeated_record_is_dropped_before_its_mac_is_checked() {
        for (name, mut sender, mut reader) in pairs() {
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
        for (name, mut sender, mut reader) in pairs() {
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
        let mut sender = Records::new();
        sender.start_sending(SendEpoch::new(1, Box::new(form.expect("lengths that fit"))));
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
            for epoch in [0, 1] {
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

    #[test]
    fn a_datagram_waits_for_its_keys() {
        for (name, mut sender, mut reader) in pairs() {
            let keys = reader.recv.pop().expect("epoch 1");
            reader.newest = 0;
            let first = seal_as(&mut sender, 0, HANDSHAKE, b"key exchange");
            let second = seal(&mut sender, b"finished");
            let mut waiting = datagram(&[first, second.clone()].concat());
            let next = reader.next(&mut waiting);
            assert!(matches!(next, Ok(Next::Record(_))), "{name}");
            for _ in 0..2 {
                assert!(matches!(reader.next(&mut waiting), Ok(Next::TooEarly)));
                assert_eq!(waiting.rest(), second);
            }
            reader.start_reading(keys);
            let next = reader.next(&mut waiting);
            assert!(matches!(next, Ok(Next::Record(record)) if record.content == b"finished"));
            assert!(matches!(reader.next(&mut waiting), Ok(Next::End)));

            // An epoch that is over does not wait.
            reader.stop_reading(1);
            assert!(!reader.is_reading(1));
            assert!(matches!(reader.next(&mut datagram(&second)), Ok(Next::End)));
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

    /// RFC 5246, section 6.2.1.
    #[test]
    fn a_record_has_at_most_2_14_bytes_of_content() {
        for (name, mut sender, mut reader) in pairs() {
            for epoch in [0, 1] {
                let most = vec![5; MAX_CONTENT];
                let record = seal_as(&mut sender, epoch, HANDSHAKE, &most);
                assert_eq!(read(&mut reader, &record)[0].2, most, "{name}");

                let more = [&most[..], &[5]].concat();
                let mut out = Buf::new();
                let sealed = sender.seal(epoch, HANDSHAKE, &[&more], &mut rng(), &mut out);
                assert_eq!(sealed, Err(Error::RecordTooLarge), "{name}");

                // Another sender could make it.
                let sending = &mut sender.send[usize::from(epoch)];
                let number = Sequence {
                    epoch,
                    sequence_number: 50,
                };
                let content: &[&[u8]] = &[&more];
                let form = &mut sending.protection;
                let sealed = form.seal(number, HANDSHAKE, content, &mut rng(), &mut out);
                assert_eq!(sealed, Ok(()));
                assert!(read(&mut reader, &out).is_empty(), "{name}");
            }
            assert_eq!(refused(&reader), 0);
        }
    }

    /// RFC 5288, section 3, and RFC 6655, section 3.
    #[test]
    fn the_explicit_nonce_is_epoch_and_number() {
        let config = Config::default();
        let suites = config.crypto_provider().cipher_suites.iter();
        for (suite, (name, mut sender, _)) in suites.zip(pairs()) {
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
        assert_eq!(read(&mut Records::new(), &packet), expected);
    }

    #[test]
    fn only_a_record_that_cannot_be_read_is_dropped() {
        let good = plain(HANDSHAKE, 0, 1, &[1]);
        let after = plain(ContentType::Alert, 0, 2, &[2, 40]);
        for (name, _, mut reader) in pairs() {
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
        for (name, mut sender, mut reader) in pairs() {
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
            assert_eq!(read(&mut Records::new(), &packet).len(), 1, "{cut} bytes");
        }
    }

    /// RFC 6347, section 4.1: the epoch only rises with a ChangeCipherSpec.
    #[test]
    fn only_three_types_come_in_plaintext() {
        for kind in 0..=u8::MAX {
            let mut record = plain(HANDSHAKE, 0, 1, &[0xaa, 0xbb]);
            record[0] = kind;
            let is_taken = (20..=22).contains(&kind);
            assert_eq!(read(&mut Records::new(), &record).len(), is_taken.into());
            assert_eq!(first_plain(&record).is_some(), is_taken);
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
            let taken = read(&mut Records::new(), &record).len();
            assert_eq!(taken, usize::from(is_taken), "{version:x?} {kind:?}");
        }
    }

    /// Nothing vouches for the numbers in plaintext.
    #[test]
    fn plaintext_records_come_in_any_order() {
        let mut reader = Records::new();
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
            let expected = [(0, 7, vec![21, 0]), (1, 0, b"data".to_vec())];
            assert_eq!(read(&mut reader, &packet), expected, "{name}");
        }
    }

    #[test]
    fn the_first_record_of_a_datagram_is_read_without_keys() {
        let hello = plain(HANDSHAKE, 0, 9, b"hello");
        let packet = [&hello[..], &plain(HANDSHAKE, 1, 0, b"more")].concat();
        let (first, len) = first_plain(&packet).expect("a record");
        assert_eq!((first.kind, first.number), (HANDSHAKE, 9));
        assert_eq!((first.content, len), (&b"hello"[..], hello.len()));
        assert!(first_plain(&packet[len..]).is_none());
        assert!(first_plain(&hello[..len - 1]).is_none());
        let too_large = plain(HANDSHAKE, 0, 9, &vec![0; MAX_CONTENT + 1]);
        assert!(first_plain(&too_large).is_none());
    }
}
