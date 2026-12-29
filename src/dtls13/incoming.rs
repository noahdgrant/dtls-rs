use core::fmt;

use crate::Error;
use crate::buffer::{Buf, TmpBuf};
use crate::dtls13::message::{ContentType, Dtls13Record, Sequence};

/// Records in one datagram that may fail decryption before the rest of the
/// datagram is discarded unread. Bounds the work a forged datagram can cause.
const MAX_DECRYPT_FAILURES: usize = 4;

/// What has not been read of a datagram, and what the engine owes the peer once it was.
pub struct Datagram<'a> {
    rest: &'a [u8],
    decrypt_failures: usize,
    /// The peer has asked for our flight. It gets that once, however often the datagram asks.
    pub asked_for_flight: bool,
    /// It has messages that came before, which the peer wants to have acknowledged.
    pub needs_ack: bool,
}

/// A record in plaintext: it was not protected, or it is authenticated.
pub struct Record {
    buffer: Buf,
    /// With the type of the content, and with all of the epoch and sequence number.
    header: Dtls13Record,
}

impl<'a> Datagram<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Datagram {
            rest: bytes,
            decrypt_failures: 0,
            asked_for_flight: false,
            needs_ack: false,
        }
    }

    /// The next record. `None` at the end, at a record whose end is not known or not there, and after
    /// [`MAX_DECRYPT_FAILURES`].
    ///
    /// One that cannot be read is dropped, and those after it count (RFC 9147, section 4.5.2). So is a
    /// protected one while there are no keys: the peer sends it again.
    pub fn next_record(&mut self, decrypt: &mut dyn RecordHandler) -> Option<Record> {
        while self.decrypt_failures < MAX_DECRYPT_FAILURES {
            let (record, rest) = self.rest.split_at_checked(record_len(self.rest)?)?;
            self.rest = rest;
            let record = Record::parse(record, decrypt, &mut self.decrypt_failures);
            if record.is_some() {
                return record;
            }
        }
        trace!("Discarding rest of datagram: too many records failed decryption");
        None
    }
}

/// How long the first record is. `None` if there is none, or if nobody can tell.
fn record_len(datagram: &[u8]) -> Option<usize> {
    let first = *datagram.first()?;
    let length_at = if !Dtls13Record::is_ciphertext_header(first) {
        Dtls13Record::PLAINTEXT_LENGTH_OFFSET
    } else if first & HAS_CONNECTION_ID != 0 {
        // We have not negotiated one, so its length is not known.
        return None;
    } else if first & HAS_LENGTH != 0 {
        let at = protected_header_len(first) - 2;
        at..at + 2
    } else {
        return Some(datagram.len());
    };
    let header_len = length_at.end;
    let &[high, low] = datagram.get(length_at)? else {
        return None;
    };
    Some(header_len + usize::from(u16::from_be_bytes([high, low])))
}

// Bits of the first byte of a protected record (RFC 9147, section 4).
const HAS_CONNECTION_ID: u8 = 0b0001_0000;
const HAS_16_BIT_NUMBER: u8 = 0b0000_1000;
const HAS_LENGTH: u8 = 0b0000_0100;

/// The most that a header without a Connection ID can have.
const MAX_PROTECTED_HEADER_LEN: usize = 5;

fn protected_header_len(flags: u8) -> usize {
    1 + number_len(flags) + if flags & HAS_LENGTH != 0 { 2 } else { 0 }
}

fn number_len(flags: u8) -> usize {
    if flags & HAS_16_BIT_NUMBER != 0 { 2 } else { 1 }
}

impl Record {
    /// Copies the record ONCE into a pooled buffer, and decrypts it there.
    fn parse(
        record: &[u8],
        decrypt: &mut dyn RecordHandler,
        decrypt_failures: &mut usize,
    ) -> Option<Record> {
        let is_protected = Dtls13Record::is_ciphertext_header(record[0]);
        if is_protected && !decrypt.is_peer_encryption_enabled() {
            trace!("Discarding protected record: there are no keys");
            return None;
        }
        let mut buffer = decrypt.pop_buffer();
        buffer.extend_from_slice(record);
        let header = match is_protected {
            true => Self::open(&mut buffer, decrypt, decrypt_failures),
            false => Dtls13Record::parse(&buffer, 0)
                .ok()
                .map(|(_, header)| header),
        };
        match header {
            Some(header) => Some(Record { buffer, header }),
            None => {
                trace!("Discarding record");
                decrypt.push_buffer(buffer);
                None
            }
        }
    }

    fn open(
        buffer: &mut Buf,
        decrypt: &mut dyn RecordHandler,
        decrypt_failures: &mut usize,
    ) -> Option<Dtls13Record> {
        let flags = buffer[0];
        let header_len = protected_header_len(flags);
        // One that is too short cannot have a tag and a sample for the sequence number, so decryption
        // would fail.
        if buffer.len() < header_len + decrypt.min_protected_fragment_len().max(16) {
            return None;
        }

        // Only the low bits of the epoch are in the header.
        let epoch = decrypt.resolve_epoch(flags & 0x03);
        // RFC 9147, section 4.2.3: the sequence number is encrypted on its own.
        let (header, ciphertext) = buffer.split_at_mut(header_len);
        // unwrap: is ok because of the length above
        let sample: [u8; 16] = ciphertext[..16].try_into().unwrap();
        let number_end = 1 + number_len(flags);
        decrypt.decrypt_sequence_number(epoch, &mut header[1..number_end], &sample);

        let (_, parsed) = Dtls13Record::parse(buffer, 0).ok()?;
        let sequence_number = decrypt.resolve_sequence(
            epoch,
            parsed.sequence.sequence_number,
            flags & HAS_16_BIT_NUMBER != 0,
        );
        let sequence = Sequence {
            epoch,
            sequence_number,
        };

        // Anti-replay check (read-only, does not update window)
        if !decrypt.replay_check(sequence) {
            return None;
        }

        // The additional data is the header as it is now.
        let mut header = [0; MAX_PROTECTED_HEADER_LEN];
        header[..header_len].copy_from_slice(&buffer[..header_len]);

        // This decrypts in place.
        let mut content = TmpBuf::new(&mut buffer[header_len..]);
        // RFC 9147 §4.5.2: failed-to-decrypt ciphertext records MUST be silently discarded.
        if let Err(e) = decrypt.decrypt_record(&header[..header_len], sequence, &mut content) {
            trace!("Discarding ciphertext record: decryption failed: {}", e);
            *decrypt_failures += 1;
            return None;
        }

        // Decryption succeeded — now commit the replay window update.
        // RFC 9147 §4.5.1: "The window MUST NOT be updated due to a received
        // record until that record has been deprotected successfully."
        decrypt.replay_update(sequence);

        let (content_type, len) = recover_inner_content_type(content.as_ref())?;
        Some(Dtls13Record {
            content_type,
            sequence,
            length: len as u16,
            fragment_range: header_len..header_len + len,
        })
    }

    pub fn content_type(&self) -> ContentType {
        self.header.content_type
    }

    pub fn sequence(&self) -> Sequence {
        self.header.sequence
    }

    pub fn content(&self) -> &[u8] {
        self.header.fragment(&self.buffer)
    }

    pub fn into_buffer(self) -> Buf {
        self.buffer
    }
}

/// What reading records needs: buffers, the replay windows and the keys.
///
/// This decouples the record parser from the full `Engine`.
pub trait RecordHandler {
    /// Acquire an empty buffer whose allocation can be reused for a record.
    fn pop_buffer(&mut self) -> Buf;
    /// Recycle a buffer when parsing fails or silently discards a record.
    fn push_buffer(&mut self, buffer: Buf);
    fn is_peer_encryption_enabled(&self) -> bool;
    fn resolve_epoch(&self, epoch_bits: u8) -> u16;
    fn resolve_sequence(&self, epoch: u16, seq_bits: u64, s_flag: bool) -> u64;
    fn replay_check(&self, seq: Sequence) -> bool;
    fn replay_update(&mut self, seq: Sequence);

    /// Minimum length of a protected record's encrypted fragment for the
    /// negotiated suite (tag length in DTLS 1.3). Used to reject records that
    /// cannot possibly contain a valid ciphertext + tag.
    fn min_protected_fragment_len(&self) -> usize;

    fn decrypt_record(
        &mut self,
        header: &[u8],
        seq: Sequence,
        ciphertext: &mut TmpBuf,
    ) -> Result<(), Error>;

    /// Decrypt the sequence number bytes in a unified header (RFC 9147 Section 4.2.3).
    ///
    /// `epoch` is the resolved full epoch, `seq_bytes` are the encrypted sequence
    /// bytes from the header (1 or 2 bytes), and `ciphertext_sample` is the first
    /// 16 bytes of the ciphertext following the header.
    ///
    /// Returns the decrypted sequence bytes in-place.
    fn decrypt_sequence_number(
        &self,
        epoch: u16,
        seq_bytes: &mut [u8],
        ciphertext_sample: &[u8; 16],
    );
}

/// The type and the length of the content of a decrypted DTLSInnerPlaintext. `None` if it is all
/// padding.
///
/// The format is: `content || ContentType || zeros*`
fn recover_inner_content_type(decrypted: &[u8]) -> Option<(ContentType, usize)> {
    let len = decrypted.iter().rposition(|byte| *byte != 0)?;
    Some((ContentType::from_u8(decrypted[len]), len))
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.header.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::buffer::BufferPool;

    #[derive(Default)]
    struct TestHandler {
        buffers: BufferPool,
        buffers_acquired: usize,
        buffers_returned: usize,
    }

    impl RecordHandler for TestHandler {
        fn pop_buffer(&mut self) -> Buf {
            self.buffers_acquired += 1;
            self.buffers.pop()
        }

        fn push_buffer(&mut self, buffer: Buf) {
            self.buffers_returned += 1;
            self.buffers.push(buffer);
        }

        fn is_peer_encryption_enabled(&self) -> bool {
            false
        }

        fn resolve_epoch(&self, _epoch_bits: u8) -> u16 {
            panic!("resolve_epoch should not be called when peer encryption is disabled");
        }

        fn resolve_sequence(&self, _epoch: u16, _seq_bits: u64, _s_flag: bool) -> u64 {
            panic!("resolve_sequence should not be called when peer encryption is disabled");
        }

        fn replay_check(&self, _seq: Sequence) -> bool {
            panic!("replay_check should not be called when peer encryption is disabled");
        }

        fn replay_update(&mut self, _seq: Sequence) {
            panic!("replay_update should not be called when peer encryption is disabled");
        }

        fn min_protected_fragment_len(&self) -> usize {
            panic!(
                "min_protected_fragment_len should not be called when peer encryption is disabled"
            );
        }

        fn decrypt_record(
            &mut self,
            _header: &[u8],
            _seq: Sequence,
            _ciphertext: &mut TmpBuf,
        ) -> Result<(), Error> {
            panic!("decrypt_record should not be called when peer encryption is disabled");
        }

        fn decrypt_sequence_number(
            &self,
            _epoch: u16,
            _seq_bytes: &mut [u8],
            _ciphertext_sample: &[u8; 16],
        ) {
            panic!("decrypt_sequence_number should not be called when peer encryption is disabled");
        }
    }

    /// First ciphertext byte that `ForgedRecordHandler` decrypts successfully.
    const AUTHENTIC: u8 = 0xAA;
    /// Sequence numbers from here up fail `ForgedRecordHandler`'s replay check.
    const REPLAYED: u16 = 1000;

    /// Peer encryption is on and every protected record whose first ciphertext
    /// byte is not `AUTHENTIC` fails decryption.
    #[derive(Default)]
    struct ForgedRecordHandler {
        buffers: BufferPool,
        buffers_acquired: usize,
        buffers_returned: usize,
        decrypt_calls: usize,
    }

    impl RecordHandler for ForgedRecordHandler {
        fn pop_buffer(&mut self) -> Buf {
            self.buffers_acquired += 1;
            self.buffers.pop()
        }

        fn push_buffer(&mut self, buffer: Buf) {
            self.buffers_returned += 1;
            self.buffers.push(buffer);
        }

        fn is_peer_encryption_enabled(&self) -> bool {
            true
        }

        fn resolve_epoch(&self, _epoch_bits: u8) -> u16 {
            3
        }

        fn resolve_sequence(&self, _epoch: u16, seq_bits: u64, _s_flag: bool) -> u64 {
            seq_bits
        }

        fn replay_check(&self, seq: Sequence) -> bool {
            seq.sequence_number < u64::from(REPLAYED)
        }

        fn replay_update(&mut self, _seq: Sequence) {}

        fn min_protected_fragment_len(&self) -> usize {
            16
        }

        fn decrypt_record(
            &mut self,
            _header: &[u8],
            _seq: Sequence,
            ciphertext: &mut TmpBuf,
        ) -> Result<(), Error> {
            self.decrypt_calls += 1;
            if ciphertext.as_ref()[0] != AUTHENTIC {
                return Err(Error::CryptoError(crate::CryptoError::OperationFailed(
                    crate::CryptoOperation::Decrypt,
                )));
            }
            // DTLSInnerPlaintext with empty content: only the content type.
            ciphertext.as_mut()[0] = ContentType::ApplicationData.as_u8();
            ciphertext.truncate(1);
            Ok(())
        }

        fn decrypt_sequence_number(
            &self,
            _epoch: u16,
            _seq_bytes: &mut [u8],
            _ciphertext_sample: &[u8; 16],
        ) {
        }
    }

    /// A small protected record: one content-type byte and a 16-byte tag.
    fn build_protected_record(seq: u16, first_ciphertext_byte: u8) -> Vec<u8> {
        let mut fragment = [0; 17];
        fragment[0] = first_ciphertext_byte;
        build_ciphertext_record(3, seq, &fragment)
    }

    fn build_plaintext_record(content_type: ContentType, seq: u64, fragment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(content_type.as_u8());
        out.extend_from_slice(&[0xFE, 0xFD]);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes()[2..]);
        out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        out.extend_from_slice(fragment);
        out
    }

    fn build_ciphertext_record(epoch: u16, seq: u16, fragment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let flags = 0b0010_0000 | 0b0000_1000 | 0b0000_0100 | (epoch as u8 & 0x03);
        out.push(flags);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        out.extend_from_slice(fragment);
        out
    }

    /// The numbers of all records that are read of a datagram, and what is in them.
    fn read(packet: &[u8], handler: &mut dyn RecordHandler) -> Vec<(u16, u64, Vec<u8>)> {
        let mut datagram = Datagram::new(packet);
        let mut records = Vec::new();
        while let Some(record) = datagram.next_record(handler) {
            let Sequence {
                epoch,
                sequence_number,
            } = record.sequence();
            records.push((epoch, sequence_number, record.content().to_vec()));
            handler.push_buffer(record.into_buffer());
        }
        records
    }

    #[test]
    fn records_come_in_the_order_of_the_datagram() {
        // Their numbers do not have to be in order, nor to start at 0. There can be many.
        let numbers = [4, 7, 5].into_iter().chain(10..40);
        let packet: Vec<u8> = numbers
            .clone()
            .flat_map(|seq| build_plaintext_record(ContentType::Handshake, seq, &[seq as u8; 3]))
            .collect();
        let mut handler = TestHandler::default();
        let expected: Vec<_> = numbers.map(|seq| (0, seq, vec![seq as u8; 3])).collect();
        assert_eq!(read(&packet, &mut handler), expected);
        assert_eq!(handler.buffers_returned, handler.buffers_acquired);
    }

    #[test]
    fn only_a_record_that_cannot_be_read_is_dropped() {
        let good = build_plaintext_record(ContentType::Handshake, 1, &[1]);
        let after = build_plaintext_record(ContentType::Alert, 2, &[2, 40]);
        let mut with_epoch = build_plaintext_record(ContentType::Handshake, 9, &[0; 30]);
        with_epoch[4] = 2;
        for bad in [
            // Never in plaintext.
            build_plaintext_record(ContentType::ApplicationData, 9, &[0; 30]),
            build_plaintext_record(ContentType::ChangeCipherSpec, 9, &[1]),
            with_epoch,
            // There are no keys.
            build_ciphertext_record(2, 9, &[0; 30]),
        ] {
            let packet = [&good[..], &bad, &after].concat();
            let mut handler = TestHandler::default();
            let expected = [(0, 1, vec![1]), (0, 2, vec![2, 40])];
            assert_eq!(read(&packet, &mut handler), expected);
            assert_eq!(handler.buffers_returned, handler.buffers_acquired);
        }
    }

    #[test]
    fn a_protected_record_that_cannot_be_read_is_dropped() {
        let after = build_protected_record(2, AUTHENTIC);
        // Too short for a tag, and too short for a sample.
        for len in 0..16 {
            let short = build_ciphertext_record(3, 1, &vec![AUTHENTIC; len]);
            let mut handler = ForgedRecordHandler::default();
            let records = read(&[&short[..], &after].concat(), &mut handler);
            assert_eq!(records, [(3, 2, vec![])], "{len} bytes");
            assert_eq!(handler.buffers_returned, handler.buffers_acquired);
        }
    }

    /// RFC 9147, section 4: the length can only be left out in the last record.
    #[test]
    fn a_record_without_a_length_is_the_rest_of_the_datagram() {
        let first = build_protected_record(1, AUTHENTIC);
        for (flags, header_len) in [(0b0010_1011, 3), (0b0010_0011, 2)] {
            let mut last = vec![0; header_len];
            last[0] = flags;
            last[header_len - 1] = 2;
            last.push(AUTHENTIC);
            last.extend_from_slice(&[0; 16]);
            let mut handler = ForgedRecordHandler::default();
            let records = read(&[&first[..], &last].concat(), &mut handler);
            assert_eq!(records, [(3, 1, vec![]), (3, 2, vec![])]);
        }
    }

    /// We never ask for one, so its length is not known, nor where the next record begins.
    #[test]
    fn nothing_is_read_after_a_connection_id() {
        let first = build_protected_record(1, AUTHENTIC);
        let mut with_id = build_protected_record(2, AUTHENTIC);
        with_id[0] |= 0b0001_0000;
        let after = build_protected_record(3, AUTHENTIC);
        let mut handler = ForgedRecordHandler::default();
        let records = read(&[first, with_id, after].concat(), &mut handler);
        assert_eq!(records, [(3, 1, vec![])]);
    }

    #[test]
    fn records_before_one_that_is_cut_short_are_read() {
        let whole = build_plaintext_record(ContentType::Handshake, 1, &[0x11; 100]);
        for cut in 0..whole.len() {
            let packet = [&whole, &whole[..cut]].concat();
            let mut handler = TestHandler::default();
            assert_eq!(read(&packet, &mut handler).len(), 1, "{cut} bytes");
        }
        let whole = build_protected_record(1, AUTHENTIC);
        for cut in 0..whole.len() {
            let packet = [&whole, &whole[..cut]].concat();
            let mut handler = ForgedRecordHandler::default();
            assert_eq!(read(&packet, &mut handler).len(), 1, "{cut} bytes");
        }
    }

    #[test]
    fn records_reuse_pooled_buffers() {
        let mut handler = TestHandler::default();
        let mut buffer = handler.pop_buffer();
        buffer.resize(2048, 0xAA);
        let allocation = buffer.as_ptr();
        handler.push_buffer(buffer);

        let taken = build_plaintext_record(ContentType::Handshake, 1, &[0x11; 1500]);
        let dropped = build_plaintext_record(ContentType::ApplicationData, 1, &[0x11; 1500]);
        for _ in 0..100 {
            assert!(read(&dropped, &mut handler).is_empty());
            let mut datagram = Datagram::new(&taken);
            let record = datagram.next_record(&mut handler).expect("a record");
            assert_eq!(record.buffer.as_ptr(), allocation);
            handler.push_buffer(record.into_buffer());
        }
    }

    #[test]
    fn forged_records_stop_decrypting_after_the_failure_cap() {
        // 54 such records fill a 1200-byte datagram.
        let mut packet = Vec::new();
        for sequence in 0..54 {
            packet.extend_from_slice(&build_protected_record(sequence, 0));
        }

        let mut handler = ForgedRecordHandler::default();
        assert!(read(&packet, &mut handler).is_empty());
        assert_eq!(handler.decrypt_calls, MAX_DECRYPT_FAILURES);
        assert_eq!(handler.buffers_returned, handler.buffers_acquired);
    }

    #[test]
    fn authenticated_records_before_the_failure_cap_are_kept() {
        // Replays are not decryption failures, successes do not reset the
        // count, and nothing after the fourth failure is read.
        let mut packet = Vec::new();
        for sequence in REPLAYED..REPLAYED + 4 {
            packet.extend_from_slice(&build_protected_record(sequence, AUTHENTIC));
        }
        for (sequence, first_byte) in [
            (0, AUTHENTIC),
            (1, 0),
            (2, AUTHENTIC),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, AUTHENTIC),
        ] {
            packet.extend_from_slice(&build_protected_record(sequence, first_byte));
        }

        let mut handler = ForgedRecordHandler::default();
        let records = read(&packet, &mut handler);
        let kept: Vec<u64> = records.iter().map(|(_, sequence, _)| *sequence).collect();
        assert_eq!(kept, [0, 2]);
        assert_eq!(handler.decrypt_calls, 2 + MAX_DECRYPT_FAILURES);
        assert_eq!(handler.buffers_returned, handler.buffers_acquired);
    }
}
