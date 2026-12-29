use core::fmt;

use crate::Error;
use crate::buffer::{Buf, TmpBuf};
use crate::crypto::{Aad, Nonce};
use crate::dtls12::message::{ContentType, DTLSRecord, Sequence};

/// Records in one datagram that may fail decryption before the rest of the
/// datagram is discarded unread. Bounds the work a forged datagram can cause.
const MAX_DECRYPT_FAILURES: usize = 4;

/// What has not been read of a datagram.
pub struct Datagram<'a> {
    rest: &'a [u8],
    decrypt_failures: usize,
}

/// A record in plaintext: it was not protected, or it is authenticated.
pub struct Record {
    buffer: Buf,
    header: DTLSRecord,
}

impl<'a> Datagram<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Datagram {
            rest: bytes,
            decrypt_failures: 0,
        }
    }

    /// The next record. `None` at the end, at a record that is cut short, and after
    /// [`MAX_DECRYPT_FAILURES`].
    ///
    /// One that cannot be read is dropped, and those after it count (RFC 6347, section 4.1.2.7). So is
    /// one of epoch 1 while there are no keys: the peer sends it again.
    pub fn next_record(&mut self, decrypt: &mut dyn RecordHandler) -> Option<Record> {
        while self.decrypt_failures < MAX_DECRYPT_FAILURES {
            let &[high, low] = self.rest.get(DTLSRecord::LENGTH_OFFSET)? else {
                return None;
            };
            let length = usize::from(u16::from_be_bytes([high, low]));
            let (record, rest) = self
                .rest
                .split_at_checked(DTLSRecord::HEADER_LEN + length)?;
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

impl Record {
    /// Copies the record ONCE into a pooled buffer, and decrypts it there.
    fn parse(
        record: &[u8],
        decrypt: &mut dyn RecordHandler,
        decrypt_failures: &mut usize,
    ) -> Option<Record> {
        let mut buffer = decrypt.pop_buffer();
        buffer.extend_from_slice(record);
        match Self::parse_buffer(&mut buffer, decrypt, decrypt_failures) {
            Some(header) => Some(Record { buffer, header }),
            None => {
                trace!("Discarding record");
                decrypt.push_buffer(buffer);
                None
            }
        }
    }

    fn parse_buffer(
        buffer: &mut Buf,
        decrypt: &mut dyn RecordHandler,
        decrypt_failures: &mut usize,
    ) -> Option<DTLSRecord> {
        let (_, dtls) = DTLSRecord::parse(buffer, 0, 0).ok()?;
        let sequence = dtls.sequence;
        let content_type = dtls.content_type;

        // There is no cipher state beyond epoch 1 (renegotiation is unsupported).
        // CCS belongs to epoch 0, never to the protected epoch it enables.
        if sequence.epoch > 1
            || (sequence.epoch != 0 && content_type == ContentType::ChangeCipherSpec)
        {
            return None;
        }
        if sequence.epoch == 0 {
            return Some(dtls);
        }
        if !decrypt.is_peer_encryption_enabled() {
            return None;
        }

        // Anti-replay check (read-only, does not update window)
        if !decrypt.replay_check(sequence) {
            return None;
        }

        let explicit_nonce_len = decrypt.explicit_nonce_len();
        if (dtls.length as usize) < decrypt.min_protected_fragment_len() {
            return None;
        }

        // The entire buffer is only the single record, since Datagram::next_record() cuts
        // them apart.
        let aead = |decrypt: &mut dyn RecordHandler, buffer: &mut Buf| {
            // Get a reference to the buffer
            let (aad, nonce) = decrypt.decryption_aad_and_nonce(&dtls, buffer);

            // Local shorthand for where the encrypted ciphertext starts
            let ciph = DTLSRecord::HEADER_LEN + explicit_nonce_len;

            // The encrypted part is after the DTLS header and optional explicit nonce.
            let mut buffer = TmpBuf::new(&mut buffer[ciph..]);

            // This decrypts in place.
            decrypt
                .decrypt_data(&mut buffer, aad, nonce)
                .map(|()| buffer.len())
        };
        // A suite with CBC decrypts all after the DTLS header, with its IV in front.
        #[cfg(feature = "cbc")]
        let decrypted = decrypt
            .decrypt_cbc(
                content_type,
                sequence,
                &mut buffer[DTLSRecord::HEADER_LEN..],
            )
            .unwrap_or_else(|| aead(decrypt, buffer));
        #[cfg(not(feature = "cbc"))]
        let decrypted = aead(decrypt, buffer);

        let new_len = match decrypted {
            Ok(new_len) => new_len,
            Err(e) => {
                trace!("Discarding record: decrypt failed: {}", e);
                *decrypt_failures += 1;
                decrypt.note_undecryptable_record(content_type);
                return None;
            }
        };

        // Decryption succeeded — now commit the replay window update.
        // RFC 6347 §4.1.2.6: "The receive window is updated only if the
        // MAC verification succeeds."
        decrypt.replay_update(sequence);

        // The record is now authenticated. Tell the handler so it can act on a
        // confirmed-genuine record (e.g. mark the peer past its handshake).
        decrypt.note_decrypted_record(content_type);

        // Update the length of the record.
        buffer[11] = (new_len >> 8) as u8;
        buffer[12] = new_len as u8;

        let (_, dtls) = DTLSRecord::parse(buffer, 0, explicit_nonce_len).ok()?;
        Some(dtls)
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

    /// The bytes it had in the datagram.
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    pub fn into_buffer(self) -> Buf {
        self.buffer
    }
}

/// What reading records needs: buffers, the replay window and the keys.
///
/// This decouples the record parser from the full `Engine`.
pub trait RecordHandler {
    /// Acquire an empty buffer whose allocation can be reused for a record.
    fn pop_buffer(&mut self) -> Buf;
    /// Recycle a buffer when parsing fails or silently discards a record.
    fn push_buffer(&mut self, buffer: Buf);
    fn is_peer_encryption_enabled(&self) -> bool;
    fn replay_check(&self, seq: Sequence) -> bool;
    fn replay_update(&mut self, seq: Sequence);
    fn decryption_aad_and_nonce(&self, dtls: &DTLSRecord, buf: &[u8]) -> (Aad, Nonce);
    fn explicit_nonce_len(&self) -> usize;
    fn min_protected_fragment_len(&self) -> usize;
    fn decrypt_data(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), Error>;

    /// Decrypt a fragment, with its IV, if the suite is one with CBC. `None` if it is not.
    ///
    /// Gives the length of the content, which follows the IV.
    #[cfg(feature = "cbc")]
    fn decrypt_cbc(
        &self,
        _content_type: ContentType,
        _sequence: Sequence,
        _fragment: &mut [u8],
    ) -> Option<Result<usize, Error>> {
        None
    }

    /// Called once a record has been successfully decrypted, i.e. authenticated.
    /// Lets the handler react to a confirmed-genuine record (e.g. note that the
    /// peer is past its handshake). The default does nothing.
    fn note_decrypted_record(&mut self, _content_type: ContentType) {}

    /// Called once a record could not be decrypted, before it is dropped. Anyone can have sent it.
    /// The default does nothing.
    fn note_undecryptable_record(&mut self, _content_type: ContentType) {}
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.header.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use arrayvec::ArrayVec;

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

        fn replay_check(&self, _seq: Sequence) -> bool {
            panic!("replay_check should not be called for plaintext tests");
        }

        fn replay_update(&mut self, _seq: Sequence) {
            panic!("replay_update should not be called for plaintext tests");
        }

        fn decryption_aad_and_nonce(&self, _dtls: &DTLSRecord, _buf: &[u8]) -> (Aad, Nonce) {
            panic!("decryption_aad_and_nonce should not be called for plaintext tests");
        }

        fn explicit_nonce_len(&self) -> usize {
            panic!("explicit_nonce_len should not be called for plaintext tests");
        }

        fn min_protected_fragment_len(&self) -> usize {
            panic!("min_protected_fragment_len should not be called for plaintext tests");
        }

        fn decrypt_data(
            &mut self,
            _ciphertext: &mut TmpBuf,
            _aad: Aad,
            _nonce: Nonce,
        ) -> Result<(), Error> {
            panic!("decrypt_data should not be called for plaintext tests");
        }
    }

    /// First ciphertext byte that `ForgedRecordHandler` decrypts successfully.
    const AUTHENTIC: u8 = 0xAA;
    /// Sequence numbers from here up fail `ForgedRecordHandler`'s replay check.
    const REPLAYED: u64 = 1000;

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

        fn replay_check(&self, seq: Sequence) -> bool {
            seq.sequence_number < REPLAYED
        }

        fn replay_update(&mut self, _seq: Sequence) {}

        fn decryption_aad_and_nonce(&self, _dtls: &DTLSRecord, _buf: &[u8]) -> (Aad, Nonce) {
            (Aad(ArrayVec::new()), Nonce([0; 12]))
        }

        fn explicit_nonce_len(&self) -> usize {
            8
        }

        fn min_protected_fragment_len(&self) -> usize {
            24
        }

        fn decrypt_data(
            &mut self,
            ciphertext: &mut TmpBuf,
            _aad: Aad,
            _nonce: Nonce,
        ) -> Result<(), Error> {
            self.decrypt_calls += 1;
            if ciphertext.as_ref()[0] != AUTHENTIC {
                return Err(Error::CryptoError(crate::CryptoError::OperationFailed(
                    crate::CryptoOperation::Decrypt,
                )));
            }
            let len = ciphertext.len() - 16;
            ciphertext.truncate(len);
            Ok(())
        }
    }

    /// A minimum-size AES-GCM record: 8-byte explicit nonce, 16-byte tag.
    fn build_protected_record(seq: u64, first_ciphertext_byte: u8) -> Vec<u8> {
        let mut fragment = [0; 24];
        fragment[8] = first_ciphertext_byte;
        build_record(ContentType::ApplicationData, 1, seq, &fragment)
    }

    fn build_record(content_type: ContentType, epoch: u16, seq: u64, fragment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(content_type.as_u8());
        out.extend_from_slice(&[0xFE, 0xFD]);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes()[2..]);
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
            } = record.header.sequence;
            records.push((epoch, sequence_number, record.content().to_vec()));
            handler.push_buffer(record.into_buffer());
        }
        records
    }

    #[test]
    fn records_come_in_the_order_of_the_datagram() {
        // Their numbers do not have to be in order, nor to start at 0.
        let numbers = [4, 7, 5];
        let packet: Vec<u8> = numbers
            .iter()
            .flat_map(|seq| build_record(ContentType::Handshake, 0, *seq, &[*seq as u8; 3]))
            .collect();
        let mut handler = TestHandler::default();
        let expected = numbers.map(|seq| (0, seq, vec![seq as u8; 3]));
        assert_eq!(read(&packet, &mut handler), expected);
        assert_eq!(handler.buffers_returned, handler.buffers_acquired);
    }

    #[test]
    fn only_a_record_that_cannot_be_read_is_dropped() {
        let good = build_record(ContentType::Handshake, 0, 1, &[1]);
        let after = build_record(ContentType::Alert, 0, 2, &[2, 40]);
        for bad in [
            build_record(ContentType::ApplicationData, 0, 9, &[0; 30]), // never in plaintext
            build_record(ContentType::Handshake, 1, 9, &[0; 30]),       // there are no keys
            build_record(ContentType::Handshake, 2, 9, &[0; 30]),       // there is no such epoch
            build_record(ContentType::ChangeCipherSpec, 1, 9, &[1]),
        ] {
            let packet = [&good[..], &bad, &after].concat();
            let mut handler = TestHandler::default();
            let expected = [(0, 1, vec![1]), (0, 2, vec![2, 40])];
            assert_eq!(read(&packet, &mut handler), expected);
            assert_eq!(handler.buffers_returned, handler.buffers_acquired);
        }
    }

    /// It belongs to the epoch before the one it begins.
    #[test]
    fn a_protected_change_cipher_spec_is_dropped() {
        for (content_type, is_taken) in [
            (ContentType::ChangeCipherSpec, false),
            (ContentType::Alert, true),
        ] {
            let mut packet = build_protected_record(1, AUTHENTIC);
            packet[0] = content_type.as_u8();
            let mut handler = ForgedRecordHandler::default();
            let taken = read(&packet, &mut handler).len();
            assert_eq!(taken, usize::from(is_taken));
        }
    }

    #[test]
    fn records_before_one_that_is_cut_short_are_read() {
        let whole = build_record(ContentType::Handshake, 0, 1, &[0x11; 100]);
        for cut in 0..whole.len() {
            let packet = [&whole, &whole[..cut]].concat();
            let mut handler = TestHandler::default();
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

        let taken = build_record(ContentType::Handshake, 0, 1, &[0x11; 1500]);
        let dropped = build_record(ContentType::ApplicationData, 0, 1, &[0x11; 1500]);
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
        // 32 minimum-size AES-GCM records fill a 1200-byte datagram.
        let mut packet = Vec::new();
        for sequence in 0..32 {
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
