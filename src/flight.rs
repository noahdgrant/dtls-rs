//! What we have sent in the handshake, and may have to send again (RFC 6347, section 4.2.4, and RFC 9147,
//! section 5.8).
//!
//! It holds messages, not records. So a message that goes again can be cut in another way (RFC 6347,
//! section 4.2.3). It keeps its number, and its records have new ones.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

use crate::Error;
use crate::buffer::Buf;
use crate::reassembly::{FRAGMENT_HEADER_LEN, Fragment};
use crate::records::Records;
use crate::rng::SeededRng;
use crate::types::{ContentType, Sequence};

/// The messages that go to the peer together, in their order.
#[derive(Default)]
pub struct Flight(Vec<Item>);

struct Item {
    epoch: u16,
    content: Content,
    /// The first byte that has to go out. All after it that the peer lacks has to go out too. `None` if
    /// all has gone.
    due: Option<u32>,
    goes_once: bool,
    /// What the peer has acknowledged, in order. There is a gap between any two. An empty message counts
    /// as one byte.
    acknowledged: Vec<Range<u32>>,
}

/// Bytes of a message. No two messages have the same number, so this names them for good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    pub seq: u16,
    pub range: Range<u32>,
}

enum Content {
    Message { kind: u8, seq: u16, body: Box<[u8]> },
    ChangeCipherSpec,
}

impl Flight {
    /// Add a handshake message, which has to go out.
    pub fn push(&mut self, epoch: u16, kind: u8, seq: u16, bytes: &[u8]) {
        // It is kept for the whole flight, so it takes no more room than it needs.
        let body = bytes.into();
        self.add(epoch, Content::Message { kind, seq, body });
    }

    /// Add what says that all after it is protected (RFC 5246, section 7.1).
    pub fn push_change_cipher_spec(&mut self) {
        self.add(0, Content::ChangeCipherSpec);
    }

    fn add(&mut self, epoch: u16, content: Content) {
        self.0.push(Item {
            epoch,
            content,
            due: Some(0),
            goes_once: false,
            acknowledged: Vec::new(),
        });
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether something has to go out.
    pub fn is_due(&self) -> bool {
        self.0.iter().any(|item| item.due.is_some())
    }

    /// All of it that the peer lacks has to go out again.
    pub fn send_again(&mut self) {
        for item in self.0.iter_mut().filter(|item| !item.goes_once) {
            item.due = item.lacking(0).map(|range| range.start);
        }
    }

    /// What was sent in this epoch does not go again. The peer can still acknowledge it.
    pub fn send_once(&mut self, epoch: u16) {
        let of_epoch = self.0.iter_mut().filter(|item| item.epoch == epoch);
        of_epoch.for_each(|item| item.goes_once = true);
    }

    /// The peer has these bytes, so they never go again (RFC 9147, section 7.2).
    pub fn acknowledge(&mut self, piece: &Piece) {
        let mut with = self
            .0
            .iter_mut()
            .filter(|item| item.seq() == Some(piece.seq));
        if let Some(item) = with.next() {
            item.acknowledge(piece.range.clone());
        }
    }

    /// The peer has all that we sent in this epoch.
    pub fn acknowledge_epoch(&mut self, epoch: u16) {
        for item in self.0.iter_mut().filter(|item| item.epoch == epoch) {
            item.acknowledge(0..item.len());
        }
    }

    /// Whether the peer has all of it.
    pub fn is_acknowledged(&self) -> bool {
        self.0.iter().all(|item| item.lacking(0).is_none())
    }

    /// Whether the peer lacks something that we sent in this epoch.
    pub fn lacks(&self, epoch: u16) -> bool {
        let mut of_epoch = self.0.iter().filter(|item| item.epoch == epoch);
        of_epoch.any(|item| item.lacking(0).is_some())
    }

    /// The numbers of the messages of which the peer lacks something.
    #[cfg(all(
        test,
        feature = "rcgen",
        any(feature = "aws-lc-rs", feature = "rust-crypto")
    ))]
    pub fn lacking(&self) -> Vec<u16> {
        let lacking = self.0.iter().filter(|item| item.lacking(0).is_some());
        lacking.filter_map(Item::seq).collect()
    }

    /// Nothing has to go out now, as if all had gone.
    pub fn mark_sent(&mut self) {
        self.0.iter_mut().for_each(|item| item.due = None);
    }

    /// What this epoch still has to send is as if it had gone.
    pub fn mark_lost(&mut self, epoch: u16) {
        let of_epoch = self.0.iter_mut().filter(|item| item.epoch == epoch);
        of_epoch.for_each(|item| item.due = None);
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Add records with what is due to a datagram, until it has `most` bytes or nothing is due.
    ///
    /// An empty datagram always gets something. After an error, the datagram has the records before it.
    /// `sent` gets the number of each record with a piece of a message.
    pub fn fill(
        &mut self,
        records: &mut Records,
        most: usize,
        rng: &mut SeededRng,
        datagram: &mut Buf,
        mut sent: impl FnMut(Sequence, Piece),
    ) -> Result<(), Error> {
        for item in &mut self.0 {
            let epoch = item.epoch;
            while let Some(from) = item.due {
                let Some(lacking) = item.lacking(from) else {
                    item.due = None;
                    continue;
                };
                let Item { content, due, .. } = &mut *item;
                let offset = lacking.start as usize;
                let room = records.max_content(epoch, most.saturating_sub(datagram.len()));
                let (kind, seq, body) = match content {
                    Content::Message { kind, seq, body } => (*kind, *seq, &body[..]),
                    Content::ChangeCipherSpec => {
                        if room.is_none_or(|room| room == 0) && !datagram.is_empty() {
                            return Ok(());
                        }
                        records.seal(
                            epoch,
                            ContentType::ChangeCipherSpec,
                            &[&[1]],
                            rng,
                            datagram,
                        )?;
                        *due = None;
                        continue;
                    }
                };
                let room = room.and_then(|room| room.checked_sub(FRAGMENT_HEADER_LEN));
                let alone = records.max_content(epoch, most);
                let alone = alone.map_or(0, |most| most.saturating_sub(FRAGMENT_HEADER_LEN));
                let left = body.len().min(lacking.end as usize) - offset;
                // A message that fits in a datagram of its own is not cut to fill up another one.
                let is_cut_anyway = offset > 0 || body.len() > alone;
                let len = match room {
                    Some(room) if left <= room => left,
                    Some(room) if is_cut_anyway && room > 0 => room,
                    _ if !datagram.is_empty() => return Ok(()),
                    _ => left.min(alone.max(1)),
                };
                let end = offset + len;
                let fragment = Fragment {
                    kind,
                    seq,
                    total: body.len(),
                    offset,
                    bytes: &body[offset..end],
                };
                let content = [&fragment.header()[..], fragment.bytes];
                let number =
                    records.seal(epoch, ContentType::Handshake, &content, rng, datagram)?;
                *due = (end < body.len()).then_some(end as u32);
                let range = lacking.start..lacking.start + (len as u32).max(1);
                sent(number, Piece { seq, range });
            }
        }
        Ok(())
    }
}

impl Item {
    fn seq(&self) -> Option<u16> {
        match self.content {
            Content::Message { seq, .. } => Some(seq),
            Content::ChangeCipherSpec => None,
        }
    }

    /// How many bytes it counts as.
    fn len(&self) -> u32 {
        match &self.content {
            Content::Message { body, .. } => (body.len() as u32).max(1),
            Content::ChangeCipherSpec => 1,
        }
    }

    /// The first bytes from this one on that the peer has not acknowledged.
    fn lacking(&self, mut from: u32) -> Option<Range<u32>> {
        for range in &self.acknowledged {
            if from < range.start {
                return Some(from..range.start);
            }
            from = from.max(range.end);
        }
        (from < self.len()).then(|| from..self.len())
    }

    fn acknowledge(&mut self, mut new: Range<u32>) {
        let ranges = &mut self.acknowledged;
        let first = ranges.partition_point(|range| range.end < new.start);
        let last = ranges.partition_point(|range| range.start <= new.end);
        for joined in ranges.drain(first..last) {
            new = new.start.min(joined.start)..new.end.max(joined.end);
        }
        ranges.insert(first, new);
    }
}

/// Which record had which piece of our flight. Any of them counts as acknowledged if it is in any ACK
/// (RFC 9147, section 7.2), so none is forgotten before the flight ends.
///
/// Only we add to it: the records of a flight, as often as `flight_retries` lets it go.
#[derive(Default)]
pub struct Sent(Vec<(Sequence, Piece)>);

impl Sent {
    pub fn add(&mut self, number: Sequence, piece: Piece) {
        self.0.push((number, piece));
    }

    /// What was in the record with this number, once.
    pub fn take(&mut self, epoch: u64, number: u64) -> Option<Piece> {
        let is_it = |sent: &(Sequence, Piece)| {
            u64::from(sent.0.epoch) == epoch && sent.0.sequence_number == number
        };
        let at = self.0.iter().position(is_it)?;
        Some(self.0.remove(at).1)
    }

    #[cfg(all(
        test,
        feature = "rcgen",
        any(feature = "aws-lc-rs", feature = "rust-crypto")
    ))]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The number of the newest record, and of the message in it.
    #[cfg(all(
        test,
        feature = "rcgen",
        any(feature = "aws-lc-rs", feature = "rust-crypto")
    ))]
    pub fn newest(&self) -> Option<(u64, u16)> {
        let (number, piece) = self.0.last()?;
        Some((number.sequence_number, piece.seq))
    }

    /// Forget all, and give the memory back.
    pub fn clear(&mut self) {
        self.0 = Vec::new();
    }
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;
    use crate::CryptoError;
    use crate::reassembly::{Reassembly, Seen};
    use crate::records::{Datagram, Next};
    use crate::types::ProtocolVersion;

    const KIND: u8 = 11;
    /// Enough for a record in plaintext with one byte of a message, and more.
    const LEAST_MTU: usize = 64;

    fn flight(bodies: &[Vec<u8>]) -> Flight {
        let mut flight = Flight::default();
        for (seq, body) in (0..).zip(bodies) {
            flight.push(0, KIND, seq, body);
        }
        flight
    }

    fn bodies(lens: &[usize]) -> Vec<Vec<u8>> {
        let body = |len| (0..len).map(|at| at as u8).collect();
        lens.iter().map(|len| body(*len)).collect()
    }

    /// The datagrams with all that is due.
    fn send(flight: &mut Flight, records: &mut Records, most: usize) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        while flight.is_due() {
            let mut datagram = Buf::new();
            let filled = flight.fill(
                records,
                most,
                &mut SeededRng::seeded(4),
                &mut datagram,
                |_, _| {},
            );
            filled.expect("a datagram");
            assert!(!datagram.is_empty() && datagram.len() <= most, "{most}");
            datagrams.push(datagram.to_vec());
        }
        datagrams
    }

    /// The numbers of the records. `take` gets each fragment.
    fn read(datagrams: &[Vec<u8>], mut take: impl FnMut(&Fragment<'_>)) -> Vec<u64> {
        let mut reader = Records::new(ProtocolVersion::DTLS1_2);
        let mut numbers = Vec::new();
        for bytes in datagrams {
            let mut buffer = Buf::new();
            buffer.extend_from_slice(bytes);
            let mut datagram = Datagram::new(buffer);
            while let Ok(Next::Record(record)) = reader.next(&mut datagram) {
                numbers.push(record.number.sequence_number);
                let (fragment, rest) = Fragment::split(record.content).expect("a fragment");
                assert!(rest.is_empty());
                take(&fragment);
            }
        }
        numbers
    }

    /// Its type, its number and its body.
    type Whole = (u8, u16, Vec<u8>);

    /// What these datagrams are for a peer: the messages, and the numbers of the records.
    fn messages(datagrams: &[Vec<u8>], count: usize) -> (Vec<Whole>, Vec<u64>) {
        let mut reassembly = Reassembly::new(1 << 16);
        let numbers = read(datagrams, |fragment| {
            assert_eq!(reassembly.insert(0, fragment), Ok(Seen::Kept));
        });
        let messages = (0..count).map(|_| {
            assert!(reassembly.peek().is_some(), "a whole message");
            let message = reassembly.accept();
            (message.kind, message.seq, message.body.to_vec())
        });
        (messages.collect(), numbers)
    }

    /// RFC 6347, section 4.2.3: a flight that goes again has the same messages, however they are cut,
    /// and records with new numbers.
    #[test]
    fn a_flight_that_is_cut_anew_has_the_same_messages() {
        let bodies = bodies(&[0, 1, 700, 38, 39, 40, 0, 2]);
        let expected: Vec<_> = (0..)
            .zip(&bodies)
            .map(|(seq, body)| (KIND, seq, body.clone()))
            .collect();
        for mtu in LEAST_MTU..900 {
            let mut flight = flight(&bodies);
            let mut records = Records::new(ProtocolVersion::DTLS1_2);
            let mut next = 0;
            for most in [mtu, mtu, 900, LEAST_MTU] {
                let datagrams = send(&mut flight, &mut records, most);
                let (messages, numbers) = messages(&datagrams, bodies.len());
                assert_eq!(messages, expected, "{mtu}, then {most}");
                let count = numbers.len() as u64;
                assert_eq!(numbers, Vec::from_iter(next..next + count));
                next += count;
                flight.send_again();
            }
        }
    }

    /// RFC 9147, section 7.2: only what the peer lacks goes again, however it is cut, and all of that does.
    #[test]
    fn what_is_acknowledged_does_not_go_again() {
        let mut dice = 0x9e37_79b9_7f4a_7c15_u64;
        let mut roll = |sides: u64| {
            dice ^= dice << 13;
            dice ^= dice >> 7;
            dice ^= dice << 17;
            (dice % sides) as usize
        };
        for _ in 0..300 {
            let bodies = bodies(&[0, 1, 300, 90]);
            let mut flight = flight(&bodies);
            let mut records = Records::new(ProtocolVersion::DTLS1_2);
            // An empty message counts as one byte.
            let mut lacking: Vec<Vec<bool>> = bodies
                .iter()
                .map(|body| vec![true; body.len().max(1)])
                .collect();
            for _ in 0..6 {
                let mut sent = Sent::default();
                let mut numbers = Vec::new();
                let mut gone: Vec<Vec<bool>> =
                    lacking.iter().map(|one| vec![false; one.len()]).collect();
                while flight.is_due() {
                    let mut datagram = Buf::new();
                    let most = LEAST_MTU + roll(300);
                    let add = |number: Sequence, piece: Piece| {
                        for at in piece.range.clone() {
                            let gone = &mut gone[usize::from(piece.seq)][at as usize];
                            assert!(!*gone, "once");
                            *gone = true;
                        }
                        numbers.push((number, piece.clone()));
                        sent.add(number, piece);
                    };
                    let mut rng = SeededRng::seeded(4);
                    let filled = flight.fill(&mut records, most, &mut rng, &mut datagram, add);
                    filled.expect("a datagram");
                    read(&[datagram.to_vec()], |fragment| {
                        let body = &bodies[usize::from(fragment.seq)];
                        let end = fragment.offset + fragment.bytes.len();
                        assert_eq!(fragment.bytes, &body[fragment.offset..end]);
                        assert_eq!(fragment.total, body.len());
                    });
                }
                assert_eq!(gone, lacking);
                for (number, piece) in numbers {
                    if roll(2) == 0 {
                        let taken = sent.take(number.epoch.into(), number.sequence_number);
                        assert_eq!(taken.as_ref(), Some(&piece));
                        flight.acknowledge(&piece);
                        let lacking = &mut lacking[usize::from(piece.seq)];
                        piece.range.for_each(|at| lacking[at as usize] = false);
                    }
                }
                let is_whole = lacking.iter().flatten().all(|lacks| !lacks);
                assert_eq!(flight.is_acknowledged(), is_whole);
                flight.send_again();
            }
            flight.acknowledge_epoch(0);
            assert!(flight.is_acknowledged());
        }
    }

    #[test]
    fn a_message_is_not_cut_to_fill_up_a_datagram() {
        let fragments = |lens: &[usize], most| {
            let mut fragments = Vec::new();
            let datagrams = send(
                &mut flight(&bodies(lens)),
                &mut Records::new(ProtocolVersion::DTLS1_2),
                most,
            );
            for datagram in datagrams {
                let mut lens = Vec::new();
                read(&[datagram], |fragment| lens.push(fragment.bytes.len()));
                fragments.push(lens);
            }
            fragments
        };
        // Each has 25 bytes of headers.
        assert_eq!(fragments(&[100, 175], 200), [[100], [175]]);
        assert_eq!(fragments(&[50, 100], 200), [[50, 100]]);
        // What fits in no datagram is cut anyway.
        assert_eq!(fragments(&[100, 176], 200), [vec![100, 50], vec![126]]);
    }

    #[test]
    fn after_an_error_the_datagram_has_the_records_before_it() {
        let mut flight = flight(&bodies(&[1, 1, 1]));
        flight.push(1, KIND, 3, &[1]);
        let mut records = Records::new(ProtocolVersion::DTLS1_2);
        records.answer_as((1 << 48) - 2);
        let mut datagram = Buf::new();
        let mut fill = |flight: &mut Flight| {
            flight.fill(
                &mut records,
                900,
                &mut SeededRng::seeded(4),
                &mut datagram,
                |_, _| {},
            )
        };
        let error = CryptoError::SendSequenceNumberExhausted { epoch: 0 };
        assert_eq!(fill(&mut flight), Err(error.into()));
        assert!(flight.is_due());
        // The other epoch is not lost with this one, but it has no keys here.
        flight.mark_lost(0);
        assert!(flight.is_due());
        let error = CryptoError::SendKeysNotAvailable { epoch: 1 };
        assert_eq!(fill(&mut flight), Ok(()));
        assert_eq!(read(&[datagram.to_vec()], |_| {}).len(), 2);
        let mut empty = Buf::new();
        let filled = flight.fill(
            &mut records,
            900,
            &mut SeededRng::seeded(4),
            &mut empty,
            |_, _| {},
        );
        assert_eq!(filled, Err(error.into()));
        assert!(empty.is_empty());
        flight.mark_lost(1);
        assert!(!flight.is_due() && !flight.is_empty());
    }

    #[test]
    fn a_change_cipher_spec_has_a_record_of_its_own() {
        let mut flight = flight(&bodies(&[900 - 25]));
        flight.push_change_cipher_spec();
        let datagrams = send(
            &mut flight,
            &mut Records::new(ProtocolVersion::DTLS1_2),
            900,
        );
        let expected = [&[20, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1][..]];
        assert_eq!(datagrams[1..], expected);
        assert_eq!(datagrams[0].len(), 900);
    }
}
