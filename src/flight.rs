//! What we have sent in the handshake, and may have to send again (RFC 6347, section 4.2.4).
//!
//! It holds messages, not records. So a message that goes again can be cut in another way (RFC 6347,
//! section 4.2.3). It keeps its number, and its records have new ones.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::Error;
use crate::buffer::Buf;
use crate::reassembly::{FRAGMENT_HEADER_LEN, Fragment};
use crate::records::Records;
use crate::rng::SeededRng;
use crate::types::ContentType;

/// The messages that go to the peer together, in their order.
#[derive(Default)]
pub struct Flight(Vec<Item>);

struct Item {
    epoch: u16,
    content: Content,
    /// The first byte that has to go out. All after it has to go out too. `None` if all has gone.
    due: Option<u32>,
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
        });
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether something has to go out.
    pub fn is_due(&self) -> bool {
        self.0.iter().any(|item| item.due.is_some())
    }

    /// All of it has to go out again.
    pub fn send_again(&mut self) {
        self.0.iter_mut().for_each(|item| item.due = Some(0));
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
    pub fn fill(
        &mut self,
        records: &mut Records,
        most: usize,
        rng: &mut SeededRng,
        datagram: &mut Buf,
    ) -> Result<(), Error> {
        for Item {
            epoch,
            content,
            due,
        } in &mut self.0
        {
            let epoch = *epoch;
            while let Some(offset) = *due {
                let offset = offset as usize;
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
                let left = body.len() - offset;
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
                records.seal(epoch, ContentType::Handshake, &content, rng, datagram)?;
                *due = (end < body.len()).then_some(end as u32);
            }
        }
        Ok(())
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
            let filled = flight.fill(records, most, &mut SeededRng::seeded(4), &mut datagram);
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
            flight.fill(&mut records, 900, &mut SeededRng::seeded(4), &mut datagram)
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
        let filled = flight.fill(&mut records, 900, &mut SeededRng::seeded(4), &mut empty);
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
