//! Puts the handshake messages of a peer together from their fragments (RFC 6347, section 4.2.3).
//!
//! A peer may cut a message as it likes, and in another way when it sends it again. So fragments can
//! overlap and come in any order. Each message has one buffer, and a map of the bytes that have come.
//!
//! In epoch 0 anyone who can forge the address of the peer can send fragments. Nothing there may keep
//! those of the peer out for good, as the peer sends its flight again until it gets through: what is new
//! counts more than what is old, and what is needed first more than what is needed later. In later epochs
//! all comes from the peer, and what was kept stays.

use alloc::vec::Vec;

use crate::buffer::Buf;
use crate::{Error, UnexpectedMessageError};

/// How far after the awaited message one can be. The longest flight has five messages, so a peer is at
/// most four ahead. The rest is margin.
const MAX_AHEAD: u32 = 8;

const CLIENT_HELLO: u8 = 1;

/// Type, length and number of a message, and which part of it follows (RFC 6347, section 4.2.2).
pub const FRAGMENT_HEADER_LEN: usize = 12;

/// Handshake messages that are not whole yet, or whose turn has not come.
///
/// They come out in the order of their numbers: [`Self::peek`] shows the awaited one once it is whole.
/// Then [`Self::accept`] goes on to the next number, and [`Self::discard`] waits for the same one again.
pub struct Reassembly {
    /// The number of the awaited message. It has room for the one after the last number.
    awaited: u32,
    /// Nothing of an older epoch is taken.
    epoch: u16,
    /// By number. Nothing here is before the awaited message.
    parts: Vec<Part>,
    /// The most that `parts` may cost. See [`Part::cost`].
    max_bytes: usize,
}

/// A piece of a handshake message, or all of it.
pub struct Fragment<'a> {
    /// The type of the message.
    pub kind: u8,
    /// The number of the message.
    pub seq: u16,
    /// The length of the message.
    pub total: usize,
    /// Where `bytes` are in the message.
    pub offset: usize,
    pub bytes: &'a [u8],
}

/// What became of a fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// It is of a message that was accepted.
    Old,
    Kept,
    /// It is as if it never came. The peer has to send it again.
    Dropped,
}

/// A whole handshake message.
pub struct Message {
    pub kind: u8,
    pub seq: u16,
    pub body: Buf,
}

/// What has come of a message.
struct Part {
    /// The body ends where the last byte that has come is.
    message: Message,
    total: usize,
    /// How many bytes have not come.
    missing: usize,
    /// A bit for each byte of the body, which is set if it has come. Empty once all have.
    have: Vec<u8>,
}

impl Reassembly {
    /// Await message 0. What waits holds up to `max_bytes`, and in later epochs than 0 up to half as
    /// much again.
    pub fn new(max_bytes: usize) -> Self {
        Reassembly {
            awaited: 0,
            epoch: 0,
            parts: Vec::new(),
            max_bytes,
        }
    }

    /// Whether nothing was kept so far, and none was accepted.
    pub fn is_unused(&self) -> bool {
        self.awaited == 0 && self.parts.is_empty()
    }

    /// Whether this is the number of the awaited message.
    pub fn awaits(&self, seq: u16) -> bool {
        self.awaited == u32::from(seq)
    }

    /// Whether no message with this number has been accepted yet.
    pub fn is_new(&self, seq: u16) -> bool {
        self.awaited <= u32::from(seq)
    }

    /// Await this message, and forget all fragments.
    pub fn start_at(&mut self, seq: u16) {
        self.awaited = u32::from(seq);
        self.parts.clear();
    }

    /// Await this message, and forget what came before it. Parts of the ones after it stay. One that is
    /// whole goes too: nobody has read it, and it must not wait for its turn.
    pub fn go_to(&mut self, seq: u16) {
        self.awaited = u32::from(seq);
        self.parts
            .retain(|part| part.message.seq >= seq && part.missing > 0);
    }

    /// Forget all fragments, and go on to await the same message.
    pub fn forget_parts(&mut self) {
        self.parts.clear();
    }

    /// Take nothing more of an epoch before this one, and forget what came in it.
    ///
    /// This has to come before the first fragment of the new epoch.
    pub fn raise(&mut self, epoch: u16) {
        self.epoch = epoch;
        self.parts.clear();
    }

    /// Take a fragment that came in this epoch.
    ///
    /// It is an error if the peer itself, as only it can send in an epoch after 0, sends what can never
    /// become a message.
    pub fn insert(&mut self, epoch: u16, fragment: &Fragment<'_>) -> Result<Seen, Error> {
        if !fragment.is_sound() {
            return Ok(Seen::Dropped);
        }
        let Some(ahead) = u32::from(fragment.seq).checked_sub(self.awaited) else {
            return Ok(Seen::Old);
        };
        if epoch < self.epoch || ahead > MAX_AHEAD {
            return Ok(Seen::Dropped);
        }
        let is_awaited = ahead == 0;
        let is_protected = epoch > 0;

        let at = self.position(fragment.seq);
        let known = self.parts.get(at);
        let known = known.filter(|part| part.message.seq == fragment.seq);
        let is_known = known.is_some();
        // In epoch 0 the newer one counts, as the peer sends its own again.
        let fitting = known.filter(|part| !part.contradicts(fragment));
        if is_protected && is_known && fitting.is_none() {
            return Err(Error::UnexpectedMessage(
                UnexpectedMessageError::ContradictingFragments,
            ));
        }

        let is_new = fitting.is_none();
        let new = Part::new(fragment);
        let part = fitting.unwrap_or(&new);
        if part.cost_when_whole(fragment) > self.max_bytes {
            if is_protected && is_awaited {
                return Err(Error::UnexpectedMessage(
                    UnexpectedMessageError::MessageTooLarge,
                ));
            }
            return Ok(Seen::Dropped);
        }
        let cost = part.cost_with(fragment);
        if !self.make_room(at, is_known, cost, is_awaited, is_protected) {
            return Ok(Seen::Dropped);
        }

        if !is_known {
            self.parts.reserve_exact(1);
            self.parts.insert(at, new);
        } else if is_new {
            self.parts[at] = new;
        }
        self.parts[at].add(fragment);
        Ok(Seen::Kept)
    }

    /// Whether something waits, and the awaited message is not whole.
    pub fn is_incomplete(&self) -> bool {
        !self.parts.is_empty() && self.peek().is_none()
    }

    /// Whether something is missing before the last that has come.
    pub fn has_gap(&self) -> bool {
        let has_end = |part: &Part| part.missing + part.message.body.len() == part.total;
        match self.parts.as_slice() {
            [] => false,
            [only] => !self.awaits(only.message.seq) || !has_end(only),
            _ => self.is_incomplete(),
        }
    }

    /// The awaited message, once it is whole.
    pub fn peek(&self) -> Option<&Message> {
        let first = self.parts.first()?;
        (self.awaits(first.message.seq) && first.missing == 0).then_some(&first.message)
    }

    /// Take the message that [`Self::peek`] shows, and await the next one.
    ///
    /// Panics if it shows none.
    pub fn accept(&mut self) -> Message {
        assert!(self.peek().is_some(), "only a whole message is accepted");
        self.awaited += 1;
        self.parts.remove(0).message
    }

    /// Forget the message that [`Self::peek`] shows, and await it again.
    pub fn discard(&mut self) {
        if self.peek().is_some() {
            self.parts.remove(0);
        }
    }

    /// The memory that what waits takes, in bytes.
    pub fn memory(&self) -> usize {
        self.parts.iter().map(Part::cost).sum()
    }

    /// Where the message with this number is, or where it would be.
    fn position(&self, seq: u16) -> usize {
        self.parts.partition_point(|part| part.message.seq < seq)
    }

    /// Whether the message at `at` may cost this much. What is needed later makes way for it in epoch 0,
    /// if that is enough.
    ///
    /// The messages after the awaited one get half of the limit, so there is always room for that one.
    fn make_room(
        &mut self,
        at: usize,
        is_known: bool,
        cost: usize,
        is_awaited: bool,
        is_protected: bool,
    ) -> bool {
        let sum = |parts: &[Part]| parts.iter().map(Part::cost).sum::<usize>();
        let (awaited, sooner) = match self.peek_part() {
            Some(first) if !is_awaited => (first.cost(), sum(&self.parts[1..at])),
            _ => (0, sum(&self.parts[..at])),
        };
        let room = match (is_awaited, is_protected) {
            (true, _) => self.max_bytes,
            (false, true) => self.max_bytes / 2,
            (false, false) => (self.max_bytes / 2).min(self.max_bytes.saturating_sub(awaited)),
        };
        let needed = sooner + cost;
        if needed > room {
            return false;
        }
        let first_later = at + usize::from(is_known);
        if is_protected {
            return is_awaited || needed + sum(&self.parts[first_later..]) <= room;
        }
        while needed + sum(&self.parts[first_later..]) > room {
            self.parts.pop();
        }
        true
    }

    /// The number of the message that was accepted last, or 0 if there is none.
    pub fn accepted(&self) -> u16 {
        self.awaited.saturating_sub(1) as u16
    }

    /// What has come of the awaited message.
    fn peek_part(&self) -> Option<&Part> {
        let first = self.parts.first()?;
        self.awaits(first.message.seq).then_some(first)
    }
}

impl<'a> Fragment<'a> {
    /// The first fragment in the content of a record, and what is after it. `None` if that is cut short.
    pub fn split(content: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (&[kind, t0, t1, t2, s0, s1, o0, o1, o2, l0, l1, l2], rest) =
            content.split_first_chunk()?;
        let length = |high, middle, low| u32::from_be_bytes([0, high, middle, low]) as usize;
        let (bytes, rest) = rest.split_at_checked(length(l0, l1, l2))?;
        let fragment = Fragment {
            kind,
            seq: u16::from_be_bytes([s0, s1]),
            total: length(t0, t1, t2),
            offset: length(o0, o1, o2),
            bytes,
        };
        Some((fragment, rest))
    }

    /// What goes before its bytes in a record.
    pub fn header(&self) -> [u8; FRAGMENT_HEADER_LEN] {
        let length = |len: usize| (len as u32).to_be_bytes();
        let [_, t0, t1, t2] = length(self.total);
        let [s0, s1] = self.seq.to_be_bytes();
        let [_, o0, o1, o2] = length(self.offset);
        let [_, l0, l1, l2] = length(self.bytes.len());
        [self.kind, t0, t1, t2, s0, s1, o0, o1, o2, l0, l1, l2]
    }

    /// Whether it can be of a message: it is inside of it, and has some of it if there is some.
    pub fn is_sound(&self) -> bool {
        // A ClientHello without a body is none, and it must not look like the start of a handshake.
        let may_be_empty = self.total == 0 && self.kind != CLIENT_HELLO;
        self.end() <= self.total && (!self.bytes.is_empty() || may_be_empty)
    }

    fn end(&self) -> usize {
        self.offset + self.bytes.len()
    }

    fn is_whole(&self) -> bool {
        self.bytes.len() == self.total
    }
}

impl Part {
    /// Nothing yet of the message that this fragment is of.
    fn new(fragment: &Fragment<'_>) -> Self {
        Part {
            message: Message {
                kind: fragment.kind,
                seq: fragment.seq,
                body: Buf::new(),
            },
            total: fragment.total,
            missing: fragment.total,
            have: Vec::new(),
        }
    }

    /// Whether the fragment is not of the same message as what has come.
    fn contradicts(&self, fragment: &Fragment<'_>) -> bool {
        let mut bytes = (fragment.offset..).zip(fragment.bytes);
        self.message.kind != fragment.kind
            || self.total != fragment.total
            || bytes.any(|(at, byte)| self.has(at) && self.message.body[at] != *byte)
    }

    fn has(&self, at: usize) -> bool {
        let is_set = |byte: &u8| byte & bit(at) != 0;
        self.missing == 0 || self.have.get(at / 8).is_some_and(is_set)
    }

    fn add(&mut self, fragment: &Fragment<'_>) {
        if self.missing == 0 {
            return;
        }
        let body = &mut self.message.body;
        if fragment.is_whole() {
            body.clear();
            body.reserve_exact(self.total);
            body.extend_from_slice(fragment.bytes);
            self.missing = 0;
        } else {
            let end = fragment.end();
            if body.len() < end {
                body.reserve_exact(end - body.len());
                body.resize(end, 0);
                let map = end.div_ceil(8);
                self.have.reserve_exact(map - self.have.len());
                self.have.resize(map, 0);
            }
            body[fragment.offset..end].copy_from_slice(fragment.bytes);
            for at in fragment.offset..end {
                let byte = &mut self.have[at / 8];
                self.missing -= usize::from(*byte & bit(at) == 0);
                *byte |= bit(at);
            }
        }
        if self.missing == 0 {
            self.have = Vec::new();
        }
    }

    /// The memory that this takes.
    fn cost(&self) -> usize {
        size_of::<Self>() + self.message.body.len() + self.have.len()
    }

    /// The memory that this takes with the fragment.
    fn cost_with(&self, fragment: &Fragment<'_>) -> usize {
        self.cost_up_to(self.message.body.len().max(fragment.end()), fragment)
    }

    /// The memory that this takes in the end, if the rest comes like this fragment: whole or in parts.
    fn cost_when_whole(&self, fragment: &Fragment<'_>) -> usize {
        self.cost_up_to(self.total, fragment)
    }

    fn cost_up_to(&self, end: usize, fragment: &Fragment<'_>) -> usize {
        // One that came at once needs no map.
        let has_map = self.missing > 0 && !fragment.is_whole();
        size_of::<Self>() + end + if has_map { end.div_ceil(8) } else { 0 }
    }
}

/// The bit of a byte of the body, in its byte of the map.
fn bit(at: usize) -> u8 {
    1 << (at % 8)
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;

    const KIND: u8 = 11;

    fn fragment(seq: u16, total: usize, offset: usize, bytes: &[u8]) -> Fragment<'_> {
        Fragment {
            kind: KIND,
            seq,
            total,
            offset,
            bytes,
        }
    }

    fn whole(seq: u16, body: &[u8]) -> Fragment<'_> {
        fragment(seq, body.len(), 0, body)
    }

    fn cost(parts: &Reassembly) -> usize {
        parts.parts.iter().map(Part::cost).sum()
    }

    fn numbers(parts: &Reassembly) -> Vec<u16> {
        parts.parts.iter().map(|part| part.message.seq).collect()
    }

    /// What a message of this many bytes costs that came at once.
    fn cost_of(len: usize) -> usize {
        size_of::<Part>() + len
    }

    #[test]
    fn fragments_are_cut_from_a_record() {
        let content = [
            &[KIND, 0, 1, 2, 0, 3, 0, 0, 4, 0, 0, 2, 0xaa, 0xbb][..],
            &[14, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0],
            &[1, 2],
        ]
        .concat();
        let (first, rest) = Fragment::split(&content).expect("a fragment");
        assert_eq!((first.kind, first.seq), (KIND, 3));
        assert_eq!((first.total, first.offset), (0x102, 4));
        assert_eq!(first.bytes, [0xaa, 0xbb]);
        let (second, rest) = Fragment::split(rest).expect("a fragment");
        assert_eq!((second.kind, second.seq, second.total), (14, 4, 0));
        assert!(second.bytes.is_empty());
        assert_eq!(rest, [1, 2]);
        assert!(Fragment::split(rest).is_none());
        assert!(Fragment::split(&content[..13]).is_none());
    }

    #[test]
    fn a_fragment_is_inside_its_message_and_has_some_of_it() {
        let take = |kind, total, offset, bytes: &[u8]| {
            let mut fragment = fragment(0, total, offset, bytes);
            fragment.kind = kind;
            Reassembly::new(1000).insert(0, &fragment)
        };
        for (kind, total, offset, len, seen) in [
            (KIND, 4, 3, 2, Seen::Dropped),
            (KIND, 4, 0, 5, Seen::Dropped),
            (KIND, 0, 1, 0, Seen::Dropped),
            (KIND, 4, 0, 0, Seen::Dropped),
            (KIND, 4, 4, 0, Seen::Dropped),
            (KIND, 0, 0, 0, Seen::Kept),
            (KIND, 4, 2, 2, Seen::Kept),
            (CLIENT_HELLO, 0, 0, 0, Seen::Dropped),
            (CLIENT_HELLO, 1, 0, 1, Seen::Kept),
        ] {
            let bytes = vec![0; len];
            assert_eq!(
                take(kind, total, offset, &bytes),
                Ok(seen),
                "type {kind}: {len} at {offset} of {total}"
            );
        }
    }

    #[test]
    fn messages_come_out_in_order() {
        let mut parts = Reassembly::new(1000);
        assert!(parts.is_unused());
        for (seq, offset, body) in [(2, 0, &b"third"[..]), (1, 3, b"ond"), (0, 0, b"first")] {
            let total = if seq == 1 { 6 } else { body.len() };
            assert_eq!(
                parts.insert(0, &fragment(seq, total, offset, body)),
                Ok(Seen::Kept)
            );
        }
        assert!(!parts.is_unused());
        assert_eq!(&*parts.accept().body, b"first");
        assert!(!parts.is_unused());
        assert!(parts.peek().is_none());
        // It overlaps with what has come.
        let start = fragment(1, 6, 0, b"seco");
        assert_eq!(parts.insert(0, &start), Ok(Seen::Kept));
        let message = parts.peek().expect("it is whole");
        assert_eq!((message.kind, message.seq), (KIND, 1));
        assert_eq!(&*parts.accept().body, b"second");
        assert_eq!(&*parts.accept().body, b"third");
        assert!(parts.peek().is_none());
        assert_eq!(parts.insert(0, &start), Ok(Seen::Old));
        assert!(parts.awaits(3));
    }

    #[test]
    fn a_gap_is_something_missing_before_what_has_come() {
        // What has come, whether the awaited message is not whole, and whether there is a gap.
        type Case<'a> = (&'a [Fragment<'a>], bool, bool);
        let cases: [Case; 8] = [
            (&[], false, false),
            (&[fragment(0, 4, 0, b"ab")], true, false),
            (&[fragment(0, 4, 2, b"cd")], true, true),
            (
                &[fragment(0, 4, 0, b"a"), fragment(0, 4, 2, b"c")],
                true,
                true,
            ),
            (&[whole(0, b"abcd")], false, false),
            (&[whole(1, b"abcd")], true, true),
            (&[fragment(0, 4, 0, b"ab"), whole(1, b"abcd")], true, true),
            (&[whole(0, b"abcd"), whole(2, b"abcd")], false, false),
        ];
        for (number, (fragments, is_incomplete, has_gap)) in cases.iter().enumerate() {
            let mut parts = Reassembly::new(1000);
            for fragment in *fragments {
                assert_eq!(parts.insert(2, fragment), Ok(Seen::Kept));
            }
            assert_eq!(parts.is_incomplete(), *is_incomplete, "case {number}");
            assert_eq!(parts.has_gap(), *has_gap, "case {number}");
        }
    }

    #[test]
    fn a_discarded_message_is_awaited_again() {
        let mut parts = Reassembly::new(1000);
        parts.insert(0, &whole(0, b"wrong")).expect("take it");
        parts.insert(0, &whole(1, b"next")).expect("take it");
        parts.discard();
        assert!(parts.peek().is_none());
        // Nothing to discard, so the next one stays.
        parts.discard();
        parts.insert(0, &whole(0, b"right")).expect("take it");
        assert_eq!(&*parts.accept().body, b"right");
        assert_eq!(&*parts.accept().body, b"next");
    }

    #[test]
    fn a_message_far_ahead_is_dropped() {
        let mut parts = Reassembly::new(100_000);
        parts.start_at(2);
        assert_eq!(parts.insert(0, &whole(1, b"a")), Ok(Seen::Old));
        assert_eq!(parts.insert(0, &whole(11, b"a")), Ok(Seen::Dropped));
        assert_eq!(parts.insert(0, &whole(10, b"a")), Ok(Seen::Kept));
        assert_eq!(numbers(&parts), [10]);
    }

    #[test]
    fn after_the_last_number_there_is_no_message() {
        let mut parts = Reassembly::new(1000);
        parts.start_at(u16::MAX);
        parts.insert(0, &whole(u16::MAX, b"last")).expect("take it");
        assert_eq!(&*parts.accept().body, b"last");
        for seq in [0, u16::MAX] {
            assert_eq!(parts.insert(0, &whole(seq, b"more")), Ok(Seen::Old));
        }
        assert!(parts.peek().is_none());
    }

    #[test]
    fn an_older_epoch_is_forgotten_and_refused() {
        let mut parts = Reassembly::new(1000);
        parts.insert(0, &whole(0, b"plain")).expect("take it");
        parts.raise(1);
        assert!(parts.peek().is_none());
        assert_eq!(parts.insert(0, &whole(0, b"plain")), Ok(Seen::Dropped));
        assert_eq!(parts.insert(1, &whole(0, b"protected")), Ok(Seen::Kept));
        assert_eq!(&*parts.accept().body, b"protected");
        // Of a message that was accepted, it still tells that the peer sends again.
        assert_eq!(parts.insert(0, &whole(0, b"plain")), Ok(Seen::Old));
    }

    /// Each contradicts `first`, of 6 bytes, in one thing.
    fn contradictions(first: &[u8; 6]) -> [Fragment<'_>; 3] {
        let mut kind = whole(0, first);
        kind.kind += 1;
        let total = fragment(0, 7, 0, first);
        [kind, total, whole(0, b"other!")]
    }

    #[test]
    fn in_epoch_0_the_newer_of_two_that_contradict_counts() {
        for (i, other) in contradictions(b"forged").iter().enumerate() {
            for came in [whole(0, b"forged"), fragment(0, 6, 1, b"orge")] {
                let mut parts = Reassembly::new(1000);
                parts.insert(0, &came).expect("take it");
                assert_eq!(parts.insert(0, other), Ok(Seen::Kept));
                let message = parts.peek();
                assert_eq!(message.is_some(), i != 1);
                if let Some(message) = message {
                    assert_eq!(message.kind, other.kind);
                    assert_eq!(&*message.body, other.bytes);
                }
            }
        }
    }

    #[test]
    fn under_keys_fragments_that_contradict_are_an_error() {
        for other in &contradictions(b"theirs") {
            for came in [whole(0, b"theirs"), fragment(0, 6, 1, b"heir")] {
                let mut parts = Reassembly::new(1000);
                parts.insert(1, &came).expect("take it");
                let error = UnexpectedMessageError::ContradictingFragments;
                assert_eq!(parts.insert(1, other), Err(Error::UnexpectedMessage(error)));
            }
        }
    }

    #[test]
    fn the_awaited_message_may_have_all_of_the_limit() {
        let body = [7; 400];
        for epoch in [0, 1] {
            let mut at_once = Reassembly::new(cost_of(400));
            assert_eq!(at_once.insert(epoch, &whole(0, &body)), Ok(Seen::Kept));
            assert_eq!(cost(&at_once), cost_of(400));

            // In parts it takes a map too, and that is known from its first part.
            let first = fragment(0, 400, 0, &body[..1]);
            let mut in_parts = Reassembly::new(cost_of(449));
            let seen = in_parts.insert(epoch, &first);
            match epoch {
                0 => assert_eq!(seen, Ok(Seen::Dropped)),
                _ => {
                    let error = UnexpectedMessageError::MessageTooLarge;
                    assert_eq!(seen, Err(Error::UnexpectedMessage(error)));
                }
            }
            let mut in_parts = Reassembly::new(cost_of(450));
            assert_eq!(in_parts.insert(epoch, &first), Ok(Seen::Kept));
            let rest = fragment(0, 400, 1, &body[1..]);
            assert_eq!(in_parts.insert(epoch, &rest), Ok(Seen::Kept));
            assert_eq!(&*in_parts.accept().body, body);
        }
    }

    #[test]
    fn a_message_ahead_that_can_never_fit_is_dropped() {
        for epoch in [0, 1] {
            let mut parts = Reassembly::new(1000);
            let first = fragment(1, 1000, 0, &[0; 10]);
            assert_eq!(parts.insert(epoch, &first), Ok(Seen::Dropped));
        }
    }

    #[test]
    fn in_epoch_0_the_furthest_message_makes_way() {
        let mut parts = Reassembly::new(2 * 3 * cost_of(100));
        let take = |parts: &mut Reassembly, seq, len| {
            let seen = parts.insert(0, &whole(seq, &vec![0; len]));
            (seen.expect("no error in epoch 0"), numbers(parts))
        };
        for seq in [5, 3, 4] {
            take(&mut parts, seq, 100);
        }
        assert_eq!(numbers(&parts), [3, 4, 5]);
        // Needed later than all others.
        assert_eq!(take(&mut parts, 6, 100).0, Seen::Dropped);
        // Too large with what is needed sooner. That costs no other its place.
        let too_large = 201 + size_of::<Part>();
        assert_eq!(
            take(&mut parts, 4, too_large),
            (Seen::Dropped, vec![3, 4, 5])
        );
        assert_eq!(take(&mut parts, 2, 100), (Seen::Kept, vec![2, 3, 4]));
        assert_eq!(take(&mut parts, 1, 101), (Seen::Kept, vec![1, 2]));

        // The awaited one has the other half, and takes from this one only when it needs more.
        let half = 3 * cost_of(100);
        let all_of_it = half - size_of::<Part>();
        assert_eq!(take(&mut parts, 0, all_of_it), (Seen::Kept, vec![0, 1, 2]));
        let (seen, left) = take(&mut parts, 0, all_of_it + cost_of(100));
        assert_eq!((seen, left), (Seen::Kept, vec![0, 1]));
        // And now there is less for those after it.
        assert_eq!(take(&mut parts, 2, 100), (Seen::Dropped, vec![0, 1]));
    }

    #[test]
    fn under_keys_nothing_that_was_kept_goes() {
        let mut parts = Reassembly::new(2 * 2 * cost_of(100));
        let body = vec![0; 1000];
        let take = |parts: &mut Reassembly, seq, len| parts.insert(1, &whole(seq, &body[..len]));
        for seq in [3, 4] {
            assert_eq!(take(&mut parts, seq, 100), Ok(Seen::Kept));
        }
        for seq in [1, 2, 5] {
            assert_eq!(take(&mut parts, seq, 1), Ok(Seen::Dropped));
        }
        // Not even for the awaited one, which has all of the limit beside them.
        let all_of_it = 4 * cost_of(100) - size_of::<Part>();
        assert_eq!(take(&mut parts, 0, all_of_it), Ok(Seen::Kept));
        assert_eq!(numbers(&parts), [0, 3, 4]);
    }

    #[test]
    fn a_message_takes_the_memory_that_counts() {
        let body = [7; 1000];
        let mut parts = Reassembly::new(10_000);
        for offset in (0..body.len()).step_by(37) {
            let bytes = &body[offset..body.len().min(offset + 37)];
            let fragment = fragment(0, body.len(), offset, bytes);
            assert_eq!(parts.insert(0, &fragment), Ok(Seen::Kept));
            let part = &parts.parts[0];
            let taken = part.message.body.memory() + part.have.capacity();
            // The buffer itself is in the part.
            let taken = taken - size_of::<Buf>();
            assert_eq!(size_of::<Part>() + taken, part.cost());
        }
        // The map is only for a message that is not whole.
        assert!(parts.peek().is_some());
        assert_eq!(cost(&parts), cost_of(body.len()));
    }

    /// Small numbers that look random, and are the same each time.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % limit as u64) as usize
        }

        /// Any part of a message with this many bytes, that is sound.
        fn cut(&mut self, total: usize) -> (usize, usize) {
            let offset = self.below(total);
            (offset, offset + 1 + self.below(total - offset))
        }
    }

    fn random_body(dice: &mut Dice) -> Vec<u8> {
        let len = 1 + dice.below(40);
        (0..len).map(|_| dice.below(256) as u8).collect()
    }

    /// The model has each byte apart, and forgets all of a message when something contradicts it.
    #[test]
    fn random_fragments_come_out_as_in_a_simple_model() {
        let mut messages = 0;
        for seed in 1..=200 {
            let mut dice = Dice(seed);
            // Two that contradict each other for each number, most often.
            let bodies: Vec<Vec<u8>> = (0..20).map(|_| random_body(&mut dice)).collect();
            let mut model: Vec<(usize, Vec<Option<u8>>)> = vec![(0, Vec::new()); 10];
            let mut parts = Reassembly::new(1 << 16);
            let mut awaited = 0;
            for _ in 0..1000 {
                let seq = dice.below(10);
                let which = 2 * seq + usize::from(dice.below(20) == 0);
                let body = &bodies[which];
                let (offset, end) = dice.cut(body.len());
                let seen = parts.insert(
                    0,
                    &fragment(seq as u16, body.len(), offset, &body[offset..end]),
                );
                if seq < awaited {
                    assert_eq!(seen, Ok(Seen::Old));
                } else if seq - awaited > 8 {
                    assert_eq!(seen, Ok(Seen::Dropped));
                } else {
                    assert_eq!(seen, Ok(Seen::Kept));
                    let new = &body[offset..end];
                    let (total, bytes) = &mut model[seq];
                    let mut both = bytes.iter().skip(offset).zip(new);
                    if *total != body.len() || both.any(|(old, new)| old.is_some_and(|b| b != *new))
                    {
                        (*total, *bytes) = (body.len(), vec![None; body.len()]);
                    }
                    for (byte, new) in bytes[offset..end].iter_mut().zip(new) {
                        *byte = Some(*new);
                    }
                }
                // Not at once, so that whole ones wait as well.
                while awaited < 10 && dice.below(3) == 0 {
                    let (_, bytes) = &model[awaited];
                    let whole: Option<Vec<u8>> = bytes.iter().copied().collect();
                    let whole = whole.filter(|bytes| !bytes.is_empty());
                    let message = parts.peek().map(|message| message.body.to_vec());
                    assert_eq!(message, whole, "seed {seed}, message {awaited}");
                    if whole.is_none() {
                        break;
                    }
                    parts.accept();
                    awaited += 1;
                    messages += 1;
                }
            }
        }
        assert!(messages > 1000, "only {messages} messages");
    }

    /// A flight that is cut anew each time gets through, and what waits stays within the limit.
    #[test]
    fn a_flight_gets_through_with_forged_fragments_and_little_memory() {
        for seed in 1..=200 {
            let mut dice = Dice(seed);
            let flight: Vec<Vec<u8>> = (0..5).map(|_| random_body(&mut dice)).collect();
            let limit = cost_of(40 + 5) + dice.below(3 * cost_of(40));
            let mut parts = Reassembly::new(limit);
            let mut got = Vec::new();
            for _ in 0..200 {
                for (seq, body) in flight.iter().enumerate() {
                    // Never the last byte, as it would be taken for the message once it is whole.
                    let (offset, end) = dice.cut(40);
                    let forged = [0xff; 40];
                    let forged = &forged[offset..end];
                    let forged = fragment(dice.below(12) as u16, 41, offset, forged);
                    parts.insert(0, &forged).expect("no error in epoch 0");
                    let mut at = 0;
                    while at < body.len() {
                        let end = at + 1 + dice.below(body.len() - at);
                        let own = fragment(seq as u16, body.len(), at, &body[at..end]);
                        parts.insert(0, &own).expect("no error in epoch 0");
                        assert!(cost(&parts) <= limit);
                        at = end;
                    }
                    while parts.peek().is_some() {
                        got.push(parts.accept().body.to_vec());
                    }
                }
            }
            assert_eq!(got, flight, "seed {seed}");
        }
    }
}
