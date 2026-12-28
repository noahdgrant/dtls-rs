//! An endpoint whose flights come in other fragments once the largest datagram has changed.

use std::collections::VecDeque;
use std::time::Duration;

use super::{Endpoint, HANDSHAKE, HANDSHAKE_HEADER, RECORD_HEADER, messages, u24};

/// dtls-rs sends a flight again in the same pieces, as it keeps the size of its datagrams. This puts
/// the handshake messages of DTLS 1.2 that are not encrypted together and cuts them anew, as a peer
/// does that has learned of a smaller limit (RFC 6347, section 4.1.1.1).
///
/// A record gets a new sequence number, as one that is really sent again has too. In DTLS 1.3 this is
/// only for a client, whose hellos are not encrypted: an acknowledgement names the records of a server.
pub struct Refragment<E> {
    inner: E,
    mtu: usize,
    packing: Packing,
    datagrams: VecDeque<Vec<u8>>,
    sequence_number: u64,
}

/// How messages go into records, and records into datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packing {
    /// A record for each part, which is as large as a datagram allows.
    Usual,
    /// As many messages in a record as fit (RFC 6347, section 4.2.3).
    FullRecords,
    /// Parts of at most this many bytes, and as many records in a datagram as fit.
    SmallParts(usize),
}

enum Piece {
    /// All of a message that was sent at one time, or a part of it: the header, where it starts, and
    /// the content.
    Message(Vec<u8>, usize, Vec<u8>),
    /// The header and the body of a record that is not encrypted.
    Plain(Vec<u8>, Vec<u8>),
    Encrypted(Vec<u8>),
}

impl<E: Endpoint> Refragment<E> {
    pub fn new(inner: E, mtu: u16, packing: Packing) -> Self {
        Refragment {
            inner,
            mtu: mtu.into(),
            packing,
            datagrams: VecDeque::new(),
            sequence_number: 0,
        }
    }

    /// Cut what the endpoint has sent at one time anew.
    fn refragment(&mut self) {
        let mut pieces = Vec::new();
        while let Some(datagram) = self.inner.poll_datagram() {
            take_apart(&datagram, &mut pieces);
        }
        let mut current = Vec::new();
        for record in self.records(pieces) {
            if !current.is_empty() && current.len() + record.len() > self.mtu {
                self.datagrams.push_back(std::mem::take(&mut current));
            }
            current.extend(record);
        }
        if !current.is_empty() {
            self.datagrams.push_back(current);
        }
    }

    fn records(&mut self, pieces: Vec<Piece>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        // The messages of a record that has room for more.
        let mut open = Vec::new();
        let room = self.mtu - RECORD_HEADER;
        for piece in pieces {
            let (header, start, content) = match piece {
                Piece::Message(header, start, content) => (header, start, content),
                Piece::Plain(header, body) => {
                    self.close(&mut open, &mut out);
                    out.push(self.record(&header, &body));
                    continue;
                }
                Piece::Encrypted(record) => {
                    self.close(&mut open, &mut out);
                    out.push(record);
                    continue;
                }
            };
            for part in self.parts(&header, start, &content) {
                let is_full = open.len() + part.len() > room;
                if is_full || self.packing != Packing::FullRecords {
                    self.close(&mut open, &mut out);
                }
                open.extend(part);
            }
        }
        self.close(&mut open, &mut out);
        out
    }

    /// Make a record of the messages in `open`.
    fn close(&mut self, open: &mut Vec<u8>, out: &mut Vec<Vec<u8>>) {
        if !open.is_empty() {
            // DTLS 1.2.
            let header = [HANDSHAKE, 0xfe, 0xfd];
            out.push(self.record(&header, &std::mem::take(open)));
        }
    }

    /// A message in parts that fit, each with its header.
    fn parts(&self, header: &[u8], start: usize, content: &[u8]) -> Vec<Vec<u8>> {
        let mut room = self.mtu - RECORD_HEADER - HANDSHAKE_HEADER;
        if let Packing::SmallParts(largest) = self.packing {
            room = room.min(largest);
        }
        let part = |(number, part): (usize, &[u8])| {
            let mut out = header[..6].to_vec();
            out.extend(&((start + number * room) as u32).to_be_bytes()[1..]);
            out.extend(&(part.len() as u32).to_be_bytes()[1..]);
            out.extend(part);
            out
        };
        if content.is_empty() {
            return vec![part((0, content))];
        }
        content.chunks(room).enumerate().map(part).collect()
    }

    fn record(&mut self, header: &[u8], body: &[u8]) -> Vec<u8> {
        let number = self.sequence_number.to_be_bytes();
        self.sequence_number += 1;
        let len = (body.len() as u16).to_be_bytes();
        // The type and the version, epoch 0, and the sequence number in 48 bits.
        [&header[..3], &[0, 0], &number[2..], &len, body].concat()
    }
}

/// Add what is in a datagram. A part that goes on where the last one ended is joined to it.
fn take_apart(mut datagram: &[u8], pieces: &mut Vec<Piece>) {
    while !datagram.is_empty() {
        // A record of DTLS 1.3 that is encrypted (RFC 9147, section 4).
        if datagram[0] >> 5 == 1 {
            pieces.push(Piece::Encrypted(datagram.to_vec()));
            return;
        }
        let len = usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
        let (record, rest) = datagram.split_at(RECORD_HEADER + len);
        datagram = rest;
        let (header, body) = record.split_at(RECORD_HEADER);
        let is_encrypted = header[3..5] != [0, 0];
        if is_encrypted {
            pieces.push(Piece::Encrypted(record.to_vec()));
            continue;
        }
        if header[0] != HANDSHAKE {
            pieces.push(Piece::Plain(header.to_vec(), body.to_vec()));
            continue;
        }
        for (header, content) in messages(body) {
            let offset = u24(&header[6..9]);
            // The type, the length and the number of the message.
            if let Some(Piece::Message(last, start, before)) = pieces.last_mut()
                && last[..6] == header[..6]
                && *start + before.len() == offset
                && offset > 0
            {
                before.extend(content);
            } else {
                pieces.push(Piece::Message(header.to_vec(), offset, content.to_vec()));
            }
        }
    }
}

impl<E: Endpoint> Endpoint for Refragment<E> {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String> {
        let handled = self.inner.handle_datagram(now, datagram);
        self.refragment();
        handled
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), String> {
        let handled = self.inner.handle_timeout(now);
        self.refragment();
        handled
    }

    fn deadline(&self) -> Option<Duration> {
        self.inner.deadline()
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop_front()
    }

    fn set_mtu(&mut self, mtu: u16) {
        self.mtu = mtu.into();
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    fn send(&mut self, now: Duration, data: &[u8]) -> Result<(), String> {
        let sent = self.inner.send(now, data);
        self.refragment();
        sent
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        self.inner.received()
    }
}
