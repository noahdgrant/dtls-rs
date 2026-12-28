//! An endpoint whose flights come in other fragments once the largest datagram has changed.

use std::collections::VecDeque;
use std::time::Duration;

use super::{Endpoint, HANDSHAKE, HANDSHAKE_HEADER, RECORD_HEADER, u24};

/// dtls-rs sends a flight again in the same pieces, as it keeps the size of its datagrams. This cuts
/// the handshake messages of DTLS 1.2 that are not encrypted yet into other pieces, as a peer does
/// that has learned of a smaller limit (RFC 6347, section 4.1.1.1).
///
/// A record gets a new sequence number, as one that is really sent again has too. Only for DTLS 1.2:
/// in 1.3 an acknowledgement names the records.
pub struct Refragment<E> {
    inner: E,
    mtu: usize,
    datagrams: VecDeque<Vec<u8>>,
    sequence_number: u64,
}

impl<E: Endpoint> Refragment<E> {
    pub fn new(inner: E, mtu: u16) -> Self {
        Refragment {
            inner,
            mtu: mtu.into(),
            datagrams: VecDeque::new(),
            sequence_number: 0,
        }
    }

    /// Cut the datagrams that the endpoint has sent at one time anew.
    fn refragment(&mut self) {
        let mut current = Vec::new();
        while let Some(datagram) = self.inner.poll_datagram() {
            for mut record in self.records(&datagram) {
                if !current.is_empty() && current.len() + record.len() > self.mtu {
                    self.datagrams.push_back(std::mem::take(&mut current));
                }
                current.append(&mut record);
            }
        }
        if !current.is_empty() {
            self.datagrams.push_back(current);
        }
    }

    fn records(&mut self, mut datagram: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while !datagram.is_empty() {
            let len = usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
            let (record, rest) = datagram.split_at(RECORD_HEADER + len);
            datagram = rest;
            let (header, body) = record.split_at(RECORD_HEADER);
            let is_encrypted = header[3..5] != [0, 0];
            if is_encrypted {
                out.push(record.to_vec());
            } else if header[0] == HANDSHAKE {
                for fragment in self.fragments(body) {
                    out.push(self.record(header, &fragment));
                }
            } else {
                out.push(self.record(header, body));
            }
        }
        out
    }

    /// The handshake messages of a record in pieces that fit.
    fn fragments(&self, mut body: &[u8]) -> Vec<Vec<u8>> {
        let room = self.mtu - RECORD_HEADER - HANDSHAKE_HEADER;
        let mut out = Vec::new();
        while !body.is_empty() {
            let (header, rest) = body.split_at(HANDSHAKE_HEADER);
            let offset = u24(&header[6..9]);
            let (content, rest) = rest.split_at(u24(&header[9..12]));
            body = rest;
            let mut start = 0;
            loop {
                let end = content.len().min(start + room);
                let mut fragment = header[..6].to_vec();
                fragment.extend(&((offset + start) as u32).to_be_bytes()[1..]);
                fragment.extend(&((end - start) as u32).to_be_bytes()[1..]);
                fragment.extend(&content[start..end]);
                out.push(fragment);
                start = end;
                if start == content.len() {
                    break;
                }
            }
        }
        out
    }

    fn record(&mut self, header: &[u8], body: &[u8]) -> Vec<u8> {
        let number = self.sequence_number.to_be_bytes();
        self.sequence_number += 1;
        let len = (body.len() as u16).to_be_bytes();
        // The type and the version, epoch 0, and the sequence number in 48 bits.
        [&header[..3], &[0, 0], &number[2..], &len, body].concat()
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
