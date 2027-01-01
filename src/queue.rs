//! The datagrams that wait to be sent, and how our flight goes into them.

use alloc::collections::VecDeque;
use core::fmt;
use core::ops::{Deref, DerefMut};

use crate::buffer::{Buf, BufferPool, ToBuf};
use crate::flight::{Flight, Piece};
use crate::records::Records;
use crate::rng::SeededRng;
use crate::types::Sequence;
use crate::{Config, Error};

/// How often a flight goes again in datagrams of the MTU, before it goes in smaller ones (RFC 6347,
/// section 4.1.1.1, and RFC 9147, section 4.4).
const RESENDS_WITH_MTU: u32 = 2;

/// The size of the smaller ones. Every host takes an IPv4 packet of 576 bytes (RFC 791, section 3.1).
/// Of these, the IP header takes up to 60 and that of UDP takes 8.
const SMALL_DATAGRAM: usize = 508;

/// `Debug` shows how much there is, and nothing of the content.
pub struct QueueTx {
    datagrams: VecDeque<Buf>,
    /// Whether our flight goes in smaller datagrams.
    is_small: bool,
    /// How often our flight went again.
    resends: u32,
    begins_datagram: bool,
}

impl QueueTx {
    pub fn new() -> Self {
        QueueTx {
            datagrams: VecDeque::new(),
            is_small: false,
            resends: 0,
            begins_datagram: false,
        }
    }

    /// The next record does not go in a datagram that waits already.
    pub fn begin_datagram(&mut self) {
        self.begins_datagram = true;
    }

    /// How many bytes the last datagram has room for, if one more record may go in it.
    ///
    /// It may have a part of our flight. So while that goes in smaller datagrams, nothing else fills one up
    /// beyond their size.
    pub fn room(&self, config: &Config) -> Option<usize> {
        let last = self.back().filter(|_| !self.begins_datagram)?;
        Some(self.most(config).saturating_sub(last.len()))
    }

    /// The size up to which records go in one datagram.
    fn most(&self, config: &Config) -> usize {
        match self.is_small {
            true => SMALL_DATAGRAM,
            false => config.mtu(),
        }
    }

    /// Add a datagram, which may get more records.
    pub fn push(&mut self, datagram: Buf) {
        self.datagrams.push_back(datagram);
        self.begins_datagram = false;
    }

    /// Add a record that no timer sends again. Before there is a handshake nothing but such answers waits, and
    /// they share a datagram if there is room. Without any room it is like one that is lost.
    pub fn push_answer(&mut self, answer: &[u8], config: &Config) {
        let fits = self.room(config).is_some_and(|room| answer.len() <= room);
        if let Some(last) = self.back_mut().filter(|_| fits) {
            last.extend_from_slice(answer);
        } else if self.len() < config.max_queue_tx() {
            self.push(answer.to_buf());
        }
    }

    /// The next flight is another one. Those before it have gone again this often since the last that went only once:
    /// the path is the same, so these count as if they were of this one.
    pub fn begin_flight(&mut self, resends: u32, config: &Config) {
        self.resends = resends;
        self.is_small = resends > RESENDS_WITH_MTU && config.mtu() > SMALL_DATAGRAM;
    }

    /// A flight goes again as it got no answer, from the third time on in smaller datagrams.
    pub fn count_resend(&mut self, config: &Config, can_be_smaller: bool) {
        if self.resends == RESENDS_WITH_MTU && can_be_smaller {
            self.is_small = config.mtu() > SMALL_DATAGRAM;
        }
        self.resends = self.resends.saturating_add(1);
    }

    /// Make the datagrams with what is due of a flight. After an error the rest is still due.
    pub fn send(
        &mut self,
        flight: &mut Flight,
        records: &mut Records,
        config: &Config,
        rng: &mut SeededRng,
        pool: &mut BufferPool,
        sent: &mut dyn FnMut(Sequence, Piece),
    ) -> Result<(), Error> {
        let (waiting, begins_datagram) = (self.len(), self.begins_datagram);
        let mut result = self.fill(flight, records, config, rng, pool, sent);
        if result == Err(Error::TransmitQueueFull) && self.is_small {
            // It has more of the smaller datagrams than may wait.
            self.is_small = false;
            self.truncate(waiting);
            self.begins_datagram = begins_datagram;
            flight.send_again();
            result = self.fill(flight, records, config, rng, pool, sent);
        }
        result
    }

    fn fill(
        &mut self,
        flight: &mut Flight,
        records: &mut Records,
        config: &Config,
        rng: &mut SeededRng,
        pool: &mut BufferPool,
        sent: &mut dyn FnMut(Sequence, Piece),
    ) -> Result<(), Error> {
        let most = self.most(config);
        // The last datagram may have room for more.
        let mut last = match self.begins_datagram {
            true => None,
            false => self.pop_back(),
        };
        while flight.is_due() {
            let mut datagram = match last.take() {
                Some(last) => last,
                None if self.len() < config.max_queue_tx() => pool.pop(),
                None => return Err(self.full(config)),
            };
            let filled = flight.fill(records, most, rng, &mut datagram, &mut *sent);
            if !datagram.is_empty() {
                self.push(datagram);
            }
            filled?;
        }
        if let Some(last) = last {
            self.push(last);
        }
        Ok(())
    }

    /// The error when nothing more may wait.
    pub fn full(&self, config: &Config) -> Error {
        warn!(
            "Transmit queue full (max {}): {:?}",
            config.max_queue_tx(),
            self
        );
        Error::TransmitQueueFull
    }
}

impl Deref for QueueTx {
    type Target = VecDeque<Buf>;

    fn deref(&self) -> &Self::Target {
        &self.datagrams
    }
}

impl DerefMut for QueueTx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.datagrams
    }
}

impl fmt::Debug for QueueTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_bytes: usize = self.iter().map(|datagram| datagram.len()).sum();
        f.debug_struct("QueueTx")
            .field("datagrams", &self.len())
            .field("total_bytes", &total_bytes)
            .finish()
    }
}
