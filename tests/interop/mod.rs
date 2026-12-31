//! Two endpoints and a link between them that loses, repeats, delays and reorders datagrams.
//!
//! The link has its own time and takes its faults from a seed. A test that fails names the seed and
//! the way round. `INTEROP_SEEDS=1000` tries more seeds than usual, and `INTEROP_FIRST_SEED` has it
//! start elsewhere, so both together repeat one seed. With `INTEROP_TRACE=1` and `--nocapture` each datagram
//! is shown.
//!
//! `scenarios` says what each peer goes through, and what a known failure is.
//!
//! OpenSSL and wolfSSL cannot be in one binary, so each peer has its own, with this module.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::time::Duration;

pub mod alerts;
pub mod dtls_rs_endpoint;
pub mod first_hello;
pub mod refragment;
pub mod scenarios;
mod trace;
pub mod verify_requests;

/// No handshake takes this long with a link that gets better after a while.
const TOO_LONG: Duration = Duration::from_secs(600);

/// The faults of a seed end by then. Each wait for an answer is twice as long as the one before, so a few
/// losses in a row take minutes. A server of DTLS 1.2 may end its answers to a Finished that comes again
/// after 4 minutes (RFC 6347, section 4.2.4), and with no answer no client can complete.
const FAULTS_END: Duration = Duration::from_secs(60);

/// No handshake with its data takes this many datagrams. An endpoint that answers each datagram at once
/// would go on without end, as the time of the link hardly moves.
const TOO_MANY: usize = 2000;

/// Nor does a test take this many steps. An endpoint whose deadline stays in the past would go on
/// without end.
const TOO_MANY_STEPS: usize = 20_000;

/// The largest datagram for data, once the handshake is complete.
const DATA_MTU: u16 = 1150;

/// How long a datagram travels, unless the faults say otherwise.
const TRAVEL: Duration = Duration::from_millis(10);

/// The type of a record with handshake messages.
const HANDSHAKE: u8 = 22;

/// The headers of a record and of a handshake message (RFC 6347, sections 4.1 and 4.2.2).
const RECORD_HEADER: usize = 13;
const HANDSHAKE_HEADER: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    Client,
    Server,
}

/// How the two know each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// `TLS_PSK_WITH_AES_128_CCM_8`.
    Psk,
    /// Both show one (RFC 7250), with `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`.
    RawPublicKey,
    /// Both show one, with `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`.
    Certificate,
    /// DTLS 1.3, where both show a certificate. The hello of dtls-rs has a key share for
    /// X25519MLKEM768, and does not fit in one datagram.
    Certificate13,
    /// The same with X25519, so that the hello fits.
    Certificate13SmallHello,
    /// The same, and the server asks for another hello (RFC 8446, section 4.1.4).
    Certificate13Retry,
}

/// What an endpoint is made of.
#[derive(Debug, Clone, Copy)]
pub struct Setup {
    pub side: Side,
    pub auth: Auth,
    /// The largest datagram to begin with.
    pub mtu: u16,
    pub seed: u64,
}

/// A certificate, its private key in PKCS #8, and its public key, in DER.
///
/// They are for these tests only. The certificate of the server does not fit in one datagram.
pub struct Identity {
    pub certificate: &'static [u8],
    pub private_key: &'static [u8],
    pub public_key: &'static [u8],
}

pub const PSK_IDENTITY: &str = "device-01";
pub const PSK: &[u8] = b"a key for the tests";

/// A client or a server, of any implementation. It gets the time of the link in each call.
pub trait Endpoint {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String>;

    /// The time of `deadline` has come. The first call starts a client.
    fn handle_timeout(&mut self, now: Duration) -> Result<(), String>;

    fn deadline(&self) -> Option<Duration>;

    fn poll_datagram(&mut self) -> Option<Vec<u8>>;

    /// Send no larger datagrams from now on, also when a flight is sent again.
    fn set_mtu(&mut self, mtu: u16);

    fn is_connected(&self) -> bool;

    fn send(&mut self, now: Duration, data: &[u8]) -> Result<(), String>;

    /// What has arrived since the last call, one entry for each record.
    fn received(&mut self) -> Vec<Vec<u8>>;
}

/// What goes wrong on the way.
#[derive(Debug, Clone, Default)]
pub struct Faults {
    /// The datagrams that get lost: the sender, and the number of the datagram, from 0.
    pub lost: Vec<(Side, usize)>,
    /// How long all datagrams travel, in place of `TRAVEL`.
    pub travel: Option<Duration>,
    /// The datagrams that travel longer, and how long.
    pub late: Vec<(Side, usize, Duration)>,
    /// A HelloVerifyRequest of nobody arrives at the client this long after it has sent its datagram
    /// with this number. Each has another cookie.
    pub forged: Vec<(usize, Duration)>,
    /// Once the two have sent this many datagrams, this is the largest that they send.
    pub mtu: Option<(usize, u16)>,
    /// From this datagram of this side on, all get lost until it is connected.
    pub silent: Option<(Side, usize)>,
    /// Faults that come from a seed.
    pub random: Option<RandomFaults>,
}

#[derive(Debug, Clone)]
pub struct RandomFaults {
    random: Random,
    /// The link has faults for this many datagrams, or until `FAULTS_END`, and none afterwards. So an
    /// endpoint that gives up has no excuse.
    remaining: usize,
}

/// SplitMix64.
#[derive(Debug, Clone)]
pub struct Random(u64);

/// What has happened on the way during the handshake, for a test to see that it tests something.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub lost: usize,
    /// The largest number of handshake messages in a record, and of records in a datagram. Neither
    /// counts what is encrypted.
    pub messages_in_a_record: usize,
    pub records_in_a_datagram: usize,
    /// How often a HelloRetryRequest was sent.
    pub retries: usize,
    /// The parts in which each message has come, by sender and number, where it is not encrypted.
    fragments: BTreeMap<(Side, usize), BTreeSet<(usize, usize)>>,
}

pub struct Link {
    client: Box<dyn Endpoint>,
    server: Box<dyn Endpoint>,
    faults: Faults,
    now: Duration,
    travelling: Vec<Travelling>,
    /// How many datagrams each side has sent.
    sent: [usize; 2],
    /// Those that never arrive.
    lost: BTreeSet<(Side, usize)>,
    pub seen: Seen,
    is_traced: bool,
}

struct Travelling {
    arrives: Duration,
    /// Those that arrive at the same time arrive in this order.
    order: usize,
    to: Side,
    datagram: Vec<u8>,
}

impl Auth {
    pub fn is_13(self) -> bool {
        matches!(
            self,
            Auth::Certificate13 | Auth::Certificate13SmallHello | Auth::Certificate13Retry
        )
    }
}

impl Side {
    pub const BOTH: [Side; 2] = [Side::Client, Side::Server];

    pub fn other(self) -> Side {
        match self {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        }
    }

    pub fn identity(self) -> Identity {
        match self {
            Side::Client => Identity {
                certificate: include_bytes!("identity/client.cert.der"),
                private_key: include_bytes!("identity/client.key.der"),
                public_key: include_bytes!("identity/client.public.der"),
            },
            Side::Server => Identity {
                certificate: include_bytes!("identity/server.cert.der"),
                private_key: include_bytes!("identity/server.key.der"),
                public_key: include_bytes!("identity/server.public.der"),
            },
        }
    }
}

impl Faults {
    /// The faults of a seed, with datagrams that stay as large as they are.
    pub fn from_seed(seed: u64) -> Self {
        let random = Random(seed);
        Faults {
            random: Some(RandomFaults {
                random,
                remaining: 25,
            }),
            ..Faults::default()
        }
    }

    /// The faults of a seed. During the handshake the largest datagram changes.
    pub fn from_seed_with_other_mtu(seed: u64, sizes: Range<u16>) -> Self {
        let mut faults = Self::from_seed(seed);
        // Any other sequence than that of the faults.
        let mut random = Random(!seed);
        let after = random.below(16) as usize;
        faults.mtu = Some((after, sizes.start + random.below(sizes.len() as u64) as u16));
        faults
    }

    /// When the copies of a datagram arrive, counted from now. None if it is lost.
    fn delays(&mut self, now: Duration, from: Side, number: usize) -> Vec<Duration> {
        if self.lost.contains(&(from, number)) {
            return Vec::new();
        }
        let mut late = self.late.iter();
        if let Some((_, _, delay)) = late.find(|late| (late.0, late.1) == (from, number)) {
            return vec![*delay];
        }
        let random = self.random.as_mut();
        let Some(faults) = random.filter(|faults| faults.remaining > 0 && now < FAULTS_END) else {
            return vec![self.travel.unwrap_or(TRAVEL)];
        };
        faults.remaining -= 1;
        let copies = match faults.random.below(100) {
            0..25 => 0,
            25..40 => 2,
            _ => 1,
        };
        let delay = |_| match faults.random.below(100) {
            // Later than the other side waits.
            0..5 => Duration::from_millis(1000 + faults.random.below(1500)),
            // Behind others.
            5..35 => Duration::from_millis(10 + faults.random.below(100)),
            _ => TRAVEL,
        };
        (0..copies).map(delay).collect()
    }
}

impl Seen {
    /// Whether a message was sent again in other parts than before.
    pub fn is_cut_anew(&self) -> bool {
        self.fragments.values().any(|parts| {
            // They are in order of their start.
            let pairs = parts.iter().zip(parts.iter().skip(1));
            pairs.into_iter().any(|(first, next)| next.0 < first.1)
        })
    }

    /// In how many parts a message has come that is not encrypted.
    pub fn parts(&self, from: Side, number: usize) -> usize {
        self.fragments.get(&(from, number)).map_or(0, BTreeSet::len)
    }

    fn add(&mut self, from: Side, datagram: &[u8]) {
        let mut records = 0;
        for (header, body) in plain_records(datagram) {
            records += 1;
            if header[0] != HANDSHAKE {
                continue;
            }
            let messages = messages(body);
            self.messages_in_a_record = self.messages_in_a_record.max(messages.len());
            for (header, content) in messages {
                self.retries += usize::from(is_retry(header[0], content));
                let number = u24(&header[4..6]);
                let start = u24(&header[6..9]);
                let parts = self.fragments.entry((from, number)).or_default();
                parts.insert((start, start + content.len()));
            }
        }
        self.records_in_a_datagram = self.records_in_a_datagram.max(records);
    }
}

/// A ServerHello with the random of a HelloRetryRequest (RFC 8446, section 4.1.3).
fn is_retry(kind: u8, content: &[u8]) -> bool {
    kind == 2 && content.len() > 34 && content[2..10] == *b"\xcf\x21\xad\x74\xe5\x9a\x61\x11"
}

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut out = self.0;
        out = (out ^ (out >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        out = (out ^ (out >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out ^ (out >> 31)
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }
}

impl Link {
    pub fn new(client: Box<dyn Endpoint>, server: Box<dyn Endpoint>, faults: Faults) -> Self {
        Link {
            client,
            server,
            faults,
            now: Duration::ZERO,
            travelling: Vec::new(),
            sent: [0; 2],
            lost: BTreeSet::new(),
            seen: Seen::default(),
            is_traced: std::env::var_os("INTEROP_TRACE").is_some(),
        }
    }

    /// Do the handshake. The error says why it does not complete.
    pub fn handshake(&mut self) -> Result<(), String> {
        for side in Side::BOTH {
            let now = self.now;
            let started = self.endpoint(side).handle_timeout(now);
            started.map_err(|e| format!("{side:?} at the start: {e}"))?;
        }
        self.run_until(|link| link.client.is_connected() && link.server.is_connected())
    }

    /// Send data both ways at once. All that the link does not lose has to arrive once, and unchanged.
    pub fn exchange_data(&mut self) -> Result<(), String> {
        self.run_until(|link| link.travelling.is_empty())?;
        self.faults.mtu = None;
        for side in Side::BOTH {
            self.endpoint(side).set_mtu(DATA_MTU);
            self.endpoint(side).received();
        }

        let mut expected = [Vec::new(), Vec::new()];
        for number in 0..10 {
            for side in Side::BOTH {
                let data = format!("{side:?} says {number}").repeat(1 + number * 2);
                let now = self.now;
                let sent = self.endpoint(side).send(now, data.as_bytes());
                sent.map_err(|e| format!("{side:?} sends: {e}"))?;
                let first = self.sent[side as usize];
                self.take_datagrams();
                if self.sent[side as usize] != first + 1 {
                    return Err(format!("{side:?} did not send one datagram"));
                }
                if !self.lost.contains(&(side, first)) {
                    expected[side.other() as usize].push(data.into_bytes());
                }
            }
        }

        self.run_until(|link| link.travelling.is_empty())?;
        for side in Side::BOTH {
            let mut received = self.endpoint(side).received();
            received.sort();
            expected[side as usize].sort();
            if received != expected[side as usize] {
                let (got, of) = (received.len(), expected[side as usize].len());
                return Err(format!("{side:?} has {got} of {of} messages, or others"));
            }
        }
        Ok(())
    }

    pub fn endpoint(&mut self, side: Side) -> &mut dyn Endpoint {
        match side {
            Side::Client => &mut *self.client,
            Side::Server => &mut *self.server,
        }
    }

    fn run_until(&mut self, done: impl Fn(&Self) -> bool) -> Result<(), String> {
        for _ in 0..TOO_MANY_STEPS {
            self.take_datagrams();
            if done(self) {
                return Ok(());
            }
            if self.sent.iter().sum::<usize>() > TOO_MANY {
                return Err(format!("the datagrams do not end, {}", self.state()));
            }
            let arrives = self.travelling.iter().map(|datagram| datagram.arrives);
            let deadlines = [self.client.deadline(), self.server.deadline()];
            let next = arrives.chain(deadlines.into_iter().flatten()).min();
            let Some(next) = next.filter(|next| *next < TOO_LONG) else {
                return Err(format!("nothing more happens, {}", self.state()));
            };
            self.now = self.now.max(next);
            self.step()
                .map_err(|e| format!("{e}, at {:?}, {}", self.now, self.state()))?;
        }
        Err(format!("the steps do not end, {}", self.state()))
    }

    /// Give the endpoints one datagram that has arrived, or else the time.
    fn step(&mut self) -> Result<(), String> {
        let now = self.now;
        let due = self.travelling.iter().enumerate();
        let due = due.filter(|(_, datagram)| datagram.arrives <= now);
        let first = due.min_by_key(|(_, datagram)| (datagram.arrives, datagram.order));
        if let Some((index, _)) = first {
            let Travelling { to, datagram, .. } = self.travelling.remove(index);
            let handled = self.endpoint(to).handle_datagram(now, &datagram);
            return handled.map_err(|e| format!("{to:?} takes a datagram: {e}"));
        }
        for side in Side::BOTH {
            let endpoint = self.endpoint(side);
            if endpoint.deadline().is_some_and(|deadline| deadline <= now) {
                let handled = endpoint.handle_timeout(now);
                handled.map_err(|e| format!("{side:?} waits: {e}"))?;
            }
        }
        Ok(())
    }

    /// Put what the endpoints have sent on the way.
    fn take_datagrams(&mut self) {
        for from in Side::BOTH {
            while let Some(datagram) = self.endpoint(from).poll_datagram() {
                let number = self.sent[from as usize];
                self.sent[from as usize] += 1;
                let is_connected = self.client.is_connected() && self.server.is_connected();
                let is_silent = self.is_silent(from, number);
                let delays = match is_silent {
                    true => Vec::new(),
                    false => self.faults.delays(self.now, from, number),
                };
                if !is_connected {
                    self.seen.add(from, &datagram);
                    self.seen.lost += usize::from(delays.is_empty());
                }
                if self.is_traced {
                    let (now, content) = (self.now, trace::describe(&datagram));
                    println!("{now:?} {from:?} {number}, arrives after {delays:?}: {content}");
                }
                if delays.is_empty() {
                    self.lost.insert((from, number));
                }
                if from == Side::Client {
                    self.forge_after(number);
                }
                for delay in delays {
                    self.travelling.push(Travelling {
                        arrives: self.now + delay,
                        order: self.sent.iter().sum(),
                        to: from.other(),
                        datagram: datagram.clone(),
                    });
                }
            }
        }
        if let Some((after, mtu)) = self.faults.mtu
            && self.sent.iter().sum::<usize>() >= after
        {
            self.faults.mtu = None;
            for side in Side::BOTH {
                self.endpoint(side).set_mtu(mtu);
            }
        }
    }

    fn forge_after(&mut self, number: usize) {
        for (index, (after, delay)) in self.faults.forged.iter().enumerate() {
            if *after == number {
                self.travelling.push(Travelling {
                    arrives: self.now + *delay,
                    order: self.sent.iter().sum(),
                    to: Side::Client,
                    datagram: verify_requests::forged([200 + index as u8; 32]),
                });
            }
        }
    }

    fn is_silent(&mut self, from: Side, number: usize) -> bool {
        let Some((side, first)) = self.faults.silent else {
            return false;
        };
        side == from && number >= first && !self.endpoint(side).is_connected()
    }

    fn state(&self) -> String {
        let connected = [self.client.is_connected(), self.server.is_connected()];
        let Link { sent, lost, .. } = self;
        format!("client and server connected: {connected:?}, sent: {sent:?}, lost: {lost:?}")
    }
}

/// The header and the body of each record, up to the first of DTLS 1.3 that is encrypted: it has
/// another header (RFC 9147, section 4).
fn plain_records(mut datagram: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    while let Some((header, rest)) = datagram.split_at_checked(RECORD_HEADER)
        && header[0] >> 5 != 1
        && let len = usize::from(u16::from_be_bytes([header[11], header[12]]))
        && let Some((body, rest)) = rest.split_at_checked(len)
    {
        let is_encrypted = header[3..5] != [0, 0];
        if !is_encrypted {
            out.push((header, body));
        }
        datagram = rest;
    }
    out
}

/// The header and the content of each handshake message, or part of one, in a record.
fn messages(mut body: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    while let Some((header, rest)) = body.split_at_checked(HANDSHAKE_HEADER)
        && let Some((content, rest)) = rest.split_at_checked(u24(&header[9..12]))
    {
        out.push((header, content));
        body = rest;
    }
    out
}

fn u24(bytes: &[u8]) -> usize {
    let bytes = bytes.iter().map(|byte| usize::from(*byte));
    bytes.fold(0, |out, byte| out << 8 | byte)
}

/// The seeds that the environment asks for.
pub fn seeds_asked_for() -> Option<Range<u64>> {
    let number = |name| {
        let value = std::env::var(name).ok()?;
        Some(value.parse::<u64>().expect("a number of seeds"))
    };
    let count = number("INTEROP_SEEDS")?;
    let first = number("INTEROP_FIRST_SEED").unwrap_or(0);
    Some(first..first + count)
}
