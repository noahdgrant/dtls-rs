//! What dtls-rs goes through with each peer.
//!
//! A known failure is a handshake that should complete and does not yet. Its test passes while the
//! handshake hangs, and fails once it completes, so whoever repairs it has to turn the test round.

use std::ops::Range;

use super::dtls_rs_endpoint::DtlsRs;
use super::{Auth, Endpoint, Faults, Link, Seen, Setup, Side, seeds_asked_for};

/// The largest datagram of dtls-rs, which stays as it is, and of both where the link only has faults. A
/// certificate takes three.
const MTU: u16 = 600;

/// The errors when no side can go on, though the link is good again.
// wolfSSL says no more than -1 when it has waited too often.
const HANGS: [&str; 2] = ["dtls-rs: Timeout(Connect)", "waits: wolfSSL: Error(-1)"];

/// A machine that stalls spoils a run with OpenSSL. This often it is done again.
pub const TRIES: usize = 20;

/// The error of an endpoint that reads the clock of the computer, when that went on too far.
pub const STALLED: &str = "the machine stalled";

/// The other side of dtls-rs.
pub struct Peer {
    pub new: fn(&Setup) -> Box<dyn Endpoint>,
    /// How this implementation ends a session by itself when datagrams get lost or come late. It says
    /// nothing about dtls-rs, so a seed that ends so does not count.
    pub gives_up: &'static [&'static str],
}

/// What the link does with a seed.
#[derive(Debug, Clone, Copy)]
pub enum Kind {
    /// It loses, repeats, delays and reorders datagrams.
    BadLink,
    /// The same, and the largest datagram changes during the handshake. So a flight is sent again in
    /// other fragments (RFC 6347, section 4.2.3).
    OtherFragments,
}

impl Kind {
    fn faults(self, dtls_rs_is: Side, auth: Auth, seed: u64) -> Faults {
        match self {
            Kind::BadLink => Faults::from_seed(seed),
            Kind::OtherFragments => {
                Faults::from_seed_with_other_mtu(seed, sizes(dtls_rs_is, auth).1)
            }
        }
    }

    /// The largest datagram of the peer to begin with.
    fn mtu(self, dtls_rs_is: Side, auth: Auth) -> u16 {
        match self {
            Kind::BadLink => MTU,
            Kind::OtherFragments => sizes(dtls_rs_is, auth).0,
        }
    }

    /// Whether what this kind is about has happened.
    fn has_happened(self, seen: &Seen) -> bool {
        match self {
            Kind::BadLink => seen.lost > 0,
            Kind::OtherFragments => seen.lost > 0 && seen.is_cut_anew(),
        }
    }
}

/// The largest datagram of the peer to begin with, and what it may change to, so that it has to cut its
/// flight. The certificate of a server has 1290 bytes in its message, and that of a client 414.
/// A message with a raw public key has about 100, and most with a pre-shared key have fewer. The hello
/// of DTLS 1.3 has 1514.
fn sizes(dtls_rs_is: Side, auth: Auth) -> (u16, Range<u16>) {
    match auth {
        Auth::Psk => (90, 64..120),
        Auth::RawPublicKey => (110, 80..180),
        // OpenSSL takes nothing below 256.
        Auth::Certificate if dtls_rs_is == Side::Server => (350, 256..500),
        _ => (600, 300..1100),
    }
}

impl Peer {
    /// A handshake and data over a link without faults, both ways round.
    pub fn completes_on_a_good_link(&self, auth: Auth) {
        for dtls_rs_is in Side::BOTH {
            self.completes_on_a_good_link_as(dtls_rs_is, auth);
        }
    }

    /// With datagrams that hold a flight or not, one way round.
    pub fn completes_on_a_good_link_as(&self, dtls_rs_is: Side, auth: Auth) {
        for mtu in [1150, 500] {
            let (seen, done) = self.run(dtls_rs_is, auth, [mtu; 2], 0, Faults::default());
            let what = format!("{auth:?}, dtls-rs is the {dtls_rs_is:?}, datagrams of {mtu} bytes");
            if let Err(e) = done {
                panic!("{what}: {e}");
            }
            if auth == Auth::Certificate13Retry {
                assert_eq!(seen.retries, 1, "{what}: HelloRetryRequests");
            }
        }
    }

    /// A handshake and data with each seed: `usual` many, unless the environment says otherwise.
    pub fn completes(&self, dtls_rs_is: Side, auth: Auth, kind: Kind, usual: u64) {
        self.completes_and(dtls_rs_is, auth, kind, usual, &[]);
    }

    /// The same, and also with these seeds. What the kind is about happened with each when it was added,
    /// but signatures differ in length, so it may not with one now and then. It has to with most of
    /// them, and then need not happen often with the usual ones.
    pub fn completes_and(
        &self,
        dtls_rs_is: Side,
        auth: Auth,
        kind: Kind,
        usual: u64,
        others: &[u64],
    ) {
        let seeds = seeds_asked_for().unwrap_or(0..usual);
        let what = format!("{auth:?}, dtls-rs is the {dtls_rs_is:?}, {kind:?}");
        let (mut tried, mut given_up, mut happened) = (0, 0, 0);
        let mut happened_with_others = 0;
        let usual_ones = seeds.clone().filter(|seed| !others.contains(seed));
        for seed in usual_ones.chain(others.iter().copied()) {
            let (seen, done) = self.run_seed(dtls_rs_is, auth, kind, seed);
            tried += 1;
            let has_happened = kind.has_happened(&seen);
            happened += u64::from(has_happened);
            match done {
                Ok(()) => {
                    happened_with_others += usize::from(has_happened && others.contains(&seed))
                }
                Err(e) if self.is_given_up(&e) => given_up += 1,
                Err(e) => panic!("{what}, seed {seed}: {e}"),
            }
        }
        let count = tried;
        println!("{what}: it has happened with {happened} of {count} seeds");
        // Else this would say nothing any more.
        assert!(given_up * 10 <= count, "{what}: {given_up} given up");
        if !others.is_empty() {
            let enough = happened_with_others * 2 > others.len();
            assert!(
                enough,
                "{what}: only {happened_with_others} of {others:?} test it"
            );
        } else if count >= usual {
            let enough = happened * 5 >= count;
            assert!(enough, "{what}: only {happened} of {count} seeds test it");
        }
    }

    /// At least one of these seeds hangs. Each did when it was added, but signatures differ in length, so
    /// one may complete now and then.
    ///
    /// If the environment asks for seeds, those have to complete or hang, and nothing else.
    pub fn known_failure(&self, dtls_rs_is: Side, auth: Auth, kind: Kind, seeds: &[u64]) {
        let asked_for = seeds_asked_for();
        let tried = asked_for
            .clone()
            .map_or(seeds.to_vec(), |seeds| seeds.collect());
        let what = format!("{auth:?}, dtls-rs is the {dtls_rs_is:?}, {kind:?}");
        let mut hang = Vec::new();
        for &seed in &tried {
            let (seen, done) = self.run_seed(dtls_rs_is, auth, kind, seed);
            match done {
                Ok(()) => {}
                Err(e) if self.is_given_up(&e) => {}
                Err(e) => {
                    assert_hangs(&e);
                    if asked_for.is_none() {
                        assert!(kind.has_happened(&seen), "{what}, seed {seed}: {seen:?}");
                    }
                    hang.push(seed);
                }
            }
        }
        println!("{what}, of {} seeds: {hang:?} hang", tried.len());
        assert!(
            asked_for.is_some() || !hang.is_empty(),
            "{what}: these seeds complete now. Use `completes` in place of `known_failure`"
        );
    }

    /// The handshake with these faults, and datagrams of the peer of this size, hangs. It gives what happened on the way.
    pub fn known_failure_with(
        &self,
        dtls_rs_is: Side,
        auth: Auth,
        mtu: u16,
        faults: Faults,
    ) -> Seen {
        let (seen, done) = self.run(dtls_rs_is, auth, [MTU, mtu], 0, faults);
        match done {
            Ok(()) => panic!("this completes now. Use `completes_with` in its place"),
            Err(e) => assert_hangs(&e),
        }
        seen
    }

    /// The same, and it completes. It gives what happened on the way.
    pub fn completes_with(&self, dtls_rs_is: Side, auth: Auth, mtu: u16, faults: Faults) -> Seen {
        let (seen, done) = self.run(dtls_rs_is, auth, [MTU, mtu], 0, faults);
        done.expect("a handshake and data");
        seen
    }

    /// The same on a good link, with datagrams of at most this many bytes from dtls-rs.
    pub fn completes_with_small_datagrams(&self, dtls_rs_is: Side, auth: Auth, mtu: u16) {
        let faults = Faults::default();
        let (_, done) = self.run(dtls_rs_is, auth, [mtu, MTU], 0, faults);
        done.expect("a handshake and data");
    }

    fn is_given_up(&self, error: &str) -> bool {
        self.gives_up.iter().any(|end| error.contains(end))
    }

    fn run_seed(
        &self,
        dtls_rs_is: Side,
        auth: Auth,
        kind: Kind,
        seed: u64,
    ) -> (Seen, Result<(), String>) {
        let faults = kind.faults(dtls_rs_is, auth, seed);
        let mtus = [MTU, kind.mtu(dtls_rs_is, auth)];
        self.run(dtls_rs_is, auth, mtus, seed, faults)
    }

    /// A handshake and data, with the largest datagrams of dtls-rs and of the peer. It gives what happened
    /// on the way, and how it ended.
    fn run(
        &self,
        dtls_rs_is: Side,
        auth: Auth,
        [own_mtu, peer_mtu]: [u16; 2],
        seed: u64,
        faults: Faults,
    ) -> (Seen, Result<(), String>) {
        let endpoint = |side| -> Box<dyn Endpoint> {
            let setup = Setup {
                side,
                auth,
                mtu: if side == dtls_rs_is {
                    own_mtu
                } else {
                    peer_mtu
                },
                seed,
            };
            if side == dtls_rs_is {
                Box::new(DtlsRs::new(&setup))
            } else {
                (self.new)(&setup)
            }
        };
        for _ in 0..TRIES {
            let (client, server) = (endpoint(Side::Client), endpoint(Side::Server));
            let mut link = Link::new(client, server, faults.clone());
            let done = link.handshake().and_then(|()| link.exchange_data());
            if !done.as_ref().is_err_and(|e| e.contains(STALLED)) {
                return (link.seen, done);
            }
        }
        panic!("{STALLED} in each of {TRIES} tries");
    }
}

fn assert_hangs(error: &str) {
    let hangs = HANGS.iter().any(|hang| error.contains(hang));
    assert!(hangs, "another failure than the known one: {error}");
}
