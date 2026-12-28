//! What dtls-rs goes through with each peer.
//!
//! A known failure is a handshake that should complete and does not yet. Its test passes while the
//! handshake hangs, and fails once it completes, so whoever repairs it has to turn the test round.

use super::dtls_rs_endpoint::DtlsRs;
use super::{Auth, Endpoint, Faults, Link, Setup, Side, seeds_asked_for};

/// The largest datagram to begin with, where the link has faults. A certificate takes three.
const MTU: u16 = 600;

/// How an error starts when no side can go on, though the link is good again.
const HANGS: [&str; 4] = [
    "nothing more happens",
    "the datagrams do not end",
    "Client waits: ",
    "Server waits: ",
];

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
    pub const BOTH: [Kind; 2] = [Kind::BadLink, Kind::OtherFragments];

    fn faults(self, seed: u64) -> Faults {
        match self {
            Kind::BadLink => Faults::from_seed(seed),
            Kind::OtherFragments => Faults::from_seed_with_other_mtu(seed),
        }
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
            if let Err(e) = self.run(dtls_rs_is, auth, mtu, 0, Faults::default()) {
                panic!("{auth:?}, dtls-rs is the {dtls_rs_is:?}, datagrams of {mtu} bytes: {e}");
            }
        }
    }

    /// A handshake and data with each seed: `usual` many, unless the environment says otherwise.
    pub fn completes(&self, dtls_rs_is: Side, auth: Auth, kind: Kind, usual: u64) {
        let seeds = seeds_asked_for().unwrap_or(0..usual);
        let mut given_up = 0;
        for seed in seeds.clone() {
            match self.run(dtls_rs_is, auth, MTU, seed, kind.faults(seed)) {
                Ok(()) => {}
                Err(e) if self.is_given_up(&e) => given_up += 1,
                Err(e) => {
                    panic!("{auth:?}, dtls-rs is the {dtls_rs_is:?}, {kind:?}, seed {seed}: {e}")
                }
            }
        }
        // Else this would say nothing any more.
        assert!(
            given_up * 10 <= seeds.end - seeds.start,
            "{given_up} given up"
        );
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
        let mut hang = Vec::new();
        for &seed in &tried {
            match self.run(dtls_rs_is, auth, MTU, seed, kind.faults(seed)) {
                Ok(()) => {}
                Err(e) if self.is_given_up(&e) => {}
                Err(e) => {
                    assert_hangs(&e);
                    hang.push(seed);
                    if asked_for.is_none() {
                        break;
                    }
                }
            }
        }
        if asked_for.is_some() {
            let count = tried.len();
            println!(
                "{auth:?}, dtls-rs is the {dtls_rs_is:?}, {kind:?}, of {count}: {hang:?} hang"
            );
            return;
        }
        assert!(
            !hang.is_empty(),
            "{auth:?}, dtls-rs is the {dtls_rs_is:?}, {kind:?}: these seeds complete now. \
             Use `completes` in place of `known_failure`"
        );
    }

    /// The handshake with these faults hangs.
    pub fn known_failure_with(&self, dtls_rs_is: Side, auth: Auth, faults: Faults) {
        match self.run(dtls_rs_is, auth, MTU, 0, faults) {
            Ok(()) => panic!("this completes now. Use `completes_with` in its place"),
            Err(e) => assert_hangs(&e),
        }
    }

    /// The handshake with these faults completes.
    pub fn completes_with(&self, dtls_rs_is: Side, auth: Auth, faults: Faults) {
        let done = self.run(dtls_rs_is, auth, MTU, 0, faults);
        done.expect("a handshake and data");
    }

    fn is_given_up(&self, error: &str) -> bool {
        self.gives_up.iter().any(|end| error.contains(end))
    }

    fn run(
        &self,
        dtls_rs_is: Side,
        auth: Auth,
        mtu: u16,
        seed: u64,
        faults: Faults,
    ) -> Result<(), String> {
        let endpoint = |side| {
            let setup = Setup {
                side,
                auth,
                mtu,
                seed,
            };
            if side == dtls_rs_is {
                Box::new(DtlsRs::new(&setup))
            } else {
                (self.new)(&setup)
            }
        };
        let mut link = Link::new(endpoint(Side::Client), endpoint(Side::Server), faults);
        link.handshake()?;
        link.exchange_data()
    }
}

fn assert_hangs(error: &str) {
    let hangs = HANGS.iter().any(|start| error.starts_with(start));
    assert!(hangs, "another failure than the known one: {error}");
}
