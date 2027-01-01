//! A client that gets more than one HelloVerifyRequest (RFC 6347, section 4.2.1), and has the retries that
//! it has by default.

use std::collections::VecDeque;
use std::sync::LazyLock;
use std::time::Duration;

use dtls::{Config, HelloVerdict, verify_client_hello};

use super::dtls_rs_endpoint::{DtlsRs, builder};
use super::{Auth, Endpoint, Faults, Link, Setup, Side};

/// So long are the secrets of `Verifying` good, in seconds, as with mbedTLS.
const COOKIE_LIFE: u64 = 60;

/// What arrives, with a link on which one way takes 10 ms. Each forged one has the hello before it, and how
/// many milliseconds it comes after that. The answer of the server comes after 20.
const FORGED: [(&str, &[(usize, u64)]); 7] = [
    ("before the answer", &[(0, 5)]),
    (
        "often before the answer",
        &[(0, 1), (0, 2), (0, 3), (0, 4), (0, 5), (0, 6), (0, 7)],
    ),
    ("after the answer", &[(1, 5)]),
    ("on both sides of the answer", &[(0, 5), (0, 25)]),
    (
        "before the answer, and after the timeout",
        &[(0, 5), (2, 5)],
    ),
    (
        "before each answer",
        &[(0, 5), (1, 5), (2, 5), (3, 5), (4, 5), (5, 5)],
    ),
    (
        "after each answer",
        &[(0, 25), (1, 25), (2, 25), (3, 25), (4, 25), (5, 25)],
    ),
];

/// The timer of the client starts with one second, so it repeats its hello before the answer comes.
const ROUND_TRIPS: [u64; 5] = [1400, 2000, 3000, 5000, 8000];

/// A handshake and data with this server, over each of the links.
pub fn complete(server: fn(&Setup) -> Box<dyn Endpoint>) {
    let after = |(hello, delay): &(usize, u64)| (*hello, Duration::from_millis(*delay));
    for (when, forged) in FORGED {
        let faults = Faults {
            forged: forged.iter().map(after).collect(),
            ..Faults::default()
        };
        completes(server, faults, &format!("another request {when}"));
    }
    let after_a_lost_answer = Faults {
        lost: vec![(Side::Server, 1)],
        forged: vec![(2, Duration::from_millis(5))],
        ..Faults::default()
    };
    completes(server, after_a_lost_answer, "the ServerHello gets lost");
    for round_trip in ROUND_TRIPS {
        let faults = Faults {
            travel: Some(Duration::from_millis(round_trip / 2)),
            ..Faults::default()
        };
        completes(server, faults, &format!("a round trip of {round_trip} ms"));
    }
}

fn completes(server: fn(&Setup) -> Box<dyn Endpoint>, faults: Faults, what: &str) {
    // The jitter of the timers differs with the seed.
    for seed in 0..10 {
        let setup = |side| Setup {
            side,
            auth: Auth::Psk,
            mtu: 600,
            seed,
        };
        let client = Box::new(DtlsRs::with_usual_patience(&setup(Side::Client)));
        let mut link = Link::new(client, server(&setup(Side::Server)), faults.clone());
        let done = link.handshake().and_then(|()| link.exchange_data());
        done.unwrap_or_else(|e| panic!("{what}, seed {seed}: {e}"));
    }
}

/// A HelloVerifyRequest for any hello: its record number is higher than theirs.
pub fn forged(cookie: [u8; 32]) -> Vec<u8> {
    const BODY: u8 = 2 + 1 + 32;
    let headers = [
        &[22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 100, 0, 12 + BODY][..],
        &[3, 0, 0, BODY, 0, 0, 0, 0, 0, 0, 0, BODY],
        &[0xfe, 0xff, 32],
    ];
    [&headers.concat()[..], &cookie].concat()
}

/// dtls-rs that keeps nothing until the cookie is right. Its secret is another in each second.
pub struct Verifying {
    setup: Setup,
    session: Option<DtlsRs>,
    answers: VecDeque<Vec<u8>>,
}

impl Verifying {
    pub fn new(setup: &Setup) -> Self {
        Verifying {
            setup: *setup,
            session: None,
            answers: VecDeque::new(),
        }
    }

    fn session(&mut self) -> &mut DtlsRs {
        self.session.as_mut().expect("a session")
    }
}

impl Endpoint for Verifying {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String> {
        // The checks of a provider take their time.
        static CONFIG: LazyLock<Config> = LazyLock::new(|| builder().build().expect("config"));
        if let Some(session) = &mut self.session {
            return session.handle_datagram(now, datagram);
        }
        let second = now.as_secs();
        let made_in = |second: u64| [second as u8; 32];
        let secrets = (second.saturating_sub(COOKIE_LIFE)..=second)
            .rev()
            .map(made_in);
        let secrets = Vec::from_iter(secrets);
        match verify_client_hello(CONFIG.crypto_provider(), &secrets, b"client", datagram) {
            HelloVerdict::SendCookie(answer) | HelloVerdict::Refuse(answer) => {
                self.answers.push_back(answer);
            }
            HelloVerdict::Verified(hello) => {
                let session = DtlsRs::with_client_hello(&self.setup, &hello, now)?;
                self.session = Some(session);
            }
            HelloVerdict::Ignore => {}
        }
        Ok(())
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), String> {
        match &mut self.session {
            Some(session) => session.handle_timeout(now),
            None => Ok(()),
        }
    }

    fn deadline(&self) -> Option<Duration> {
        self.session.as_ref()?.deadline()
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        let answer = self.answers.pop_front();
        answer.or_else(|| self.session.as_mut()?.poll_datagram())
    }

    fn set_mtu(&mut self, _mtu: u16) {}

    fn is_connected(&self) -> bool {
        let session = self.session.as_ref();
        session.is_some_and(|session| session.is_connected())
    }

    fn send(&mut self, now: Duration, data: &[u8]) -> Result<(), String> {
        self.session().send(now, data)
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        self.session().received()
    }
}
