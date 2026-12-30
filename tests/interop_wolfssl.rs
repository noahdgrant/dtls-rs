//! dtls-rs and wolfSSL, over a link that is good or bad. See `tests/interop`.
//! Only the provider of rust-crypto has the suites with CCM_8, which the tests of DTLS 1.2 use.
#![cfg(all(any(feature = "aws-lc-rs", feature = "rust-crypto"), not(windows)))]

mod interop;

use std::time::Duration;

use c_peers::{Config, Keys, Wolfssl};

use interop::scenarios::{Kind, Peer};
use interop::{Auth, Endpoint, Faults, PSK, PSK_IDENTITY, Setup, Side};

/// The datagrams stay as large as they are: wolfSSL cannot send a flight again in smaller ones.
const PEER: Peer = Peer {
    new: new_peer,
    // OUT_OF_ORDER_E and DUPLICATE_MSG_E: it takes a handshake message that comes late as an error.
    gives_up: &["wolfSSL: Error(-373)", "wolfSSL: Error(-395)"],
};

struct Wolf {
    wolfssl: Wolfssl,
    is_connected: bool,
    deadline: Option<Duration>,
    received: Vec<Vec<u8>>,
}

fn new_peer(setup: &Setup) -> Box<dyn Endpoint> {
    let own = setup.side.identity();
    let trusted = setup.side.other().identity();
    let auth = match setup.auth {
        Auth::Psk => c_peers::Auth::Psk(PSK_IDENTITY, PSK),
        Auth::RawPublicKey => c_peers::Auth::RawPublicKey(Keys {
            own: own.public_key,
            private_key: own.private_key,
            trusted: trusted.public_key,
        }),
        Auth::Certificate
        | Auth::Certificate13
        | Auth::Certificate13SmallHello
        | Auth::Certificate13Retry => c_peers::Auth::Certificate(Keys {
            own: own.certificate,
            private_key: own.private_key,
            trusted: trusted.certificate,
        }),
    };
    let wolfssl = Wolfssl::new(&Config {
        is_server: setup.side == Side::Server,
        is_13: setup.auth.is_13(),
        auth,
        mtu: setup.mtu,
    });
    Box::new(Wolf {
        wolfssl: wolfssl.expect("a wolfSSL endpoint"),
        is_connected: false,
        deadline: None,
        received: Vec::new(),
    })
}

impl Wolf {
    fn go_on(&mut self, now: Duration) -> Result<(), c_peers::Error> {
        if !self.is_connected {
            self.is_connected = self.wolfssl.handshake()?;
        }
        if self.is_connected {
            while let Some(data) = self.wolfssl.read()? {
                self.received.push(data);
            }
        }
        self.deadline = self.wolfssl.timeout().map(|timeout| now + timeout);
        Ok(())
    }
}

impl Endpoint for Wolf {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String> {
        self.wolfssl.receive(datagram);
        self.go_on(now).map_err(|e| format!("wolfSSL: {e:?}"))
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), String> {
        let waited = self.deadline.map_or(Ok(()), |_| self.wolfssl.timed_out());
        let done = waited.and_then(|()| self.go_on(now));
        done.map_err(|e| format!("wolfSSL: {e:?}"))
    }

    fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.wolfssl.poll_datagram()
    }

    fn set_mtu(&mut self, mtu: u16) {
        self.wolfssl.set_mtu(mtu);
    }

    fn is_connected(&self) -> bool {
        self.is_connected
    }

    fn send(&mut self, _now: Duration, data: &[u8]) -> Result<(), String> {
        let sent = self.wolfssl.write(data);
        sent.map_err(|e| format!("wolfSSL: {e:?}"))
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.received)
    }
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_pre_shared_key_works_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Psk);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn raw_public_keys_work_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::RawPublicKey);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn certificates_work_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Certificate);
}

/// Only with a hello in one datagram: the server of wolfSSL takes no first hello in fragments.
#[test]
fn dtls_13_works_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Certificate13SmallHello);
    PEER.completes_on_a_good_link(Auth::Certificate13Retry);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_client_with_a_pre_shared_key_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Psk, Kind::BadLink, 10);
}

/// With the last seed, two copies of the last flight of the server arrive in one datagram.
#[test]
#[cfg(feature = "rust-crypto")]
fn a_server_with_a_pre_shared_key_gets_through_a_bad_link() {
    PEER.completes_and(Side::Server, Auth::Psk, Kind::BadLink, 10, &[52]);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_client_with_a_raw_public_key_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::RawPublicKey, Kind::BadLink, 10);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_server_with_a_raw_public_key_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::RawPublicKey, Kind::BadLink, 10);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_client_with_a_certificate_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Certificate, Kind::BadLink, 10);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_server_with_a_certificate_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::Certificate, Kind::BadLink, 10);
}

#[test]
fn a_client_of_dtls_13_gets_through_a_bad_link() {
    PEER.completes(
        Side::Client,
        Auth::Certificate13SmallHello,
        Kind::BadLink,
        10,
    );
}

/// With the last seeds, the client acknowledges the first ServerHello after dtls-rs has sent it again.
/// Each transmission counts (RFC 9147, section 7.2). wolfSSL does not go on from a datagram that begins
/// with a ServerHello that it has.
#[test]
fn a_server_of_dtls_13_works_on_a_bad_link() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate13SmallHello,
        Kind::BadLink,
        10,
        &[80, 116, 224],
    );
}

/// The same, step by step: the Finished of the server is lost twice, and the acknowledgement of the first
/// transmission comes after the second.
#[test]
fn an_acknowledgement_names_an_earlier_server_hello() {
    let faults = Faults {
        lost: vec![(Side::Server, 4), (Side::Server, 8)],
        late: vec![(Side::Client, 2, Duration::from_millis(1500))],
        ..Faults::default()
    };
    PEER.completes_with(Side::Server, Auth::Certificate13SmallHello, 600, faults);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn a_client_gets_through_with_more_than_one_verify_request() {
    interop::verify_requests::complete(new_peer);
}

#[test]
#[cfg(feature = "rust-crypto")]
fn it_is_told_why_the_handshake_ends() {
    // FATAL_ERROR: a fatal alert has come.
    interop::alerts::peer_is_told(new_peer, "Error(-313)");
}
