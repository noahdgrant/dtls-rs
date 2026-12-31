//! dtls-rs and mbedTLS, over a link that is good or bad. See `tests/interop`.
#![cfg(all(feature = "rust-crypto", not(windows)))]

mod interop;

use std::time::Duration;

use c_peers::{Config, Keys, Mbedtls};

use interop::scenarios::{Kind, Peer};
use interop::{Auth, Endpoint, PSK, PSK_IDENTITY, Setup, Side};

const PEER: Peer = Peer {
    new: new_peer,
    gives_up: &[],
};

struct Mbed {
    mbedtls: Mbedtls,
    is_connected: bool,
    received: Vec<Vec<u8>>,
}

fn new_peer(setup: &Setup) -> Box<dyn Endpoint> {
    let own = setup.side.identity();
    let trusted = setup.side.other().identity();
    let auth = match setup.auth {
        Auth::Psk => c_peers::Auth::Psk(PSK_IDENTITY, PSK),
        Auth::Certificate => c_peers::Auth::Certificate(Keys {
            own: own.certificate,
            private_key: own.private_key,
            trusted: trusted.certificate,
        }),
        other => panic!("mbedTLS has no {other:?}"),
    };
    let mbedtls = Mbedtls::new(&Config {
        is_server: setup.side == Side::Server,
        is_13: false,
        auth,
        mtu: setup.mtu,
    });
    Box::new(Mbed {
        mbedtls: mbedtls.expect("an mbedTLS endpoint"),
        is_connected: false,
        received: Vec::new(),
    })
}

impl Mbed {
    fn go_on(&mut self, now: Duration) -> Result<(), c_peers::Error> {
        if !self.is_connected {
            self.is_connected = self.mbedtls.handshake(now)?;
        }
        if self.is_connected {
            while let Some(data) = self.mbedtls.read(now)? {
                self.received.push(data);
            }
        }
        Ok(())
    }
}

impl Endpoint for Mbed {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String> {
        self.mbedtls.receive(datagram);
        self.handle_timeout(now)
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), String> {
        self.go_on(now).map_err(|e| format!("mbedTLS: {e:?}"))
    }

    fn deadline(&self) -> Option<Duration> {
        self.mbedtls.deadline()
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.mbedtls.poll_datagram()
    }

    fn set_mtu(&mut self, mtu: u16) {
        self.mbedtls.set_mtu(mtu);
    }

    fn is_connected(&self) -> bool {
        self.is_connected
    }

    fn send(&mut self, now: Duration, data: &[u8]) -> Result<(), String> {
        let sent = self.mbedtls.write(now, data);
        sent.map_err(|e| format!("mbedTLS: {e:?}"))
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.received)
    }
}

#[test]
fn a_pre_shared_key_works_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Psk);
}

#[test]
fn certificates_work_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Certificate);
}

#[test]
fn a_client_with_a_pre_shared_key_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Psk, Kind::BadLink, 10);
}

#[test]
fn a_server_with_a_pre_shared_key_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::Psk, Kind::BadLink, 10);
}

#[test]
fn a_server_with_a_certificate_and_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate,
        Kind::OtherFragments,
        10,
        &[49, 55, 84],
    );
}

#[test]
fn a_client_with_a_certificate_on_a_bad_link() {
    PEER.completes_and(
        Side::Client,
        Auth::Certificate,
        Kind::BadLink,
        10,
        &[21, 36],
    );
}

#[test]
fn a_client_with_a_certificate_and_other_fragments() {
    PEER.completes_and(
        Side::Client,
        Auth::Certificate,
        Kind::OtherFragments,
        10,
        &[6, 11, 13],
    );
}

#[test]
fn a_server_with_a_certificate_on_a_bad_link() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate,
        Kind::BadLink,
        10,
        &[20, 144, 188],
    );
}

#[test]
fn a_client_with_a_pre_shared_key_and_other_fragments() {
    PEER.completes_and(
        Side::Client,
        Auth::Psk,
        Kind::OtherFragments,
        10,
        &[26, 27, 31],
    );
}

#[test]
fn a_server_with_a_pre_shared_key_and_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::Psk,
        Kind::OtherFragments,
        10,
        &[4, 5, 11],
    );
}

/// The cookies of mbedTLS differ in each second.
#[test]
fn a_client_gets_through_with_more_than_one_verify_request() {
    interop::verify_requests::complete(new_peer);
}

/// It asks for its cookie with a HelloVerifyRequest.
#[test]
fn it_takes_the_first_hello_of_a_client_of_both_versions_in_fragments() {
    interop::first_hello::completes(new_peer, Auth::Certificate, 1150, 1);
    interop::first_hello::completes(new_peer, Auth::Certificate, 100, 3);
}

#[test]
fn it_is_told_why_the_handshake_ends() {
    // MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE
    interop::alerts::peer_is_told(new_peer, "Error(-30592)");
}
