//! dtls-rs and dtls-rs, over a link that is good or bad. See `tests/interop`.
#![cfg(feature = "rust-crypto")]

mod interop;

use interop::dtls_rs_endpoint::DtlsRs;
use interop::refragment::Refragment;
use interop::scenarios::{Kind, Peer};
use interop::{Auth, Endpoint, Faults, Setup, Side};

const PEER: Peer = Peer {
    new: new_peer,
    gives_up: &[],
};

fn new_peer(setup: &Setup) -> Box<dyn Endpoint> {
    let endpoint = DtlsRs::new(setup);
    if setup.auth.is_13() {
        Box::new(endpoint)
    } else {
        Box::new(Refragment::new(endpoint, setup.mtu))
    }
}

#[test]
fn a_client_with_a_pre_shared_key_gets_through_a_bad_link() {
    for kind in Kind::BOTH {
        PEER.completes(Side::Client, Auth::Psk, kind, 5);
    }
}

#[test]
fn a_client_with_a_raw_public_key_gets_through_a_bad_link() {
    for kind in Kind::BOTH {
        PEER.completes(Side::Client, Auth::RawPublicKey, kind, 5);
    }
}

#[test]
fn a_server_with_a_pre_shared_key_gets_through_a_bad_link() {
    for kind in Kind::BOTH {
        PEER.completes(Side::Server, Auth::Psk, kind, 5);
    }
}

#[test]
fn a_server_with_a_raw_public_key_gets_through_a_bad_link() {
    for kind in Kind::BOTH {
        PEER.completes(Side::Server, Auth::RawPublicKey, kind, 5);
    }
}

#[test]
fn certificates_get_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Certificate, Kind::BadLink, 10);
}

#[test]
fn a_server_with_a_certificate_gets_fragments_of_another_size() {
    PEER.completes(Side::Server, Auth::Certificate, Kind::OtherFragments, 10);
}

/// The size of a datagram does not change here: `Refragment` is for DTLS 1.2 only.
#[test]
fn dtls_13_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Certificate13, Kind::BadLink, 10);
}

#[test]
fn known_failure_a_client_with_a_certificate_and_other_fragments() {
    PEER.known_failure(
        Side::Client,
        Auth::Certificate,
        Kind::OtherFragments,
        &[11, 16, 18],
    );
}

/// The server sends its flight in 600 bytes, of which the second datagram is lost, and again in 500.
#[test]
fn known_failure_a_lost_fragment_comes_again_in_another_size() {
    let mut faults = Faults {
        lost: vec![(Side::Server, 2)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Client, Auth::Certificate, faults.clone());

    // After the two hellos of the client, HelloVerifyRequest and the flight.
    faults.mtu = Some((6, 500));
    PEER.known_failure_with(Side::Client, Auth::Certificate, faults);
}
