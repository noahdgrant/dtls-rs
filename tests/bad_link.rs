//! dtls-rs and dtls-rs, over a link that is good or bad. See `tests/interop`.
#![cfg(feature = "rust-crypto")]

mod interop;

use interop::dtls_rs_endpoint::DtlsRs;
use interop::refragment::{Packing, Refragment};
use interop::scenarios::{Kind, Peer};
use interop::verify_requests::{self, Verifying};
use interop::{Auth, Endpoint, Faults, Setup, Side};

const PEER: Peer = Peer {
    new: |setup| new_peer(setup, Packing::Usual),
    gives_up: &[],
};

const PEER_WITH_FULL_RECORDS: Peer = Peer {
    new: |setup| new_peer(setup, Packing::FullRecords),
    gives_up: &[],
};

const PEER_WITH_SMALL_PARTS: Peer = Peer {
    new: |setup| new_peer(setup, Packing::SmallParts(40)),
    gives_up: &[],
};

/// The server of DTLS 1.3 is dtls-rs as it is.
fn new_peer(setup: &Setup, packing: Packing) -> Box<dyn Endpoint> {
    let endpoint = DtlsRs::new(setup);
    if setup.auth.is_13() && setup.side == Side::Server {
        Box::new(endpoint)
    } else {
        Box::new(Refragment::new(endpoint, setup.mtu, packing))
    }
}

#[test]
fn pre_shared_keys_get_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Psk, Kind::BadLink, 10);
}

#[test]
fn raw_public_keys_get_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::RawPublicKey, Kind::BadLink, 10);
}

#[test]
fn certificates_get_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Certificate, Kind::BadLink, 10);
}

#[test]
fn dtls_13_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Certificate13, Kind::BadLink, 10);
}

#[test]
fn a_server_with_a_certificate_gets_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate,
        Kind::OtherFragments,
        10,
        &[49, 54, 55],
    );
}

#[test]
fn a_server_with_a_pre_shared_key_gets_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::Psk,
        Kind::OtherFragments,
        10,
        &[4, 5, 11],
    );
}

#[test]
fn a_server_with_a_raw_public_key_gets_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::RawPublicKey,
        Kind::OtherFragments,
        10,
        &[3, 4, 5],
    );
}

#[test]
fn a_client_with_a_certificate_gets_other_fragments() {
    PEER.completes_and(
        Side::Client,
        Auth::Certificate,
        Kind::OtherFragments,
        10,
        &[11, 13, 14],
    );
}

/// The server sends ServerHello and ServerHelloDone. The second is lost, and both come again, now with
/// a ServerHello in two fragments.
#[test]
fn a_client_with_a_pre_shared_key_gets_other_fragments() {
    let mut faults = Faults {
        lost: vec![(Side::Server, 2)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Client, Auth::Psk, 90, faults.clone());

    // After two hellos, HelloVerifyRequest and the two datagrams of the flight.
    faults.mtu = Some((5, 70));
    let seen = PEER.completes_with(Side::Client, Auth::Psk, 90, faults);
    assert!(seen.is_cut_anew());
}

/// The certificate comes in 0..575, 575..1150 and 1150..1290. The second is lost, and then it comes in
/// parts of 475 bytes.
#[test]
fn a_lost_fragment_comes_again_in_another_size() {
    let mut faults = Faults {
        lost: vec![(Side::Server, 3)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Client, Auth::Certificate, 600, faults.clone());

    // After two hellos, HelloVerifyRequest and the four datagrams of the flight.
    faults.mtu = Some((7, 500));
    let seen = PEER.completes_with(Side::Client, Auth::Certificate, 600, faults);
    assert!(seen.is_cut_anew());
}

/// The same, but only 1150..1290 has arrived. No later part starts there, and the last one, 950..1290,
/// has it too.
#[test]
fn fragments_overlap_and_start_elsewhere() {
    let mut faults = Faults {
        lost: vec![(Side::Server, 2), (Side::Server, 3)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Client, Auth::Certificate, 600, faults.clone());

    faults.mtu = Some((7, 500));
    let seen = PEER.completes_with(Side::Client, Auth::Certificate, 600, faults);
    assert!(seen.is_cut_anew());
}

/// The first hello takes more than one datagram, of which the second is lost.
#[test]
fn known_failure_a_hello_of_dtls_13_comes_again_in_another_size() {
    let mut faults = Faults {
        lost: vec![(Side::Client, 1)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Server, Auth::Certificate13, 600, faults.clone());

    faults.mtu = Some((2, 850));
    let seen = PEER.known_failure_with(Side::Server, Auth::Certificate13, 600, faults);
    assert!(seen.is_cut_anew());
}

#[test]
fn a_record_may_have_several_messages() {
    for auth in [Auth::Psk, Auth::RawPublicKey, Auth::Certificate] {
        for dtls_rs_is in Side::BOTH {
            let faults = Faults::default();
            let seen = PEER_WITH_FULL_RECORDS.completes_with(dtls_rs_is, auth, 1150, faults);
            // Only a client with a pre-shared key sends one message at a time.
            let is_one = auth == Auth::Psk && dtls_rs_is == Side::Server;
            assert!(
                is_one || seen.messages_in_a_record > 1,
                "{auth:?}: {seen:?}"
            );
        }
    }
}

#[test]
fn a_client_gets_several_messages_in_a_record_over_a_bad_link() {
    for auth in [Auth::Psk, Auth::RawPublicKey, Auth::Certificate] {
        PEER_WITH_FULL_RECORDS.completes(Side::Client, auth, Kind::BadLink, 5);
    }
}

/// The last flight of the server is lost, so the client sends its own again. The server has to answer
/// that with its flight (RFC 6347, section 4.2.4), however the messages are divided over records.
#[test]
fn a_flight_comes_again_with_several_messages_in_a_record() {
    let faults = Faults {
        lost: vec![(Side::Server, 2)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Server, Auth::RawPublicKey, 600, faults.clone());

    let peer = PEER_WITH_FULL_RECORDS;
    let seen = peer.completes_with(Side::Server, Auth::RawPublicKey, 600, faults);
    assert!(seen.messages_in_a_record > 1);
}

/// A flight in small fragments, each in a record of its own, and all of them in one datagram.
#[test]
fn a_datagram_has_many_records() {
    let peer = PEER_WITH_SMALL_PARTS;
    let seen = peer.completes_with(Side::Client, Auth::RawPublicKey, 1150, Faults::default());
    assert!(seen.records_in_a_datagram > 8);
}

/// The same with more than 16 in DTLS 1.3.
#[test]
fn known_failure_a_datagram_of_dtls_13_has_many_records() {
    let peer = PEER_WITH_SMALL_PARTS;
    peer.completes_with(Side::Server, Auth::Certificate13, 1000, Faults::default());

    let seen = peer.known_failure_with(Side::Server, Auth::Certificate13, 1150, Faults::default());
    assert!(seen.records_in_a_datagram > 16);
}

/// With one session from the start, and with a server whose cookies differ in each second.
#[test]
fn a_client_gets_through_with_more_than_one_verify_request() {
    verify_requests::complete(|setup| Box::new(DtlsRs::new(setup)));
    verify_requests::complete(|setup| Box::new(Verifying::new(setup)));
}
