//! What a client of both versions says of the chain of its peer (RFC 8446, section 4.2.3), which a server of
//! either version reads.

#![cfg(feature = "rcgen")]

use std::collections::BTreeMap;
use std::time::Instant;

use dtls::crypto::SignatureScheme;
use dtls::{Config, ConfigBuilder, Dtls, NamedGroup, ProtocolVersion};

use crate::server_name::{New, connect, endpoint};

const V12: ProtocolVersion = ProtocolVersion::DTLS1_2;
const V13: ProtocolVersion = ProtocolVersion::DTLS1_3;

const SERVERS: [(New, ProtocolVersion); 3] = [
    (Dtls::new_12, V12),
    (Dtls::new_13, V13),
    (Dtls::new_auto, V13),
];

/// A client has a key share for the first one.
const GROUPS: [NamedGroup; 2] = [NamedGroup::X25519, NamedGroup::Secp256r1];

const RECORD_HEADER: usize = 13;
const MESSAGE_HEADER: usize = 12;

/// As many as there can be. Three of them are RSA with PKCS #1 v1.5.
fn sixteen() -> Vec<SignatureScheme> {
    let mut schemes = SignatureScheme::all().to_vec();
    schemes.extend([0x0904, 0x0905].map(SignatureScheme::from_u16));
    assert_eq!(schemes.len(), 16);
    schemes
}

fn number(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |number, byte| number << 8 | usize::from(*byte))
}

/// The bodies of the ClientHellos in these datagrams, by their number, and how many datagrams each came in.
fn hellos(datagrams: &[Vec<u8>]) -> Vec<(Vec<u8>, usize)> {
    let mut hellos = BTreeMap::new();
    for datagram in datagrams {
        // Each has one record, with one fragment.
        let fragment = &datagram[RECORD_HEADER..];
        let (header, content) = fragment.split_at(MESSAGE_HEADER);
        let whole = (vec![0; number(&header[1..4])], 0);
        let (body, count) = hellos.entry(number(&header[4..6])).or_insert(whole);
        let from = number(&header[6..9]);
        assert_eq!(content.len(), number(&header[9..12]));
        body[from..from + content.len()].copy_from_slice(content);
        *count += 1;
    }
    hellos.into_values().collect()
}

/// The content of this extension in the body of a ClientHello.
fn extension(hello: &[u8], wanted: usize) -> Option<&[u8]> {
    // The version and the random, and then the session ID, the cookie, the suites and the compression
    let mut at = 2 + 32;
    for size in [1, 1, 2, 1] {
        at += size + number(&hello[at..at + size]);
    }
    let mut rest = &hello[at + 2..];
    while !rest.is_empty() {
        let (header, after) = rest.split_at(4);
        let (data, after) = after.split_at(number(&header[2..]));
        if number(&header[..2]) == wanted {
            return Some(data);
        }
        rest = after;
    }
    None
}

fn list(schemes: impl IntoIterator<Item = SignatureScheme>) -> Vec<u8> {
    let schemes = schemes.into_iter();
    let data: Vec<u8> = schemes.flat_map(|one| one.as_u16().to_be_bytes()).collect();
    [&(data.len() as u16).to_be_bytes()[..], &data].concat()
}

/// Connect a client that has this list, and give its hellos.
fn hellos_to(
    new_client: New,
    (new, version): (New, ProtocolVersion),
    client: ConfigBuilder,
    server: ConfigBuilder,
    listed: &[SignatureScheme],
) -> Vec<(Vec<u8>, usize)> {
    let now = Instant::now();
    let client = client.with_chain_signature_algorithms(listed);
    let mut client = endpoint(new_client, client, true, now);
    let mut server = endpoint(new, server, false, now);
    let datagrams = connect(&mut client, &mut server, now);
    assert_eq!(server.protocol_version(), Some(version));
    hellos(&datagrams)
}

/// RFC 8446, section 4.1.2: the second hello has the same lists as the first, after a HelloVerifyRequest and
/// after a HelloRetryRequest, for a cookie or another group.
#[test]
fn each_hello_for_both_versions_has_the_same_lists() {
    let [p256, p384] = SignatureScheme::supported().into_inner().expect("our two");
    let rsa = SignatureScheme::RSA_PKCS1_SHA256;
    let pss = SignatureScheme::RSA_PSS_RSAE_SHA256;
    let in_messages = list([p256, p384, rsa]);
    let in_chain = list([pss, rsa, p256]);
    for (new, version) in SERVERS {
        for (has_cookie, groups) in [
            (false, &GROUPS[..]),
            (true, &GROUPS[..]),
            (false, &GROUPS[1..]),
            (true, &GROUPS[1..]),
        ] {
            let ours = Config::builder().kx_groups(&GROUPS);
            let theirs = Config::builder().kx_groups(groups);
            let theirs = theirs.use_server_cookie(has_cookie);
            let hellos = hellos_to(
                Dtls::new_auto,
                (new, version),
                ours,
                theirs,
                &[pss, rsa, p256],
            );
            let asks_again = has_cookie || (version == V13 && groups.len() == 1);
            assert_eq!(hellos.len(), 1 + usize::from(asks_again));
            for (hello, datagrams) in hellos {
                assert_eq!(datagrams, 1);
                assert_eq!(extension(&hello, 13), Some(&in_messages[..]));
                assert_eq!(extension(&hello, 50), Some(&in_chain[..]));
            }
        }
    }
}

/// RFC 5746, section 3.4, and RFC 7627, section 5.2: also the hello with the cookie.
#[test]
fn each_hello_has_what_the_first_handshake_needs() {
    const EXTENDED_MASTER_SECRET: usize = 23;
    const RENEGOTIATION_INFO: usize = 0xff01;

    for new in [Dtls::new_12 as New, Dtls::new_auto] {
        let theirs = Config::builder().use_server_cookie(true);
        let listed = SignatureScheme::supported();
        let hellos = hellos_to(new, SERVERS[0], Config::builder(), theirs, &listed);
        assert_eq!(hellos.len(), 2);
        for (hello, _) in hellos {
            assert_eq!(extension(&hello, EXTENDED_MASTER_SECRET), Some(&[][..]));
            assert_eq!(extension(&hello, RENEGOTIATION_INFO), Some(&[0][..]));
        }
    }
}

fn count_extensions(hello: &[u8]) -> usize {
    (0..=0xffff)
        .filter(|kind| extension(hello, *kind).is_some())
        .count()
}

/// Who has set all that adds an extension sends all of them, also with a cookie.
#[test]
fn a_hello_has_room_for_every_extension() {
    let listed = [SignatureScheme::RSA_PKCS1_SHA256];
    for (new, server, counts) in [
        // Without supported_versions and key_share when the server has DTLS 1.2
        (Dtls::new_auto as New, SERVERS[0], [10, 8]),
        (Dtls::new_auto, SERVERS[1], [10, 11]),
        (Dtls::new_13, SERVERS[1], [7, 8]),
        (Dtls::new_12, SERVERS[0], [8, 8]),
    ] {
        let ours = Config::builder()
            .kx_groups(&GROUPS)
            .srtp_profiles(dtls::SrtpProfile::ALL)
            .with_server_name("server.example");
        let theirs = Config::builder()
            .use_server_cookie(true)
            .send_chain_not_listed(true);
        let hellos = hellos_to(new, server, ours, theirs, &listed);
        let found: Vec<_> = hellos
            .iter()
            .map(|(hello, _)| count_extensions(hello))
            .collect();
        assert_eq!(found, counts);
    }
}

/// The longest list makes the hello longer than a datagram that was enough without it.
#[test]
fn a_hello_that_is_too_long_for_a_datagram_goes_in_parts() {
    let listed = sixteen();
    let is_rsa = |one: &SignatureScheme| one.as_u16() & 0xff == 1 && one.as_u16() < 0x0700;
    let rsa = listed.iter().copied().filter(is_rsa);
    let in_messages = list(SignatureScheme::supported().into_iter().chain(rsa));
    assert_eq!(in_messages.len(), 2 + 2 * 5);
    let ours = SignatureScheme::supported();
    for (new, server) in [
        (Dtls::new_12 as New, SERVERS[0]),
        (Dtls::new_13, SERVERS[1]),
        (Dtls::new_auto, SERVERS[0]),
        (Dtls::new_auto, SERVERS[1]),
    ] {
        for has_cookie in [false, true] {
            let hellos_with = |mtu: usize, listed: &[SignatureScheme]| {
                let client = Config::builder().kx_groups(&GROUPS).mtu(mtu);
                let theirs = Config::builder().use_server_cookie(has_cookie);
                hellos_to(new, server, client, theirs, listed)
            };
            let short = hellos_with(1150, &ours);
            let longest = short.iter().map(|(hello, _)| hello.len()).max();
            let mtu = RECORD_HEADER + MESSAGE_HEADER + longest.expect("a hello");
            let short = hellos_with(mtu, &ours);
            assert!(short.iter().all(|(_, datagrams)| *datagrams == 1));

            let long = hellos_with(mtu, &listed);
            assert_eq!(long.len(), 1 + usize::from(has_cookie));
            assert_eq!(long.len(), short.len());
            for ((hello, datagrams), (short, _)) in long.iter().zip(&short) {
                // The header, the length and 16 values, and three more in the other list
                assert_eq!(hello.len(), short.len() + 4 + 2 + 2 * 16 + 2 * 3);
                assert_eq!(extension(hello, 13), Some(&in_messages[..]));
                let in_chain = list(listed.iter().copied());
                assert_eq!(extension(hello, 50), Some(&in_chain[..]));
                let is_longer = RECORD_HEADER + MESSAGE_HEADER + hello.len() > mtu;
                assert_eq!(*datagrams, 1 + usize::from(is_longer));
            }
        }
    }
}
