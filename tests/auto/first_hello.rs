//! The first ClientHello of a client of both versions, which goes in fragments if it does not fit in a
//! datagram (RFC 6347, section 4.2.3, and RFC 9147, section 5.5).

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::{Config, ConfigBuilder, Dtls, DtlsCertificate, NamedGroup, ProtocolVersion};

use crate::common::*;

type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, dtls::Error>;

const V12: ProtocolVersion = ProtocolVersion::DTLS1_2;
const V13: ProtocolVersion = ProtocolVersion::DTLS1_3;

const RECORD_HEADER: usize = 13;
const HEADERS: usize = RECORD_HEADER + 12;

/// Enough for a flight in the smallest datagrams.
fn config(mtu: usize) -> ConfigBuilder {
    Config::builder().mtu(mtu).max_queue_tx(100)
}

fn endpoint(new: New, config: ConfigBuilder, is_client: bool, now: Instant) -> Dtls {
    let certificate = generate_self_signed_certificate().expect("certificate");
    let config = Arc::new(config.build().expect("config"));
    let mut endpoint = new(config, certificate, now).expect("a certificate");
    endpoint.set_active(is_client);
    endpoint.handle_timeout(now).expect("the start");
    endpoint
}

fn client(config: ConfigBuilder, now: Instant) -> Dtls {
    endpoint(Dtls::new_auto, config, true, now)
}

fn number(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |sum, byte| sum << 8 | usize::from(*byte))
}

/// The body of the hello that these datagrams have, one record in each. The first one has this number.
fn hello_in(datagrams: &[Vec<u8>], first_number: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, datagram) in datagrams.iter().enumerate() {
        // Plaintext in epoch 0, in the version that a hello for both has
        assert_eq!(datagram[..5], [22, 0xFE, 0xFD, 0, 0]);
        assert_eq!(number(&datagram[5..11]), first_number + i);
        assert_eq!(number(&datagram[11..13]), datagram.len() - RECORD_HEADER);
        let header = &datagram[RECORD_HEADER..HEADERS];
        assert_eq!((header[0], number(&header[4..6])), (1, 0), "message 0");
        assert_eq!(number(&header[6..9]), body.len());
        assert_eq!(number(&header[9..12]), datagram.len() - HEADERS);
        body.extend_from_slice(&datagram[HEADERS..]);
        assert_eq!(
            number(&header[1..4]) == body.len(),
            i + 1 == datagrams.len()
        );
    }
    body
}

/// The same without the key of X25519, which is another each time.
fn without_key(mut body: Vec<u8>) -> Vec<u8> {
    let mut places = body.windows(4);
    let at = places
        .position(|bytes| bytes == [0, 29, 0, 32])
        .expect("a key")
        + 4;
    body[at..at + 32].fill(0);
    body
}

#[test]
fn it_goes_in_fragments_only_if_it_does_not_fit() {
    let now = Instant::now();
    let seeded = |mtu| config(mtu).dangerously_set_rng_seed(1);
    let whole = collect_packets(&mut client(seeded(1150), now));
    assert_eq!(whole.len(), 1);
    let len = whole[0].len();
    let body = without_key(hello_in(&whole, 0));
    for mtu in [64, 65, 100, 110, len - 1, len, len + 1, 508, 2000] {
        let sent = collect_packets(&mut client(seeded(mtu), now));
        assert_eq!(sent.len(), body.len().div_ceil(mtu - HEADERS), "{mtu}");
        assert!(sent.iter().all(|datagram| datagram.len() <= mtu), "{mtu}");
        assert_eq!(without_key(hello_in(&sent, 0)), body, "{mtu}");
    }
}

/// The docs of `ConfigBuilder::mtu` have these lengths.
#[test]
fn it_is_no_longer_than_the_docs_say() {
    let long = [&["a"; 60].concat()[..]; 4].join(".");
    let names = [
        (None, 171),
        (Some("server.example.org"), 198),
        (Some(&long[..]), 423),
    ];
    for (name, most) in names {
        let config = Config::builder();
        let config = match name {
            Some(name) => config.with_server_name(name),
            None => config,
        };
        let sent = collect_packets(&mut client(config, Instant::now()));
        assert_eq!(sent.len(), 1);
        assert!(
            (most - 2..=most).contains(&sent[0].len()),
            "{}",
            sent[0].len()
        );
    }
}

/// Also if the application has not taken all of it by then. Each record has a number of its own.
#[test]
fn it_goes_again_from_its_start() {
    let now = Instant::now();
    let later = now + Duration::from_secs(5);
    let mut client = client(config(64), now);
    let first = collect_packets(&mut client);
    assert!(first.len() > 2, "parts are left after the second one");
    let body = hello_in(&first, 0);
    client.handle_timeout(later).expect("a timeout");

    let mut buffer = [0; 100];
    let dtls::Output::Packet(part) = client.poll_output(&mut buffer) else {
        panic!("no part of the hello");
    };
    assert_eq!(part[HEADERS..], first[0][HEADERS..]);
    client
        .handle_timeout(later + Duration::from_secs(10))
        .expect("a timeout");
    // The second part was made, and its number is not taken again.
    let again = collect_packets(&mut client);
    assert_eq!(hello_in(&again, first.len() + 2), body);
}

/// An end before all of it has gone leaves nothing to send.
#[test]
fn nothing_of_it_goes_after_the_end() {
    let mut client = client(config(100), Instant::now());
    let mut buffer = [0; 100];
    let part = client.poll_output(&mut buffer);
    assert!(matches!(part, dtls::Output::Packet(_)));
    client.close().expect("the end");
    assert!(collect_packets(&mut client).is_empty());
}

/// How the fragments of the first hello come to the server.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Way {
    InOrder,
    Reversed,
    /// Without this one, until the client sends the hello again.
    Without(usize),
}

/// Connect the two. All that they send after the first hello arrives.
fn connect(client: &mut Dtls, server: &mut Dtls, way: Way, mut now: Instant) {
    let mut first = collect_packets(client);
    assert!(first.len() > 1, "fragments");
    match way {
        Way::InOrder => {}
        Way::Reversed => first.reverse(),
        Way::Without(i) => drop(first.remove(i)),
    }
    collect_packets(server);
    deliver_packets(&first, server);
    let (mut client_connected, mut server_connected) = (false, false);
    let mut data = (Vec::new(), Vec::new());
    for _ in 0..40 {
        if !data.0.is_empty() && !data.1.is_empty() {
            break;
        }
        let from_client = drain_outputs(client);
        let from_server = drain_outputs(server);
        if from_client.connected {
            client
                .send_application_data(b"to the server")
                .expect("data");
        }
        if from_server.connected {
            server
                .send_application_data(b"to the client")
                .expect("data");
        }
        client_connected |= from_client.connected;
        server_connected |= from_server.connected;
        data.0.extend(from_client.app_data);
        data.1.extend(from_server.app_data);
        deliver_packets(&from_client.packets, server);
        deliver_packets(&from_server.packets, client);
        now += Duration::from_millis(100);
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
    }
    assert!(client_connected && server_connected);
    assert_eq!(data.0, [b"to the client"]);
    assert_eq!(data.1, [b"to the server"]);
}

/// The Finished messages have a hash of the whole hello, however it came (RFC 6347, section 4.2.6, and RFC
/// 9147, section 5.2).
#[test]
fn our_servers_take_it_in_fragments() {
    const GROUPS: [NamedGroup; 2] = [NamedGroup::X25519, NamedGroup::Secp256r1];
    let servers: [(New, ProtocolVersion); 3] = [
        (Dtls::new_12, V12),
        (Dtls::new_13, V13),
        (Dtls::new_auto, V13),
    ];
    for (i, (new_server, version)) in servers.into_iter().enumerate() {
        // The second list has no group of the key share, so a server of DTLS 1.3 asks for another.
        for groups in [&GROUPS[..], &GROUPS[1..]] {
            for has_cookie in [false, true] {
                for way in [
                    Way::InOrder,
                    Way::Reversed,
                    Way::Without(0),
                    Way::Without(1),
                ] {
                    let why = format!("server {i}, {groups:?}, cookie {has_cookie}, {way:?}");
                    let now = Instant::now();
                    let ours = config(100).kx_groups(&GROUPS);
                    let mut client = client(ours, now);
                    let theirs = config(1150).kx_groups(groups).use_server_cookie(has_cookie);
                    let mut server = endpoint(new_server, theirs, false, now);
                    connect(&mut client, &mut server, way, now);
                    assert_eq!(client.protocol_version(), Some(version), "{why}");
                    assert_eq!(server.protocol_version(), Some(version), "{why}");
                }
            }
        }
    }
}
