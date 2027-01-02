//! The name of the server that a client asks for (RFC 6066, section 3), in every version.

#![cfg(feature = "rcgen")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::{Config, ConfigBuilder, Dtls, DtlsCertificate, NamedGroup, ProtocolVersion};

use crate::common::*;

pub type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, dtls::Error>;

const NAME: &str = "server.example.org";

/// Those that leave a ClientHello in one datagram. A client has a key share for the first one.
const GROUPS: [NamedGroup; 2] = [NamedGroup::X25519, NamedGroup::Secp256r1];

fn config(groups: &[NamedGroup]) -> ConfigBuilder {
    Config::builder().kx_groups(groups)
}

pub fn endpoint(new: New, config: ConfigBuilder, is_client: bool, now: Instant) -> Dtls {
    let certificate = generate_self_signed_certificate().expect("certificate");
    let config = Arc::new(config.build().expect("config"));
    let mut endpoint = new(config, certificate, now).expect("a certificate");
    endpoint.set_active(is_client);
    endpoint
}

/// Connect the two, and give the ClientHellos.
pub fn connect(client: &mut Dtls, server: &mut Dtls, mut now: Instant) -> Vec<Vec<u8>> {
    let mut hellos = Vec::new();
    let (mut client_connected, mut server_connected) = (false, false);
    for _ in 0..40 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        let from_client = drain_outputs(client);
        let from_server = drain_outputs(server);
        client_connected |= from_client.connected;
        server_connected |= from_server.connected;
        // A handshake record in epoch 0, with a ClientHello
        let packets = from_client.packets.iter();
        let is_hello = |packet: &&Vec<u8>| packet[0] == 22 && packet[13] == 1;
        hellos.extend(packets.filter(is_hello).cloned());
        deliver_packets(&from_client.packets, server);
        deliver_packets(&from_server.packets, client);
        now += Duration::from_millis(10);
    }
    assert!(client_connected && server_connected);
    hellos
}

#[test]
fn the_server_learns_the_name_that_the_client_asks_for() {
    const V12: ProtocolVersion = ProtocolVersion::DTLS1_2;
    const V13: ProtocolVersion = ProtocolVersion::DTLS1_3;
    let pairs: [(New, New, ProtocolVersion); 7] = [
        (Dtls::new_12, Dtls::new_12, V12),
        (Dtls::new_12, Dtls::new_auto, V12),
        (Dtls::new_13, Dtls::new_13, V13),
        (Dtls::new_13, Dtls::new_auto, V13),
        (Dtls::new_auto, Dtls::new_12, V12),
        (Dtls::new_auto, Dtls::new_13, V13),
        (Dtls::new_auto, Dtls::new_auto, V13),
    ];
    for (i, (new_client, new_server, version)) in pairs.into_iter().enumerate() {
        // No second hello, one for the cookie, one for another group, and one for both
        for (has_cookie, groups) in [
            (false, &GROUPS[..]),
            (true, &GROUPS[..]),
            (false, &GROUPS[1..]),
            (true, &GROUPS[1..]),
        ] {
            for name in [None, Some(NAME)] {
                let now = Instant::now();
                let ours = config(&GROUPS);
                let ours = match name {
                    Some(name) => ours.with_server_name(name),
                    None => ours,
                };
                let mut client = endpoint(new_client, ours, true, now);
                // A server does not send its own, nor say that a client asked for it.
                let theirs = config(groups).use_server_cookie(has_cookie);
                let theirs = theirs.with_server_name("not.sent");
                let mut server = endpoint(new_server, theirs, false, now);
                assert_eq!(server.server_name(), None);

                let hellos = connect(&mut client, &mut server, now);
                let why = format!("pair {i}, cookie {has_cookie}, {groups:?}, {name:?}");
                assert_eq!(server.protocol_version(), Some(version), "{why}");
                assert_eq!(server.server_name(), name, "{why}");
                assert_eq!(client.server_name(), None, "{why}");

                // RFC 8446, section 4.1.2: the second hello has what the first one had.
                let asks_again = has_cookie || (version == V13 && groups.len() == 1);
                assert_eq!(hellos.len(), 1 + usize::from(asks_again), "{why}");
                for hello in hellos {
                    let mut places = hello.windows(NAME.len());
                    let has_name = places.any(|bytes| bytes == NAME.as_bytes());
                    assert_eq!(has_name, name.is_some(), "{why}");
                }
            }
        }
    }
}
