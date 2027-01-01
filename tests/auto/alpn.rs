//! The protocol that both ends speak (RFC 7301), in every version.

#![cfg(feature = "rcgen")]

use std::time::Instant;

use dtls::{Config, Dtls, ProtocolVersion};

use crate::server_name::{New, connect, endpoint};

const V12: ProtocolVersion = ProtocolVersion::DTLS1_2;
const V13: ProtocolVersion = ProtocolVersion::DTLS1_3;

#[test]
fn the_two_agree_on_a_protocol_in_every_version() {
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
        for (ours, theirs, agreed) in [
            (
                &[&b"a"[..], b"b", b"c"][..],
                &[&b"c"[..], b"b"][..],
                Some(b"c"),
            ),
            (&[], &[b"c"], None),
            (&[b"c"], &[], None),
        ] {
            for has_cookie in [false, true] {
                let now = Instant::now();
                let ours = Config::builder().alpn_protocols(ours);
                let theirs = Config::builder().alpn_protocols(theirs);
                let theirs = theirs.use_server_cookie(has_cookie);
                let mut client = endpoint(new_client, ours, true, now);
                let mut server = endpoint(new_server, theirs, false, now);
                assert_eq!(client.alpn_protocol(), None);
                connect(&mut client, &mut server, now);

                let why = format!("pair {i}, cookie {has_cookie}, {agreed:?}");
                assert_eq!(server.protocol_version(), Some(version), "{why}");
                let agreed = agreed.map(|name| &name[..]);
                assert_eq!(client.alpn_protocol(), agreed, "{why}");
                assert_eq!(server.alpn_protocol(), agreed, "{why}");
            }
        }
    }
}
