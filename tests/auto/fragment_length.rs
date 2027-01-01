//! The size of records that a client asks for (RFC 6066, section 4), in every version.

#![cfg(feature = "rcgen")]

use std::time::Instant;

use dtls::{Config, Dtls, Error, MaxFragmentLength, ProtocolVersion};

use crate::server_name::{New, connect, endpoint};

const V12: ProtocolVersion = ProtocolVersion::DTLS1_2;
const V13: ProtocolVersion = ProtocolVersion::DTLS1_3;

/// A server of DTLS 1.3 does not answer, which is its right.
#[test]
fn the_two_agree_on_a_size_in_dtls_1_2() {
    let pairs: [(New, New, ProtocolVersion); 7] = [
        (Dtls::new_12, Dtls::new_12, V12),
        (Dtls::new_12, Dtls::new_auto, V12),
        (Dtls::new_13, Dtls::new_13, V13),
        (Dtls::new_13, Dtls::new_auto, V13),
        (Dtls::new_auto, Dtls::new_12, V12),
        (Dtls::new_auto, Dtls::new_13, V13),
        (Dtls::new_auto, Dtls::new_auto, V13),
    ];
    let size = MaxFragmentLength::Bytes512;
    for (i, (new_client, new_server, version)) in pairs.into_iter().enumerate() {
        for has_cookie in [false, true] {
            let now = Instant::now();
            // One that a server has does not count.
            let larger = MaxFragmentLength::Bytes4096;
            let theirs = Config::builder().max_fragment_length(larger);
            let theirs = theirs.use_server_cookie(has_cookie);
            let ours = Config::builder().max_fragment_length(size);
            let mut client = endpoint(new_client, ours, true, now);
            let mut server = endpoint(new_server, theirs, false, now);
            connect(&mut client, &mut server, now);

            let why = format!("pair {i}, cookie {has_cookie}");
            assert_eq!(server.protocol_version(), Some(version), "{why}");
            let agreed = (version == V12).then_some(size);
            assert_eq!(client.max_fragment_length(), agreed, "{why}");
            assert_eq!(server.max_fragment_length(), agreed, "{why}");

            let more = [7; 513];
            let error = Err(Error::RecordTooLarge);
            assert_eq!(client.send_application_data(&more), error, "{why}");
            let sent = server.send_application_data(&more);
            let expected = if agreed.is_some() { error } else { Ok(513) };
            assert_eq!(sent, expected, "{why}");
        }
    }
}
