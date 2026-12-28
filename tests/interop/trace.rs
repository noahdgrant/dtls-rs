//! What is in a datagram, for a look at a handshake that does not complete.

use super::{HANDSHAKE, HANDSHAKE_HEADER, RECORD_HEADER, u24};

/// The records of a datagram: the epoch and the number of each, and which part of which handshake
/// message it has. Encrypted content is only named.
pub fn describe(mut datagram: &[u8]) -> String {
    let mut out = Vec::new();
    while let Some((header, rest)) = datagram.split_at_checked(RECORD_HEADER) {
        // The first three bits of an encrypted record of DTLS 1.3 (RFC 9147, section 4).
        if header[0] >> 5 == 1 {
            break;
        }
        let len = usize::from(u16::from_be_bytes([header[11], header[12]]));
        let Some((body, rest)) = rest.split_at_checked(len) else {
            break;
        };
        datagram = rest;
        let (epoch, number) = (header[4], u24(&header[8..11]));
        let content = match (epoch, header[0]) {
            (0, HANDSHAKE) => messages(body),
            (_, content_type) => format!("type {content_type}, {len} bytes"),
        };
        out.push(format!("[{epoch}/{number} {content}]"));
    }
    if !datagram.is_empty() {
        out.push(format!("[{} bytes]", datagram.len()));
    }
    out.join(" ")
}

fn messages(mut body: &[u8]) -> String {
    let mut out = Vec::new();
    while let Some((header, rest)) = body.split_at_checked(HANDSHAKE_HEADER) {
        let (total, start) = (u24(&header[1..4]), u24(&header[6..9]));
        let end = start + u24(&header[9..12]);
        let message = u16::from_be_bytes([header[4], header[5]]);
        out.push(format!(
            "message {message} of type {}, {start}..{end} of {total}",
            header[0]
        ));
        body = rest.get(end - start..).unwrap_or_default();
    }
    out.join("; ")
}
