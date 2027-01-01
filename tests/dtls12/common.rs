//! Shared helpers for DTLS 1.2 integration tests.

#![allow(unused)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::{Config, Dtls, Output, SecurityError, SrtpProfile};

/// Parsed DTLS 1.2 record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecHdr {
    pub ctype: u8,
    pub epoch: u16,
    pub seq: u64,
}

/// Handshake message types (RFC 5246 / 6347).
pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const HELLO_VERIFY_REQUEST: u8 = 3;
pub const CERTIFICATE: u8 = 11;
pub const SERVER_HELLO_DONE: u8 = 14;

/// Parse DTLS 1.2 record headers from a datagram.
pub fn parse_records(datagram: &[u8]) -> Vec<RecHdr> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 13 <= datagram.len() {
        let ctype = datagram[i];
        let epoch = u16::from_be_bytes([datagram[i + 3], datagram[i + 4]]);
        let seq_bytes = [
            0u8,
            0u8,
            datagram[i + 5],
            datagram[i + 6],
            datagram[i + 7],
            datagram[i + 8],
            datagram[i + 9],
            datagram[i + 10],
        ];
        let seq = u64::from_be_bytes(seq_bytes);
        let len = u16::from_be_bytes([datagram[i + 11], datagram[i + 12]]) as usize;
        out.push(RecHdr { ctype, epoch, seq });
        i += 13 + len;
    }
    out
}

/// Collect record headers from a slice of datagrams.
pub fn collect_headers(datagrams: &[Vec<u8>]) -> Vec<RecHdr> {
    datagrams.iter().flat_map(|d| parse_records(d)).collect()
}

/// Parse handshake message types from a datagram (content_type=22).
pub fn parse_handshake_types(datagram: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 13 <= datagram.len() {
        let ctype = datagram[i];
        let len = u16::from_be_bytes([datagram[i + 11], datagram[i + 12]]) as usize;

        // Only parse handshake records (content_type=22)
        if ctype == 22 && i + 14 <= datagram.len() {
            // Handshake message type is first byte of payload
            let hs_type = datagram[i + 13];
            out.push(hs_type);
        }
        i += 13 + len;
    }
    out
}

/// Assert that retransmitted records have the same epochs but increased sequence numbers.
pub fn assert_epochs_and_seq_increased(init: &[RecHdr], resend: &[RecHdr]) {
    assert_eq!(
        init.len(),
        resend.len(),
        "record count must match between initial and resend"
    );
    for (a, b) in init.iter().zip(resend.iter()) {
        assert_eq!(
            a.epoch, b.epoch,
            "epoch must match for the same record on resend"
        );
        assert!(
            b.seq > a.seq,
            "sequence must increase on resend: {:?} -> {:?}",
            a,
            b
        );
    }
}

/// Poll until `Timeout`, collecting only packets.
pub fn collect_packets(endpoint: &mut Dtls) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 2048];
    loop {
        match endpoint.poll_output(&mut buf) {
            Output::Packet(p) => out.push(p.to_vec()),
            Output::Timeout(_) => break,
            _ => {}
        }
    }
    out
}

/// Collected outputs from polling an endpoint to `Timeout`.
#[derive(Default, Debug)]
pub struct DrainedOutputs {
    pub packets: Vec<Vec<u8>>,
    pub connected: bool,
    pub intermediates: Vec<Vec<u8>>,
    pub peer_cert: Option<Vec<u8>>,
    pub peer_raw_public_key: Option<Vec<u8>>,
    pub keying_material: Option<(Vec<u8>, SrtpProfile)>,
    pub app_data: Vec<Vec<u8>>,
    pub timeout: Option<Instant>,
    pub close_notify: bool,
    /// Why a server refused a ClientHello and waits for another
    pub refused: Option<SecurityError>,
}

/// Poll until `Timeout`, collecting everything.
pub fn drain_outputs(endpoint: &mut Dtls) -> DrainedOutputs {
    let mut result = DrainedOutputs::default();
    let mut buf = vec![0u8; 4096];
    loop {
        match endpoint.poll_output(&mut buf) {
            Output::Packet(p) => result.packets.push(p.to_vec()),
            Output::Connected => result.connected = true,
            Output::Intermediate(cert) => result.intermediates.push(cert.to_vec()),
            Output::PeerCert(cert) => result.peer_cert = Some(cert.to_vec()),
            Output::PeerRawPublicKey(key) => result.peer_raw_public_key = Some(key.to_vec()),
            Output::KeyingMaterial(km, profile) => {
                result.keying_material = Some((km.to_vec(), profile));
            }
            Output::ApplicationData(data) => result.app_data.push(data.to_vec()),
            Output::CloseNotify => result.close_notify = true,
            Output::HelloRefused(error) => result.refused = Some(error),
            Output::Timeout(t) => {
                result.timeout = Some(t.into());
                break;
            }
            _ => {}
        }
    }
    result
}

/// Deliver a slice of packets to a destination endpoint.
pub fn deliver_packets(packets: &[Vec<u8>], dest: &mut Dtls) {
    for p in packets {
        // Ignore errors - they may be expected for duplicates/replays
        let _ = dest.handle_packet(p);
    }
}

/// Trigger a timeout by advancing time 2 seconds.
pub fn trigger_timeout(ep: &mut Dtls, now: &mut Instant) {
    *now += Duration::from_secs(2);
    // After a loss a flight waits longer. Without one there is nothing to wait for.
    if let Output::Timeout(due) = ep.poll_output(&mut [0; 2048]) {
        let wait = due.saturating_duration_since((*now).into());
        if wait < Duration::from_secs(20) {
            *now += wait;
        }
    }
    ep.handle_timeout(*now).expect("handle_timeout");
}

/// Create a DTLS 1.2 config with default settings, that also asks for SRTP.
pub fn dtls12_config() -> Arc<Config> {
    let config = Config::builder().srtp_profiles(dtls::SrtpProfile::ALL);
    Arc::new(config.build().expect("Failed to build config"))
}

/// Create a DTLS 1.2 config with custom MTU.
pub fn dtls12_config_with_mtu(mtu: usize) -> Arc<Config> {
    Arc::new(
        Config::builder()
            .mtu(mtu)
            .build()
            .expect("Failed to build config"),
    )
}

/// Complete a full DTLS 1.2 handshake between client and server.
///
/// Returns the final `Instant` (time advanced during the handshake).
/// Panics if the handshake does not complete within the iteration limit.
pub fn complete_dtls12_handshake(
    client: &mut Dtls,
    server: &mut Dtls,
    mut now: Instant,
) -> Instant {
    let mut client_connected = false;
    let mut server_connected = false;

    for i in 0..60 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(client);
        let server_out = drain_outputs(server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        deliver_packets(&client_out.packets, server);
        deliver_packets(&server_out.packets, client);

        if client_connected && server_connected {
            return now;
        }

        // Trigger retransmissions periodically
        if i % 5 == 4 {
            now += Duration::from_secs(2);
        } else {
            now += Duration::from_millis(50);
        }
    }

    panic!("DTLS 1.2 handshake did not complete within iteration limit");
}

/// Create a connected DTLS 1.2 client/server pair with self-signed certificates.
///
/// Returns `(client, server, now)` with the handshake already completed.
#[cfg(feature = "rcgen")]
pub fn setup_connected_12_pair(now: Instant) -> (Dtls, Dtls, Instant) {
    use dtls::certificate::generate_self_signed_certificate;

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");
    let config = dtls12_config();

    let mut client = Dtls::new_12(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_12(config, server_cert, now);
    server.set_active(false);

    let now = complete_dtls12_handshake(&mut client, &mut server, now);
    (client, server, now)
}

/// ServerKeyExchange handshake type (RFC 5246).
pub const SERVER_KEY_EXCHANGE: u8 = 12;

fn read_u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}

/// The body of an unfragmented ServerKeyExchange in `datagram`, to tamper with in flight.
pub fn server_key_exchange_body_mut(datagram: &mut [u8]) -> Option<&mut [u8]> {
    handshake_body_mut(datagram, SERVER_KEY_EXCHANGE)
}

/// The body of an unfragmented handshake message in `datagram`.
pub fn handshake_body_mut(datagram: &mut [u8], msg_type: u8) -> Option<&mut [u8]> {
    let mut i = 0usize;
    while i + 13 <= datagram.len() {
        let ctype = datagram[i];
        let len = u16::from_be_bytes([datagram[i + 11], datagram[i + 12]]) as usize;
        let rec_end = i + 13 + len;
        if rec_end > datagram.len() {
            return None;
        }
        if ctype == 22 {
            let mut h = i + 13;
            while h + 12 <= rec_end {
                let msg_len = read_u24(&datagram[h + 1..h + 4]);
                let frag_offset = read_u24(&datagram[h + 6..h + 9]);
                let frag_len = read_u24(&datagram[h + 9..h + 12]);
                let body = h + 12;
                if body + frag_len > rec_end {
                    break;
                }
                if datagram[h] == msg_type && frag_offset == 0 && frag_len == msg_len {
                    return Some(&mut datagram[body..body + frag_len]);
                }
                h = body + frag_len;
            }
        }
        i = rec_end;
    }
    None
}

/// Run a handshake, passing every server datagram through `tamper` before the client
/// sees it. Returns the first error the client reports, or `None` if it reports none.
pub fn client_error_with_tampered_server(
    client: &mut Dtls,
    server: &mut Dtls,
    mut tamper: impl FnMut(&mut [u8]),
) -> Option<dtls::Error> {
    let now = Instant::now();
    for _ in 0..30 {
        if let Err(e) = client.handle_timeout(now) {
            return Some(e);
        }
        server.handle_timeout(now).expect("server timeout");
        deliver_packets(&drain_outputs(client).packets, server);
        for mut packet in drain_outputs(server).packets {
            tamper(&mut packet);
            if let Err(e) = client.handle_packet(&packet) {
                return Some(e);
            }
        }
    }
    None
}

/// A new P-256 key: the SubjectPublicKeyInfo of its public key, and its private key (PKCS#8).
pub fn raw_key_pair() -> (Vec<u8>, Vec<u8>) {
    // The SubjectPublicKeyInfo of an uncompressed point on P-256 (RFC 5480), up to the point
    const PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    let config = Config::default();
    let keys = config.crypto_provider().key_provider;
    let scheme = dtls::crypto::SignatureScheme::ECDSA_SECP256R1_SHA256;
    let key = keys.generate_signing_key(scheme).expect("generate key");
    let public_key = [&PREFIX[..], &key.public_key].concat();
    (public_key, key.private_key.clone())
}
