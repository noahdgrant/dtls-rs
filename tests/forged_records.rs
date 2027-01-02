//! Records that anyone who can forge the peer's address can send do not keep a handshake from
//! completing.

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigBuilder, Dtls, Output, PskResolver};

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

#[derive(Clone, Copy, Debug)]
enum Version {
    Psk12,
    Certificate12,
    Dtls13,
}

fn endpoint(version: Version, config: ConfigBuilder, active: bool, now: Instant) -> Dtls {
    let config = match (version, active) {
        (Version::Psk12, true) => config
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256])
            .with_psk_client(b"device".to_vec(), Arc::new(FixedPsk)),
        (Version::Psk12, false) => config
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256])
            .with_psk_server(Some(b"hint".to_vec()), Arc::new(FixedPsk)),
        _ => config,
    };
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let mut dtls = match version {
        Version::Psk12 => Dtls::new_12_psk(config, now),
        Version::Certificate12 => Dtls::new_12(config, certificate, now).expect("a certificate"),
        Version::Dtls13 => Dtls::new_13(config, certificate, now).expect("a certificate"),
    };
    dtls.set_active(active);
    dtls
}

fn record(content_type: u8, seq: u16, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0];
    out.extend(seq.to_be_bytes());
    out.extend((fragment.len() as u16).to_be_bytes());
    out.extend(fragment);
    out
}

fn piece(kind: u8, length: u32, seq: u16, offset: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(&length.to_be_bytes()[1..]);
    out.extend(seq.to_be_bytes());
    out.extend(&offset.to_be_bytes()[1..]);
    out.extend(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend(body);
    out
}

fn drain(dtls: &mut Dtls, packets: &mut Vec<Vec<u8>>) -> bool {
    let mut buffer = [0; 2048];
    let mut connected = false;
    loop {
        match dtls.poll_output(&mut buffer) {
            Output::Packet(packet) => packets.push(packet.to_vec()),
            Output::Connected => connected = true,
            Output::Timeout(_) => return connected,
            _ => {}
        }
    }
}

/// What is wrong with the handshake if `forged` arrives once at one end, after
/// it has taken `after` datagrams of the other. Nothing gets lost.
fn problem(
    version: Version,
    config: fn() -> ConfigBuilder,
    to_client: bool,
    after: usize,
    reversed: bool,
    forged: &[Vec<u8>],
) -> Option<String> {
    let mut now = Instant::now();
    let mut client = endpoint(version, config(), true, now);
    let mut server = endpoint(version, config(), false, now);
    let (mut client_connected, mut server_connected) = (false, false);
    let (mut to_the_client, mut to_the_server) = (Vec::new(), Vec::new());
    let mut taken = 0;

    for _ in 0..8 {
        for (dtls, is_client) in [(&mut client, true), (&mut server, false)] {
            let mut packets = if is_client {
                std::mem::take(&mut to_the_client)
            } else {
                std::mem::take(&mut to_the_server)
            };
            if reversed {
                packets.reverse();
            }
            let (out, connected) = if is_client {
                (&mut to_the_server, &mut client_connected)
            } else {
                (&mut to_the_client, &mut server_connected)
            };
            if let Err(error) = dtls.handle_timeout(now) {
                return Some(format!("{error:?}"));
            }
            *connected |= drain(dtls, out);
            // One more turn for forged datagrams that come after all others
            for packet in packets.iter().map(Some).chain([None]) {
                if is_client == to_client && taken == after {
                    for datagram in forged {
                        if let Err(error) = dtls.handle_packet(datagram) {
                            return Some(format!("forged: {error:?}"));
                        }
                        *connected |= drain(dtls, out);
                    }
                    taken += 1;
                }
                let Some(packet) = packet else { continue };
                if is_client == to_client {
                    taken += 1;
                }
                if let Err(error) = dtls.handle_packet(packet) {
                    return Some(format!("true: {error:?}"));
                }
                *connected |= drain(dtls, out);
            }
        }
        if client_connected && server_connected {
            return None;
        }
        now += Duration::from_secs(4);
    }
    Some(format!("{client:?} {server:?}"))
}

fn shapes() -> Vec<(String, Vec<Vec<u8>>)> {
    let mut shapes = vec![
        ("nothing", vec![]),
        ("no message", vec![record(HANDSHAKE, 0, &[0])]),
        ("empty record", vec![record(HANDSHAKE, 0, &[])]),
        (
            "many without a message",
            (0..40).map(|i| record(HANDSHAKE, i, &[0])).collect(),
        ),
        (
            "plaintext data",
            vec![record(APPLICATION_DATA, 0, b"plain")],
        ),
        (
            "much plaintext data",
            (0..40)
                .map(|i| record(APPLICATION_DATA, i, b"plain"))
                .collect(),
        ),
        (
            "ChangeCipherSpec",
            (0..6)
                .map(|i| record(CHANGE_CIPHER_SPEC, i, &[1]))
                .collect(),
        ),
    ]
    .into_iter()
    .map(|(name, datagrams)| (name.to_string(), datagrams))
    .collect::<Vec<_>>();

    for seq in [0, 1, 2, 3, 5, 8] {
        for kind in [2, 12, 20] {
            for (length, offset, size) in [(100, 0, 5), (100, 20, 5), (0x00ff_ffff, 3, 1)] {
                let piece = piece(kind, length, seq, offset, &vec![0; size]);
                let name = format!("message {seq} of type {kind}, {size} at {offset} of {length}");
                shapes.push((name, vec![record(HANDSHAKE, 0, &piece)]));
            }
        }
        // The first piece decides where the datagram goes.
        let hidden = [
            piece(2, 100, seq, 50, &[0; 5]),
            piece(12, 100, 8, 50, &[0; 5]),
        ]
        .concat();
        shapes.push((
            format!("piece of message 8 behind one of {seq}"),
            vec![record(HANDSHAKE, 0, &hidden)],
        ));
    }
    shapes
}

fn assert_connects(version: Version) {
    fn large() -> ConfigBuilder {
        Config::builder()
    }
    fn small() -> ConfigBuilder {
        Config::builder().mtu(200).max_queue_tx(50)
    }

    let mut problems = Vec::new();
    for (config_name, config) in [("large", large as fn() -> _), ("small", small as fn() -> _)] {
        for to_client in [true, false] {
            for reversed in [false, true] {
                // A flight of large datagrams has too few to come in another order.
                if reversed && config_name == "large" {
                    continue;
                }
                for after in 0..4 {
                    for (name, forged) in shapes() {
                        let problem = problem(version, config, to_client, after, reversed, &forged);
                        if let Some(problem) = problem {
                            problems.push(format!(
                                "{name}; {config_name} datagrams, to client {to_client}, \
                                 after {after}, reversed {reversed}: {problem}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
#[cfg_attr(not(feature = "aws-lc-rs"), ignore = "takes minutes")]
fn dtls12_with_a_pre_shared_key_connects() {
    assert_connects(Version::Psk12);
}

#[test]
#[cfg_attr(not(feature = "aws-lc-rs"), ignore = "takes minutes")]
fn dtls12_with_certificates_connects() {
    assert_connects(Version::Certificate12);
}

#[test]
#[cfg_attr(not(feature = "aws-lc-rs"), ignore = "takes minutes")]
fn dtls13_connects() {
    assert_connects(Version::Dtls13);
}
