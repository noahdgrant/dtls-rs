#![no_main]

//! Fuzz target for a `PskClient` beside a true server.
//!
//! The input is a list of steps: forged records with chosen fields, raw bytes,
//! datagrams of the server as they are or changed, in any order and more than
//! once, and time. This gets past the first datagram, into all states of the
//! handshake and beyond it.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dtls::crypto::{Dtls12CipherSuite, rust_crypto};
use dtls::{Config, ConfigBuilder, Dtls, MaxFragmentLength, Output, PskClient, PskResolver};
use dtls::{Session, SessionTicketKey};
use libfuzzer_sys::fuzz_target;

const SECRET: &[u8] = b"secret";
const MAX_STEPS: usize = 200;

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

struct Configs {
    /// With little memory, and with an end by a forged alert.
    ///
    /// The third takes the extensions that are off by default, and a ticket.
    clients: [Arc<Config>; 3],
    /// The one for each client
    servers: [Arc<Config>; 3],
    now: Instant,
    /// The configuration does not keep it.
    _key: SessionTicketKey,
}

static CONFIGS: OnceLock<Configs> = OnceLock::new();

fn configs() -> Configs {
    let builder = || {
        Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
            .dangerously_set_rng_seed(7)
            .mtu(150)
    };
    let client = |builder: ConfigBuilder| {
        let builder = builder.with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
        Arc::new(builder.build().expect("client config"))
    };
    let server = |builder: ConfigBuilder| {
        let builder = builder.with_psk_server(Some(b"hint".to_vec()), Arc::new(FixedPsk));
        Arc::new(builder.build().expect("server config"))
    };
    let now = Instant::now();
    let key = SessionTicketKey::new(&rust_crypto::default_provider(), now).expect("a key");
    let more = || builder().mtu(600).alpn_protocols(&[b"coap", b"co"]);
    let with_ticket = more().session_ticket_keys(std::slice::from_ref(&key));
    let plain = server(builder());
    Configs {
        clients: [
            client(builder().max_queue_rx_bytes(2048)),
            client(builder().ignore_unprotected_alerts(false)),
            client(
                more()
                    .keep_session(true)
                    .with_server_name("a.example")
                    .max_fragment_length(MaxFragmentLength::Bytes512),
            ),
        ],
        servers: [plain.clone(), plain, server(with_ticket)],
        now,
        _key: key,
    }
}

/// What is left of the input. It gives zeros at its end.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }

    fn number(&mut self) -> usize {
        self.byte().into()
    }

    fn choose<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.number() % from.len()]
    }

    fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (bytes, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        bytes
    }
}

/// Up to 9 records.
fn forged_datagram(input: &mut Input, record_seq: &mut u8, alerts_end: bool) -> Vec<u8> {
    let mut datagram = Vec::new();
    for _ in 0..1 + input.number() % 9 {
        let content_type = input.choose(&[22, 22, 22, 22, 20, 21, 23, 99]);
        let mut fragment = Vec::new();
        if content_type == 22 {
            for _ in 0..input.number() % 10 {
                forged_message(input, &mut fragment);
            }
        } else {
            let length = input.number() % 40;
            fragment.extend_from_slice(input.bytes(length));
        }
        if content_type == 21 && alerts_end && !fragment.is_empty() {
            // A fatal alert would end the client, as it should.
            fragment[0] = 1;
        }

        *record_seq = record_seq.wrapping_add(1);
        let epoch = input.choose(&[0, 0, 0, 1, 2]);
        datagram.extend([content_type, 0xfe, 0xfd, 0, epoch]);
        datagram.extend([0, 0, 0, 0, input.byte(), *record_seq]);
        let too_long = u16::from(input.byte().is_multiple_of(16));
        datagram.extend((fragment.len() as u16 + too_long).to_be_bytes());
        datagram.extend(fragment);
    }
    datagram
}

fn forged_message(input: &mut Input, out: &mut Vec<u8>) {
    let kind = input.choose(&[2, 3, 12, 14, 20, 4, 11, 1]);
    let length = input.number();
    let offset = [0, input.number(), 0x00ff_ff00][input.number() % 3];
    let total = [length, offset + length, input.number(), 0x00ff_ffff][input.number() % 4];
    let message_seq = input.byte() % 8;
    let body = input.bytes(length);
    let claimed = match input.byte() % 16 {
        0 => length,
        _ => body.len(),
    };

    out.push(kind);
    out.extend_from_slice(&(total as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&[0, message_seq]);
    out.extend_from_slice(&(offset as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&(claimed as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
}

/// The session of an earlier connection, where nothing was wrong.
fn session(client: &Arc<Config>, server: &Arc<Config>, now: Instant) -> Session {
    let mut client = PskClient::new(Arc::clone(client), now);
    let mut server = Dtls::new_12_psk(Arc::clone(server), now);
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");
    let mut buffer = [0; 4096];
    for _ in 0..10 {
        loop {
            match client.poll_output(&mut buffer) {
                Output::Packet(packet) => server.handle_packet(packet).expect("a flight"),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        loop {
            match server.poll_output(&mut buffer) {
                Output::Packet(packet) => client.handle_packet(packet).expect("a flight"),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
    }
    client.session().expect("a session")
}

fuzz_target!(|data: &[u8]| {
    let configs = CONFIGS.get_or_init(configs);
    let mut input = Input(data);
    let mut now = configs.now;
    let mode = input.number() % 4;
    let config = &configs.clients[mode.min(2)];
    let server = &configs.servers[mode.min(2)];
    let mut client = PskClient::new(Arc::clone(config), now);
    if mode == 3 {
        assert!(client.resume(&session(config, server, now)));
    }
    let mut server = Dtls::new_12_psk(Arc::clone(server), now);
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");

    let mut from_server: Vec<Vec<u8>> = Vec::new();
    let mut buffer = [0; 4096];
    let mut server_connected = false;
    let mut record_seq = 0;

    for _ in 0..MAX_STEPS {
        loop {
            match client.poll_output(&mut buffer) {
                Output::Packet(packet) => {
                    let _ = server.handle_packet(packet);
                }
                // Only the server knows the key, and this is all it says.
                Output::ApplicationData(data) => assert_eq!(data, SECRET),
                // With an old session the server has its Finished first.
                Output::Connected => assert!(server_connected || mode == 3),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        loop {
            match server.poll_output(&mut buffer) {
                Output::Packet(packet) => from_server.push(packet.to_vec()),
                Output::Connected => server_connected = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        if input.0.is_empty() {
            return;
        }

        let result = match input.number() % 8 {
            0 => {
                let length = input.number();
                client.handle_packet(input.bytes(length))
            }
            1..=2 => client.handle_packet(&forged_datagram(
                &mut input,
                &mut record_seq,
                !config.ignore_unprotected_alerts(),
            )),
            3..=6 if from_server.is_empty() => Ok(()),
            3..=5 => client.handle_packet(&from_server[input.number() % from_server.len()]),
            6 => {
                let mut packet = from_server[input.number() % from_server.len()].clone();
                let at = (input.number() * 256 + input.number()) % packet.len();
                packet[at] ^= input.byte();
                if input.byte().is_multiple_of(4) {
                    packet.truncate(at);
                }
                client.handle_packet(&packet)
            }
            _ => {
                now += Duration::from_millis(input.number() as u64 * 20);
                if server_connected {
                    let _ = server.send_application_data(SECRET);
                }
                let _ = server.handle_timeout(now);
                client.handle_timeout(now)
            }
        };
        // Only the server has the keys, and it never ends the connection.
        while let Some(alert) = client.poll_alert() {
            assert!(!alert.is_protected());
        }
        if result.is_err() {
            return;
        }
    }
});
