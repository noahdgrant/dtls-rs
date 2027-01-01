#![no_main]

//! Fuzz target for the records of a server, or a client, with AES-128-CBC and HMAC-SHA256.
//!
//! After an honest handshake, the input makes records: honest ones, changed ones, and ones with a
//! plaintext of its choice, which only a peer with the keys can make. A second and simple
//! implementation says which of them are right. dtls-rs has to come to the same result, and
//! give no other sign.

#[path = "../../tests/cbc_peer/mod.rs"]
mod cbc_peer;

use std::sync::Arc;
use std::time::Instant;

use cbc_peer::{APPLICATION_DATA, HEADER_LEN, IV_LEN, MAC_LEN, Offer, PSK_AES128_CBC_SHA256};
use cbc_peer::{Protection, accept, connect, poll, record};
use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, Dtls, PskResolver};
use libfuzzer_sys::fuzz_target;

const MAX_STEPS: usize = 30;
const PSK: &[u8] = b"0123456789abcdef";

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(PSK.to_vec())
    }
}

/// What is left of the input. It gives zeros at its end.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }

    fn number(&mut self) -> usize {
        usize::from(self.byte()) << 8 | usize::from(self.byte())
    }

    fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (bytes, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        bytes
    }
}

/// A plaintext of whole blocks that is close to a right one.
fn plaintext(input: &mut Input, ours: &Protection, seq: u64) -> Vec<u8> {
    let len = input.number() % 600;
    let mut content = input.bytes(len).to_vec();
    content.resize(len, 0);
    let mut plaintext = ours.plaintext(APPLICATION_DATA, seq, &content, 0);
    let more = usize::from(input.byte()) % 16;
    if let Ok(padding) = u8::try_from(usize::from(plaintext[plaintext.len() - 1]) + more * 16) {
        let without = plaintext.len() - usize::from(plaintext[plaintext.len() - 1]) - 1;
        plaintext.truncate(without);
        plaintext.resize(without + usize::from(padding) + 1, padding);
    }
    // Changes, most of them near the end, where the MAC and the padding are
    for _ in 0..input.byte() % 4 {
        let back = 1 + input.number() % plaintext.len().min(320);
        let at = plaintext.len() - back;
        plaintext[at] ^= input.byte();
    }
    plaintext
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let mode = input.byte();
    let encrypt_then_mac = mode & 1 == 1;
    let is_client = mode & 2 == 2;
    let config = Config::builder()
        .dangerously_set_rng_seed(7)
        .use_server_cookie(false)
        .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CBC_SHA256]);
    let config = match is_client {
        true => config.with_psk_client(b"device".to_vec(), Arc::new(FixedPsk)),
        false => config.with_psk_server(None, Arc::new(FixedPsk)),
    };
    let now = Instant::now();
    let mut dtls = Dtls::new_12_psk(Arc::new(config.build().expect("config")), now);
    dtls.set_active(is_client);
    dtls.handle_timeout(now).expect("start");
    let encrypt_then_mac_data = encrypt_then_mac.then_some(&[][..]);
    let connected = if is_client {
        accept(&mut dtls, encrypt_then_mac_data, PSK)
    } else {
        let offer = Offer {
            suites: &[PSK_AES128_CBC_SHA256],
            encrypt_then_mac: encrypt_then_mac_data,
            takes_ticket: false,
        };
        connect(&mut dtls, &offer, PSK)
    };
    let (session, _) = connected.expect("a session");
    assert_eq!(session.hello.encrypt_then_mac, encrypt_then_mac);
    let ours = &session.ours;

    let mut seq = 1;
    for _ in 0..MAX_STEPS {
        if input.0.is_empty() {
            return;
        }
        let kind = input.byte() % 8;
        let mut packet = match kind {
            0 => ours.seal(APPLICATION_DATA, seq, input.bytes(20)),
            // Whatever the input has, with a right MAC if that comes last
            1 => {
                let len = input.number() % 400 / 16 * 16;
                let mut blocks = input.bytes(len).to_vec();
                blocks.resize(len, input.byte());
                ours.seal_blocks(APPLICATION_DATA, seq, [1; 16], &blocks)
            }
            // No whole blocks
            2 => {
                let len = input.number() % 200;
                let mut fragment = input.bytes(len).to_vec();
                if encrypt_then_mac {
                    fragment.extend(ours.mac(APPLICATION_DATA, seq, &fragment));
                }
                record(APPLICATION_DATA, 1, seq, &fragment)
            }
            _ => {
                let plaintext = plaintext(&mut input, ours, seq);
                ours.seal_blocks(APPLICATION_DATA, seq, [2; 16], &plaintext)
            }
        };
        if kind == 7 {
            let at = HEADER_LEN + input.number() % (packet.len() - HEADER_LEN);
            packet[at] ^= input.byte();
        }

        let expected = ours.check(&packet);
        if expected.is_some() {
            assert!(packet.len() >= HEADER_LEN + IV_LEN + MAC_LEN + 16);
        }
        dtls.handle_packet(&packet).expect("no error");
        let polled = poll(&mut dtls);
        assert!(polled.packets.is_empty() && !polled.connected && !polled.close_notify);
        assert_eq!(polled.data.first(), expected.as_ref());
        assert!(polled.data.len() <= 1);
        if expected.is_some() {
            dtls.handle_packet(&packet).expect("no error");
            assert!(poll(&mut dtls).data.is_empty(), "a replay");
            seq += 1;
        }

        let answer = vec![kind; input.number() % 1200];
        dtls.send_application_data(&answer).expect("send");
        let sent = poll(&mut dtls).packets;
        assert_eq!(sent.len(), 1);
        assert_eq!(session.theirs.open(&sent[0]), answer);
    }
});
