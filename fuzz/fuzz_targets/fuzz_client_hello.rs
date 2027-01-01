#![no_main]

//! Fuzz target for the step that looks at a ClientHello before there is a server for it.
//!
//! The input is a datagram, or changes of a hello that a client did send, which has a good cookie or
//! none. No answer may be longer than the datagram, a cookie is only good at its address, and a server
//! that starts with the hello has to bear it and what comes after.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use dtls::crypto::rust_crypto;
use dtls::{Config, Dtls, HelloVerdict, MaxFragmentLength, MemorySessionStore, Output};
use dtls::{PskResolver, SessionTicketKey, verify_client_hello};
use libfuzzer_sys::fuzz_target;

const SECRETS: [[u8; 32]; 2] = [[1; 32], [2; 32]];
const ADDRESS: &[u8] = b"192.0.2.1:7";
const OTHER_ADDRESS: &[u8] = b"192.0.2.1:8";

struct FixedPsk;

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

struct Fixture {
    now: Instant,
    config: Arc<Config>,
    /// The configuration does not keep it.
    _key: SessionTicketKey,
    /// The hello of a client without a cookie, and with one.
    hellos: [Vec<u8>; 2],
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let now = Instant::now();
        let client = Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .dangerously_set_rng_seed(7)
            .with_server_name("a.example")
            .alpn_protocols(&[b"coap", b"co"])
            .max_fragment_length(MaxFragmentLength::Bytes512)
            .keep_session(true)
            .with_psk_client(b"device".to_vec(), Arc::new(FixedPsk));
        let provider = rust_crypto::default_provider();
        let key = SessionTicketKey::new(&provider, now).expect("a key");
        let server = Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .dangerously_set_rng_seed(8)
            .max_handshake_bytes(16 * 1024)
            .alpn_protocols(&[b"co"])
            .session_store(Arc::new(MemorySessionStore::new(2)))
            .session_ticket_keys(std::slice::from_ref(&key))
            .with_psk_server(None, Arc::new(FixedPsk));
        let config = Arc::new(server.build().expect("config"));
        let client = Arc::new(client.build().expect("config"));
        let mut client = Dtls::new_12_psk(client, now);
        client.set_active(true);
        client.handle_timeout(now).expect("start");
        let first = drain(&mut client).remove(0);
        let provider = config.crypto_provider();
        // With the older secret, which has to be good too.
        let verdict = verify_client_hello(provider, &SECRETS[1..], ADDRESS, &first);
        let HelloVerdict::SendCookie(request) = verdict else {
            panic!("no cookie: {verdict:?}");
        };
        client.handle_packet(&request).expect("take the cookie");
        let second = drain(&mut client).remove(0);
        Fixture {
            now,
            config,
            _key: key,
            hellos: [first, second],
        }
    })
}

fn drain(endpoint: &mut Dtls) -> Vec<Vec<u8>> {
    let mut buffer = [0; 4096];
    let mut packets = Vec::new();
    loop {
        match endpoint.poll_output(&mut buffer) {
            Output::Packet(packet) => packets.push(packet.to_vec()),
            Output::Connected => panic!("nobody has shown the key"),
            Output::Timeout(_) => return packets,
            _ => {}
        }
    }
}

/// The datagram that the input says, and what comes after it.
fn datagram<'a>(data: &'a [u8], hellos: &[Vec<u8>; 2]) -> (Vec<u8>, &'a [u8]) {
    let Some((&mode, mut rest)) = data.split_first() else {
        return (Vec::new(), &[]);
    };
    if mode & 3 == 3 {
        return (rest.to_vec(), rest);
    }
    let mut hello = hellos[usize::from(mode & 1)].clone();
    for _ in 0..mode >> 4 {
        let Some((&[kind, high, low, value], after)) = rest.split_first_chunk() else {
            break;
        };
        rest = after;
        let at = usize::from(u16::from_be_bytes([high, low])) % (hello.len() + 1);
        match kind % 4 {
            0 => hello.insert(at, value),
            1 => hello.truncate(at),
            // The lengths of the record, the message and its fragment
            2 => {
                for at in [11, 15, 23] {
                    if let Some(length) = hello.get_mut(at..at + 2) {
                        let by = u16::from(value).wrapping_sub(128);
                        let new = u16::from_be_bytes([length[0], length[1]]).wrapping_add(by);
                        length.copy_from_slice(&new.to_be_bytes());
                    }
                }
            }
            _ => {
                if let Some(byte) = hello.get_mut(at) {
                    *byte ^= value;
                }
            }
        }
        if hello.is_empty() {
            break;
        }
    }
    (hello, rest)
}

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let provider = fixture.config.crypto_provider();
    let (datagram, rest) = datagram(data, &fixture.hellos);
    let other = verify_client_hello(provider, &SECRETS, OTHER_ADDRESS, &datagram);
    assert!(!matches!(other, HelloVerdict::Verified(_)));
    match verify_client_hello(provider, &SECRETS, ADDRESS, &datagram) {
        HelloVerdict::Ignore => {}
        HelloVerdict::SendCookie(answer) | HelloVerdict::Refuse(answer) => {
            assert!(answer.len() <= datagram.len());
        }
        HelloVerdict::Verified(hello) => {
            let mut server = Dtls::new_12_psk(Arc::clone(&fixture.config), fixture.now);
            let started = server.handle_client_hello(&hello, fixture.now);
            let sent = drain(&mut server);
            if started.is_ok() {
                assert_eq!(server.client_random(), Some(hello.random()));
                assert!(!sent.is_empty());
                let _ = server.handle_packet(&datagram);
                let _ = server.handle_packet(rest);
                drain(&mut server);
            }
        }
    }
});
