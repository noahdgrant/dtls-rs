//! The DTLS 1.2 suites with AES-128-CBC and HMAC-SHA256, which an endpoint only has if its config
//! names them.

#![cfg(all(feature = "cbc", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod cbc_peer;
#[path = "ossl/mod.rs"]
mod ossl_helper;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cbc_peer::{ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE};
use cbc_peer::{HEADER_LEN, IV_LEN, MAC_LEN, Offer};
use cbc_peer::{PSK_AES128_CBC_SHA256, Polled, Protection, Session};
use cbc_peer::{accept, begin_to_accept, connect, poll, read_client_hello, records};
use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigBuilder, ConfigError, Dtls, Error, HelloVerdict, Output, PskClient};
use dtls::{PskResolver, SessionStore, SessionTicketKey, verify_client_hello};
use openssl::ssl::SslOptions;
use ossl_helper::{DtlsEvent, NO_ENCRYPT_THEN_MAC, OsslDtlsImpl};

const PSK: &[u8] = b"0123456789abcdef";

const PSK_CBC: Dtls12CipherSuite = Dtls12CipherSuite::PSK_AES128_CBC_SHA256;
const ECDSA_CBC: Dtls12CipherSuite = Dtls12CipherSuite::ECDHE_ECDSA_AES128_CBC_SHA256;

/// Another suite with pre-shared keys, and its name in OpenSSL. Only the RustCrypto provider has
/// the first.
#[cfg(feature = "rust-crypto")]
const PSK_AEAD: Dtls12CipherSuite = Dtls12CipherSuite::PSK_AES128_CCM_8;
#[cfg(feature = "rust-crypto")]
const PSK_AEAD_OSSL: &str = "PSK-AES128-CCM8:@SECLEVEL=0";
#[cfg(not(feature = "rust-crypto"))]
const PSK_AEAD: Dtls12CipherSuite = Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256;
#[cfg(not(feature = "rust-crypto"))]
const PSK_AEAD_OSSL: &str = "ECDHE-PSK-CHACHA20-POLY1305";

struct OnePsk;

impl PskResolver for OnePsk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == b"device").then(|| PSK.to_vec())
    }
}

fn psk_server_with(builder: ConfigBuilder) -> Dtls {
    let builder = builder.with_psk_server(None, Arc::new(OnePsk));
    let now = Instant::now();
    let mut server = Dtls::new_12_psk(Arc::new(builder.build().expect("config")), now);
    server.handle_timeout(now).expect("start");
    poll(&mut server);
    server
}

fn psk_client_with(builder: ConfigBuilder) -> Dtls {
    psk_client_at(Instant::now(), builder)
}

fn psk_client_at(now: Instant, builder: ConfigBuilder) -> Dtls {
    let builder = builder.with_psk_client(b"device".to_vec(), Arc::new(OnePsk));
    let mut client = Dtls::new_12_psk(Arc::new(builder.build().expect("config")), now);
    client.set_active(true);
    client.handle_timeout(now).expect("start");
    client
}

/// A config with the provider that has all suites of these tests.
fn any_suite() -> ConfigBuilder {
    #[cfg(feature = "rust-crypto")]
    return Config::builder().with_crypto_provider(dtls::crypto::rust_crypto::default_provider());
    #[cfg(not(feature = "rust-crypto"))]
    Config::builder()
}

fn builder(suites: &[Dtls12CipherSuite]) -> ConfigBuilder {
    any_suite()
        .dtls12_cipher_suites(suites)
        .use_server_cookie(false)
}

fn offer(encrypt_then_mac: bool) -> Offer<'static> {
    Offer {
        suites: &[PSK_AES128_CBC_SHA256],
        encrypt_then_mac: encrypt_then_mac.then_some(&[]),
        takes_ticket: false,
    }
}

/// Which side dtls-rs is.
#[derive(Clone, Copy, Debug)]
enum Role {
    Server,
    Client,
}

/// Each side of dtls-rs, with and without encrypt-then-MAC.
const EVERY: [(Role, bool); 4] = [
    (Role::Server, false),
    (Role::Server, true),
    (Role::Client, false),
    (Role::Client, true),
];

fn session_with(role: Role, encrypt_then_mac: bool, builder: ConfigBuilder) -> (Dtls, Session) {
    let (dtls, connected) = match role {
        Role::Server => {
            let mut server = psk_server_with(builder);
            let connected = connect(&mut server, &offer(encrypt_then_mac), PSK);
            (server, connected)
        }
        Role::Client => {
            let mut client = psk_client_with(builder);
            let answer = encrypt_then_mac.then_some(&[][..]);
            let connected = accept(&mut client, answer, PSK);
            (client, connected)
        }
    };
    let (session, polled) = connected.expect("a session");
    assert!(polled.connected);
    assert_eq!(session.hello.encrypt_then_mac, encrypt_then_mac);
    (dtls, session)
}

fn session(role: Role, encrypt_then_mac: bool) -> (Dtls, Session) {
    session_with(role, encrypt_then_mac, builder(&[PSK_CBC]))
}

/// What dtls-rs says to a datagram: neither an error nor an answer.
fn receive(dtls: &mut Dtls, packet: &[u8]) -> Vec<Vec<u8>> {
    dtls.handle_packet(packet).expect("no error");
    let Polled {
        packets,
        connected,
        data,
        close_notify,
    } = poll(dtls);
    assert!(packets.is_empty() && !connected && !close_notify);
    data
}

#[test]
fn encrypt_then_mac_is_used_if_and_only_if_both_sides_have_it() {
    for (role, encrypt_then_mac) in EVERY {
        let (mut dtls, session) = session(role, encrypt_then_mac);
        let ping = session.ours.seal(APPLICATION_DATA, 1, b"ping");
        assert_eq!(receive(&mut dtls, &ping), [b"ping"]);

        dtls.send_application_data(b"pong").expect("send");
        let sent = records(&poll(&mut dtls).packets);
        assert_eq!(sent.len(), 1);
        assert_eq!(session.theirs.open(&sent[0]), b"pong");
    }
}

#[test]
fn an_offer_of_encrypt_then_mac_that_is_not_empty_ends_the_handshake() {
    let mut server = psk_server_with(builder(&[PSK_CBC]));
    let malformed = Offer {
        encrypt_then_mac: Some(&[0]),
        ..offer(true)
    };
    assert!(connect(&mut server, &malformed, PSK).is_none());
}

/// Counts the sessions that it gets.
struct Counting(AtomicUsize);

impl SessionStore for Counting {
    fn insert(&self, _: dtls::Session) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self, _: &[u8]) -> Option<dtls::Session> {
        None
    }

    fn remove(&self, _: &[u8]) {}
}

/// Each connection with CBC has a full handshake.
#[test]
fn a_server_keeps_no_session_with_cbc_and_sends_no_ticket_for_it() {
    for takes_ticket in [false, true] {
        let builder = builder(&[PSK_CBC]);
        let provider = Config::default().crypto_provider().clone();
        let key = SessionTicketKey::new(&provider, Instant::now()).expect("a key");
        let store = Arc::new(Counting(AtomicUsize::new(0)));
        let builder = builder.session_ticket_keys(std::slice::from_ref(&key));
        let mut server = psk_server_with(builder.session_store(store.clone()));
        let offer = Offer {
            takes_ticket,
            ..offer(true)
        };
        let (session, polled) = connect(&mut server, &offer, PSK).expect("a session");
        assert!(polled.connected);
        assert!(!session.hello.sends_ticket && !session.hello.has_session_id);
        // ChangeCipherSpec and Finished, and no ticket before them
        assert_eq!(records(&polled.packets).len(), 2);
        assert_eq!(store.0.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn an_aead_suite_never_comes_with_encrypt_then_mac() {
    let mut server = psk_server_with(builder(&[PSK_AEAD, PSK_CBC]));
    let mut client = OsslDtlsImpl::new_psk(PSK_AEAD_OSSL, b"device", PSK).expect("OpenSSL client");
    let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
    assert_eq!(server_hello(&packets), (PSK_AEAD.as_u16(), false));
}

/// Records that must be refused, with the same type and sequence number as an honest one.
fn wrong_records(
    ours: &Protection,
    kind: u8,
    seq: u64,
    content: &[u8],
) -> Vec<(&'static str, Vec<u8>)> {
    let iv = [9; IV_LEN];
    let mac_len = if ours.encrypt_then_mac { 0 } else { MAC_LEN };
    // The content, a MAC if it is in there, and more padding than there has to be
    let plaintext = ours.plaintext(kind, seq, content, 2);
    let len = plaintext.len();
    let changed = |at: usize| {
        let mut plaintext = plaintext.clone();
        plaintext[at] ^= 1;
        ours.seal_blocks(kind, seq, iv, &plaintext)
    };
    let honest = ours.seal_blocks(kind, seq, iv, &plaintext);
    let truncated = |by: usize| {
        let fragment = &honest[HEADER_LEN..honest.len() - by];
        cbc_peer::record(kind, 1, seq, fragment)
    };
    let mut wrong = vec![
        ("first byte of padding", changed(content.len() + mac_len)),
        ("last byte of padding", changed(len - 2)),
        ("length of padding", changed(len - 1)),
        (
            "padding longer than the record",
            ours.seal_blocks(kind, seq, iv, &vec![200; len]),
        ),
        ("no block after the IV", truncated(len)),
        ("a block less", truncated(16)),
        ("a byte less", truncated(1)),
        ("nothing", cbc_peer::record(kind, 1, seq, &[])),
        ("other sequence number", {
            let mut other = ours.seal(kind, seq + 1, content);
            other[5..11].copy_from_slice(&honest[5..11]);
            other
        }),
        ("other type", {
            let mut other = honest.clone();
            other[0] = ALERT;
            other
        }),
    ];
    if ours.encrypt_then_mac {
        // Its first, a middle and its last byte
        for from_end in [MAC_LEN, MAC_LEN / 2, 1] {
            let mut other = honest.clone();
            let at = other.len() - from_end;
            other[at] ^= 1;
            wrong.push(("MAC", other));
        }
    } else {
        for at in [0, MAC_LEN / 2, MAC_LEN - 1] {
            wrong.push(("MAC", changed(content.len() + at)));
        }
        wrong.push(("content", changed(0)));
    }
    wrong
}

/// RFC 6347, section 4.1.2.7: they are dropped, and the session goes on. The window of RFC 6347,
/// section 4.1.2.6, only has what was authentic.
#[test]
fn every_wrong_record_is_dropped_in_silence() {
    for (role, encrypt_then_mac) in EVERY {
        let (mut dtls, session) = session(role, encrypt_then_mac);
        for seq in [1, 2] {
            for (what, wrong) in wrong_records(&session.ours, APPLICATION_DATA, seq, b"bad") {
                let data = receive(&mut dtls, &wrong);
                assert!(
                    data.is_empty(),
                    "{what}, {role:?}, {encrypt_then_mac}: {data:?}"
                );
            }
            let honest = session.ours.seal(APPLICATION_DATA, seq, b"good");
            assert_eq!(receive(&mut dtls, &honest), [b"good"]);
            assert!(receive(&mut dtls, &honest).is_empty(), "a replay");
        }
        // None of them started a timer or an answer that comes later.
        let later = Instant::now() + Duration::from_secs(3);
        dtls.handle_timeout(later).expect("later");
        assert!(poll(&mut dtls).packets.is_empty());
    }
}

/// An endpoint that reads on would tell an attacker about as many guesses as fit in a datagram.
#[test]
fn a_datagram_with_wrong_records_is_not_read_to_its_end() {
    for (role, encrypt_then_mac) in EVERY {
        let honest = |ours: &Protection| ours.seal(APPLICATION_DATA, 9, b"good");
        for (what, arrives) in [("3 wrong", true), ("4 wrong", false)] {
            for kind in 0..3 {
                let (mut dtls, session) = session(role, encrypt_then_mac);
                // Wrong padding or a wrong MAC, or one after the other: they count the same.
                let wrong = wrong_records(&session.ours, APPLICATION_DATA, 1, b"bad");
                let wrong = |name| {
                    let found = wrong.iter().find(|(what, _)| *what == name);
                    &found.expect("a record").1[..]
                };
                let (padding, mac) = (wrong("first byte of padding"), wrong("MAC"));
                let mut packet = match kind {
                    0 => [padding, padding, padding].concat(),
                    1 => [mac, mac, mac].concat(),
                    _ => [padding, mac, padding].concat(),
                };
                if !arrives {
                    packet.extend(mac);
                }
                packet.extend(honest(&session.ours));
                let data = receive(&mut dtls, &packet);
                assert_eq!(data.len(), usize::from(arrives), "{what}, {kind}");
            }
        }
    }
}

#[test]
fn padding_can_be_as_long_as_the_peer_likes() {
    for (role, encrypt_then_mac) in EVERY {
        let (mut dtls, session) = session(role, encrypt_then_mac);
        for more in 0..15 {
            let seq = 1 + more as u64;
            let plaintext = session.ours.plaintext(APPLICATION_DATA, seq, b"ping", more);
            let packet =
                session
                    .ours
                    .seal_blocks(APPLICATION_DATA, seq, [more as u8; 16], &plaintext);
            assert_eq!(receive(&mut dtls, &packet), [b"ping"]);
        }
    }
}

#[test]
fn an_alert_of_the_peer_closes_the_session() {
    for (role, encrypt_then_mac) in EVERY {
        let (mut dtls, session) = session(role, encrypt_then_mac);
        let close_notify = session.ours.seal(ALERT, 1, &[1, 0]);
        dtls.handle_packet(&close_notify).expect("no error");
        assert!(poll(&mut dtls).close_notify);
    }
}

#[test]
fn records_have_new_ivs_and_the_length_they_should() {
    // Those of all sessions: one that follows from the sequence number would be there twice.
    let mut ivs = Vec::new();
    for (role, encrypt_then_mac) in EVERY {
        let (mut dtls, session) = session(role, encrypt_then_mac);
        for len in 0..70 {
            dtls.send_application_data(&vec![7; len]).expect("send");
            let sent = records(&poll(&mut dtls).packets);
            assert_eq!(sent.len(), 1);
            let padded = (len / 16 + 1) * 16;
            assert_eq!(sent[0].len(), HEADER_LEN + IV_LEN + MAC_LEN + padded);
            assert_eq!(session.theirs.open(&sent[0]), vec![7; len]);
            ivs.push(sent[0][HEADER_LEN..][..IV_LEN].to_vec());
        }
    }
    ivs.sort();
    ivs.dedup();
    assert_eq!(ivs.len(), 4 * 70);
}

/// Records share a datagram as long as the longest padding would fit.
#[test]
fn datagrams_stay_within_the_mtu() {
    for (role, encrypt_then_mac) in EVERY {
        let builder = builder(&[PSK_CBC]).mtu(300);
        let (mut dtls, session) = session_with(role, encrypt_then_mac, builder);
        let mut shared = 0;
        for len in 0..=208 {
            for _ in 0..3 {
                dtls.send_application_data(&vec![7; len]).expect("send");
            }
            let packets = poll(&mut dtls).packets;
            assert!(packets.iter().all(|packet| packet.len() <= 300), "{len}");
            let sent = records(&packets);
            assert_eq!(sent.len(), 3);
            shared += usize::from(packets.len() < 3);
            for record in sent {
                assert_eq!(session.theirs.open(&record).len(), len);
            }
        }
        assert!(shared > 0);
    }
}

/// With the least MTU, the Finished still goes in one datagram.
#[test]
fn the_least_mtu_has_room_for_the_handshake() {
    let build = |mtu| {
        let builder = builder(&[PSK_CBC]).mtu(mtu);
        builder.with_psk_server(None, Arc::new(OnePsk)).build()
    };
    let too_small = Err(Error::ConfigError(ConfigError::MtuTooSmall {
        mtu: 100,
        minimum: 101,
    }));
    assert_eq!(build(100).map(drop), too_small);

    let mut server = Dtls::new_12_psk(Arc::new(build(101).expect("config")), Instant::now());
    let mut client = ossl_with_cbc(true);
    let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
    // The data after it is as long as the application says.
    let mut handshake = packets
        .iter()
        .filter(|packet| packet[0] != APPLICATION_DATA);
    assert!(handshake.all(|packet| packet.len() <= 101));
    let finished = records(&packets)
        .into_iter()
        .filter(|record| record[0] == HANDSHAKE && record[4] == 1);
    assert_eq!(finished.count(), 1);

    // Without these suites it can be less.
    let others = Config::builder().mtu(64).build();
    assert!(others.is_ok());
}

/// The last flight goes again if the client does, with a new sequence number and a new IV.
#[test]
fn a_repeated_finished_is_encrypted_anew() {
    for encrypt_then_mac in [false, true] {
        let mut server = psk_server_with(builder(&[PSK_CBC]));
        let connected = connect(&mut server, &offer(encrypt_then_mac), PSK);
        let (session, polled) = connected.expect("a session");
        let first = records(&polled.packets).pop().expect("Finished");

        // The Finished of the client again, of which only the header counts now
        let mut again = vec![20, 0, 0, 12, 0, 2, 0, 0, 0, 0, 0, 12];
        again.extend([0; 12]);
        let again = session.ours.seal(HANDSHAKE, 1, &again);
        server.handle_packet(&again).expect("no error");
        let second = records(&poll(&mut server).packets).pop();
        let second = second.expect("Finished again");

        assert_ne!(cbc_peer::seq(&first), cbc_peer::seq(&second));
        assert_ne!(
            first[HEADER_LEN..][..IV_LEN],
            second[HEADER_LEN..][..IV_LEN]
        );
        assert_eq!(session.theirs.open(&first), session.theirs.open(&second));
    }
}

fn suites_of(config: &Config) -> Vec<Dtls12CipherSuite> {
    config.dtls12_cipher_suites().map(|cs| cs.suite()).collect()
}

#[test]
fn they_are_off_unless_the_config_names_them() {
    let has_cbc = |config: &Config| suites_of(config).iter().any(|suite| suite.is_cbc());
    let resolver = || Arc::new(OnePsk);
    assert!(!has_cbc(&Config::default()));
    let config = Config::builder().with_psk_server(None, resolver());
    let config = config.build().expect("config");
    assert!(!has_cbc(&config));

    let mut server = Dtls::new_12_psk(Arc::new(config), Instant::now());
    let error = handshake_with_ossl(&mut server, &mut ossl_with_cbc(true)).expect_err("no suite");
    let expected = dtls::SecurityError::NoMutuallyAcceptableCipherSuite;
    assert_eq!(error, Error::SecurityError(expected));

    // All suites are those without CBC, whoever turns the feature on.
    let config = Config::builder().dtls12_cipher_suites(Dtls12CipherSuite::all());
    let config = config.with_psk_server(None, resolver()).build();
    assert!(!has_cbc(&config.expect("config")));

    // Named first, they still come last, and that for pre-shared keys only with a resolver.
    let named = [PSK_CBC, ECDSA_CBC, PSK_AEAD];
    let config = || any_suite().dtls12_cipher_suites(&named);
    let with_psk = config().with_psk_server(None, resolver());
    let with_psk = with_psk.build().expect("config");
    assert_eq!(suites_of(&with_psk), [PSK_AEAD, ECDSA_CBC, PSK_CBC]);
    let without = config().build().expect("config");
    assert_eq!(suites_of(&without), [ECDSA_CBC]);

    // A provider cannot turn them on either.
    let provider = Config::default().crypto_provider().clone();
    assert!(
        provider
            .supported_cipher_suites()
            .all(|cs| !cs.suite().is_cbc())
    );
}

#[test]
fn a_client_can_offer_every_suite_there_is() {
    let others = Dtls12CipherSuite::all().iter().copied();
    let suites = others.chain([ECDSA_CBC, PSK_CBC]);
    let suites: Vec<_> = suites.map(|suite| suite.as_u16()).collect();
    let mut server = psk_server_with(builder(&[PSK_CBC]));
    let every = Offer {
        suites: &suites,
        ..offer(true)
    };
    assert!(connect(&mut server, &every, PSK).is_some());
}

#[test]
fn the_server_takes_any_other_suite_first() {
    let mut server = psk_server_with(builder(&[PSK_CBC, PSK_AEAD]));
    let list = &format!("PSK-AES128-CBC-SHA256:{PSK_AEAD_OSSL}");
    let mut client = OsslDtlsImpl::new_psk(list, b"device", PSK).expect("OpenSSL client");
    let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
    assert_eq!(server_hello(&packets), (PSK_AEAD.as_u16(), false));
}

#[test]
fn openssl_is_told_that_its_key_is_wrong() {
    for encrypt_then_mac in [true, false] {
        for (identity, key) in [(&b"stranger"[..], PSK), (b"device", b"another key of 1")] {
            let mut server = psk_server_with(builder(&[PSK_CBC]));
            let options = match encrypt_then_mac {
                true => SslOptions::empty(),
                false => NO_ENCRYPT_THEN_MAC,
            };
            let suites = "PSK-AES128-CBC-SHA256";
            let client = OsslDtlsImpl::new_psk_with_options(suites, identity, key, options);
            let mut client = client.expect("OpenSSL client");
            let mut events = VecDeque::new();
            client.set_active(true);
            client.handle_handshake(&mut events).expect("start");
            for _ in 0..3 {
                while let Some(packet) = client.poll_datagram() {
                    server.handle_packet(&packet).expect("no error");
                }
                for packet in poll(&mut server).packets {
                    client.handle_receive(&packet, &mut events).expect("go on");
                }
            }
            // Its time is over, and it was silent until then.
            let later = Instant::now() + std::time::Duration::from_secs(60);
            let result = server.handle_timeout(later);
            assert!(matches!(result, Err(dtls::Error::Timeout(_))));
            let packets = poll(&mut server).packets;
            assert_eq!(packets.len(), 1);
            assert_eq!(packets[0][13..], [2, 51]);
            assert!(client.handle_receive(&packets[0], &mut events).is_err());
            assert!(!client.is_connected());
        }
    }
}

/// The first record that a client gets under the new keys is the server's Finished. What is wrong with
/// it shows neither in what the client sends, nor in when.
#[test]
fn a_client_does_not_show_what_is_wrong_with_a_finished() {
    let what_is_sent = |encrypt_then_mac: bool, name: Option<&str>| {
        // The seed is for the times at which it sends again.
        let start = Instant::now();
        let mut client = psk_client_at(start, builder(&[PSK_CBC]).dangerously_set_rng_seed(7));
        let answer = encrypt_then_mac.then_some(&[][..]);
        let begun = begin_to_accept(&mut client, answer, PSK);
        let (session, finished) = begun.expect("the flight of the client");
        let change = cbc_peer::record(CHANGE_CIPHER_SPEC, 0, 2, &[1]);
        assert!(receive(&mut client, &change).is_empty());
        let wrong = wrong_records(&session.ours, HANDSHAKE, 0, &finished);
        for (what, wrong) in &wrong {
            if name == Some(what) {
                assert!(receive(&mut client, wrong).is_empty(), "{what}");
            }
        }

        let mut sent = Vec::new();
        for tenth in 1..=50 {
            let now = start + Duration::from_millis(100 * tenth);
            client.handle_timeout(now).expect("no error");
            for record in records(&poll(&mut client).packets) {
                sent.push((tenth, record[0], record[4], record.len()));
            }
        }
        assert!(!sent.is_empty(), "it sends its flight again");

        // The true one still comes through.
        let honest = session.ours.seal(HANDSHAKE, 0, &finished);
        client.handle_packet(&honest).expect("no error");
        assert!(poll(&mut client).connected);
        (sent, wrong.into_iter().map(|(what, _)| what))
    };
    for encrypt_then_mac in [false, true] {
        let (untouched, names) = what_is_sent(encrypt_then_mac, None);
        for name in names {
            let (sent, _) = what_is_sent(encrypt_then_mac, Some(name));
            assert_eq!(sent, untouched, "{name}, {encrypt_then_mac}");
        }
    }
}

#[test]
fn a_client_does_not_go_on_after_an_answer_with_encrypt_then_mac_that_is_not_empty() {
    let mut client = psk_client_with(builder(&[PSK_CBC]));
    assert!(begin_to_accept(&mut client, Some(&[0]), PSK).is_none());
}

/// What the first datagram of a client offers.
fn offered(client: &mut Dtls) -> (Vec<u16>, bool) {
    let packet = poll(client).packets.remove(0);
    assert_eq!(packet[HEADER_LEN], 1);
    let hello = read_client_hello(&packet[HEADER_LEN + 12..]);
    (hello.suites, hello.encrypt_then_mac)
}

#[test]
fn a_client_offers_them_last_and_only_if_its_config_names_them() {
    let psk_chacha = Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256;
    let suites = [PSK_CBC, ECDSA_CBC, PSK_AEAD, psk_chacha];
    let (offers, encrypt_then_mac) = offered(&mut psk_client_with(builder(&suites)));
    assert_eq!(offers.len(), if PSK_AEAD == psk_chacha { 2 } else { 3 });
    assert_eq!(offers.last(), Some(&PSK_CBC.as_u16()));
    assert!(encrypt_then_mac);

    let (offers, encrypt_then_mac) = offered(&mut psk_client_with(builder(&[PSK_AEAD])));
    assert_eq!(offers, [PSK_AEAD.as_u16()]);
    assert!(!encrypt_then_mac);
    for builder in [Config::builder(), builder(Dtls12CipherSuite::all())] {
        let (offers, encrypt_then_mac) = offered(&mut psk_client_with(builder));
        assert!(!offers.contains(&PSK_CBC.as_u16()) && !encrypt_then_mac);
    }
}

/// The same with the client that has nothing but pre-shared keys.
#[test]
fn a_psk_client_can_have_them() {
    let builder = builder(&[PSK_CBC]).with_psk_client(b"device".to_vec(), Arc::new(OnePsk));
    let now = Instant::now();
    let mut client = PskClient::new(Arc::new(builder.build().expect("config")), now);
    client.handle_timeout(now).expect("start");
    let mut buffer = [0; 2048];
    let Output::Packet(packet) = client.poll_output(&mut buffer) else {
        panic!("no ClientHello");
    };
    let hello = read_client_hello(&packet[HEADER_LEN + 12..]);
    assert_eq!(hello.suites, [PSK_CBC.as_u16()]);
}

#[test]
fn a_client_with_nothing_else_is_verified() {
    let now = Instant::now();
    let mut client = psk_client_at(now, builder(&[PSK_CBC]));
    let provider = Config::default().crypto_provider().clone();
    let mut verify = || {
        let hello = poll(&mut client).packets.remove(0);
        let verdict = verify_client_hello(&provider, &[[7; 32]], b"192.0.2.1:7", &hello);
        if let HelloVerdict::SendCookie(request) = &verdict {
            client.handle_packet(request).expect("take the cookie");
        }
        verdict
    };
    assert!(matches!(verify(), HelloVerdict::SendCookie(_)));
    assert!(matches!(verify(), HelloVerdict::Verified(_)));
}

/// Put `to` in the place of `from` in a hello, after its random.
fn replace(packet: &mut [u8], from: &[u8], to: &[u8]) {
    let rest = &mut packet[HEADER_LEN + 12 + 34..];
    let places = rest.windows(from.len()).enumerate();
    let places: Vec<_> = places.filter(|(_, bytes)| *bytes == from).collect();
    assert_eq!(places.len(), 1, "{from:x?}");
    let at = places[0].0;
    rest[at..at + to.len()].copy_from_slice(to);
}

/// What somebody on the way changes, in the ClientHello or in the ServerHello.
type Change<'a> = (&'a str, u8, &'a [u8], &'a [u8]);

/// Both sides go on under a changed hello, and then neither takes the other's Finished (RFC 5246,
/// section 7.4.9). Gives the suite that the server chose.
fn under_a_changed_hello(mut client: Dtls, mut server: Dtls, change: Change) -> u16 {
    let (what, kind, from, to) = change;
    let start = Instant::now();
    let mut suite = None;
    let mut finished = false;
    for tenth in 0..30 {
        let now = start + Duration::from_millis(100 * tenth);
        // Either may have given up: it was told that the other's proof is wrong.
        let _ = client.handle_timeout(now);
        let _ = server.handle_timeout(now);
        for _ in 0..4 {
            let polled = poll(&mut client);
            assert!(!polled.connected, "the client, {what}");
            for mut packet in polled.packets {
                if kind == packet[HEADER_LEN] && packet[0] == HANDSHAKE && packet[4] == 0 {
                    replace(&mut packet, from, to);
                }
                finished |= records(&[packet.clone()])
                    .iter()
                    .any(|record| record[0] == HANDSHAKE && record[4] == 1);
                let _ = server.handle_packet(&packet);
            }
            let polled = poll(&mut server);
            assert!(!polled.connected, "the server, {what}");
            for mut packet in polled.packets {
                if packet[0] == HANDSHAKE && packet[4] == 0 && packet[HEADER_LEN] == 2 {
                    suite = Some(server_hello(&[packet.clone()]).0);
                    if kind == 2 {
                        replace(&mut packet, from, to);
                    }
                }
                let _ = client.handle_packet(&packet);
            }
        }
    }
    // With another key exchange than that of the server the client ends before.
    let is_other = to == PSK_CBC.as_u16().to_be_bytes()
        && PSK_AEAD.as_key_exchange_algorithm() != PSK_CBC.as_key_exchange_algorithm();
    assert!(
        finished || is_other,
        "the client goes on until its Finished, {what}"
    );
    suite.expect("ServerHello")
}

/// Suites that no one has (RFC 8701), and an extension that no one knows.
const NO_SUITE: [u8; 2] = [0x0a, 0x0a];
const ENCRYPT_THEN_MAC: [u8; 4] = [0, 22, 0, 0];
const NO_EXTENSION: [u8; 4] = [0x0a, 0x0a, 0, 0];
/// The answer of a server that will send a ticket, which the client has asked for (RFC 5077, section 3.2).
const SESSION_TICKET: [u8; 4] = [0, 35, 0, 0];

#[test]
fn nobody_on_the_way_can_bring_a_client_to_cbc() {
    let both = [PSK_AEAD, PSK_CBC];
    let ccm = PSK_AEAD.as_u16().to_be_bytes();
    let cbc = PSK_CBC.as_u16().to_be_bytes();
    let changes: [(Change, &[Dtls12CipherSuite], _); 4] = [
        (("no better suite", 1, &ccm, &NO_SUITE), &both, PSK_CBC),
        (
            ("another suite in the answer", 2, &ccm, &cbc),
            &both,
            PSK_AEAD,
        ),
        (
            (
                "no offer of encrypt-then-MAC",
                1,
                &ENCRYPT_THEN_MAC,
                &NO_EXTENSION,
            ),
            &both[1..],
            PSK_CBC,
        ),
        (
            (
                "no encrypt-then-MAC in the answer",
                2,
                &ENCRYPT_THEN_MAC,
                &SESSION_TICKET,
            ),
            &both[1..],
            PSK_CBC,
        ),
    ];
    for (change, suites, expected) in changes {
        let (client, server) = (
            psk_client_with(builder(suites).keep_session(true)),
            psk_server_with(builder(suites)),
        );
        let suite = under_a_changed_hello(client, server, change);
        assert_eq!(suite, expected.as_u16(), "{}", change.0);
    }
}

fn ossl_psk(list: &str, options: SslOptions) -> OsslDtlsImpl {
    OsslDtlsImpl::new_psk_with_options(list, b"device", PSK, options).expect("OpenSSL")
}

#[test]
fn a_client_gets_through_to_openssl_with_nothing_else() {
    for encrypt_then_mac in [false, true] {
        let mut client = psk_client_with(builder(&[PSK_CBC, PSK_AEAD]));
        let mut server = ossl_with_cbc(encrypt_then_mac);
        let packets = handshake_with_ossl(&mut client, &mut server).expect("a session");
        let expected = (PSK_CBC.as_u16(), encrypt_then_mac);
        assert_eq!(server_hello(&packets), expected);
    }
}

/// OpenSSL goes by the order of the client, unless it is told to go by its own. The client cannot tell
/// the second from a server that has nothing else.
#[test]
fn it_is_for_the_server_to_choose() {
    let list = &format!("PSK-AES128-CBC-SHA256:{PSK_AEAD_OSSL}");
    for (options, expected) in [
        (SslOptions::empty(), PSK_AEAD),
        (SslOptions::CIPHER_SERVER_PREFERENCE, PSK_CBC),
    ] {
        let mut client = psk_client_with(builder(&[PSK_CBC, PSK_AEAD]));
        let mut server = ossl_psk(list, options);
        let packets = handshake_with_ossl(&mut client, &mut server).expect("a session");
        let expected = (expected.as_u16(), expected.is_cbc());
        assert_eq!(server_hello(&packets), expected);
    }
}

/// OpenSSL with only this suite, for either side.
fn ossl_with_cbc(encrypt_then_mac: bool) -> OsslDtlsImpl {
    let options = match encrypt_then_mac {
        true => SslOptions::empty(),
        false => NO_ENCRYPT_THEN_MAC,
    };
    ossl_psk("PSK-AES128-CBC-SHA256", options)
}

/// Suite, and whether encrypt-then-MAC was agreed on.
fn server_hello(packets: &[Vec<u8>]) -> (u16, bool) {
    let hello = records(packets)
        .into_iter()
        .find(|record| record[0] == HANDSHAKE && record[4] == 0 && record[HEADER_LEN] == 2);
    let hello = hello.expect("ServerHello");
    let hello = cbc_peer::read_server_hello(&hello[HEADER_LEN + 12..]).1;
    (hello.suite, hello.encrypt_then_mac)
}

/// A handshake, and data of several lengths both ways. Gives what the server sent.
///
/// Each record with data from OpenSSL comes damaged, then whole, then again.
fn handshake_with_ossl(dtls: &mut Dtls, ossl: &mut OsslDtlsImpl) -> Result<Vec<Vec<u8>>, Error> {
    let lengths = [1, 15, 16, 17, 100, 1000];
    let mut packets = Vec::new();
    let mut events = VecDeque::new();
    let mut connected = false;
    let mut received = Vec::new();
    let mut to_send = lengths.iter();
    let mut sent = false;
    let is_client = dtls.is_active();
    dtls.handle_timeout(Instant::now())?;
    ossl.set_active(!is_client);
    ossl.handle_handshake(&mut events).expect("start");
    loop {
        let mut idle = true;
        while let Some(packet) = ossl.poll_datagram() {
            idle = false;
            if packet[0] == APPLICATION_DATA {
                let mut damaged = packet.to_vec();
                *damaged.last_mut().unwrap() ^= 1;
                dtls.handle_packet(&damaged)?;
                dtls.handle_packet(&packet)?;
            }
            dtls.handle_packet(&packet)?;
            if is_client {
                packets.push(packet.to_vec());
            }
        }
        let polled = poll(dtls);
        connected |= polled.connected;
        received.extend(polled.data);
        for packet in polled.packets {
            idle = false;
            let result = ossl.handle_receive(&packet, &mut events);
            result.expect("OpenSSL takes it");
            if !is_client {
                packets.push(packet);
            }
        }
        if connected && ossl.is_connected() && !sent {
            (sent, idle) = (true, false);
            for len in lengths {
                ossl.handle_input(&vec![1; len]).expect("send");
            }
        }
        // OpenSSL reads one record at a time, and we could put several in a datagram.
        if sent && let Some(len) = to_send.next() {
            idle = false;
            dtls.send_application_data(&vec![2; *len])?;
        }
        if idle {
            break;
        }
    }
    assert!(sent, "no session");
    let expected: Vec<_> = lengths.iter().map(|len| vec![1; *len]).collect();
    assert_eq!(received, expected);
    let data = events.into_iter().filter_map(|event| match event {
        DtlsEvent::Data(data) => Some(data),
        _ => None,
    });
    let expected: Vec<_> = lengths.iter().map(|len| vec![2; *len]).collect();
    assert_eq!(data.collect::<Vec<_>>(), expected);
    Ok(packets)
}

#[test]
fn pre_shared_keys_work_with_openssl() {
    for encrypt_then_mac in [false, true] {
        let config = any_suite().dtls12_cipher_suites(&[PSK_CBC, PSK_AEAD]);
        let mut server = psk_server_with(config);
        let mut client = ossl_with_cbc(encrypt_then_mac);
        let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
        let expected = (PSK_CBC.as_u16(), encrypt_then_mac);
        assert_eq!(server_hello(&packets), expected);
    }
}

#[cfg(feature = "rcgen")]
mod certificates {
    use dtls::certificate::generate_self_signed_certificate;
    use dtls::{Credentials, PeerRejected, PeerVerifier};
    use ossl_helper::{CertificateTypes, DtlsCertOptions, OsslDtlsCert, set_certificate_types};

    use super::*;

    struct TrustAll;

    impl PeerVerifier for TrustAll {
        fn verify_raw_public_key(
            &self,
            _public_key: &[u8],
        ) -> Result<Option<String>, PeerRejected> {
            Ok(None)
        }

        fn verify_certificate(&self, _chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
            Ok(None)
        }
    }

    fn endpoint(raw_public_key: bool, suites: &[Dtls12CipherSuite]) -> Dtls {
        let config = builder(suites);
        let config = match suites.iter().any(|suite| suite.is_psk()) {
            true => config.with_psk_server(None, Arc::new(OnePsk)),
            false => config,
        };
        let config = Arc::new(config.build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let credentials = Credentials::new(Arc::new(TrustAll));
        let credentials = if raw_public_key {
            let keys = config.crypto_provider().key_provider;
            let private_key = keys.load_private_key(&certificate.private_key);
            let public_key = private_key.expect("private key").public_key();
            credentials
                .with_raw_public_key(public_key.expect("public key"), certificate.private_key)
        } else {
            credentials.with_certificate(certificate)
        };
        Dtls::new_12_with_credentials(config, credentials, Instant::now()).expect("endpoint")
    }

    fn active(mut dtls: Dtls) -> Dtls {
        dtls.set_active(true);
        dtls.handle_timeout(Instant::now()).expect("start");
        dtls
    }

    /// OpenSSL for either side.
    fn ossl(raw_public_key: bool, encrypt_then_mac: bool, list: &str) -> OsslDtlsImpl {
        let certificate = OsslDtlsCert::new(DtlsCertOptions::default());
        let number = if raw_public_key { 2 } else { 0 };
        OsslDtlsImpl::new_configured(certificate, list, |ctx| {
            if !encrypt_then_mac {
                ctx.set_options(NO_ENCRYPT_THEN_MAC);
            }
            set_certificate_types(ctx, CertificateTypes::OfClient, &[number]);
            set_certificate_types(ctx, CertificateTypes::OfServer, &[number]);
            // For the lists with a suite for pre-shared keys
            ctx.set_psk_client_callback(|_, _, identity, key| {
                identity[..7].copy_from_slice(b"device\0");
                key[..PSK.len()].copy_from_slice(PSK);
                Ok(PSK.len())
            });
        })
        .expect("OpenSSL")
    }

    #[test]
    fn certificates_and_raw_public_keys_work_with_openssl() {
        for encrypt_then_mac in [false, true] {
            for raw_public_key in [false, true] {
                let mut server = endpoint(raw_public_key, &[PSK_CBC, ECDSA_CBC, PSK_AEAD]);
                let list = "ECDHE-ECDSA-AES128-SHA256";
                let mut client = ossl(raw_public_key, encrypt_then_mac, list);
                let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
                let expected = (ECDSA_CBC.as_u16(), encrypt_then_mac);
                assert_eq!(server_hello(&packets), expected);
            }
        }
    }

    #[test]
    fn the_one_with_forward_secrecy_comes_first() {
        let (ecdsa, psk) = ("ECDHE-ECDSA-AES128-SHA256", "PSK-AES128-CBC-SHA256");
        for list in [[ecdsa, psk], [psk, ecdsa]] {
            let mut server = endpoint(false, &[PSK_CBC, ECDSA_CBC]);
            let mut client = ossl(false, true, &list.join(":"));
            let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
            assert_eq!(server_hello(&packets), (ECDSA_CBC.as_u16(), true));
        }
    }

    /// RFC 7925, section 13, goes before RFC 9325, section 4.1.
    #[test]
    fn a_suite_without_forward_secrecy_comes_before_one_with_cbc() {
        let mut server = endpoint(false, &[ECDSA_CBC, PSK_AEAD]);
        let list = format!("ECDHE-ECDSA-AES128-SHA256:{PSK_AEAD_OSSL}");
        let packets = handshake_with_ossl(&mut server, &mut ossl(false, true, &list));
        let packets = packets.expect("a session");
        assert_eq!(server_hello(&packets), (PSK_AEAD.as_u16(), false));
    }

    #[test]
    fn any_other_suite_comes_first_with_certificates_too() {
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let mut server = endpoint(false, &[ECDSA_CBC, gcm]);
        let list = "ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
        let mut client = ossl(false, true, list);
        let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
        assert_eq!(server_hello(&packets), (gcm.as_u16(), false));
    }

    #[test]
    fn a_client_reaches_openssl_with_certificates_and_raw_public_keys() {
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        for encrypt_then_mac in [false, true] {
            for raw_public_key in [false, true] {
                let mut client = active(endpoint(raw_public_key, &[ECDSA_CBC, gcm]));
                let list = "ECDHE-ECDSA-AES128-SHA256";
                let mut server = ossl(raw_public_key, encrypt_then_mac, list);
                let packets = handshake_with_ossl(&mut client, &mut server).expect("a session");
                let expected = (ECDSA_CBC.as_u16(), encrypt_then_mac);
                assert_eq!(server_hello(&packets), expected);

                // It comes last, and that is the order that OpenSSL goes by.
                let mut client = active(endpoint(raw_public_key, &[ECDSA_CBC, gcm]));
                let list = "ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
                let mut server = ossl(raw_public_key, encrypt_then_mac, list);
                let packets = handshake_with_ossl(&mut client, &mut server).expect("a session");
                assert_eq!(server_hello(&packets), (gcm.as_u16(), false));
            }
        }
    }

    #[test]
    fn nobody_on_the_way_can_bring_a_client_with_a_certificate_to_cbc() {
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let number = gcm.as_u16().to_be_bytes();
        for raw_public_key in [false, true] {
            let endpoint = || endpoint(raw_public_key, &[ECDSA_CBC, gcm]);
            let change = ("no better suite", 1, &number[..], &NO_SUITE[..]);
            let suite = under_a_changed_hello(active(endpoint()), endpoint(), change);
            assert_eq!(suite, ECDSA_CBC.as_u16());
        }
    }

    /// Its ClientHello is also one of DTLS 1.3, and its config may be that of a server.
    #[test]
    fn an_auto_client_never_offers_them() {
        let now = Instant::now();
        let certificate = generate_self_signed_certificate().expect("certificate");
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let config = Arc::new(builder(&[ECDSA_CBC, gcm]).build().expect("config"));
        let mut client =
            active(Dtls::new_auto(Arc::clone(&config), certificate, now).expect("a certificate"));
        let (offers, encrypt_then_mac) = offered(&mut client);
        assert!(offers.contains(&gcm.as_u16()), "{offers:x?}");
        assert!(!offers.contains(&ECDSA_CBC.as_u16()), "{offers:x?}");
        assert!(!encrypt_then_mac);
    }

    #[test]
    fn a_client_refuses_a_server_that_takes_one_that_was_not_offered() {
        let now = Instant::now();
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let certificate = || generate_self_signed_certificate().expect("certificate");
        let config =
            |suites: &[Dtls12CipherSuite]| Arc::new(builder(suites).build().expect("config"));
        let clients = [
            Dtls::new_12(config(&[gcm]), certificate(), now).expect("a certificate"),
            Dtls::new_auto(config(&[gcm, ECDSA_CBC]), certificate(), now).expect("a certificate"),
        ];
        for client in clients {
            let mut client = active(client);
            let mut server =
                Dtls::new_12(config(&[gcm]), certificate(), now).expect("a certificate");
            server.handle_timeout(now).expect("start");
            for packet in poll(&mut client).packets {
                server.handle_packet(&packet).expect("ClientHello");
            }
            let mut packet = poll(&mut server).packets.remove(0);
            let at = HEADER_LEN + 12 + 35;
            assert_eq!(packet[at..at + 2], gcm.as_u16().to_be_bytes());
            packet[at..at + 2].copy_from_slice(&ECDSA_CBC.as_u16().to_be_bytes());
            let refused = dtls::SecurityError::ServerSelectedDisallowedCipherSuite(ECDSA_CBC);
            assert_eq!(
                client.handle_packet(&packet),
                Err(Error::SecurityError(refused))
            );
        }
    }

    /// The server that finds out the version also has to find out who authenticates how.
    #[test]
    fn an_auto_server_takes_them_last_too() {
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let ecdsa = "ECDHE-ECDSA-AES128-GCM-SHA256";
        for (list, expected) in [
            (format!("PSK-AES128-CBC-SHA256:{ecdsa}"), gcm),
            ("ECDHE-ECDSA-AES128-SHA256".into(), ECDSA_CBC),
            ("PSK-AES128-CBC-SHA256".into(), PSK_CBC),
        ] {
            let config = Config::builder()
                .dtls12_cipher_suites(&[PSK_CBC, ECDSA_CBC, gcm])
                .with_psk_server(None, Arc::new(OnePsk))
                .build()
                .expect("config");
            let certificate = generate_self_signed_certificate().expect("certificate");
            let mut server = Dtls::new_auto(Arc::new(config), certificate, Instant::now())
                .expect("a certificate");
            let mut client = if expected == PSK_CBC {
                ossl_with_cbc(true)
            } else {
                let certificate = OsslDtlsCert::new(DtlsCertOptions::default());
                let list = &list;
                OsslDtlsImpl::new_configured(certificate, list, |ctx| {
                    ctx.set_psk_client_callback(|_, _, _, _| Ok(0));
                })
                .expect("OpenSSL client")
            };
            let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
            let etm = expected.is_cbc();
            assert_eq!(server_hello(&packets), (expected.as_u16(), etm), "{list}");
        }
    }
}
