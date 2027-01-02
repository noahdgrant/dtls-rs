//! When an endpoint of DTLS 1.2 forgets its keys and secrets (RFC 5246, sections 7.2.2 and 8.1).

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod watched;

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{Dtls12CipherSuite, NamedGroup};
use dtls::{Config, Dtls, Error, Output, PskClient, PskResolver, SecurityError, SessionTicketKey};
use dtls::{ConfigBuilder, MemorySessionStore, SrtpProfile};
use watched::{PRIVATE_KEY, RECORD_KEYS, TICKET_KEY};
use watched::{forget, found, largest, leave_out, note, noting, watch};

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;

/// How many records may fail authentication.
const LIMIT: u64 = 1;

/// Longer than a server keeps its last flight.
const LONG: Duration = Duration::from_secs(300);

struct OneKey;

impl PskResolver for OneKey {
    fn resolve(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

/// Of the default provider, and with `cbc`.
fn suites() -> Vec<Dtls12CipherSuite> {
    let provider = Config::default().crypto_provider().clone();
    let suites = provider.cipher_suites.iter().map(|suite| suite.suite());
    #[cfg(feature = "cbc")]
    let suites = suites.chain([
        Dtls12CipherSuite::PSK_AES128_CBC_SHA256,
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_CBC_SHA256,
    ]);
    suites.collect()
}

fn is_cbc(suite: Dtls12CipherSuite) -> bool {
    format!("{suite:?}").contains("CBC")
}

struct End {
    dtls: Box<Dtls>,
    is_watched: bool,
    packets: Vec<Vec<u8>>,
    is_connected: bool,
    has_srtp_keys: bool,
}

impl End {
    fn new(suite: Dtls12CipherSuite, is_client: bool, is_watched: bool, now: Instant) -> Self {
        Self::with_group(suite, None, is_client, is_watched, now)
    }

    /// With this group, if there is one given. P-256 is there for the certificate.
    fn with_group(
        suite: Dtls12CipherSuite,
        group: Option<NamedGroup>,
        is_client: bool,
        is_watched: bool,
        now: Instant,
    ) -> Self {
        Self::with(suite, group, is_client, is_watched, now, |config| config)
    }

    /// With this change of the configuration too.
    fn with(
        suite: Dtls12CipherSuite,
        group: Option<NamedGroup>,
        is_client: bool,
        is_watched: bool,
        now: Instant,
        change: impl FnOnce(ConfigBuilder) -> ConfigBuilder,
    ) -> Self {
        let is_psk = format!("{suite:?}").contains("PSK");
        let config = Config::builder()
            .with_crypto_provider(noting(Config::default().crypto_provider()))
            .dtls12_cipher_suites(&[suite])
            .use_server_cookie(false)
            .authentication_failure_limit(LIMIT)
            .srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80]);
        let config = match group {
            Some(NamedGroup::Secp256r1) => config.kx_groups(&[NamedGroup::Secp256r1]),
            Some(group) => config.kx_groups(&[group, NamedGroup::Secp256r1]),
            None => config,
        };
        let config = match (is_psk, is_client) {
            (true, true) => config.with_psk_client(b"device".to_vec(), Arc::new(OneKey)),
            (true, false) => config.with_psk_server(None, Arc::new(OneKey)),
            (false, _) => config,
        };
        let config = Arc::new(change(config).build().expect("a config"));
        // What a configuration is checked with is no secret.
        forget();
        let mut end = End {
            dtls: call(is_watched, || {
                Box::new(match is_psk {
                    true => Dtls::new_12_psk(config, now),
                    false => {
                        let certificate = generate_self_signed_certificate();
                        Dtls::new_12(config, certificate.expect("a certificate"), now)
                            .expect("a certificate")
                    }
                })
            }),
            is_watched,
            packets: Vec::new(),
            is_connected: false,
            has_srtp_keys: false,
        };
        call(is_watched, || end.dtls.set_active(is_client));
        if is_watched && is_cbc(suite) {
            // The library makes the cipher itself, and moves it into its box. What that leaves on the stack can
            // come to the part of the session that its state does not use, and that depends on the build. The
            // session is in the largest block that there is so far.
            leave_out(RECORD_KEYS, largest());
        }
        end.wait(now).expect("a start");
        end
    }

    fn wait(&mut self, now: Instant) -> Result<(), Error> {
        let result = call(self.is_watched, || self.dtls.handle_timeout(now));
        self.drain();
        result
    }

    fn give(&mut self, packet: &[u8]) -> Result<(), Error> {
        let result = call(self.is_watched, || self.dtls.handle_packet(packet));
        self.drain();
        result
    }

    fn close(&mut self) {
        call(self.is_watched, || self.dtls.close()).expect("a close");
        self.drain();
    }

    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        let result = call(self.is_watched, || self.dtls.send_application_data(data));
        self.drain();
        result.map(|_| ())
    }

    fn drain(&mut self) {
        let mut buffer = vec![0; 2048];
        loop {
            // What the application gets is its own to wipe. `KeyingMaterial` does so when dropped.
            let len = call(self.is_watched, || {
                match self.dtls.poll_output(&mut buffer) {
                    Output::Packet(packet) => return Some(packet.len()),
                    Output::Timeout(_) => return None,
                    Output::Connected => self.is_connected = true,
                    Output::KeyingMaterial(..) => self.has_srtp_keys = true,
                    _ => {}
                }
                Some(0)
            });
            match len {
                Some(0) => {}
                Some(len) => self.packets.push(buffer[..len].to_vec()),
                None => return,
            }
        }
    }
}

/// Only an end that is watched is.
fn call<T>(is_watched: bool, run: impl FnOnce() -> T) -> T {
    if is_watched { watch(run) } else { run() }
}

/// A session, of which one end is watched.
struct Pair {
    watched: End,
    other: End,
    now: Instant,
    why: String,
}

impl Pair {
    /// Up to where only the last flight of the other end is missing. It is in the records given.
    fn new(suite: Dtls12CipherSuite, is_client: bool) -> (Self, Vec<Vec<u8>>) {
        let now = Instant::now();
        let mut pair = Pair {
            other: End::new(suite, !is_client, false, now),
            watched: End::new(suite, is_client, true, now),
            now,
            why: format!("{suite:?}, client: {is_client}"),
        };
        let last = pair.up_to_last_flight();
        (pair, last)
    }

    fn up_to_last_flight(&mut self) -> Vec<Vec<u8>> {
        let pair = self;
        for _ in 0..10 {
            let records = split(std::mem::take(&mut pair.other.packets));
            if records.iter().any(|record| record[0] == CHANGE_CIPHER_SPEC) {
                return records;
            }
            pair.watched.give(&records.concat()).expect("a flight");
            pair.answer();
        }
        panic!("no last flight: {}", pair.why);
    }

    fn connect(suite: Dtls12CipherSuite, is_client: bool) -> Self {
        let (mut pair, last) = Self::new(suite, is_client);
        pair.watched.give(&last.concat()).expect("the last flight");
        pair.answer();
        assert!(pair.watched.is_connected && pair.other.is_connected);
        // SRTP goes with certificates (RFC 5764, section 4.1).
        let is_psk = pair.why.contains("PSK");
        assert_eq!(pair.watched.has_srtp_keys, !is_psk, "{}", pair.why);
        pair
    }

    /// The other end gets what the watched one has sent.
    fn answer(&mut self) {
        for packet in std::mem::take(&mut self.watched.packets) {
            self.other.give(&packet).expect("a datagram");
        }
    }

    /// The watched end gets what the other one has sent.
    fn hear(&mut self) -> Result<(), Error> {
        let packets = std::mem::take(&mut self.other.packets);
        packets.iter().try_for_each(|p| self.watched.give(p))
    }

    /// Nothing but the keys of the records is there, and only where they are used.
    #[track_caller]
    fn assert_only_record_keys(&self) {
        for one in found() {
            let is_used = !one.is_freed && one.secret == RECORD_KEYS;
            assert!(is_used, "{}: {one:?}", self.why);
        }
    }

    /// Nothing that needs a key comes any more, and none is there.
    #[track_caller]
    fn assert_forgotten(&mut self) {
        assert_eq!(found(), [], "{}", self.why);
        let end = &mut self.watched;
        end.packets.clear();
        end.has_srtp_keys = false;
        assert_eq!(end.send(b"data"), Err(Error::ConnectionClosed));
        assert_eq!(end.give(&forged(9)), Ok(()));
        assert_eq!(end.wait(self.now + LONG), Ok(()));
        end.close();
        assert!(end.packets.is_empty() && !end.has_srtp_keys, "{}", self.why);
        assert!(end.dtls.is_closed(), "{}", self.why);
        assert_eq!(found(), [], "{}", self.why);
    }
}

fn split(packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for mut rest in packets {
        while !rest.is_empty() {
            let len = 13 + usize::from(u16::from_be_bytes([rest[11], rest[12]]));
            let after = rest.split_off(len);
            records.push(std::mem::replace(&mut rest, after));
        }
    }
    records
}

/// A record of the first epoch with keys, which anybody can have made.
fn forged(number: u8) -> Vec<u8> {
    let mut record = vec![HANDSHAKE, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 1, number, 0, 80];
    record.extend_from_slice(&[number; 80]);
    record
}

/// More than may fail authentication.
fn too_many() -> Vec<u8> {
    (0..=LIMIT as u8).flat_map(forged).collect()
}

fn limit_error() -> Error {
    SecurityError::AuthenticationFailureLimit.into()
}

fn each(mut run: impl FnMut(Dtls12CipherSuite, bool)) {
    for suite in suites() {
        for is_client in [true, false] {
            run(suite, is_client);
            forget();
        }
    }
}

/// RFC 5246, section 8.1.
#[test]
fn a_session_has_only_the_keys_of_its_records() {
    each(|suite, is_client| {
        let pair = Pair::connect(suite, is_client);
        pair.assert_only_record_keys();
        drop(pair.other);
        watch(|| drop(pair.watched));
        assert_eq!(found(), [], "{}", pair.why);
    });
}

/// It looks for the right thing: before the last flight a secret is there.
#[test]
fn a_handshake_has_its_master_secret_until_it_is_over() {
    each(|suite, is_client| {
        // A server has no secret before the flight that it still waits for.
        let (pair, last) = Pair::new(suite, is_client);
        let mut watched = pair.watched;
        watched
            .give(&last[..last.len() - 1].concat())
            .expect("all but Finished");
        let secrets: Vec<_> = found().into_iter().filter(|one| !one.is_freed).collect();
        assert!(
            secrets.iter().any(|one| one.secret == "master secret"),
            "{}",
            pair.why
        );
        assert!(found().iter().all(|one| !one.is_freed), "{}", pair.why);
        assert!(
            found().iter().all(|one| one.secret != "pre-master secret"),
            "{}",
            pair.why
        );
    });
}

#[test]
fn a_session_that_we_end_with_an_alert_forgets_its_keys() {
    each(|suite, is_client| {
        let mut pair = Pair::connect(suite, is_client);
        assert_eq!(pair.watched.give(&too_many()), Err(limit_error()));
        // The alert was protected with keys that are gone now.
        let [alert] = &pair.watched.packets[..] else {
            panic!("no alert: {}", pair.why);
        };
        let told = pair.other.give(alert);
        let fatal = SecurityError::FatalAlert { description: 20 };
        assert_eq!(told, Err(fatal.into()), "{}", pair.why);
        pair.assert_forgotten();
    });
}

#[test]
fn a_session_that_the_peer_ends_with_an_alert_forgets_its_keys() {
    each(|suite, is_client| {
        let mut pair = Pair::connect(suite, is_client);
        assert_eq!(pair.other.give(&too_many()), Err(limit_error()));
        let fatal = SecurityError::FatalAlert { description: 20 };
        assert_eq!(pair.hear(), Err(fatal.into()), "{}", pair.why);
        pair.assert_forgotten();
    });
}

#[test]
fn a_handshake_that_fails_forgets_its_secrets() {
    each(|suite, is_client| {
        let (mut pair, mut last) = Pair::new(suite, is_client);
        // In place of Finished
        last.pop();
        last.push(too_many());
        let result = pair.watched.give(&last.concat());
        assert_eq!(result, Err(limit_error()), "{}", pair.why);
        assert_eq!(pair.watched.packets.len(), 1, "{}", pair.why);
        pair.assert_forgotten();
    });
}

/// RFC 5246, section 7.2.1.
#[test]
fn a_handshake_that_the_peer_closes_forgets_its_secrets() {
    each(|suite, is_client| {
        let (mut pair, mut last) = Pair::new(suite, is_client);
        // Finished does not come.
        last.pop();
        pair.watched.give(&last.concat()).expect("the others");
        pair.other.close();
        assert_eq!(pair.hear(), Ok(()), "{}", pair.why);
        assert!(!pair.watched.is_connected, "{}", pair.why);
        pair.assert_forgotten();
    });
}

#[test]
fn a_handshake_that_is_out_of_time_forgets_its_secrets() {
    each(|suite, is_client| {
        // Without ChangeCipherSpec, the keys for what the peer sends wait for it.
        for missing in [1, 2] {
            let (mut pair, last) = Pair::new(suite, is_client);
            for record in &last[..last.len() - missing] {
                pair.watched.give(record).expect("a record");
            }
            assert_ne!(found(), [], "{}", pair.why);
            let error = (0..100).find_map(|_| {
                pair.now += Duration::from_secs(60);
                pair.watched.wait(pair.now).err()
            });
            assert!(matches!(error, Some(Error::Timeout(_))), "{error:?}");
            pair.assert_forgotten();
            forget();
        }
    });
}

/// RFC 5764, section 4.2: the keys for SRTP are of the session.
#[test]
fn keys_for_srtp_that_nobody_has_taken_go_with_a_failed_session() {
    each(|suite, is_client| {
        let (mut pair, mut last) = Pair::new(suite, is_client);
        last.push(too_many());
        let result = pair.watched.give(&last.concat());
        assert_eq!(result, Err(limit_error()), "{}", pair.why);
        assert!(pair.watched.is_connected, "{}", pair.why);
        assert!(!pair.watched.has_srtp_keys, "{}", pair.why);
        pair.assert_forgotten();
    });
}

/// RFC 5246, section 7.2.1. A server may have to send its last flight for a while (RFC 6347, section 4.2.4), with
/// data or without.
#[test]
fn a_session_that_both_have_closed_forgets_its_keys() {
    each(|suite, is_client| {
        for closes_first in [true, false] {
            let mut pair = Pair::connect(suite, is_client);
            pair.other.send(b"data").expect("send");
            pair.hear().expect("data");
            if closes_first {
                pair.watched.close();
                // The keys of aws-lc-rs are not seen, as C allocates them.
                #[cfg(not(feature = "aws-lc-rs"))]
                assert_ne!(found(), [], "it reads on: {}", pair.why);
                pair.answer();
                pair.hear().expect("close_notify");
            } else {
                pair.other.close();
                pair.hear().expect("close_notify");
                pair.answer();
            }
            assert!(pair.other.dtls.is_closed(), "{}", pair.why);
            if !is_client {
                pair.assert_only_record_keys();
                pair.now += LONG;
                pair.watched.wait(pair.now).expect("a timeout");
            }
            pair.assert_forgotten();
            forget();
        }
    });
}

/// The client may not have it (RFC 6347, section 4.2.4).
#[test]
fn a_closed_server_sends_its_last_flight_again_and_then_forgets_its_keys() {
    for suite in suites() {
        let (mut pair, last) = Pair::new(suite, false);
        pair.watched
            .give(&last.concat())
            .expect("the last flight of the client");
        // The client sends its own again while that of the server is on its way.
        pair.now += Duration::from_secs(5);
        pair.other.wait(pair.now).expect("a timeout");
        let again = std::mem::take(&mut pair.other.packets);
        assert!(!again.is_empty(), "{}", pair.why);
        pair.answer();
        pair.other.close();
        pair.hear().expect("close_notify");
        pair.answer();
        assert!(pair.watched.dtls.is_closed(), "{}", pair.why);

        pair.other.packets = again;
        pair.hear().expect("a repeated flight");
        let records = split(std::mem::take(&mut pair.watched.packets));
        let kinds: Vec<_> = records.iter().map(|record| record[0]).collect();
        assert_eq!(kinds, [CHANGE_CIPHER_SPEC, HANDSHAKE], "{}", pair.why);
        pair.assert_only_record_keys();

        pair.now += LONG;
        pair.watched.wait(pair.now).expect("a timeout");
        pair.assert_forgotten();
        forget();
    }
}

/// The private key of an ECDHE exchange is used once, and then gone (RFC 5246, section 8.1).
#[test]
fn a_private_key_goes_with_its_key_exchange() {
    let mut left = Vec::new();
    for group in [
        NamedGroup::X25519,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
    ] {
        each(|suite, is_client| {
            if !format!("{suite:?}").starts_with("ECDHE") {
                return;
            }
            let now = Instant::now();
            let mut pair = Pair {
                other: End::with_group(suite, Some(group), !is_client, false, now),
                watched: End::with_group(suite, Some(group), is_client, true, now),
                now,
                why: String::new(),
            };
            let last = pair.up_to_last_flight();
            #[cfg(not(feature = "aws-lc-rs"))]
            let is_there = found()
                .iter()
                .any(|one| !one.is_freed && one.secret == PRIVATE_KEY);
            // Only a server still waits for the share of its peer. The keys of aws-lc-rs are not seen.
            #[cfg(not(feature = "aws-lc-rs"))]
            assert_eq!(is_there, !is_client, "{suite:?}, {group:?}");
            pair.watched.give(&last.concat()).expect("the last flight");
            left.extend(
                found()
                    .into_iter()
                    .filter(|one| one.secret == PRIVATE_KEY)
                    .map(|one| format!("{suite:?}, {group:?}, client: {is_client}: {one:?}")),
            );
        });
    }
    assert!(left.is_empty(), "{left:#?}");
}

/// RFC 9325, section 3.4: a key for tickets is destroyed when the application drops it, also while a connection whose
/// configuration has it is open.
#[test]
fn a_connection_does_not_keep_a_key_for_tickets() {
    let mut suites = suites().into_iter();
    let suite = suites.find(|suite| format!("{suite:?}").contains("PSK") && !is_cbc(*suite));
    let suite = suite.expect("a suite");
    let now = Instant::now();
    let provider = noting(Config::default().crypto_provider());
    let builder = || {
        let builder = Config::builder().with_crypto_provider(provider.clone());
        let builder = builder.dtls12_cipher_suites(&[suite]);
        builder.use_server_cookie(false)
    };
    let end = |config: ConfigBuilder, is_client: bool| {
        let config = Arc::new(config.build().expect("a config"));
        let mut end = End {
            dtls: call(!is_client, || Box::new(Dtls::new_12_psk(config, now))),
            is_watched: !is_client,
            packets: Vec::new(),
            is_connected: false,
            has_srtp_keys: false,
        };
        end.dtls.set_active(is_client);
        end
    };
    // What a configuration is checked with is no secret.
    let client = builder().keep_session(true);
    let client = client.with_psk_client(b"device".to_vec(), Arc::new(OneKey));
    let mut client = end(client, true);
    forget();

    let key = watch(|| SessionTicketKey::new(&provider, now)).expect("a key");
    let another = key.clone();
    let server = builder().session_ticket_keys(&[key]);
    let server = server.with_psk_server(None, Arc::new(OneKey));
    let mut server = end(server, false);
    client.wait(now).expect("a start");
    server.wait(now).expect("a start");
    while !(client.is_connected && server.is_connected) {
        let hello = std::mem::take(&mut client.packets);
        assert!(!hello.is_empty());
        hello.iter().for_each(|p| server.give(p).expect("a flight"));
        let answer = std::mem::take(&mut server.packets);
        answer
            .iter()
            .for_each(|p| client.give(p).expect("a flight"));
    }
    assert!(client.dtls.session().is_some());
    let keys = || found().into_iter().filter(|one| one.secret == TICKET_KEY);
    let is_used: Vec<_> = keys().map(|one| !one.is_freed).collect();
    assert_eq!(is_used, [true]);

    watch(|| drop(another));
    assert_eq!(keys().count(), 0);
    server.send(b"data").expect("an open connection");
    assert_eq!(server.packets.len(), 1);
    forget();
}

/// RFC 5246, appendix F.1.4: the secret of a session that is too old is nowhere, neither in the store of a server nor
/// in a connection that is still open.
#[test]
fn a_server_forgets_the_secret_of_a_session_that_is_too_old() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let mut suites = suites().into_iter();
    let suite = suites.find(|suite| format!("{suite:?}").contains("PSK") && !is_cbc(*suite));
    let suite = suite.expect("a suite");
    let now = Instant::now();
    let store = Arc::new(MemorySessionStore::new(1));
    let kept = store.clone();
    let server = End::with(suite, None, false, true, now, |c| c.session_store(kept));
    let mut pair = Pair {
        watched: server,
        other: End::new(suite, true, false, now),
        now,
        why: format!("{suite:?}"),
    };
    let last = pair.up_to_last_flight();
    pair.watched.give(&last.concat()).expect("the last flight");
    pair.answer();
    assert!(pair.watched.is_connected && pair.other.is_connected);

    let has_master = || {
        let mut all = found().into_iter();
        all.any(|one| one.secret == "master secret")
    };
    let moment = Duration::from_nanos(1);
    let next = watch(|| store.remove_over((now + DAY - moment).into()));
    assert_eq!(next, Some((now + DAY).into()));
    pair.watched.wait(now + DAY - moment).expect("a timeout");
    assert!(has_master());
    assert_eq!(watch(|| store.remove_over((now + DAY).into())), None);
    assert!(has_master(), "the connection has it");
    pair.watched.wait(now + DAY).expect("a timeout");
    pair.assert_only_record_keys();
    pair.watched.send(b"data").expect("an open connection");
    forget();
}

/// A client with a random seed takes a new one once the handshake is over, so nothing is left of what its keys
/// were made of (RFC 5246, section 8.1).
#[test]
fn a_client_with_a_seed_has_a_new_one_after_the_handshake() {
    const SEED: &str = "seed";
    for suite in suites() {
        if !format!("{suite:?}").contains("PSK") {
            continue;
        }
        for has_failed in [false, true] {
            let now = Instant::now();
            let mut server = End::new(suite, false, false, now);
            let config = Config::builder()
                .with_crypto_provider(noting(Config::default().crypto_provider()))
                .dtls12_cipher_suites(&[suite])
                .authentication_failure_limit(LIMIT)
                .with_psk_client(b"device".to_vec(), Arc::new(OneKey));
            let config = Arc::new(config.build().expect("a config"));
            forget();
            // What is on the stack can come to the part of a session that its state does not use, and that depends
            // on the build: the seed, which the caller gives by value, and with CBC what `End` says.
            leave_out(SEED, size_of::<PskClient>());
            if is_cbc(suite) {
                leave_out(RECORD_KEYS, size_of::<PskClient>());
            }

            let seed: [u8; 32] = std::array::from_fn(|i| 0xa0 + i as u8);
            note(SEED, &seed);
            let mut client = watch(|| Box::new(PskClient::with_random_seed(config, seed, now)));
            watch(|| client.handle_timeout(now)).expect("a start");
            let has = |secret| found().iter().any(|one| one.secret == secret);
            let mut buffer = vec![0; 2048];
            let mut is_connected = false;
            let mut result = Ok(());
            while !is_connected && result.is_ok() {
                assert!(has(SEED), "{suite:?}");
                loop {
                    match watch(|| client.poll_output(&mut buffer)) {
                        Output::Packet(packet) => server.give(packet).expect("a flight"),
                        Output::Timeout(_) => break,
                        _ => {}
                    }
                }
                let mut records = split(std::mem::take(&mut server.packets));
                assert!(!records.is_empty(), "{suite:?}");
                if records.iter().any(|record| record[0] == CHANGE_CIPHER_SPEC) {
                    if has_failed {
                        records.pop();
                        records.push(too_many());
                    }
                    is_connected = !has_failed;
                }
                result = watch(|| client.handle_packet(&records.concat()));
            }
            assert_eq!(result.is_err(), has_failed, "{suite:?}");
            assert!(!has(SEED) && !has(PRIVATE_KEY), "{suite:?}: {:?}", found());
            if has_failed {
                assert_eq!(found(), [], "{suite:?}");
            }
            forget();
        }
    }
}
