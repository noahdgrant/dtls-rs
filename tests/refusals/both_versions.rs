//! DTLS 1.2 between two sides of which one or both have DTLS 1.3 too (RFC 8446, section 4.1.3, and RFC
//! 9147, section 5.3).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::Dtls12CipherSuite;
use dtls::{Config, ConfigBuilder, Dtls, Error, NamedGroup, ProtocolVersion};
use dtls::{PskResolver, SecurityError, UnexpectedMessageError};

use crate::peer::dtls12::*;
use crate::peer::*;

const DTLS_12_IS_TAKEN: &[u8; 8] = b"DOWNGRD\x01";
const DTLS_10_IS_TAKEN: &[u8; 8] = b"DOWNGRD\x00";

const IDENTITY: &[u8] = b"device-01";
const KEY: &[u8] = b"a key that both have";

struct Keys;

impl PskResolver for Keys {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == IDENTITY).then(|| KEY.to_vec())
    }
}

fn config() -> ConfigBuilder {
    Config::builder().use_server_cookie(false)
}

type New = fn(Arc<Config>, dtls::DtlsCertificate, Instant) -> Result<Dtls, Error>;

fn subject(new: New, config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(
        new(config, certificate, now).expect("a certificate"),
        is_client,
        now,
    )
}

fn honest() -> Peer {
    peer(ECDHE_ECDSA_AES128_GCM_SHA256, None)
}

/// The random in the ServerHello of dtls-rs, from the handshake messages that both sides sent.
fn random_of_server(session: &Session) -> [u8; 32] {
    let mut rest = &session.transcript[..];
    loop {
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let (message, after) = rest.split_at(MESSAGE_HEADER + len);
        if message[0] == SERVER_HELLO {
            return *message[MESSAGE_HEADER + 2..].first_chunk().expect("random");
        }
        rest = after;
    }
}

/// The peer signs, hashes and derives with what it got, so all of the handshake has the same random.
#[track_caller]
fn assert_works(mut session: Session) -> [u8; 32] {
    assert_eq!(session.subject.error, None);
    assert!(session.subject.connected);
    let version = session.subject.dtls.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::DTLS1_2));
    session.give(APPLICATION_DATA, 1, b"from the peer");
    assert_eq!(session.subject.data, [b"from the peer"]);
    session.subject.send(b"to the peer");
    assert_eq!(session.opened().last().expect("a record"), b"to the peer");
    random_of_server(&session)
}

#[test]
fn a_server_with_dtls_13_says_so_when_it_takes_12() {
    let mut beginnings = BTreeSet::new();
    for uses_cookie in [true, false] {
        let config = || config().use_server_cookie(uses_cookie);
        let with_psk = config().with_psk_server(None, Arc::new(Keys));
        let of_psk = peer(ECDHE_PSK_CHACHA20_POLY1305_SHA256, Some((IDENTITY, KEY)));
        for (peer, config) in [
            (honest(), config()),
            (honest(), config()),
            (of_psk, with_psk),
        ] {
            let server = subject(Dtls::new_auto, config, false);
            let random = assert_works(Session::connect(peer, server));
            assert_eq!(random[24..], *DTLS_12_IS_TAKEN);
            beginnings.insert(random[..4].to_vec());
        }
    }
    // All else is random, so it does not begin with the time as a random of DTLS 1.2 may.
    assert!(beginnings.len() > 4, "{beginnings:?}");
}

/// A server that keeps nothing of a hello without a cookie does not know its version either (RFC 9147, section
/// 5.1).
#[test]
fn a_server_takes_a_client_of_dtls_12_after_the_hello_of_one_of_13() {
    let mut server = subject(Dtls::new_auto, config().use_server_cookie(true), false);
    for datagram in subject(Dtls::new_13, config(), true).take() {
        server.give(&datagram);
    }
    assert_eq!(server.take().len(), 1, "a HelloRetryRequest");
    assert_works(Session::connect(honest(), server));
}

/// The server takes DTLS 1.2 with the hello of a client that has no other, and with nothing that came before
/// it (RFC 9147, section 5.1).
#[test]
fn a_server_goes_on_with_dtls_12_from_the_hello_that_asks_for_it() {
    let mut client = subject(Dtls::new_13, config(), true);
    // The message in the only record of the client
    let hello = client.take().concat()[RECORD_HEADER..].to_vec();
    let with_number = |number: u8| {
        let mut hello = hello.clone();
        hello[5] = number;
        hello
    };
    let part = |number: u8| {
        let mut part = with_number(number)[..MESSAGE_HEADER + 50].to_vec();
        part[9..12].copy_from_slice(&[0, 0, 50]);
        part
    };
    for before in [
        vec![],
        with_number(0),
        with_number(1),
        with_number(2),
        with_number(9),
        part(0),
        part(1),
        part(2),
        [part(0), with_number(2)].concat(),
        [with_number(1), part(0)].concat(),
        [with_number(1), with_number(0)].concat(),
    ] {
        for in_parts in [false, true] {
            for uses_cookie in [false, true] {
                if !uses_cookie && before.get(5).is_some_and(|number| *number < 2) {
                    // Without a cookie the first hello counts.
                    continue;
                }
                let config = config().use_server_cookie(uses_cookie);
                let mut server = subject(Dtls::new_auto, config, false);
                if !before.is_empty() {
                    server.give(&record(HANDSHAKE, 0, 0, &before));
                    server.take();
                }
                let mut peer = honest();
                peer.in_parts = in_parts;
                if in_parts {
                    // Longer than a record
                    peer.more_extensions = vec![(0xfafa, vec![7; 20_000])];
                }
                assert_works(Session::connect(peer, server));
            }
        }
    }
}

/// RFC 6347, section 4.2.1: the HelloVerifyRequest has the record number of the ClientHello.
#[test]
fn a_server_of_both_versions_answers_with_the_number_of_the_record() {
    let hello = subject(Dtls::new_12, config(), true).take().concat();
    let mut server = subject(Dtls::new_auto, config().use_server_cookie(true), false);
    server.give(&record(HANDSHAKE, 0, 9, &hello[RECORD_HEADER..]));
    let sent = server.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0][RECORD_HEADER], HELLO_VERIFY_REQUEST);
    assert_eq!(sent[0][5..11], [0, 0, 0, 0, 0, 9]);
}

fn server_with_cookie() -> Subject {
    subject(Dtls::new_auto, config().use_server_cookie(true), false)
}

/// The message in the only record of a client that begins.
fn hello_of(new: New) -> Vec<u8> {
    // Room for the longest key share
    subject(new, config().mtu(2000), true).take().concat()[RECORD_HEADER..].to_vec()
}

/// The same message with this number
fn numbered(message: &[u8], number: u16) -> Vec<u8> {
    let mut message = message.to_vec();
    message[4..6].copy_from_slice(&number.to_be_bytes());
    message
}

/// What a server answers a message in a record with this number.
fn answers(server: &mut Subject, number: u64, message: &[u8]) -> Vec<Vec<u8>> {
    server.give(&record(HANDSHAKE, 0, number, message));
    server.take()
}

#[track_caller]
fn assert_connects(mut client: Subject, mut server: Subject, version: ProtocolVersion) {
    for _ in 0..10 {
        let sent = client.take();
        if sent.is_empty() && !client.connected {
            client.wait();
        }
        sent.iter().for_each(|sent| server.give(sent));
        server.take().iter().for_each(|sent| client.give(sent));
    }
    for side in [client, server] {
        assert_eq!(side.error, None);
        assert!(side.connected);
        assert_eq!(side.dtls.protocol_version(), Some(version));
    }
}

/// It keeps nothing of a hello without its cookie (RFC 6347, section 4.2.1, and RFC 9147, section 5.1).
#[test]
fn a_server_takes_the_version_of_the_hello_with_its_cookie() {
    let of_12 = hello_of(Dtls::new_12);
    let of_13 = hello_of(Dtls::new_13);
    let clients = [
        (Dtls::new_12 as New, ProtocolVersion::DTLS1_2),
        (Dtls::new_13, ProtocolVersion::DTLS1_3),
        (Dtls::new_auto, ProtocolVersion::DTLS1_3),
    ];
    for before in [&[&of_12][..], &[&of_13], &[&of_12, &of_13, &of_12]] {
        for (client, version) in clients {
            let mut server = server_with_cookie();
            for hello in before {
                assert_eq!(answers(&mut server, 0, hello).len(), 1);
                assert_eq!(server.dtls.protocol_version(), None);
            }
            assert_connects(subject(client, config(), true), server, version);
        }
    }
}

#[test]
fn a_server_without_cookies_takes_the_version_of_the_first_hello() {
    let mut server = subject(Dtls::new_auto, config(), false);
    assert!(!answers(&mut server, 0, &hello_of(Dtls::new_12)).is_empty());
    let version = server.dtls.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::DTLS1_2));
}

/// The hello with the cookie is answered as it is, with its numbers (RFC 6347, sections 4.2.1 and 4.2.2).
#[test]
fn a_server_asks_a_client_of_dtls_12_for_its_cookie_once() {
    let mut client = subject(Dtls::new_12, config(), true);
    let mut server = server_with_cookie();
    server.give(&client.take().concat());
    client.give(&server.take().concat());
    let hello = client.take().concat();
    let answer = answers(&mut server, 9, &hello[RECORD_HEADER..]).concat();
    assert_eq!(answer[RECORD_HEADER], SERVER_HELLO);
    assert_eq!(answer[RECORD_HEADER + 4..][..2], [0, 1]);
    assert_eq!(answer[5..11], [0, 0, 0, 0, 0, 9]);
}

#[test]
fn a_server_drops_a_hello_of_dtls_12_that_cannot_be_read() {
    // Version, random, no session ID, no cookie, a suite, and no compression method
    let mut body = [&DTLS_1_2.to_be_bytes()[..], &[7; 32], &[0, 0, 0, 2]].concat();
    body.extend(ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
    body.push(0);
    let mut server = server_with_cookie();
    assert!(answers(&mut server, 0, &message(CLIENT_HELLO, 0, &body)).is_empty());
    let client = subject(Dtls::new_13, config(), true);
    assert_connects(client, server, ProtocolVersion::DTLS1_3);
}

/// The client of a server that has begun anew gets another HelloVerifyRequest for its cookie, and its next
/// hello has the next number (RFC 6347, section 4.2.2).
#[test]
fn a_client_with_the_cookie_of_another_server_gets_a_new_one() {
    let mut client = subject(Dtls::new_12, config(), true);
    for number in 0..4 {
        if number > 1 {
            // It answers the first request at once, and any other when its timer runs out.
            client.wait();
        }
        let sent = client.take().concat();
        assert_eq!(sent[RECORD_HEADER + 4..][..2], [0, number]);
        let mut server = server_with_cookie();
        server.give(&sent);
        let answer = server.take().concat();
        assert_eq!(answer[RECORD_HEADER], HELLO_VERIFY_REQUEST);
        assert_eq!(answer[RECORD_HEADER + 4..][..2], [0, number]);
        assert_eq!(server.dtls.protocol_version(), None);
        client.give(&answer);
    }
    assert_connects(client, server_with_cookie(), ProtocolVersion::DTLS1_2);
}

/// Only a hello of DTLS 1.2 can have a number above 1: with 1.3 there is one HelloRetryRequest at most (RFC
/// 9147, section 5.2, and RFC 8446, section 4.1.4). Nothing could follow the answer to the last number.
#[test]
fn a_server_looks_at_the_number_of_a_hello() {
    let hellos = [
        (Dtls::new_12 as New, u16::MAX - 1),
        (Dtls::new_13, 1),
        (Dtls::new_auto, 1),
    ];
    for (client, last) in hellos {
        let hello = hello_of(client);
        for number in [0, 1, 2, 3, 100, u16::MAX - 1, u16::MAX] {
            let mut server = server_with_cookie();
            let sent = answers(&mut server, 0, &numbered(&hello, number));
            assert_eq!(sent.len(), usize::from(number <= last), "{number}");
            assert_eq!(server.error, None);
            assert_connects(
                subject(Dtls::new_13, config(), true),
                server,
                ProtocolVersion::DTLS1_3,
            );
        }
    }
}

/// The number of a ClientHello is only for the HelloVerifyRequest that answers it (RFC 6347, section 4.2.1).
#[test]
fn the_records_of_a_server_go_on_after_a_verify_request() {
    const LAST: u64 = (1 << 48) - 1;
    let mut server = server_with_cookie();
    let of_12 = hello_of(Dtls::new_12);
    let of_13 = hello_of(Dtls::new_13);
    for (hello, number, answer) in [
        (&of_12, LAST, LAST),
        (&of_13, 5, 0),
        (&of_12, 7, 7),
        (&of_13, 5, 1),
    ] {
        let sent = answers(&mut server, number, hello);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][5..11], answer.to_be_bytes()[2..]);
    }
    let client = subject(Dtls::new_13, config(), true);
    assert_connects(client, server, ProtocolVersion::DTLS1_3);
}

/// Once a client may have its cookie, one without it does not end the handshake.
#[test]
fn a_wrong_hello_of_dtls_12_leaves_room_for_the_one_with_the_cookie() {
    let of_12 = hello_of(Dtls::new_12);
    let mut of_dtls_10 = of_12.clone();
    of_dtls_10[MESSAGE_HEADER + 1] = 0xff;
    for first in [&of_12, &hello_of(Dtls::new_13)] {
        for (client, version) in [
            (Dtls::new_12 as New, ProtocolVersion::DTLS1_2),
            (Dtls::new_13, ProtocolVersion::DTLS1_3),
        ] {
            let mut server = server_with_cookie();
            assert_eq!(answers(&mut server, 0, first).len(), 1);
            assert_told_of_version(&mut server, &of_dtls_10);
            assert_connects(subject(client, config(), true), server, version);
        }
    }
    // The first one of all is told the same.
    let mut server = server_with_cookie();
    assert_told_of_version(&mut server, &of_dtls_10);
    let client = subject(Dtls::new_12, config(), true);
    assert_connects(client, server, ProtocolVersion::DTLS1_2);
}

/// A ClientHello of DTLS 1.3 with no more than the server needs. Without a share it needs a group.
fn small_hello(has_share: bool) -> Vec<u8> {
    let point = hello_of(Dtls::new_13);
    let share = extension_of(&point, 51).expect("key_share");
    let shares = if has_share { &share[..] } else { &[0, 0] };
    let mut extensions = Vec::new();
    for (kind, data) in [
        (43u16, &[2, 0xfe, 0xfc][..]), // supported_versions
        (10, &[0, 2, 0, 23]),          // supported_groups: P-256
        (13, &[0, 2, 4, 3]),           // signature_algorithms
        (51, shares),
    ] {
        extensions.extend(kind.to_be_bytes());
        extensions.extend(with_len::<2>(data));
    }
    let start = [&[0xfe, 0xfd][..], &[7; 32], &[0, 0, 0, 2, 0x13, 1, 1, 0]].concat();
    let body = [start, with_len::<2>(&extensions)].concat();
    message(CLIENT_HELLO, 0, &body)
}

/// RFC 9147, section 5.1, with the settings that a server has by itself.
#[test]
fn a_server_sends_at_most_three_times_what_came_before_the_cookie() {
    let of_12 = hello_of(Dtls::new_12);
    let mut of_dtls_10 = of_12.clone();
    of_dtls_10[MESSAGE_HEADER + 1] = 0xff;
    let mut unknown_suite = small_hello(true);
    unknown_suite[MESSAGE_HEADER + 2 + 32 + 2 + 3] = 0xee;
    let hellos = [
        (small_hello(true), "a small one"),
        (small_hello(false), "one that needs another group"),
        (unknown_suite, "one that is refused"),
        (hello_of(Dtls::new_13), "one of DTLS 1.3"),
        (hello_of(Dtls::new_auto), "one of both versions"),
        (of_12, "one of DTLS 1.2"),
        (of_dtls_10, "one of DTLS 1.0"),
    ];
    for new in [Dtls::new_13 as New, Dtls::new_auto] {
        let mut of_all = subject(new, Config::builder(), false);
        let (mut all_came, mut all_sent) = (0, 0);
        for (hello, what) in &hellos {
            let mut server = subject(new, Config::builder(), false);
            let (mut came, mut sent) = (0, 0);
            for number in 0..5 {
                came += RECORD_HEADER + hello.len();
                sent += answers(&mut server, number, hello).concat().len();
                assert!(sent > 0, "{what}");
                assert!(sent <= 3 * came, "{what}: {sent} for {came}");
                all_came += RECORD_HEADER + hello.len();
                all_sent += answers(&mut of_all, number, hello).concat().len();
                assert!(
                    all_sent <= 3 * all_came,
                    "{what}: {all_sent} for {all_came}"
                );
            }
            // Nothing goes by itself, up to the end of the session.
            for _ in 0..10 {
                server.wait();
                sent += server.take().concat().len();
                assert!(sent <= 3 * came, "{what}: {sent} for {came}, later");
            }
        }
    }
}

/// Only an answer does.
#[test]
fn a_hello_that_cannot_be_read_does_not_start_the_time_again() {
    let hello = hello_of(Dtls::new_12);
    // Behind the version, the random, two empty fields, and the suites is a list of one compression method.
    let suites = MESSAGE_HEADER + 2 + 32 + 2;
    let methods = suites + 2 + usize::from(hello[suites + 1]);
    let mut unread = hello.clone();
    unread.splice(methods..methods + 2, [0]);
    unread[3] -= 1;
    unread[11] -= 1;
    let time = Config::default().handshake_timeout();
    let part = time / 4;

    let mut server = server_with_cookie();
    assert_eq!(answers(&mut server, 0, &hello).len(), 1);
    assert_eq!(server.rests_for(), time);
    server.pass(part);
    assert!(answers(&mut server, 1, &unread).is_empty());
    assert_eq!(server.rests_for(), time - part);
    assert_eq!(answers(&mut server, 2, &hello).len(), 1);
    assert_eq!(server.rests_for(), time);
}

/// RFC 7925, section 18: a client without DTLS 1.2 gets `protocol_version`, whatever came before.
#[track_caller]
fn assert_told_of_version(server: &mut Subject, of_dtls_10: &[u8]) {
    let sent = answers(server, 1, of_dtls_10);
    assert_eq!(sent.len(), 1);
    // A record of DTLS 1.0, which is all that the client has
    assert_eq!(sent[0][..3], [ALERT, 0xfe, 0xff]);
    assert_eq!(sent[0][RECORD_HEADER..], [2, 70], "protocol_version");
    let error = SecurityError::UnsupportedClientVersion(ProtocolVersion::DTLS1_0);
    server.assert_waits_after(&error, "DTLS 1.0");
}

/// The one of DTLS 1.2 is a tag of the hello, and what the one of 1.3 is a tag of can look the same.
#[test]
fn a_cookie_of_dtls_12_is_none_of_13() {
    // Of the hello, the tag is of the version, the random, the session ID, the suites, and the compression
    // methods. A length of 8 bytes is in front. In DTLS 1.3 it is of the random and of what the cookie says:
    // a suite, a group, and a hash.
    let mut random = [7; 32];
    random[22..26].copy_from_slice(&[0x13, 0x01, 0, 0]);
    let mut before = DTLS_1_2.to_be_bytes().to_vec();
    before.extend(random);
    before.extend([1, 9]);
    let mut after = vec![0, 20];
    after.extend(ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
    after.extend([0xfa; 18]); // unknown
    after.extend([1, 0]);
    let hello = message(CLIENT_HELLO, 0, &[&before[..], &[0], &after].concat());
    let mut server = server_with_cookie();
    let request = answers(&mut server, 0, &hello).concat();
    let tag = &request[RECORD_HEADER + MESSAGE_HEADER + 3..];
    assert_eq!(tag.len(), 32);
    let tagged = [&[0; 8][..], &before, &after].concat();
    let (random, said) = tagged.split_at(32);
    assert_eq!(said.len(), 2 + 2 + 32);

    let mut body = hello_of(Dtls::new_13)[MESSAGE_HEADER..].to_vec();
    body[2..34].copy_from_slice(random);
    // No session ID and no cookie come before the suites.
    let suites = 36;
    let methods = suites + 2 + usize::from(body[suites + 1]);
    let extensions = methods + 1 + usize::from(body[methods]);
    let cookie = with_len::<2>(&[said, tag].concat());
    body.extend(COOKIE.to_be_bytes());
    body.extend(with_len::<2>(&cookie));
    let len = (body.len() - extensions - 2) as u16;
    body[extensions..extensions + 2].copy_from_slice(&len.to_be_bytes());
    let sent = answers(&mut server, 1, &message(CLIENT_HELLO, 1, &body));
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0][0], &sent[0][RECORD_HEADER..]),
        (ALERT, &[2, 47][..]),
        "illegal_parameter"
    );
}

#[test]
fn a_server_without_dtls_13_does_not_say_that_it_has_it() {
    for (new, config) in [
        (Dtls::new_auto as New, config().dtls13_cipher_suites(&[])),
        (Dtls::new_12, config()),
    ] {
        let server = subject(new, config, false);
        let random = assert_works(Session::connect(honest(), server));
        assert_ne!(random[24..], *DTLS_12_IS_TAKEN);
        assert_ne!(random[24..], *DTLS_10_IS_TAKEN);
    }
}

/// The data of an extension of a ClientHello without session ID and cookie
fn extension_of(hello: &[u8], wanted: u16) -> Option<Vec<u8>> {
    let u16_at = |at: usize| u16::from_be_bytes([hello[at], hello[at + 1]]);
    let suites = MESSAGE_HEADER + 36;
    let methods = suites + 2 + usize::from(u16_at(suites));
    let mut at = methods + 1 + usize::from(hello[methods]) + 2;
    while at < hello.len() {
        let end = at + 4 + usize::from(u16_at(at + 2));
        if u16_at(at) == wanted {
            return Some(hello[at + 4..end].to_vec());
        }
        at = end;
    }
    None
}

/// RFC 8446, section 4.2.1: `supported_versions` lists the versions that a client is ready for, and there is
/// none without a cipher suite of it.
#[test]
fn a_client_offers_a_version_with_its_cipher_suites() {
    let hello = |config: ConfigBuilder| {
        subject(Dtls::new_auto, config.mtu(2000), true)
            .take()
            .concat()[RECORD_HEADER..]
            .to_vec()
    };
    let of_both = hello(config());
    // Section 4.1.2: the version of the hello itself stays that of DTLS 1.2.
    assert_eq!(of_both[MESSAGE_HEADER..][..2], [0xfe, 0xfd]);
    let versions = extension_of(&of_both, SUPPORTED_VERSIONS);
    assert_eq!(versions, Some(vec![4, 0xfe, 0xfc, 0xfe, 0xfd]));
    // RFC 8422, section 4: these are for the suites of DTLS 1.2, which have a curve.
    assert_eq!(extension_of(&of_both, EC_POINT_FORMATS), Some(vec![1, 0]));
    let of_13 = hello(config().dtls12_cipher_suites(&[]));
    let versions = extension_of(&of_13, SUPPORTED_VERSIONS);
    assert_eq!(versions, Some(vec![2, 0xfe, 0xfc]));
    assert_eq!(extension_of(&of_13, EC_POINT_FORMATS), None);
    let of_12 = hello(config().dtls13_cipher_suites(&[]));
    assert_eq!(extension_of(&of_12, SUPPORTED_VERSIONS), None);
    assert_eq!(extension_of(&of_12, KEY_SHARE), None);
}

/// RFC 8446, section 4.2.1: a side without a cipher suite of DTLS 1.3 has only 1.2.
#[test]
fn both_sides_take_the_version_that_both_have_suites_for() {
    const DTLS1_2: ProtocolVersion = ProtocolVersion::DTLS1_2;
    const DTLS1_3: ProtocolVersion = ProtocolVersion::DTLS1_3;
    let all = config;
    let without_13 = || config().dtls13_cipher_suites(&[]);
    let without_12 = || config().dtls12_cipher_suites(&[]);
    for uses_cookie in [false, true] {
        for (client, server, version) in [
            (all(), all(), DTLS1_3),
            (all(), without_13(), DTLS1_2),
            (without_13(), all(), DTLS1_2),
            (without_13(), without_13(), DTLS1_2),
            (all(), without_12(), DTLS1_3),
            (without_12(), all(), DTLS1_3),
        ] {
            let server = server.use_server_cookie(uses_cookie);
            let client = subject(Dtls::new_auto, client, true);
            assert_connects(client, subject(Dtls::new_auto, server, false), version);
        }
    }
}

/// Without a cipher suite of DTLS 1.2 a client offers only 1.3 (RFC 8446, section 4.2.1), and a message of 1.2
/// is one that it does not expect (section 4). It can have groups that a client of 1.2 cannot.
#[test]
fn a_client_without_dtls_12_is_one_of_13() {
    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xff, 1, 7]);
    let without_12 = || config().dtls12_cipher_suites(&[]);
    let only_hybrid = || {
        let config = config().dtls12_cipher_suites(&[]);
        config.kx_groups(&[NamedGroup::X25519MLKEM768])
    };
    let only_psk = || {
        let suites = [Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256];
        let config = config().with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
        config.dtls12_cipher_suites(&suites)
    };
    let configs: [fn() -> ConfigBuilder; 3] = [without_12, only_hybrid, only_psk];
    for config in configs {
        for new in [Dtls::new_auto as New, Dtls::new_13] {
            let mut client = subject(new, config(), true);
            let version = client.dtls.protocol_version();
            assert_eq!(version, Some(ProtocolVersion::DTLS1_3));
            client.give(&record(HANDSHAKE, 0, 0, &request));
            let error = UnexpectedMessageError::HandshakeOutOfOrder;
            assert_eq!(client.error, Some(Error::UnexpectedMessage(error)));
            assert_eq!(client.dtls.protocol_version(), version);

            let client = subject(new, config(), true);
            let server = subject(Dtls::new_13, self::config(), false);
            assert_connects(client, server, ProtocolVersion::DTLS1_3);
        }
    }
}

/// For a server without DTLS 1.3, a hello that offers both versions is one of 1.2, whatever its number (RFC
/// 6347, section 4.2.2), and one with only 1.3 has no version for it (RFC 8446, section 4.2.1).
#[test]
fn a_server_without_dtls_13_takes_each_hello_as_one_of_12() {
    let server = || {
        let config = config().dtls13_cipher_suites(&[]);
        subject(Dtls::new_auto, config.use_server_cookie(true), false)
    };
    for number in [0, 1, 2, 9] {
        let hello = numbered(&hello_of(Dtls::new_auto), number);
        let sent = answers(&mut server(), 0, &hello);
        assert_eq!(sent.len(), 1, "{number}");
        assert_eq!(sent[0][RECORD_HEADER], HELLO_VERIFY_REQUEST);
    }
    let sent = answers(&mut server(), 0, &hello_of(Dtls::new_13));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0][RECORD_HEADER..], [2, 70], "protocol_version");
}

/// Another `legacy_version` is refused only in a hello for which DTLS 1.3 is taken (RFC 9846, section 4.2.2).
#[test]
fn a_hello_of_dtls_12_may_have_a_later_version() {
    let without_13 = config().dtls13_cipher_suites(&[]);
    for (config, new) in [
        (config(), Dtls::new_12 as New),
        (without_13, Dtls::new_auto),
    ] {
        let mut hello = hello_of(new);
        hello[MESSAGE_HEADER..][..2].copy_from_slice(&[0xfe, 0xfc]);
        let mut server = subject(Dtls::new_auto, config.use_server_cookie(true), false);
        let sent = answers(&mut server, 0, &hello);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][RECORD_HEADER], HELLO_VERIFY_REQUEST);
    }
}

fn with_random(end: &[u8; 8]) -> Peer {
    let mut peer = honest();
    peer.random[24..].copy_from_slice(end);
    peer
}

#[test]
fn a_client_with_dtls_13_does_not_take_12_from_a_server_that_has_it() {
    for end in [DTLS_12_IS_TAKEN, DTLS_10_IS_TAKEN] {
        let client = subject(Dtls::new_auto, config(), true);
        let mut session = Session::accept(with_random(end), client);
        assert!(!session.subject.connected);
        let error = Error::SecurityError(SecurityError::Downgrade);
        assert_eq!(session.subject.error, Some(error));
        assert_eq!(session.alerts(), [(0, vec![2, 47])], "illegal_parameter");
        assert!(session.subject.dtls.is_closed());
    }
    // Anything else is random, also if it looks alike.
    for end in [b"DOWNGRD\x02", b"DOWNGRC\x01", b"\x01DOWNGRD"] {
        let client = subject(Dtls::new_auto, config(), true);
        assert_works(Session::accept(with_random(end), client));
    }
}

/// Its second ClientHello offers only DTLS 1.2, but the first one had 1.3.
#[test]
fn a_client_with_dtls_13_looks_at_the_random_after_a_verify_request_too() {
    let mut client = subject(Dtls::new_auto, config(), true);
    client.take();
    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 1, 7]);
    client.give(&record(HANDSHAKE, 0, 0, &request));
    assert_eq!(client.error, None);
    assert_eq!(client.take().len(), 1, "the ClientHello with the cookie");

    let mut hello = DTLS_1_2.to_be_bytes().to_vec();
    hello.extend([7; 24]);
    hello.extend(DTLS_12_IS_TAKEN);
    hello.push(0); // no session ID
    hello.extend(ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
    hello.extend([0, 0, 4, 0, 23, 0, 0]); // no compression, and the extended master secret
    client.give(&record(HANDSHAKE, 0, 1, &message(SERVER_HELLO, 1, &hello)));
    let error = Error::SecurityError(SecurityError::Downgrade);
    assert_eq!(client.error, Some(error));
    let sent = client.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0][0], &sent[0][RECORD_HEADER..]),
        (ALERT, &[2, 47][..])
    );
}

/// It offered no other, so it is right to take 1.2 from any server.
#[test]
fn a_client_with_only_dtls_12_takes_it_from_a_server_that_has_13() {
    let client = subject(Dtls::new_12, config(), true);
    assert_works(Session::accept(with_random(DTLS_12_IS_TAKEN), client));
}
