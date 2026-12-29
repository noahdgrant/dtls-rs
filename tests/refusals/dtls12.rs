//! DTLS 1.2, by RFC 5246 and 6347.

use std::sync::Arc;
use std::time::Instant;

use dtls::SecurityError::FatalAlert;
use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{CryptoProvider, Dtls12CipherSuite, NamedGroup, SecureRandom};
use dtls::{
    CertificateError, Config, ConfigBuilder, CryptoError, Dtls, Error, PskResolver, SrtpProfile,
};

use crate::peer::dtls12::*;
use crate::peer::*;
use crate::{SRTP_WITH_AES_128_GCM, assert_each_record_is_taken_once};

const IDENTITY: &[u8] = b"device-01";
const KEY: &[u8] = b"a key that both have";

const PSK_SUITES: [u16; 2] = [PSK_AES128_CCM_8, ECDHE_PSK_CHACHA20_POLY1305_SHA256];

/// The numbers of the last message of each side: Finished.
const FINISHED_SEQ_OF_CLIENT: u16 = 4;
const FINISHED_SEQ_OF_SERVER: u16 = 4;

struct Keys;

impl PskResolver for Keys {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == IDENTITY).then(|| KEY.to_vec())
    }
}

fn config() -> ConfigBuilder {
    Config::builder()
        .use_server_cookie(false)
        .kx_groups(&[NamedGroup::Secp256r1])
}

fn with_certificate(config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(Dtls::new_12(config, certificate, now), is_client, now)
}

fn with_psk(config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = match is_client {
        true => config.with_psk_client(IDENTITY.to_vec(), Arc::new(Keys)),
        false => config.with_psk_server(None, Arc::new(Keys)),
    };
    let config = Arc::new(config.build().expect("config"));
    Subject::new(Dtls::new_12_psk(config, now), is_client, now)
}

fn new(peer: &Peer, config: ConfigBuilder, is_client: bool) -> Subject {
    match peer.psk {
        Some(_) => with_psk(config, is_client),
        None => with_certificate(config, is_client),
    }
}

/// The peer with a client of dtls-rs, which has the same kind of credentials.
fn client(peer: Peer) -> Session {
    let subject = new(&peer, config(), true);
    Session::accept(peer, subject)
}

/// The peer with a server of dtls-rs, which has the same kind of credentials.
fn server(peer: Peer) -> Session {
    let subject = new(&peer, config(), false);
    Session::connect(peer, subject)
}

const SIDES: [fn(Peer) -> Session; 2] = [client, server];

/// The peer asks the client for its certificate.
fn client_with_certificate(mut peer: Peer) -> Session {
    peer.requested = vec![ECDSA_SECP256R1_SHA256];
    client(peer)
}

/// The server under test asks for a cookie itself, as one does that got no verified ClientHello.
fn server_with_cookie(peer: Peer) -> Session {
    Session::connect(
        peer,
        with_certificate(config().use_server_cookie(true), false),
    )
}

fn honest() -> Peer {
    honest_with(ECDHE_ECDSA_AES128_GCM_SHA256)
}

fn honest_psk() -> Peer {
    honest_with(ECDHE_PSK_CHACHA20_POLY1305_SHA256)
}

fn psk_peers(psk: (&'static [u8], &'static [u8])) -> impl Iterator<Item = Peer> {
    let suites = suites().filter(|suite| PSK_SUITES.contains(suite));
    suites.map(move |suite| peer(suite, Some(psk)))
}

fn honest_with(suite: u16) -> Peer {
    let is_psk = PSK_SUITES.contains(&suite);
    peer(suite, is_psk.then_some((IDENTITY, KEY)))
}

fn honest_with_p384() -> Peer {
    let mut peer = honest();
    peer.identity = Identity::with_p384();
    peer
}

/// Every cipher suite that the peer has, of those that the provider of dtls-rs has.
fn suites() -> impl Iterator<Item = u16> {
    let config = Config::default();
    let ours = config.crypto_provider().cipher_suites;
    let suites = [
        ECDHE_ECDSA_AES128_GCM_SHA256,
        ECDHE_ECDSA_AES256_GCM_SHA384,
        ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
        ECDHE_PSK_CHACHA20_POLY1305_SHA256,
        PSK_AES128_CCM_8,
    ];
    let has = |suite: &u16| ours.iter().any(|ours| ours.suite().as_u16() == *suite);
    suites.into_iter().filter(has)
}

/// It refuses for this, and not for what follows from it.
#[track_caller]
fn assert_refused_for(session: &Session, error: impl Into<Error>) {
    assert!(!session.subject.connected, "it connected");
    assert_eq!(session.subject.error, Some(error.into()));
}

#[track_caller]
fn assert_refused(session: &Session) {
    assert!(!session.subject.connected, "it connected");
    assert!(session.subject.error.is_some(), "it gave no error");
}

#[track_caller]
fn assert_connected(session: &mut Session) {
    let subject = &session.subject;
    assert!(subject.connected, "{:?}", subject.error);
    session.give(APPLICATION_DATA, 1, b"from the peer");
    assert_eq!(session.subject.data, [b"from the peer"]);
    session.subject.send(b"to the peer");
    assert_eq!(session.opened().last().expect("a record"), b"to the peer");
    assert_eq!(session.subject.error, None);
}

/// All else in this file means nothing if this fails.
#[test]
fn an_honest_peer_connects() {
    for start in SIDES {
        for suite in suites() {
            assert_connected(&mut start(honest_with(suite)));
        }
        assert_connected(&mut start(honest_with_p384()));
    }
    assert_connected(&mut client_with_certificate(honest()));
    assert_connected(&mut server_with_cookie(honest()));
}

/// Each part of it counts, whatever the hash of the cipher suite.
fn assert_wrong_finished_is_refused(start: fn(Peer) -> Session, other_way: fn(Peer) -> Session) {
    for suite in suites() {
        for damage in DAMAGE {
            let peer = honest_with(suite).alter(Part::Message(FINISHED), damage);
            assert_refused(&start(peer));
        }
    }
    for damage in DAMAGE {
        assert_refused(&other_way(honest().alter(Part::Message(FINISHED), damage)));
    }
    let lengths: [fn(&mut Vec<u8>); 3] = [Vec::clear, |body| body.truncate(4), |body| body.push(0)];
    for change in lengths {
        let session = start(honest().alter(Part::Message(FINISHED), change));
        assert!(!session.subject.connected);
    }
}

#[test]
fn a_client_refuses_a_wrong_finished() {
    assert_wrong_finished_is_refused(client, client_with_certificate);
}

#[test]
fn a_server_refuses_a_wrong_finished() {
    assert_wrong_finished_is_refused(server, server_with_cookie);
}

#[test]
fn a_client_refuses_a_wrong_signature() {
    for peer in [honest(), honest_with_p384()] {
        assert_refused(&client(
            peer.alter(Part::Message(SERVER_KEY_EXCHANGE), damage),
        ));
    }
}

/// As one who recorded a handshake of the server would send.
#[test]
fn a_client_refuses_a_signature_for_another_handshake() {
    // The randoms and the key: all of it is signed.
    for damage in DAMAGE {
        for peer in [honest(), honest_with_p384()] {
            assert_refused(&client(peer.alter(Part::Signed, damage)));
        }
    }
}

#[test]
fn a_client_refuses_a_certificate_of_somebody_else() {
    let mut peer = honest();
    peer.identity.certificate = Identity::new().certificate;
    assert_refused(&client(peer));
}

#[test]
fn a_server_refuses_a_wrong_signature() {
    for peer in [honest(), honest_with_p384()] {
        assert_refused(&server(
            peer.alter(Part::Message(CERTIFICATE_VERIFY), damage),
        ));
    }
}

#[test]
fn a_server_refuses_a_signature_for_another_handshake() {
    for damage in DAMAGE {
        for peer in [honest(), honest_with_p384()] {
            assert_refused(&server(peer.alter(Part::Signed, damage)));
        }
    }
}

#[test]
fn a_server_refuses_a_certificate_of_somebody_else() {
    let mut peer = honest();
    peer.identity.certificate = Identity::new().certificate;
    assert_refused(&server(peer));
}

/// The first certificate is the one of the peer (RFC 5246, section 7.4.2), and others only vouch.
#[test]
fn neither_side_takes_a_signature_by_another_certificate_of_the_chain() {
    for start in SIDES {
        for (is_first, connects) in [(true, false), (false, true)] {
            let another = with_len::<3>(&Identity::new().certificate);
            let add = move |body: &mut Vec<u8>| {
                let ours = &body[3..];
                let chain = if is_first {
                    [&another, ours]
                } else {
                    [ours, &another]
                };
                *body = with_len::<3>(&chain.concat());
            };
            let session = start(honest().alter(Part::Message(CERTIFICATE), add));
            assert_eq!(session.subject.connected, connects);
        }
    }
}

#[test]
fn neither_side_goes_on_without_extended_master_secret() {
    for start in SIDES {
        for mut peer in [honest(), honest_psk()] {
            peer.without_extensions = vec![EXTENDED_MASTER_SECRET];
            assert_refused(&start(peer));
        }
    }
}

/// The key that stands in for an unknown identity makes Finished fail. This knows that key too.
#[test]
fn a_server_refuses_an_unknown_identity_even_from_who_knows_the_key_that_stands_in() {
    #[derive(Debug)]
    struct Foreseen;

    impl SecureRandom for Foreseen {
        fn fill(&self, bytes: &mut [u8]) -> Result<(), CryptoError> {
            bytes.fill(0x42);
            Ok(())
        }
    }

    let provider = CryptoProvider {
        secure_random: &Foreseen,
        ..Config::default().crypto_provider().clone()
    };
    for peer in psk_peers((b"nobody", &[0x42; 32])) {
        let config = config().with_crypto_provider(provider.clone());
        assert_refused(&Session::connect(peer, with_psk(config, false)));
    }
}

#[test]
fn a_server_refuses_a_known_identity_with_another_key() {
    for peer in psk_peers((IDENTITY, b"another key")) {
        assert!(!server(peer).subject.connected);
    }
}

/// The key that stands in is not one that is easy to guess.
#[test]
fn a_server_refuses_an_unknown_identity_with_a_key_of_zeros() {
    for len in [0, 16, 32, KEY.len()] {
        for peer in psk_peers((b"nobody", &[0; 32][..len])) {
            assert!(!server(peer).subject.connected);
        }
    }
}

#[test]
fn a_server_refuses_a_cookie_that_it_did_not_make() {
    for damage in DAMAGE {
        let session = server_with_cookie(honest().alter(Part::Cookie, damage));
        assert!(!session.subject.connected);
    }
    // It is for one ClientHello. This is with another session ID.
    let mut has_first = false;
    let another = move |body: &mut Vec<u8>| {
        if std::mem::replace(&mut has_first, true) {
            body[34] = 1;
            body.insert(35, 7);
        }
    };
    let session = server_with_cookie(honest().alter(Part::Message(CLIENT_HELLO), another));
    assert!(!session.subject.connected);
}

#[test]
fn a_client_refuses_a_hello_verify_request_of_another_version() {
    for (version, is_taken) in [
        (DTLS_1_2, true),
        (0xfeff, true),
        (0x0303, false),
        (0, false),
    ] {
        let mut client = with_certificate(config(), true);
        client.take();
        let body = [&u16::to_be_bytes(version)[..], &[1, 7]].concat();
        let message = message(HELLO_VERIFY_REQUEST, 0, &body);
        client.give(&record(HANDSHAKE, 0, 0, &message));
        assert_eq!(client.error.is_none(), is_taken, "{version:04x}");
    }
}

/// It would sign with a hash that the server does not take.
#[test]
fn a_client_does_not_sign_with_what_was_not_requested() {
    const ECDSA_SHA1: u16 = 0x0203;
    let mut peer = honest();
    peer.requested = vec![ECDSA_SHA1];
    assert_refused(&client(peer));
}

#[test]
fn neither_side_takes_an_extension_twice() {
    for start in SIDES {
        let mut peer = honest();
        peer.more_extensions = vec![(EXTENDED_MASTER_SECRET, vec![])];
        assert!(!start(peer).subject.connected);
    }
}

/// AES-GCM shows the key of its MAC when a nonce is used again (RFC 5288, section 3).
#[test]
fn each_record_has_another_nonce_and_sequence_number() {
    let ways = SIDES
        .iter()
        .flat_map(|start| suites().map(move |suite| (start, suite)));
    for (start, suite) in ways {
        let mut session = start(honest_with(suite));
        assert!(session.subject.connected);
        // More than fit in one byte.
        for _ in 0..300 {
            session.subject.send(b"the same");
        }
        // Where the record does not have the nonce, opening it shows that it is of the number.
        session.opened();
        let mut protected = session.received.clone();
        protected.retain(|record| record[4] == 1);
        assert!(protected.len() > 300, "Finished and the data");
        // The epoch and the number, and for some the nonce behind the header.
        let has_nonce = ![
            ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
            ECDHE_PSK_CHACHA20_POLY1305_SHA256,
        ]
        .contains(&suite);
        let places = [3..11, RECORD_HEADER..RECORD_HEADER + 8];
        for place in places.into_iter().take(1 + usize::from(has_nonce)) {
            let of = |record: &Vec<u8>| record[place.clone()].to_vec();
            let mut different: Vec<_> = protected.iter().map(of).collect();
            different.sort();
            different.dedup();
            assert_eq!(different.len(), protected.len());
        }
    }
}

/// RFC 5246, section 7.4.9: Finished is protected. One in plaintext does not take its place.
#[test]
fn a_finished_in_plaintext_is_dropped() {
    let forged = |seq| record(HANDSHAKE, 0, 90, &message(FINISHED, seq, &[0; 12]));
    let mut peer = honest();
    peer.forged = vec![(Part::Message(FINISHED), forged(FINISHED_SEQ_OF_SERVER))];
    let session = client(peer);
    assert!(session.subject.connected);
    assert_eq!(session.subject.error, None);

    let mut peer = honest();
    peer.forged = vec![(Part::Message(FINISHED), forged(FINISHED_SEQ_OF_CLIENT))];
    let session = server(peer);
    assert!(session.subject.connected);
    assert_eq!(session.subject.error, None);
}

/// Nobody can tell who sent it. It is not kept, so it takes no place that ChangeCipherSpec needs.
#[test]
fn ciphertext_from_before_there_are_keys_does_no_harm() {
    let forged = |seq| record(HANDSHAKE, 1, seq, &[seq as u8; 40]);
    for start in [client, server] {
        let mut peer = honest();
        let flood = (100..300).map(|seq| (Part::ChangeCipherSpec, forged(seq)));
        peer.forged = flood.collect();
        let mut session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
        session.give(APPLICATION_DATA, 1, b"data");
        assert_eq!(session.subject.data, [b"data"]);
    }
}

#[test]
fn a_client_refuses_what_it_did_not_offer() {
    let mut version = honest();
    version.version = 0xfeff; // DTLS 1.0
    assert_refused(&client(version));

    let mut compression = honest();
    compression.compression = 1;
    assert_refused(&client(compression));

    let suites = [Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384];
    let config_with_another_suite = config().dtls12_cipher_suites(&suites);
    let subject = with_certificate(config_with_another_suite, true);
    assert_refused(&Session::accept(honest(), subject));

    let config_with_another_group = config().kx_groups(&[NamedGroup::Secp384r1]);
    let subject = with_certificate(config_with_another_group, true);
    assert_refused(&Session::accept(honest(), subject));

    let srtp = config().srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80]);
    let mut peer = honest();
    peer.more_extensions = vec![(USE_SRTP, SRTP_WITH_AES_128_GCM.to_vec())];
    assert_refused(&Session::accept(peer, with_certificate(srtp, true)));

    // The algorithm comes after the curve and the public key: SHA-1 in place of SHA-256.
    let sha1 = |body: &mut Vec<u8>| body[4 + 65] = 2;
    let session = client(honest().alter(Part::Message(SERVER_KEY_EXCHANGE), sha1));
    assert_refused_for(&session, CryptoError::SignatureAlgorithmNotOfferedByClient);
}

#[test]
fn a_client_refuses_a_cipher_suite_for_what_it_does_not_have() {
    assert_refused(&Session::accept(honest(), with_psk(config(), true)));
    assert_refused(&Session::accept(
        honest_psk(),
        with_certificate(config(), true),
    ));
}

#[test]
fn a_server_refuses_what_it_does_not_have() {
    let mut version = honest();
    version.version = 0xfeff; // DTLS 1.0
    assert_refused(&server(version));

    let mut compression = honest();
    compression.compression = 1;
    // It drops this hello, as one that it cannot read.
    assert!(!server(compression).subject.connected);

    let suites = [Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384];
    let config_with_another_suite = config().dtls12_cipher_suites(&suites);
    let subject = with_certificate(config_with_another_suite, false);
    assert_refused(&Session::connect(honest(), subject));
}

#[test]
fn neither_side_goes_on_without_a_certificate() {
    let empty = |body: &mut Vec<u8>| *body = vec![0, 0, 0];
    let session = client(honest().alter(Part::Message(CERTIFICATE), empty));
    assert_refused_for(&session, CertificateError::NoServerCertificateReceived);

    // RFC 5246, section 7.4.8: then the client does not send a CertificateVerify.
    let mut peer = honest().alter(Part::Message(CERTIFICATE), empty);
    peer.without_messages = vec![CERTIFICATE_VERIFY];
    assert_refused_for(&server(peer), CertificateError::NoClientCertificateReceived);
}

#[test]
fn neither_side_connects_when_a_message_is_left_out() {
    let of_server = [
        CERTIFICATE,
        SERVER_KEY_EXCHANGE,
        SERVER_HELLO_DONE,
        FINISHED,
    ];
    let of_client = [
        CERTIFICATE,
        CLIENT_KEY_EXCHANGE,
        CERTIFICATE_VERIFY,
        FINISHED,
    ];
    for (start, kinds) in [(client as fn(_) -> _, of_server), (server, of_client)] {
        for kind in kinds {
            let mut peer = honest();
            peer.without_messages = vec![kind];
            let session: Session = start(peer);
            assert!(!session.subject.connected, "without message {kind}");
        }
    }
    let mut anonymous = honest();
    anonymous.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY];
    assert!(!server(anonymous).subject.connected);
}

/// It waits for the one between them, as anything could be missing.
#[test]
fn neither_side_connects_when_a_number_is_left_out() {
    for start in SIDES {
        for kind in [CERTIFICATE, FINISHED] {
            let mut peer = honest();
            peer.gap_before = Some(kind);
            assert!(!start(peer).subject.connected, "before message {kind}");
        }
    }
}

/// The keys would be ones that everybody knows if this was taken before the key exchange.
#[test]
fn a_change_cipher_spec_that_comes_early_changes_nothing() {
    let forged = || record(CHANGE_CIPHER_SPEC, 0, 90, &[1]);
    for before in [
        SERVER_HELLO,
        CERTIFICATE,
        SERVER_KEY_EXCHANGE,
        SERVER_HELLO_DONE,
    ] {
        let mut peer = honest();
        peer.forged = vec![(Part::Message(before), forged())];
        assert!(client(peer).subject.connected, "before message {before}");
    }
    for before in [CERTIFICATE, CLIENT_KEY_EXCHANGE, CERTIFICATE_VERIFY] {
        let mut peer = honest();
        peer.forged = vec![(Part::Message(before), forged())];
        assert!(server(peer).subject.connected, "before message {before}");
    }
}

/// RFC 5246, section 7.1: it is one byte with the value 1.
#[test]
fn neither_side_takes_a_change_cipher_spec_that_is_not_one() {
    for wrong in [&[2][..], &[1, 1], &[]] {
        for start in [client, server] {
            let change = |body: &mut Vec<u8>| *body = wrong.to_vec();
            let session = start(honest().alter(Part::ChangeCipherSpec, change));
            assert!(!session.subject.connected, "{wrong:?}");
        }
    }
}

/// There is no renegotiation, which would begin epoch 2.
#[test]
fn a_record_of_an_epoch_that_does_not_exist_is_dropped() {
    for mut session in [client(honest()), server(honest_psk())] {
        for epoch in [2, 3, 0x0101, u16::MAX] {
            let keys = session.ours();
            let record = keys.seal_in(epoch, APPLICATION_DATA, 9, b"data");
            session.subject.give(&record);
            assert!(session.subject.data.is_empty(), "epoch {epoch}");
        }
    }
}

#[test]
fn a_record_is_taken_once() {
    for start in SIDES {
        let mut session = start(honest());
        assert_each_record_is_taken_once(session.seq[1], |seq| {
            let record = session.ours().seal(APPLICATION_DATA, seq, b"data");
            session.subject.give(&record);
            session.subject.data.pop().is_some()
        });
    }
}

/// Whatever is changed in a record, it is dropped, and the right one is taken after it.
#[test]
fn a_changed_record_is_dropped_and_changes_nothing() {
    for (start, suite) in SIDES
        .iter()
        .flat_map(|start| suites().map(move |suite| (start, suite)))
    {
        let mut session = start(honest_with(suite));
        let record = session.record(APPLICATION_DATA, 1, b"data");
        for at in 0..record.len() {
            let mut changed = record.clone();
            changed[at] ^= 1;
            session.subject.give(&changed);
            assert!(session.subject.data.is_empty(), "byte {at}");
        }
        // Among them were records from far ahead.
        let mut ahead = record.clone();
        ahead[5..11].fill(0x7f);
        session.subject.give(&ahead);
        session.subject.give(&record[..RECORD_HEADER]);

        session.subject.give(&record);
        assert_eq!(session.subject.data, [b"data"]);
        assert!(!session.subject.close_notify);
    }
}

#[test]
fn nothing_in_plaintext_counts_after_the_handshake() {
    for mut session in [client(honest()), server(honest())] {
        let finished = message(FINISHED, 5, &[0; 12]);
        for (content_type, content) in [
            (APPLICATION_DATA, &b"plaintext"[..]),
            (ALERT, &[2, 40]),
            (ALERT, &[1, 0]),
            (HANDSHAKE, &finished),
            (CHANGE_CIPHER_SPEC, &[1]),
        ] {
            session.subject.give(&record(content_type, 0, 90, content));
        }
        session.give(APPLICATION_DATA, 1, b"data");
        assert_eq!(session.subject.data, [b"data"]);
        assert_eq!(session.subject.error, None);
        assert!(!session.subject.close_notify);
    }
}

#[test]
fn nothing_counts_after_close_notify() {
    for mut session in [client(honest()), server(honest())] {
        session.give(ALERT, 1, &[1, 0]);
        assert!(session.subject.close_notify);
        session.give(APPLICATION_DATA, 1, b"late");
        assert!(session.subject.data.is_empty());
    }
}

#[test]
fn a_fatal_alert_ends_the_session() {
    for mut session in SIDES.map(|start| start(honest())) {
        session.give(ALERT, 1, &[2, 40]);
        let error = &session.subject.error;
        assert!(matches!(
            error,
            Some(Error::SecurityError(FatalAlert { .. }))
        ));
    }
}

#[test]
fn another_handshake_is_refused() {
    let mut session = server(honest());
    let hello = message(CLIENT_HELLO, FINISHED_SEQ_OF_CLIENT + 1, &[0; 50]);
    session.give(HANDSHAKE, 1, &hello);
    assert!(session.subject.error.is_some());
}

/// Until then the peer may be one that changed the handshake.
#[test]
fn neither_side_gives_data_to_its_application_before_finished() {
    for start in [client, server] {
        let mut peer = honest();
        peer.without_messages = vec![FINISHED];
        let mut session = start(peer);
        session.give(APPLICATION_DATA, 1, b"too early");
        assert!(session.subject.data.is_empty());
        assert!(!session.subject.connected);
    }
}
