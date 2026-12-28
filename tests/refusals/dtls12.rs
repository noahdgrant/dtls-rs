//! DTLS 1.2, by RFC 5246 and 6347.

use std::sync::Arc;
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{CryptoProvider, Dtls12CipherSuite, NamedGroup, SecureRandom};
use dtls::{
    CertificateError, Config, ConfigBuilder, CryptoError, Dtls, Error, PskResolver, SrtpProfile,
};

use crate::SRTP_WITH_AES_128_GCM;
use crate::peer::dtls12::*;
use crate::peer::*;

const IDENTITY: &[u8] = b"device-01";
const KEY: &[u8] = b"a key that both have";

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

/// The peer with a client of dtls-rs, both with certificates.
fn client(peer: Peer) -> Session {
    Session::accept(peer, with_certificate(config(), true))
}

/// The peer with a server of dtls-rs, both with certificates.
fn server(peer: Peer) -> Session {
    Session::connect(peer, with_certificate(config(), false))
}

fn psk_client(peer: Peer) -> Session {
    Session::accept(peer, with_psk(config(), true))
}

fn psk_server(peer: Peer) -> Session {
    Session::connect(peer, with_psk(config(), false))
}

fn honest() -> Peer {
    peer(None)
}

fn honest_psk() -> Peer {
    peer(Some((IDENTITY, KEY)))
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

/// All else in this file means nothing if this fails.
#[test]
fn an_honest_peer_connects() {
    let mut sessions = [
        client(honest()),
        server(honest()),
        psk_client(honest_psk()),
        psk_server(honest_psk()),
    ];
    for (i, session) in sessions.iter_mut().enumerate() {
        let subject = &session.subject;
        assert!(subject.connected, "session {i}: {:?}", subject.error);
        session.give(APPLICATION_DATA, 1, b"from the peer");
        assert_eq!(session.subject.data, [b"from the peer"]);
        let sent = session.subject.send(b"to the peer");
        session.received.extend(records(&sent));
        assert_eq!(session.opened().last().expect("a record"), b"to the peer");
        assert_eq!(session.subject.error, None);
    }
}

#[test]
fn a_client_refuses_a_wrong_finished() {
    let wrong = |peer: Peer| peer.alter(Part::Message(FINISHED), damage);
    assert_refused(&client(wrong(honest())));
    assert_refused(&psk_client(wrong(honest_psk())));
}

#[test]
fn a_server_refuses_a_wrong_finished() {
    let wrong = |peer: Peer| peer.alter(Part::Message(FINISHED), damage);
    assert_refused(&server(wrong(honest())));
    assert_refused(&psk_server(wrong(honest_psk())));
}

#[test]
fn a_client_refuses_a_wrong_signature() {
    assert_refused(&client(
        honest().alter(Part::Message(SERVER_KEY_EXCHANGE), damage),
    ));
}

/// As one who recorded a handshake of the server would send.
#[test]
fn a_client_refuses_a_signature_for_another_handshake() {
    let of_another_client = |signed: &mut Vec<u8>| signed[0] ^= 1;
    assert_refused(&client(honest().alter(Part::Signed, of_another_client)));
}

#[test]
fn a_client_refuses_a_certificate_of_somebody_else() {
    let mut peer = honest();
    peer.identity.certificate = Identity::new().certificate;
    assert_refused(&client(peer));
}

#[test]
fn a_server_refuses_a_wrong_signature() {
    assert_refused(&server(
        honest().alter(Part::Message(CERTIFICATE_VERIFY), damage),
    ));
}

#[test]
fn a_server_refuses_a_signature_for_another_handshake() {
    let of_another_server = |signed: &mut Vec<u8>| signed[MESSAGE_HEADER + 2] ^= 1;
    assert_refused(&server(honest().alter(Part::Signed, of_another_server)));
}

#[test]
fn a_server_refuses_a_certificate_of_somebody_else() {
    let mut peer = honest();
    peer.identity.certificate = Identity::new().certificate;
    assert_refused(&server(peer));
}

#[test]
fn neither_side_goes_on_without_extended_master_secret() {
    for start in [client, server, psk_client, psk_server] {
        let is_psk = [psk_client as fn(_) -> _, psk_server].contains(&start);
        let mut peer = if is_psk { honest_psk() } else { honest() };
        peer.without_extensions = vec![EXTENDED_MASTER_SECRET];
        assert_refused(&start(peer));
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
    let subject = with_psk(config().with_crypto_provider(provider), false);
    let session = Session::connect(peer(Some((b"nobody", &[0x42; 32]))), subject);
    assert_refused(&session);
}

#[test]
fn a_server_refuses_a_known_identity_with_another_key() {
    let session = psk_server(peer(Some((IDENTITY, b"another key"))));
    assert!(!session.subject.connected);
}

/// The key that stands in is not one that is easy to guess.
#[test]
fn a_server_refuses_an_unknown_identity_with_a_key_of_zeros() {
    for len in [0, 16, 32, KEY.len()] {
        let session = psk_server(peer(Some((b"nobody", &vec![0; len]))));
        assert!(!session.subject.connected);
    }
}

/// AES-GCM shows the key of its MAC when a nonce is used again (RFC 5288, section 3).
#[test]
fn each_record_has_another_nonce_and_sequence_number() {
    for mut session in [client(honest()), server(honest())] {
        assert!(session.subject.connected);
        for _ in 0..20 {
            let sent = session.subject.send(b"the same");
            session.received.extend(records(&sent));
        }
        let mut protected = session.received.clone();
        protected.retain(|record| record[4] == 1);
        assert_eq!(protected.len(), 21, "Finished and the data");
        let nonce = |record: &Vec<u8>| record[RECORD_HEADER..][..8].to_vec();
        for of in [&nonce as &dyn Fn(&Vec<u8>) -> Vec<u8>, &|r| {
            r[3..11].to_vec()
        }] {
            let mut different: Vec<_> = protected.iter().map(of).collect();
            different.sort();
            different.dedup();
            assert_eq!(different.len(), protected.len());
        }
    }
}

/// Between ChangeCipherSpec and Finished, and with the number that Finished has.
#[test]
fn a_plaintext_message_does_not_get_in_the_way_once_there_are_keys() {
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
    for mut session in [client(honest()), psk_server(honest_psk())] {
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
    for mut session in [client(honest()), psk_server(honest_psk())] {
        let first = session.record(APPLICATION_DATA, 1, b"first");
        let second = session.record(APPLICATION_DATA, 1, b"second");
        for record in [&second, &first, &first, &second] {
            session.subject.give(record);
        }
        assert_eq!(
            session.subject.data,
            [b"second".to_vec(), b"first".to_vec()]
        );

        // One that is older than the window may have been there before.
        session.seq[1] += 100;
        let old = session
            .ours()
            .seal(APPLICATION_DATA, session.seq[1] - 80, b"old");
        session.give(APPLICATION_DATA, 1, b"new");
        session.subject.give(&old);
        assert_eq!(session.subject.data.len(), 3);
        assert_eq!(session.subject.data[2], b"new");
    }
}

/// Whatever is changed in a record, it is dropped, and the right one is taken after it.
#[test]
fn a_changed_record_is_dropped_and_changes_nothing() {
    for mut session in [client(honest()), psk_server(honest_psk())] {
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
