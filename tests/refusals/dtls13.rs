//! DTLS 1.3, by RFC 9147 and 8446.

use std::sync::Arc;
use std::time::Instant;

use dtls::CertificateError::{NoClientCertificateReceived, NoServerCertificateReceived};
use dtls::SecurityError::{
    FatalAlert, SignatureSchemeCertificateCurveMismatch, SignatureSchemeNotOffered,
};
use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{Dtls13CipherSuite, NamedGroup};
use dtls::{Config, ConfigBuilder, Dtls, Error, SrtpProfile};

use crate::hashes::CountingHashes;
use crate::peer::dtls13::*;
use crate::peer::*;
use crate::{SRTP_WITH_AES_128_GCM, assert_each_record_is_taken_once};

fn config() -> ConfigBuilder {
    Config::builder()
        .use_server_cookie(false)
        .kx_groups(&[NamedGroup::Secp256r1])
}

fn subject(config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(Dtls::new_13(config, certificate, now), is_client, now)
}

/// The peer with a client of dtls-rs.
fn client(peer: Peer) -> Session {
    Session::accept(peer, subject(config(), true))
}

/// The peer with a server of dtls-rs, which wants a certificate.
fn server(peer: Peer) -> Session {
    Session::connect(peer, subject(config(), false))
}

const SIDES: [fn(Peer) -> Session; 2] = [client, server];

/// The other ways through a handshake.
const CLIENTS: [fn(Peer) -> Session; 3] = [client, client_with_retry, client_with_certificate];
const SERVERS: [fn(Peer) -> Session; 3] = [server, server_with_cookie, server_without_certificate];

fn client_with_retry(mut peer: Peer) -> Session {
    peer.retries = true;
    client(peer)
}

/// The peer asks the client for its certificate.
fn client_with_certificate(mut peer: Peer) -> Session {
    peer.requested = vec![ECDSA_SECP256R1_SHA256];
    client(peer)
}

fn server_with_cookie(peer: Peer) -> Session {
    let config = config().use_server_cookie(true);
    Session::connect(peer, subject(config, false))
}

/// The server does not ask the peer for a certificate.
fn server_without_certificate(peer: Peer) -> Session {
    let config = config().require_client_certificate(false);
    Session::connect(peer, subject(config, false))
}

fn honest() -> Peer {
    peer(AES_128_GCM_SHA256)
}

fn honest_with_p384() -> Peer {
    let mut peer = honest();
    peer.identity = Identity::with_p384();
    peer
}

#[track_caller]
fn assert_refused(session: &Session) {
    assert!(!session.subject.connected, "it connected");
    assert!(session.subject.error.is_some(), "it gave no error");
}

/// All else in this file means nothing if this fails.
#[test]
fn an_honest_peer_connects() {
    let peers = || SUITES.map(peer).into_iter().chain([honest_with_p384()]);
    let ways = CLIENTS.iter().chain(&SERVERS);
    let sessions = ways.flat_map(|start| peers().map(start));
    for (i, mut session) in sessions.enumerate() {
        let subject = &session.subject;
        assert!(subject.connected, "session {i}: {:?}", subject.error);
        session.give(APPLICATION_DATA, DATA_EPOCH, b"from the peer");
        session.update_keys();
        session.give(APPLICATION_DATA, DATA_EPOCH + 1, b"with new keys");
        let data = [&b"from the peer"[..], b"with new keys"];
        assert_eq!(session.subject.data, data);
        session.subject.send(b"to the peer");
        let (epoch, _, content_type, content) = session.opened().last().expect("a record");
        assert_eq!((*epoch, *content_type), (DATA_EPOCH, APPLICATION_DATA));
        assert_eq!(content, b"to the peer");
        assert_eq!(session.subject.error, None);
    }
}

/// Each part of it counts, whatever the hash of the cipher suite.
fn assert_wrong_finished_is_refused(ways: [fn(Peer) -> Session; 3]) {
    for start in ways {
        for suite in SUITES {
            for damage in DAMAGE {
                assert_refused(&start(peer(suite).alter(Part::Message(FINISHED), damage)));
            }
        }
    }
    let start = ways[0];
    let lengths: [fn(&mut Vec<u8>); 3] = [Vec::clear, |body| body.truncate(4), |body| body.push(0)];
    for change in lengths {
        let session = start(honest().alter(Part::Message(FINISHED), change));
        assert!(!session.subject.connected);
    }
}

#[test]
fn a_client_refuses_a_wrong_finished() {
    assert_wrong_finished_is_refused(CLIENTS);
}

#[test]
fn a_server_refuses_a_wrong_finished() {
    assert_wrong_finished_is_refused(SERVERS);
}

fn assert_wrong_signature_is_refused(ways: &[fn(Peer) -> Session]) {
    for start in ways {
        for peer in [honest(), honest_with_p384()] {
            assert_refused(&start(
                peer.alter(Part::Message(CERTIFICATE_VERIFY), damage),
            ));
        }
    }
}

#[test]
fn a_client_refuses_a_wrong_signature() {
    assert_wrong_signature_is_refused(&CLIENTS);
}

#[test]
fn a_server_refuses_a_wrong_signature() {
    assert_wrong_signature_is_refused(&[server, server_with_cookie]);
}

#[test]
fn neither_side_takes_a_signature_for_another_handshake() {
    // What is signed ends with the hash of the transcript.
    let hashes: [fn(&mut Vec<u8>); 3] = [
        |signed| signed[64 + 34] ^= 1,
        |signed| signed[64 + 34 + 16] ^= 1,
        damage,
    ];
    for start in SIDES {
        for damage in hashes {
            for peer in [honest(), honest_with_p384()] {
                assert_refused(&start(peer.alter(Part::Signed, damage)));
            }
        }
    }
}

/// So a signature of a client is of no use to who wants to be a server.
#[test]
fn neither_side_takes_a_signature_of_the_other_side() {
    let other = |signed: &mut Vec<u8>| {
        let side = &mut signed[64 + b"TLS 1.3, ".len()..][..6];
        let other = if side == b"server" {
            b"client"
        } else {
            b"server"
        };
        side.copy_from_slice(other);
    };
    assert_refused(&client(honest().alter(Part::Signed, other)));
    assert_refused(&server(honest().alter(Part::Signed, other)));
}

#[test]
fn neither_side_takes_a_certificate_of_somebody_else() {
    for start in [client, server] {
        let mut peer = honest();
        peer.identity.certificate = Identity::new().certificate;
        assert_refused(&start(peer));
    }
}

/// The first certificate is the one of the peer (RFC 8446, section 4.4.2), and others only vouch.
#[test]
fn neither_side_takes_a_signature_by_another_certificate_of_the_chain() {
    for start in SIDES {
        for (is_first, connects) in [(true, false), (false, true)] {
            let certificate = with_len::<3>(&Identity::new().certificate);
            let another = [&certificate[..], &[0, 0]].concat();
            let add = move |body: &mut Vec<u8>| {
                let ours = &body[4..];
                let chain = if is_first {
                    [&another, ours]
                } else {
                    [ours, &another]
                };
                *body = [vec![0], with_len::<3>(&chain.concat())].concat();
            };
            let session = start(honest().alter(Part::Message(CERTIFICATE), add));
            assert_eq!(session.subject.connected, connects);
        }
    }
}

#[test]
fn neither_side_takes_a_signature_scheme_that_does_not_fit() {
    for start in [client, server] {
        let with_scheme = |scheme: u16| {
            let change = move |body: &mut Vec<u8>| body[..2].copy_from_slice(&scheme.to_be_bytes());
            let session = start(honest().alter(Part::Message(CERTIFICATE_VERIFY), change));
            assert!(!session.subject.connected);
            session.subject.error
        };
        // ecdsa_sha1, which nobody offered, and ecdsa_secp384r1_sha384, which is for another key.
        let not_offered = with_scheme(0x0203);
        let for_another_key = with_scheme(0x0503);
        assert!(matches!(
            not_offered,
            Some(Error::SecurityError(SignatureSchemeNotOffered(_)))
        ));
        assert!(matches!(
            for_another_key,
            Some(Error::SecurityError(
                SignatureSchemeCertificateCurveMismatch { .. }
            ))
        ));
    }
}

#[test]
fn neither_side_goes_on_without_a_certificate() {
    let empty = |body: &mut Vec<u8>| *body = vec![0; 4];
    let sides = [
        (client as fn(_) -> _, NoServerCertificateReceived),
        (server, NoClientCertificateReceived),
    ];
    for (start, error) in sides {
        // RFC 8446, section 4.4.3: then there is no CertificateVerify.
        let mut peer = honest().alter(Part::Message(CERTIFICATE), empty);
        peer.without_messages = vec![CERTIFICATE_VERIFY];
        let session: Session = start(peer);
        assert!(!session.subject.connected);
        assert_eq!(session.subject.error, Some(error.into()));
    }
}

#[test]
fn a_client_refuses_a_certificate_with_a_context() {
    let with_context = |body: &mut Vec<u8>| {
        body[0] = 1;
        body.insert(1, 7);
    };
    assert_refused(&client(
        honest().alter(Part::Message(CERTIFICATE), with_context),
    ));
}

#[test]
fn neither_side_connects_when_a_message_is_left_out() {
    let of_server = [
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
        CERTIFICATE_VERIFY,
        FINISHED,
    ];
    for kind in of_server {
        let mut peer = honest();
        peer.without_messages = vec![kind];
        assert!(!client(peer).subject.connected, "without message {kind}");
    }
    for kind in [CERTIFICATE, CERTIFICATE_VERIFY, FINISHED] {
        let mut peer = honest();
        peer.without_messages = vec![kind];
        assert!(!server(peer).subject.connected, "without message {kind}");
    }
    for start in [client, server] {
        let mut anonymous = honest();
        anonymous.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY];
        assert!(!start(anonymous).subject.connected);
    }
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

#[test]
fn neither_side_takes_another_version_or_compression() {
    for start in [client, server] {
        let mut version = honest();
        version.version = 0xfeff; // DTLS 1.0
        assert_refused(&start(version));

        let mut without_versions = honest();
        without_versions.without_extensions = vec![SUPPORTED_VERSIONS];
        assert_refused(&start(without_versions));

        let mut compression = honest();
        compression.compression = 1;
        // A server drops this hello, as one that it cannot read.
        assert!(!start(compression).subject.connected);
    }
}

#[test]
fn neither_side_takes_a_cipher_suite_that_it_does_not_have() {
    for is_client in [true, false] {
        let suites = [Dtls13CipherSuite::AES_256_GCM_SHA384];
        let subject = subject(config().dtls13_cipher_suites(&suites), is_client);
        let session = match is_client {
            true => Session::accept(honest(), subject),
            false => Session::connect(honest(), subject),
        };
        assert_refused(&session);
    }
}

#[test]
fn a_client_refuses_an_srtp_profile_that_it_did_not_offer() {
    let config = config().srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80]);
    let select = |body: &mut Vec<u8>| {
        let extension = [
            &USE_SRTP.to_be_bytes()[..],
            &with_len::<2>(&SRTP_WITH_AES_128_GCM),
        ];
        *body = with_len::<2>(&extension.concat());
    };
    let peer = honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), select);
    assert_refused(&Session::accept(peer, subject(config, true)));
}

/// The key is one of P-256 as the client has, so only the name of the group is wrong.
#[test]
fn a_client_refuses_a_key_share_of_another_group() {
    let secp384r1 = |body: &mut Vec<u8>| {
        let share = [KEY_SHARE.to_be_bytes(), [0, 69], SECP256R1.to_be_bytes()].concat();
        let mut places = body.windows(share.len());
        let at = places.position(|bytes| bytes == share).expect("share");
        body[at + 5] += 1;
    };
    assert_refused(&client(
        honest().alter(Part::Message(SERVER_HELLO), secp384r1),
    ));
}

/// The hello of a server that asks for a ClientHello with another key share.
fn retry(suite: u16, extensions: &[u8]) -> Vec<u8> {
    let mut body = DTLS_1_2.to_be_bytes().to_vec();
    body.extend(RETRY);
    body.push(0); // no session ID
    body.extend(suite.to_be_bytes());
    body.push(0); // no compression
    body.extend(with_len::<2>(extensions));
    body
}

#[test]
fn a_client_refuses_a_wrong_retry() {
    const WITH_VERSION: &[u8] = &[0, 43, 0, 2, 0xfe, 0xfc];
    const COOKIE: &[u8] = &[0, 44, 0, 3, 0, 1, 7];
    let give = |client: &mut Subject, message_seq, body: &[u8]| {
        let message = message(SERVER_HELLO, message_seq, body);
        client.give(&record(HANDSHAKE, 0, message_seq.into(), &message));
    };
    let right = [WITH_VERSION, COOKIE].concat();

    let mut client = subject(config(), true);
    client.take();
    give(&mut client, 0, &retry(AES_128_GCM_SHA256, &right));
    assert_eq!(client.error, None);
    assert!(!client.take().is_empty(), "the second ClientHello");
    give(&mut client, 1, &retry(AES_128_GCM_SHA256, &right));
    assert!(client.error.is_some(), "a second retry");

    let suites = [Dtls13CipherSuite::AES_256_GCM_SHA384];
    let with_suite = || config().dtls13_cipher_suites(&suites);
    for (config, extensions) in [(config(), COOKIE), (with_suite(), &right)] {
        let mut client = subject(config, true);
        client.take();
        give(&mut client, 0, &retry(AES_128_GCM_SHA256, extensions));
        assert!(client.error.is_some());
        assert!(client.take().is_empty(), "it does not try again");
    }
}

/// It asks for a key share, and the client leaves it out again.
#[test]
fn a_server_asks_for_another_hello_only_once() {
    let mut peer = honest();
    peer.without_extensions = vec![KEY_SHARE];
    assert_refused(&server(peer));
}

#[test]
fn a_server_refuses_a_cookie_that_it_did_not_make() {
    assert!(server_with_cookie(honest()).subject.connected);
    for damage in DAMAGE {
        assert_refused(&server_with_cookie(honest().alter(Part::Cookie, damage)));
    }
    // It is for the random of one ClientHello.
    let mut has_first = false;
    let another = move |body: &mut Vec<u8>| {
        if std::mem::replace(&mut has_first, true) {
            body[2] ^= 1;
        }
    };
    assert_refused(&server_with_cookie(
        honest().alter(Part::Message(CLIENT_HELLO), another),
    ));
}

/// The nonce is of the sequence number, so neither is ever used again with the same keys.
#[test]
fn each_record_has_another_sequence_number() {
    for mut session in [client(honest()), server(honest())] {
        assert!(session.subject.connected);
        // More than fit in one byte.
        for _ in 0..300 {
            session.subject.send(b"the same");
        }
        // Opening them already shows that the nonce is of the number in the record.
        let numbers = |(epoch, seq, ..): &(u16, u64, u8, Vec<u8>)| (*epoch, *seq);
        let numbers: Vec<_> = session.opened().iter().map(numbers).collect();
        assert!(numbers.len() > 300, "Finished and the data");
        let mut different = numbers.clone();
        different.sort();
        different.dedup();
        assert_eq!(different.len(), numbers.len());
    }
}

/// Also those after a KeyUpdate, which have a window of their own.
#[test]
fn a_record_is_taken_once() {
    for start in SIDES {
        let mut session = start(honest());
        for epoch in [DATA_EPOCH, DATA_EPOCH + 1] {
            let first = session.seq[usize::from(epoch)];
            assert_each_record_is_taken_once(first, |seq| {
                let record = session.ours(epoch).seal(APPLICATION_DATA, seq, b"data");
                session.subject.give(&record);
                session.subject.data.pop().is_some()
            });
            session.seq[usize::from(epoch)] = 5000;
            session.update_keys();
        }
    }
}

/// RFC 9147, section 4.5.1: each epoch has a window of its own, which stays as long as its keys do.
#[test]
fn a_record_of_the_epoch_before_a_key_update_is_taken_once() {
    for start in SIDES {
        let mut session = start(honest());
        let give = |session: &mut Session, seq| {
            let record = session
                .ours(DATA_EPOCH)
                .seal(APPLICATION_DATA, seq, b"data");
            session.subject.give(&record);
            session.subject.data.pop().is_some()
        };
        let first = session.seq[usize::from(DATA_EPOCH)];
        assert!(give(&mut session, first), "a new one");
        session.seq[usize::from(DATA_EPOCH)] = first + 2;
        session.update_keys();
        assert!(give(&mut session, first + 1), "a late one");
        assert!(!give(&mut session, first + 1), "the late one again");
        assert!(!give(&mut session, first), "one from before the update");
    }
}

/// An endpoint that reads on would let an attacker guess as often as records fit in a datagram.
#[test]
fn a_datagram_with_wrong_records_is_not_read_to_its_end() {
    for (count, arrives) in [(3, true), (4, false)] {
        for mut session in [client(honest()), server(honest())] {
            let mut wrong = || {
                let mut record = session.record(APPLICATION_DATA, DATA_EPOCH, b"wrong");
                damage(&mut record);
                record
            };
            let mut datagram: Vec<u8> = (0..count).flat_map(|_| wrong()).collect();
            datagram.extend(session.record(APPLICATION_DATA, DATA_EPOCH, b"right"));
            session.subject.give(&datagram);
            assert_eq!(session.subject.data.len(), usize::from(arrives));
        }
    }
}

/// So who repeats old records does not make a server send its last flight again and again.
#[test]
fn a_repeated_record_of_the_handshake_gets_no_answer() {
    let mut session = server(honest());
    assert!(session.subject.connected);
    session.subject.take();
    let finished = message(FINISHED, 3, &[0; 32]);
    let record = session.record(HANDSHAKE, HANDSHAKE_EPOCH, &finished);
    session.subject.give(&record);
    assert!(!session.subject.take().is_empty(), "a new record");
    session.subject.give(&record);
    assert!(session.subject.take().is_empty(), "the same record");
}

/// Whatever is changed in a record, it is dropped, and the right one is taken after it.
#[test]
fn a_changed_record_is_dropped_and_changes_nothing() {
    for (start, suite) in SIDES
        .iter()
        .flat_map(|start| SUITES.map(|suite| (start, suite)))
    {
        let mut session = start(peer(suite));
        let record = session.record(APPLICATION_DATA, DATA_EPOCH, b"data");
        for at in 0..record.len() {
            for bit in 0..8 {
                let mut changed = record.clone();
                changed[at] ^= 1 << bit;
                session.subject.give(&changed);
                assert!(session.subject.data.is_empty(), "bit {bit} of byte {at}");
            }
        }
        for len in 0..record.len() {
            session.subject.give(&record[..len]);
        }
        session.subject.give(&record);
        assert_eq!(session.subject.data, [b"data"]);
        assert!(!session.subject.close_notify);
    }
}

/// RFC 9147, section 6.1: Finished is a message of epoch 2. One in plaintext does not take its place.
#[test]
fn a_finished_in_plaintext_is_dropped() {
    const FINISHED_SEQ_OF_SERVER: u16 = 4;
    const FINISHED_SEQ_OF_CLIENT: u16 = 3;
    let forged = |seq| record(HANDSHAKE, 0, 90, &message(FINISHED, seq, &[0; 32]));
    for (start, seq) in [
        (client as fn(_) -> _, FINISHED_SEQ_OF_SERVER),
        (server, FINISHED_SEQ_OF_CLIENT),
    ] {
        let mut peer = honest();
        peer.forged = vec![(Part::Message(FINISHED), forged(seq))];
        let session: Session = start(peer);
        assert!(session.subject.connected);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 8446, section 4.4: CertificateVerify and Finished are of all messages before them, so the endpoint
/// hashes those when such a message has come. No other record leads to that.
#[test]
fn the_messages_so_far_are_hashed_once_when_a_message_that_covers_them_has_come() {
    for (is_client, awaited) in [
        (true, CERTIFICATE_VERIFY),
        (true, FINISHED),
        (false, CERTIFICATE_VERIFY),
        (false, FINISHED),
    ] {
        let counting = CountingHashes::new();
        let subject = subject(
            config().with_crypto_provider(counting.provider()),
            is_client,
        );
        let mut peer = honest();
        peer.without_messages = match awaited {
            CERTIFICATE_VERIFY => vec![CERTIFICATE_VERIFY, FINISHED],
            _ => vec![FINISHED],
        };
        let mut session = match is_client {
            true => Session::accept(peer, subject),
            false => Session::connect(peer, subject),
        };
        // After ServerHello, EncryptedExtensions and Certificate, or after ClientHello and Certificate.
        let next = 2 + u16::from(is_client) + u16::from(awaited == FINISHED);
        let body = match awaited {
            CERTIFICATE_VERIFY => {
                [&ECDSA_SECP256R1_SHA256.to_be_bytes()[..], &[0, 2, 7, 7]].concat()
            }
            _ => vec![0; 32],
        };

        let before = counting.count();
        let ahead = message(FINISHED, next + 2, &[0; 32]);
        for _ in 0..20 {
            let others = [
                record(HANDSHAKE, 0, 90, &[]),
                record(HANDSHAKE, 0, 91, &message(awaited, next, &body)),
                record(ACK, 0, 92, &[0, 0]),
                session.record(HANDSHAKE, HANDSHAKE_EPOCH, &ahead),
                session.record(ACK, HANDSHAKE_EPOCH, &[0, 0]),
            ];
            session.subject.give(&others.concat());
        }
        assert_eq!(session.subject.error, None);
        assert_eq!(counting.count(), before);

        session.give(HANDSHAKE, HANDSHAKE_EPOCH, &message(awaited, next, &body));
        assert!(session.subject.error.is_some());
        assert_eq!(counting.count(), before + 1);
    }
}

/// Nobody can tell who sent it. The real messages find their place all the same.
#[test]
fn ciphertext_from_before_there_are_keys_does_no_harm() {
    let forged = |seq: u8| [&[0x2e, 0, seq, 0, 40][..], &[seq; 40]].concat();
    for (start, first) in [(client as fn(_) -> _, SERVER_HELLO), (server, CLIENT_HELLO)] {
        let mut peer = honest();
        peer.forged = (0..200)
            .map(|seq| (Part::Message(first), forged(seq)))
            .collect();
        let mut session: Session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
        session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
        assert_eq!(session.subject.data, [b"data"]);
    }
}

/// Anyone can have sent it (RFC 9147, section 4.5.2). The application still sees it.
#[test]
fn a_fatal_alert_in_plaintext_ends_no_handshake() {
    let of_server = [
        SERVER_HELLO,
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
        CERTIFICATE_VERIFY,
        FINISHED,
    ];
    let of_client = [CLIENT_HELLO, CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
    let sides = [(client as fn(_) -> _, &of_server[..]), (server, &of_client)];
    for (start, kinds) in sides {
        for kind in kinds {
            let mut peer = honest();
            peer.forged = vec![(Part::Message(*kind), record(ALERT, 0, 90, &[2, 40]))];
            let mut session: Session = start(peer);
            assert_eq!(session.subject.error, None, "before message {kind}");
            assert!(session.subject.connected, "before message {kind}");
            let alert = session.subject.dtls.poll_alert().expect("the alert");
            assert_eq!((alert.level(), alert.description()), (2, 40));
            assert!(!alert.is_protected());
        }
    }
}

#[test]
fn nothing_in_plaintext_counts_after_the_handshake() {
    // Alerts that are not protected can only count before there are keys.
    let config = || config().ignore_unprotected_alerts(false);
    let client = Session::accept(honest(), subject(config(), true));
    let server = Session::connect(honest(), subject(config(), false));
    for mut session in [client, server] {
        let finished = message(FINISHED, 5, &[0; 32]);
        for (content_type, content) in [
            (APPLICATION_DATA, &b"plaintext"[..]),
            (ALERT, &[2, 40]),
            (ALERT, &[1, 0]),
            (HANDSHAKE, &finished),
            (CHANGE_CIPHER_SPEC, &[1]),
        ] {
            session.subject.give(&record(content_type, 0, 90, content));
        }
        session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
        assert_eq!(session.subject.data, [b"data"]);
        assert_eq!(session.subject.error, None);
        assert!(!session.subject.close_notify);
    }
}

/// RFC 9147, section 7: an ACK has an epoch as high as that of the records in it, or higher. The last
/// flight is protected, so an ACK for it is too.
#[test]
fn an_ack_for_the_last_flight_is_protected() {
    let ack = |records: &[(u64, u64)]| {
        let numbers = records.iter().flat_map(|(epoch, seq)| [*epoch, *seq]);
        let numbers: Vec<u8> = numbers.flat_map(u64::to_be_bytes).collect();
        with_len::<2>(&numbers)
    };
    let all: Vec<_> = (0..4)
        .flat_map(|epoch| (0..20).map(move |seq| (epoch, seq)))
        .collect();
    let with_ack = |mut session: Session, epoch: u16| {
        session.subject.take();
        session.give(ACK, epoch, &ack(&all));
        session.subject.take();
        session.subject.wait();
        session.subject.take()
    };
    // The last flight of a server is the one before these, and of a client the one after all.
    let waiting = || {
        let mut peer = honest();
        peer.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
        [client(honest()), server(peer)]
    };
    for session in waiting() {
        assert!(!with_ack(session, 0).is_empty());
    }
    // This one counts.
    for (session, epoch) in waiting().into_iter().zip([DATA_EPOCH, HANDSHAKE_EPOCH]) {
        assert!(with_ack(session, epoch).is_empty(), "in epoch {epoch}");
    }
}

/// It is all padding, and the type is missing (RFC 8446, section 5.4).
#[test]
fn a_record_of_only_zeros_is_dropped() {
    for start in SIDES {
        let mut session = start(honest());
        let first = session.seq[usize::from(DATA_EPOCH)];
        let zeros = session.ours(DATA_EPOCH).seal_inner(first, &[0; 20]);
        session.subject.give(&zeros);
        session.seq[usize::from(DATA_EPOCH)] += 1;
        session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
        assert_eq!(session.subject.data, [b"data"]);
    }
}

#[test]
fn a_server_takes_no_session_ticket() {
    let mut session = server(honest());
    let ticket = message(NEW_SESSION_TICKET, 4, &[0; 20]);
    session.give(HANDSHAKE, DATA_EPOCH, &ticket);
    assert!(session.subject.error.is_some());
}

#[test]
fn neither_side_takes_an_extension_twice() {
    for (start, versions) in [
        (client as fn(_) -> _, DTLS_1_3.to_be_bytes().to_vec()),
        (server, with_len::<1>(&DTLS_1_3.to_be_bytes())),
    ] {
        let mut peer = honest();
        peer.more_extensions = vec![(SUPPORTED_VERSIONS, versions)];
        let session: Session = start(peer);
        assert!(!session.subject.connected);
    }

    // EncryptedExtensions with the profile that the client offered, once and twice.
    for times in [1, 2] {
        let config = config().srtp_profiles(&[SrtpProfile::AEAD_AES_128_GCM]);
        let profile = with_len::<2>(&SRTP_WITH_AES_128_GCM);
        let extension = [&USE_SRTP.to_be_bytes()[..], &profile].concat();
        let select = move |body: &mut Vec<u8>| *body = with_len::<2>(&extension.repeat(times));
        let peer = honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), select);
        let session = Session::accept(peer, subject(config, true));
        assert_eq!(session.subject.connected, times == 1);
    }
}

#[test]
fn nothing_counts_after_close_notify() {
    for mut session in [client(honest()), server(honest())] {
        session.give(ALERT, DATA_EPOCH, &[1, 0]);
        assert!(session.subject.close_notify);
        session.give(APPLICATION_DATA, DATA_EPOCH, b"late");
        assert!(session.subject.data.is_empty());
    }
}

#[test]
fn a_fatal_alert_ends_the_session() {
    for mut session in SIDES.map(|start| start(honest())) {
        session.give(ALERT, DATA_EPOCH, &[2, 40]);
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
    session.give(HANDSHAKE, DATA_EPOCH, &message(CLIENT_HELLO, 4, &[0; 50]));
    assert!(session.subject.error.is_some());
}

/// Until then the client may be one that changed the handshake. A client has no keys before it.
#[test]
fn a_server_gives_no_data_to_its_application_before_finished() {
    let mut peer = honest();
    peer.without_messages = vec![FINISHED];
    let mut session = server(peer);
    session.give(APPLICATION_DATA, DATA_EPOCH, b"too early");
    assert!(session.subject.data.is_empty());
    assert!(!session.subject.connected);
}
