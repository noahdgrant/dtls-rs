//! DTLS 1.3, by RFC 9147 and 8446.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::CertificateError::{NoClientCertificateReceived, NoServerCertificateReceived};
use dtls::SecurityError::{
    AuthenticationFailureLimit, CannotSendSecondHelloRetryRequest, CipherSuiteChangedAfterRetry,
    ClientHelloMissingDtls13SupportedVersions, ClientHelloMissingExtension,
    ClientHelloMustOfferNullCompression, FatalAlert, InvalidCookieInClientHello,
    InvalidLegacyCookieInClientHello, KeyShareOfUnlistedGroup, NoCommonCipherSuite, RecordOverflow,
    SignatureSchemeCertificateCurveMismatch, SignatureSchemeNotOffered,
};
use dtls::TimeoutError;
use dtls::UnexpectedMessageError::{EmptyRecord, MalformedHandshake};
use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{Dtls13CipherSuite, NamedGroup, SignatureScheme};
use dtls::{Config, ConfigBuilder, Dtls, DtlsCertificate, Error, SecurityError, SrtpProfile};

use crate::hashes::{CountingHashes, provider_without_sha384};
use crate::peer::dtls13::*;
use crate::peer::*;
use crate::{SRTP_WITH_AES_128_GCM, assert_each_record_is_taken_once};

type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, Error>;

mod alerts;
mod certificate_events;
mod lists;

fn config() -> ConfigBuilder {
    Config::builder()
        .use_server_cookie(false)
        .kx_groups(&[NamedGroup::Secp256r1])
}

fn subject(config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(
        Dtls::new_13(config, certificate, now).expect("a certificate"),
        is_client,
        now,
    )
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

/// A server that does not acknowledge the Finished of the client on its own.
fn honest_without_ack() -> Peer {
    let mut peer = honest();
    peer.without_ack = true;
    peer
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

/// What is between two parts of a message has not come yet, so it waits for that.
#[test]
fn a_message_in_parts_is_read_once_all_of_it_has_come() {
    for start in CLIENTS.iter().chain(&SERVERS) {
        let mut peer = honest();
        peer.in_parts = true;
        let session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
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

/// RFC 8446, sections 4.3.2, 4.4.2 and 4.4.3: if the server does not take the signature of our key, the client
/// sends a Certificate message without a certificate, and no CertificateVerify. Then the server decides.
#[test]
fn a_client_without_a_suitable_certificate_sends_an_empty_list() {
    const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    // The key of our client is for P-256.
    let (ours, other) = (ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384);
    for (requested, is_suitable) in [
        (&[ours][..], true),
        (&[RSA_PSS_RSAE_SHA256, other, ours], true),
        (&[other], false),
        (&[RSA_PSS_RSAE_SHA256], false),
    ] {
        for context in [&[][..], &[7, 8]] {
            let with_context = |body: &mut Vec<u8>| {
                body.splice(..1, with_len::<1>(context));
            };
            let request = Part::Message(CERTIFICATE_REQUEST);
            let mut peer = honest().alter(request, with_context);
            peer.requested = requested.to_vec();
            let session = client(peer);
            let why = format!("{requested:04x?}: {:?}", session.subject.error);
            assert!(session.subject.connected, "{why}");
            let body = [&with_len::<1>(context)[..], &[0, 0, 0]].concat();
            let empty = [&[CERTIFICATE], &with_len::<3>(&body)[..], &[FINISHED, 0, 0]].concat();
            let mut sent = session.transcript.windows(empty.len());
            assert_eq!(sent.any(|bytes| bytes == empty), !is_suitable, "{why}");
        }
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
        let mut without_versions = honest();
        without_versions.without_extensions = vec![SUPPORTED_VERSIONS];
        assert_refused(&start(without_versions));

        let mut compression = honest();
        compression.compression = 1;
        assert_refused(&start(compression));
    }
}

/// Those that no hello of DTLS 1.3 may have in `legacy_version`.
const WRONG_LEGACY_VERSIONS: [u16; 4] = [0xfeff, 0xfefc, 0x0303, 0];

/// RFC 8446, sections 4.1.2 and 9.3.
#[test]
fn a_server_ignores_the_suites_that_it_does_not_know() {
    // Behind the random, an empty session ID and an empty cookie.
    let more_suites = |body: &mut Vec<u8>| {
        let suites = [0x0a, 0x0a, 0xc0, 0x2b, 0x13, 0x01, 0x13, 0xee];
        body.splice(36..40, with_len::<2>(&suites));
    };
    for start in [server, server_with_cookie] {
        let session = start(honest().alter(Part::Message(CLIENT_HELLO), more_suites));
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
    }
}

/// RFC 8446, section 4.3.1: the groups of the server are only for later sessions.
#[test]
fn a_client_takes_the_groups_of_a_server_in_encrypted_extensions() {
    let groups = |body: &mut Vec<u8>| {
        let groups = with_len::<2>(&with_len::<2>(&SECP256R1.to_be_bytes()));
        *body = with_len::<2>(&[&SUPPORTED_GROUPS.to_be_bytes()[..], &groups].concat());
    };
    let session = client(honest().alter(Part::Message(ENCRYPTED_EXTENSIONS), groups));
    assert!(session.subject.connected, "{:?}", session.subject.error);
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
        // It does not try again (RFC 8446, sections 4.1.4 and 6.2).
        let sent = client.take();
        assert!(sent.len() == 1 && sent[0][0] == ALERT, "only an alert");
    }
}

/// A hash of the messages has begun by then, and it is that of the suite (RFC 8446, section 4.1.4).
#[test]
fn neither_side_goes_on_with_another_suite_after_a_retry() {
    let extensions = [&[0, 43, 0, 2, 0xfe, 0xfc][..], &[0, 44, 0, 3, 0, 1, 7]].concat();
    for (suite, name) in [
        (AES_256_GCM_SHA384, Dtls13CipherSuite::AES_256_GCM_SHA384),
        (
            CHACHA20_POLY1305_SHA256,
            Dtls13CipherSuite::CHACHA20_POLY1305_SHA256,
        ),
    ] {
        let error = Some(Error::SecurityError(CipherSuiteChangedAfterRetry(name)));

        let mut client = subject(config(), true);
        client.take();
        let first = message(SERVER_HELLO, 0, &retry(AES_128_GCM_SHA256, &extensions));
        client.give(&record(HANDSHAKE, 0, 0, &first));
        assert_eq!(client.error, None);
        let mut hello = retry(suite, &extensions[..6]);
        hello[2..34].fill(7); // the random of a ServerHello
        client.give(&record(HANDSHAKE, 0, 1, &message(SERVER_HELLO, 1, &hello)));
        assert_eq!(client.error, error);

        let mut is_first = true;
        let change = move |body: &mut Vec<u8>| {
            if !std::mem::take(&mut is_first) {
                // Behind the version, the random, two empty fields and the length
                body[38..40].copy_from_slice(&suite.to_be_bytes());
            }
        };
        let peer = honest().alter(Part::Message(CLIENT_HELLO), change);
        assert_eq!(server_with_cookie(peer).subject.error, error);
    }
}

/// RFC 8446, sections 4.2.3, 4.3.2 and 4.4.3.
#[test]
fn neither_side_lists_or_takes_a_scheme_whose_hash_the_provider_does_not_have() {
    let without_sha384 = || config().with_crypto_provider(provider_without_sha384());
    // The number of the extension, two lengths, and ecdsa_secp256r1_sha256
    let list = [0, 13, 0, 4, 0, 2, 4, 3];
    let lists = |bytes: &[u8]| bytes.windows(list.len()).any(|bytes| bytes == list);

    let now = Instant::now();
    let certificate = generate_self_signed_certificate().expect("certificate");
    let config = Arc::new(without_sha384().build().expect("config"));
    let of_either_version = Dtls::new_auto(config, certificate, now).expect("a certificate");
    for mut client in [
        subject(without_sha384(), true),
        Subject::new(of_either_version, true, now),
    ] {
        assert!(client.take().iter().any(|packet| lists(packet)));
    }
    let client = |peer| Session::accept(peer, subject(without_sha384(), true));
    let server = |peer| Session::connect(peer, subject(without_sha384(), false));
    assert!(client(honest()).subject.connected);
    let mut session = server(honest());
    assert!(session.subject.connected);
    assert!(session.opened().iter().any(|(.., content)| lists(content)));

    let error = SignatureSchemeNotOffered(SignatureScheme::ECDSA_SECP384R1_SHA384);
    for session in [client(honest_with_p384()), server(honest_with_p384())] {
        assert_eq!(session.subject.error, Some(error.clone().into()));
    }
}

/// The hash of the suite runs until the last Finished, and nothing needs the messages after that
/// (RFC 8446, section 4.4.1).
#[test]
fn the_messages_are_hashed_until_the_handshake_is_complete() {
    for is_client in [true, false] {
        for retries in [false, true] {
            for is_complete in [false, true] {
                let counting = CountingHashes::new();
                let config = config()
                    .with_crypto_provider(counting.provider())
                    .use_server_cookie(retries);
                let subject = subject(config, is_client);
                let mut peer = honest();
                peer.retries = retries;
                if !is_complete {
                    peer.without_messages = vec![FINISHED];
                }
                let session = match is_client {
                    true => Session::accept(peer, subject),
                    false => Session::connect(peer, subject),
                };
                assert_eq!(session.subject.error, None);
                assert_eq!(session.subject.connected, is_complete);
                assert_eq!(counting.running(), usize::from(!is_complete));
            }
        }
    }
}

/// The hello of a server, and of a client, up to its session ID, which is empty in both.
const RANDOM_END: usize = 34;

/// The ClientHello lists a group that nobody knows beside P-256, and its key share is of that one.
fn key_share_of_no_known_group(body: &mut Vec<u8>) {
    const OF_NOBODY: u16 = 0xee;
    list_group(body, OF_NOBODY);
    let share = place_of(body, KEY_SHARE) + 6;
    body[share..share + 2].copy_from_slice(&OF_NOBODY.to_be_bytes());
}

/// The ClientHello lists this group too, as the last one.
fn list_group(body: &mut Vec<u8>, group: u16) {
    let groups = place_of(body, SUPPORTED_GROUPS);
    let end = groups + 4 + usize::from(body[groups + 3]);
    body[groups + 3] += 2;
    body[groups + 5] += 2;
    body.splice(end..end, group.to_be_bytes());
    let len = EXTENSIONS - 2;
    let extensions = (body.len() - EXTENSIONS) as u16;
    body[len..len + 2].copy_from_slice(&extensions.to_be_bytes());
}

/// Behind the random are two empty fields, one suite, one compression method, and the length.
const EXTENSIONS: usize = RANDOM_END + 10;

/// Where the extension of this type is in a ClientHello.
fn place_of(body: &[u8], kind: u16) -> usize {
    let mut at = EXTENSIONS;
    while body[at..at + 2] != kind.to_be_bytes() {
        at += 4 + usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
    }
    at
}

/// Give the extension of this type one that nobody knows, so that the ClientHello has none of it.
fn hide_extension(body: &mut [u8], kind: u16) {
    let at = place_of(body, kind);
    body[at..at + 2].copy_from_slice(&[0xfa, 0xfa]);
}

/// It asks for a key share of its group, and the client sends the one of a group that nobody knows again.
#[test]
fn a_server_asks_for_another_hello_only_once() {
    let hello = Part::Message(CLIENT_HELLO);
    let session = server(honest().alter(hello, key_share_of_no_known_group));
    let error = Some(Error::SecurityError(CannotSendSecondHelloRetryRequest));
    assert_eq!(session.subject.error, error);
    assert_refused(&session);
}

/// A server of this version, or of both, that asks for a cookie.
fn asks_for_cookie(new: New) -> Subject {
    asks_for_cookie_with(config(), new)
}

fn asks_for_cookie_with(config: ConfigBuilder, new: New) -> Subject {
    let now = Instant::now();
    let config = config.use_server_cookie(true).build().expect("config");
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(
        new(Arc::new(config), certificate, now).expect("a certificate"),
        false,
        now,
    )
}

/// RFC 9147, section 5.1: it is told with `illegal_parameter`. Nothing was kept of the client then, so the
/// server still takes another.
#[track_caller]
fn assert_cookie_is_refused(peer: Peer, server: Subject) {
    let mut session = Session::connect(peer, server);
    session.opened();
    assert_eq!(session.alerts, [(0, vec![2, 47])]);
    assert!(!session.subject.connected);
    let error = InvalidCookieInClientHello;
    session.subject.assert_waits_after(&error, "a wrong cookie");
    let session = Session::connect(honest(), session.subject);
    assert!(session.subject.connected, "{:?}", session.subject.error);
}

#[test]
fn a_server_refuses_a_cookie_that_it_did_not_make() {
    for new in [Dtls::new_13, Dtls::new_auto] {
        let of_another = Rc::new(RefCell::new(Vec::new()));
        let kept = of_another.clone();
        let keep = move |cookie: &mut Vec<u8>| kept.borrow_mut().clone_from(cookie);
        let session = Session::connect(honest().alter(Part::Cookie, keep), asks_for_cookie(new));
        assert!(session.subject.connected);

        let cookie = |change| honest().alter(Part::Cookie, change);
        for damage in DAMAGE {
            assert_cookie_is_refused(cookie(damage), asks_for_cookie(new));
        }
        // Behind what the cookie says is a tag of 32 bytes.
        let changes: [fn(&mut Vec<u8>); 9] = [
            |cookie| *cookie.iter_mut().nth_back(31).expect("a tag") ^= 1,
            |cookie| *cookie.iter_mut().nth_back(1).expect("a tag") ^= 1,
            |cookie| cookie.truncate(1),
            |cookie| cookie.truncate(31),
            |cookie| cookie.truncate(32),
            |cookie| cookie.truncate(35),
            |cookie| cookie.truncate(cookie.len() - 1),
            |cookie| cookie.push(0),
            |cookie| cookie.resize(1000, 0),
        ];
        for change in changes {
            assert_cookie_is_refused(cookie(change), asks_for_cookie(new));
        }
        let of_another = of_another.borrow().clone();
        let peer = honest().alter(Part::Cookie, move |cookie| cookie.clone_from(&of_another));
        assert_cookie_is_refused(peer, asks_for_cookie(new));

        // It is for the random of one ClientHello.
        for at in [2, RANDOM_END - 1] {
            let mut has_first = false;
            let another = move |body: &mut Vec<u8>| {
                if std::mem::replace(&mut has_first, true) {
                    body[at] ^= 1;
                }
            };
            let peer = honest().alter(Part::Message(CLIENT_HELLO), another);
            assert_cookie_is_refused(peer, asks_for_cookie(new));
        }
    }
}

/// A server that asks for none has made none, and a client must not begin with one (RFC 8446, section
/// 4.2.2).
#[test]
fn a_server_without_cookies_refuses_any() {
    let mut peer = honest();
    peer.more_extensions = vec![(COOKIE, vec![0, 1, 7])];
    let session = server(peer);
    let error = Some(Error::SecurityError(InvalidCookieInClientHello));
    assert_eq!(session.subject.error, error);
}

/// A part of the ClientHello with this body.
fn hello_part(seq: u16, body: &[u8], from: usize, to: usize) -> Vec<u8> {
    let whole = message(CLIENT_HELLO, seq, body);
    let place = [from, to - from].map(|n| (n as u32).to_be_bytes());
    [&whole[..6], &place[0][1..], &place[1][1..], &body[from..to]].concat()
}

/// What an honest client sends in its first ClientHello.
fn first_hello() -> Vec<u8> {
    let hello = Rc::new(RefCell::new(Vec::new()));
    let kept = hello.clone();
    let mut peer = honest().alter(Part::Message(CLIENT_HELLO), move |body| {
        kept.borrow_mut().clone_from(body);
    });
    peer.version = DTLS_1_2;
    server(peer);
    hello.take()
}

/// RFC 9147, sections 3.1 and 5.1: the cookie has all that there is to know of a ClientHello, so each has
/// its own answer, whatever came before it, and that never goes by itself.
#[test]
fn a_server_that_waits_for_its_cookie_keeps_nothing_of_a_hello() {
    let first = first_hello();
    for new in [Dtls::new_13, Dtls::new_auto] {
        let mut server = asks_for_cookie(new);
        let mut give = |seq: u64, hello: &[u8]| {
            let number = (seq % 2) as u16;
            let message = message(CLIENT_HELLO, number, hello);
            server.give(&record(HANDSHAKE, 0, seq, &message));
            let sent = server.take();
            server.pass(Duration::from_secs(1));
            assert_eq!(server.take(), [[0; 0]; 0], "nothing by itself");
            assert_eq!(server.error, None);
            sent
        };
        let mut cookies = Vec::new();
        for seq in 0..30 {
            let mut hello = first.clone();
            hello[RANDOM_END - 1] = (seq / 3) as u8;
            let sent = give(seq, &hello);
            assert_eq!(sent.len(), 1);
            // Behind the number of the record
            cookies.push(sent[0][RECORD_HEADER..].to_vec());
        }
        for (at, same) in cookies.chunks(3).enumerate() {
            assert!(same.iter().all(|cookie| *cookie == same[0]), "{at}");
        }
        cookies.dedup();
        assert_eq!(cookies.len(), 10);
        // One that is wrong is of no use to anyone.
        let mut wrong = first.clone();
        wrong[RANDOM_END + 5] = 0xee;
        let sent = give(30, &wrong);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0][0], &sent[0][RECORD_HEADER..]),
            (ALERT, &[2, 40][..])
        );
        assert!(sent[0].len() < wrong.len());
        server.assert_waits_after(&NoCommonCipherSuite, "handshake_failure");
        // No client numbers it like this.
        let late = message(CLIENT_HELLO, 2, &first);
        server.give(&record(HANDSHAKE, 0, 31, &late));
        // RFC 8446, section 4.2.2
        server.give(&record(CHANGE_CIPHER_SPEC, 0, 32, &[1]));
        assert_eq!(server.take(), [[0; 0]; 0]);
        let session = Session::connect(honest(), server);
        assert!(session.subject.connected, "{:?}", session.subject.error);
    }
}

/// The server asks for a key share and a cookie at once, and the cookie says so.
#[test]
fn a_cookie_has_the_group_that_was_asked_for() {
    for suite in SUITES {
        let mut is_first = true;
        let change = move |body: &mut Vec<u8>| {
            if std::mem::take(&mut is_first) {
                key_share_of_no_known_group(body);
            }
        };
        let session = server_with_cookie(peer(suite).alter(Part::Message(CLIENT_HELLO), change));
        assert!(session.subject.connected, "{:?}", session.subject.error);
    }
    let hello = Part::Message(CLIENT_HELLO);
    let session = server_with_cookie(honest().alter(hello, key_share_of_no_known_group));
    let error = Some(Error::SecurityError(CannotSendSecondHelloRetryRequest));
    assert_eq!(session.subject.error, error);

    const SECP384R1: u16 = 24;
    // RFC 8446, section 4.1.4: the server asks for P-384. That it has P-256 too does not count then.
    for uses_cookie in [false, true] {
        let mut is_first = true;
        let change = move |body: &mut Vec<u8>| {
            list_group(body, SECP384R1);
            if std::mem::take(&mut is_first) {
                key_share_of_no_known_group(body);
            }
        };
        let config = config()
            .use_server_cookie(uses_cookie)
            .kx_groups(&[NamedGroup::Secp384r1, NamedGroup::Secp256r1]);
        let session = Session::connect(honest().alter(hello, change), subject(config, false));
        assert_eq!(session.subject.error, error);
    }
}

/// With its cookie a client is one of DTLS 1.3, also for a server that has both versions.
#[test]
fn a_client_with_a_cookie_cannot_go_on_with_dtls_12() {
    let mut is_first = true;
    let change = move |body: &mut Vec<u8>| {
        if !std::mem::take(&mut is_first) {
            hide_extension(body, SUPPORTED_VERSIONS);
        }
    };
    let peer = honest().alter(Part::Message(CLIENT_HELLO), change);
    let session = Session::connect(peer, asks_for_cookie(Dtls::new_auto));
    let error = Some(Error::SecurityError(
        ClientHelloMissingDtls13SupportedVersions,
    ));
    assert_eq!(session.subject.error, error);
}

/// A part of a first ClientHello that comes late takes nothing from the second one.
#[test]
fn parts_of_both_hellos_can_come_in_any_order() {
    let first = first_hello();
    for order in [[0, 1, 2, 3], [3, 0, 1, 2], [2, 0, 1, 3], [0, 2, 3, 1]] {
        // The peer sends something else in place of its second hello.
        let second = Rc::new(RefCell::new(Vec::new()));
        let kept = second.clone();
        let mut is_first = true;
        let change = move |body: &mut Vec<u8>| {
            if !std::mem::take(&mut is_first) {
                *kept.borrow_mut() = std::mem::replace(body, vec![0; 3]);
            }
        };
        let peer = honest().alter(Part::Message(CLIENT_HELLO), change);
        let mut server = server_with_cookie(peer).subject;
        server.take();
        let second = second.borrow();
        let parts = [
            hello_part(1, &second, 0, 50),
            hello_part(0, &first, 0, 50),
            hello_part(1, &second, 50, second.len()),
            hello_part(0, &first, 50, first.len()),
        ];
        for (seq, at) in order.into_iter().enumerate() {
            server.give(&record(HANDSHAKE, 0, seq as u64, &parts[at]));
        }
        assert_eq!(server.error, None);
        let sent = records(&server.take());
        assert!(sent.len() > 1, "a flight after {order:?}: {}", sent.len());
    }
}

/// RFC 9147, sections 3.1 and 5.1: a ClientHello is answered when it comes. None waits for a later time, also
/// if two come at once.
#[test]
fn a_server_answers_a_hello_at_once_or_not_at_all() {
    let first = first_hello();
    let mut of_dtls12 = first.clone();
    hide_extension(&mut of_dtls12, SUPPORTED_VERSIONS);
    let second = message(CLIENT_HELLO, 1, &first);
    let second_of_dtls12 = message(CLIENT_HELLO, 1, &of_dtls12);
    let whole = message(CLIENT_HELLO, 0, &first);
    let parts = [
        hello_part(0, &first, 0, 50),
        hello_part(0, &first, 50, first.len()),
    ];
    for contents in [
        vec![[&second[..], &whole].concat()],
        vec![[&whole[..], &second].concat()],
        vec![[&second_of_dtls12[..], &whole].concat()],
        vec![[&second[..], &parts[0]].concat(), parts[1].clone()],
        vec![
            [&second_of_dtls12[..], &parts[0]].concat(),
            parts[1].clone(),
        ],
    ] {
        for new in [Dtls::new_13, Dtls::new_auto] {
            let mut server = asks_for_cookie(new);
            for content in &contents {
                server.give(&record(HANDSHAKE, 0, 3, content));
            }
            let answers = records(&server.take());
            assert_eq!(answers.len(), 1, "a HelloRetryRequest");
            server.pass(Duration::from_secs(1));
            assert_eq!(server.take(), [[0; 0]; 0], "nothing by itself");
            server.give(&record(ALERT, 0, 4, &[1, 90]));
            assert_eq!(server.take(), [[0; 0]; 0], "nothing with another record");
            assert_eq!(server.error, None);
            let session = Session::connect(honest(), server);
            assert!(session.subject.connected, "{:?}", session.subject.error);
        }
    }
}

/// RFC 9147, section 5.1: what is left of another ClientHello takes nothing from the one with the cookie.
#[test]
fn a_part_of_a_first_hello_makes_way_for_the_second() {
    let part = hello_part(0, &first_hello(), 0, 50);
    for new in [Dtls::new_13, Dtls::new_auto] {
        let mut peer = honest();
        peer.forged = vec![(Part::Cookie, record(HANDSHAKE, 0, 5, &part))];
        let session = Session::connect(peer, asks_for_cookie(new));
        assert!(session.subject.connected, "{:?}", session.subject.error);
    }
}

/// RFC 9147, section 5.5: a fragment that is outside of its message is none.
#[test]
fn a_fragment_that_cannot_be_right_is_not_the_begin_of_a_hello() {
    let first = first_hello();
    // They end behind the message, or have nothing of it.
    let mut too_long = hello_part(1, &first, 0, 50);
    too_long[3] = 49;
    too_long[2] = 0;
    let empty = hello_part(1, &first, 50, 50);
    for wrong in [too_long, empty] {
        let mut server = asks_for_cookie(Dtls::new_13);
        let parts = [
            hello_part(0, &first, 0, 50),
            wrong,
            hello_part(0, &first, 50, first.len()),
        ];
        for (seq, part) in parts.iter().enumerate() {
            server.give(&record(HANDSHAKE, 0, seq as u64, part));
        }
        assert_eq!(server.take().len(), 1, "a HelloRetryRequest");
        assert_eq!(server.error, None);
    }
}

/// An answer without room is like one that is lost: the client sends its hello again.
#[test]
fn a_server_without_room_for_an_answer_waits_on() {
    let first = first_hello();
    let mut with_wrong_cookie = first.clone();
    let cookie = [
        &COOKIE.to_be_bytes()[..],
        &with_len::<2>(&with_len::<2>(&[7; 84])),
    ]
    .concat();
    with_wrong_cookie.extend(cookie);
    let len = (with_wrong_cookie.len() - EXTENSIONS) as u16;
    with_wrong_cookie[EXTENSIONS - 2..EXTENSIONS].copy_from_slice(&len.to_be_bytes());
    for hello in [first, with_wrong_cookie] {
        let config = config().use_server_cookie(true).max_queue_tx(1);
        let mut server = subject(config, false);
        for seq in 0..100 {
            let hello = record(HANDSHAKE, 0, seq, &message(CLIENT_HELLO, 0, &hello));
            // The application takes no output in between.
            assert_eq!(server.dtls.handle_packet(&hello), Ok(()));
        }
        server.take_output();
        assert_eq!(server.take().len(), 1);
        assert_eq!(server.error, None);
    }
}

/// The first ClientHello can come late, and with the number of the second. It does not take the place
/// of the one that has the cookie (RFC 9147, section 5.1).
#[test]
fn a_hello_without_the_cookie_leaves_room_for_the_one_with_it() {
    let hello = Rc::new(RefCell::new(Vec::new()));
    let first = hello.clone();
    let mut is_first = true;
    let keep = move |body: &mut Vec<u8>| {
        if std::mem::take(&mut is_first) {
            first.borrow_mut().clone_from(body);
        }
    };
    let kept = server_with_cookie(honest().alter(Part::Message(CLIENT_HELLO), keep));
    assert!(kept.subject.connected);

    // Without the cookie it does not matter what else it has.
    let another_suite = |hello: &mut Vec<u8>| {
        hello[38..40].copy_from_slice(&AES_256_GCM_SHA384.to_be_bytes());
    };
    let late = |hello: &[u8], number| {
        let mut peer = honest();
        let late = record(HANDSHAKE, 0, 7, &message(CLIENT_HELLO, number, hello));
        peer.forged = vec![(Part::Cookie, late)];
        server_with_cookie(peer).subject
    };
    let hello = hello.borrow().clone();
    let mut another = hello.clone();
    another_suite(&mut another);
    for number in [0, 1] {
        for hello in [&hello, &another] {
            let subject = late(hello, number);
            assert!(subject.connected);
            assert_eq!(subject.refused, []);
        }
        for (change, error, _, why) in wrong_changes() {
            let mut hello = hello.clone();
            change(&mut hello);
            let subject = late(&hello, number);
            assert!(subject.connected, "{why}");
            assert_eq!(subject.refused, [error], "{why}");
        }
    }
}

type Change = fn(&mut Vec<u8>);

/// What can be wrong in a first ClientHello that can be read, and what the client is told.
fn wrong_changes() -> Vec<(Change, SecurityError, u8, &'static str)> {
    const HANDSHAKE_FAILURE: u8 = 40;
    const ILLEGAL_PARAMETER: u8 = 47;
    const PROTOCOL_VERSION: u8 = 70;
    const MISSING_EXTENSION: u8 = 109;
    vec![
        // Behind the version, the random, two empty fields and the length
        (
            |hello| hello[39] = 0xee,
            NoCommonCipherSuite,
            HANDSHAKE_FAILURE,
            "an unknown suite",
        ),
        (
            |hello| hello[41] = 1,
            ClientHelloMustOfferNullCompression,
            ILLEGAL_PARAMETER,
            "compression",
        ),
        (
            |hello| hello.splice(35..36, [1, 7]).for_each(drop),
            InvalidLegacyCookieInClientHello,
            ILLEGAL_PARAMETER,
            "a cookie of DTLS 1.2",
        ),
        (
            |hello| hide_extension(hello, SUPPORTED_VERSIONS),
            ClientHelloMissingDtls13SupportedVersions,
            PROTOCOL_VERSION,
            "version",
        ),
        (
            |hello| hide_extension(hello, SIGNATURE_ALGORITHMS),
            ClientHelloMissingExtension(SIGNATURE_ALGORITHMS),
            MISSING_EXTENSION,
            "schemes",
        ),
        (
            |hello| hide_extension(hello, SUPPORTED_GROUPS),
            ClientHelloMissingExtension(SUPPORTED_GROUPS),
            MISSING_EXTENSION,
            "groups",
        ),
        (
            |hello| hide_extension(hello, KEY_SHARE),
            ClientHelloMissingExtension(KEY_SHARE),
            MISSING_EXTENSION,
            "key share",
        ),
        (
            // The only group in the list becomes P-384.
            |hello| {
                let at = place_of(hello, SUPPORTED_GROUPS);
                hello[at + 7] = 24;
            },
            KeyShareOfUnlistedGroup(NamedGroup::Secp256r1),
            ILLEGAL_PARAMETER,
            "a key share of a group that is not listed",
        ),
        (
            // The cookie is in the place of an extension that is not needed.
            |hello| {
                let len = hello.len() - EXTENSIONS + 7;
                hello[EXTENSIONS - 2..EXTENSIONS].copy_from_slice(&(len as u16).to_be_bytes());
                hello.extend([0, 44, 0, 3, 0, 1, 7]);
            },
            InvalidCookieInClientHello,
            ILLEGAL_PARAMETER,
            "a wrong cookie",
        ),
    ]
}

/// RFC 9147, section 5.1: there is no state for a client without its cookie, so there is no handshake that its
/// hello could end. It is told what is wrong (RFC 8446, sections 4.1.1 and 6.2).
#[test]
fn a_server_waits_on_after_a_first_hello_that_it_refuses() {
    let first = first_hello();
    for (new, is_auto) in [(Dtls::new_13 as New, false), (Dtls::new_auto, true)] {
        for (change, error, alert, why) in wrong_changes() {
            if is_auto && error == ClientHelloMissingDtls13SupportedVersions {
                // That is one of DTLS 1.2.
                continue;
            }
            let mut hello = first.clone();
            change(&mut hello);
            let hello = record(HANDSHAKE, 0, 5, &message(CLIENT_HELLO, 0, &hello));
            let mut server = asks_for_cookie(new);
            server.give(&hello);
            let sent = server.take();
            assert_eq!(sent.len(), 1, "{why}");
            assert_eq!(sent[0][0], ALERT, "{why}");
            assert_eq!(sent[0][RECORD_HEADER..], [2, alert], "{why}");
            assert!(sent[0].len() < hello.len(), "{why}");
            server.assert_waits_after(&error, why);
            let session = Session::connect(honest(), server);
            assert!(session.subject.connected, "{why}");
        }
    }
}

/// Answers share a datagram if there is room.
#[test]
fn a_datagram_with_many_wrong_hellos_has_one_datagram_as_its_answer() {
    let mut hello = first_hello();
    (wrong_changes()[0].0)(&mut hello);
    let hellos = (0..10).map(|seq| record(HANDSHAKE, 0, seq, &message(CLIENT_HELLO, 0, &hello)));
    let datagram = hellos.collect::<Vec<_>>().concat();
    for new in [Dtls::new_13 as New, Dtls::new_auto] {
        let mut server = asks_for_cookie(new);
        server.give(&datagram);
        let sent = server.take();
        assert_eq!(sent.len(), 1);
        let alerts = records(&sent);
        assert_eq!(alerts.len(), 10);
        for alert in alerts {
            assert_eq!((alert[0], &alert[RECORD_HEADER..]), (ALERT, &[2, 40][..]));
        }
        let session = Session::connect(honest(), server);
        assert!(session.subject.connected);
    }
}

/// Of many that the application did not ask for, it gets the last, and as many alerts as may wait.
#[test]
fn a_server_keeps_only_the_last_reason_why_it_refused_a_hello() {
    let first = first_hello();
    for new in [Dtls::new_13 as New, Dtls::new_auto] {
        // Room for 13 alerts in a datagram
        let mut server = asks_for_cookie_with(config().mtu(200), new);
        let changes = wrong_changes();
        for seq in 0..150 {
            let mut hello = first.clone();
            (changes[if seq < 149 { 0 } else { 1 }].0)(&mut hello);
            let hello = record(HANDSHAKE, 0, seq, &message(CLIENT_HELLO, 0, &hello));
            assert_eq!(server.dtls.handle_packet(&hello), Ok(()));
        }
        server.take_output();
        let sent = server.take();
        assert_eq!(sent.len(), 10, "max_queue_tx");
        assert!(sent.iter().all(|sent| sent.len() <= 200), "mtu");
        let sent = records(&sent);
        assert_eq!(sent.len(), 130);
        for (number, sent) in sent.iter().enumerate() {
            assert_eq!(sent[5..11], (number as u64).to_be_bytes()[2..]);
        }
        server.assert_waits_after(&changes[1].1, "the last");
        let session = Session::connect(honest(), server);
        assert!(session.subject.connected);
    }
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

/// RFC 9147, section 4.5.3: the peer is asked for new keys at half of the limit, once, and the session
/// ends when more records than the limit do not authenticate.
#[test]
fn too_many_wrong_records_end_the_session_unless_the_peer_changes_its_keys() {
    const LIMIT: u64 = 6;
    const BAD_RECORD_MAC: u8 = 20;
    for is_client in [false, true] {
        let subject = subject(config().authentication_failure_limit(LIMIT), is_client);
        let mut session = match is_client {
            true => Session::accept(honest(), subject),
            false => Session::connect(honest(), subject),
        };
        let damaged = |session: &mut Session, epoch| {
            let mut wrong = session.record(APPLICATION_DATA, epoch, b"wrong");
            damage(&mut wrong);
            wrong
        };
        let old = damaged(&mut session, DATA_EPOCH);
        for count in 1..=LIMIT {
            session.subject.give(&old);
            let updates = key_updates(&mut session);
            assert_eq!(updates.len(), usize::from(count > LIMIT / 2), "{count}");
            session.give(ACK, DATA_EPOCH, &ack(&updates));
        }
        let mut sent = session.opened().iter();
        let update =
            sent.find(|(_, _, kind, content)| *kind == HANDSHAKE && content[0] == KEY_UPDATE);
        assert_eq!(update.expect("a KeyUpdate").3[12], 1, "update_requested");

        session.has_acknowledged_keys();
        assert_eq!(key_updates(&mut session).len(), 1, "asked once");

        // The next keys have a limit of their own. The old ones can go.
        session.update_keys();
        session.subject.give(&old);
        session.give(APPLICATION_DATA, DATA_EPOCH, b"late");
        assert!(session.subject.data.is_empty());
        let new = damaged(&mut session, DATA_EPOCH + 1);
        for _ in 0..LIMIT {
            session.subject.give(&new);
        }
        session.give(APPLICATION_DATA, DATA_EPOCH + 1, b"good");
        assert_eq!(session.subject.data, [b"good"]);
        assert_eq!(session.subject.error, None);
        assert_eq!(key_updates(&mut session).len(), 2);

        session.subject.give(&new);
        assert_eq!(
            session.subject.error,
            Some(AuthenticationFailureLimit.into())
        );
        let last = session.opened().last().expect("an alert");
        assert_eq!((last.2, &last.3[..]), (ALERT, &[2, BAD_RECORD_MAC][..]));
        let sent = session.subject.dtls.send_application_data(b"data");
        assert_eq!(sent, Err(Error::ConnectionClosed));
    }
}

/// RFC 9147, section 4.5.3: the keys of the handshake have a limit too.
#[test]
fn too_many_wrong_records_with_the_keys_of_the_handshake_end_it() {
    const LIMIT: u64 = 6;
    let mut peer = honest();
    peer.without_messages = vec![FINISHED];
    let config = config().authentication_failure_limit(LIMIT);
    let mut session = Session::connect(peer, subject(config, false));
    let mut wrong = session.record(HANDSHAKE, HANDSHAKE_EPOCH, b"wrong");
    damage(&mut wrong);
    for _ in 0..LIMIT {
        session.subject.give(&wrong);
        assert_eq!(session.subject.error, None);
    }
    session.subject.give(&wrong);
    let expected = AuthenticationFailureLimit.into();
    assert_eq!(session.subject.error, Some(expected));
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

const FINISHED_SEQ_OF_SERVER: u16 = 4;
const FINISHED_SEQ_OF_CLIENT: u16 = 3;

/// RFC 9147, section 6.1: Finished is a message of epoch 2. One in plaintext does not take its place.
#[test]
fn a_finished_in_plaintext_is_dropped() {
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

/// The same when it comes before there are keys.
#[test]
fn a_plaintext_finished_from_before_there_are_keys_does_no_harm() {
    for (start, hello, seq) in [
        (client as fn(_) -> _, SERVER_HELLO, FINISHED_SEQ_OF_SERVER),
        (server, CLIENT_HELLO, FINISHED_SEQ_OF_CLIENT),
    ] {
        let mut peer = honest();
        let forged = record(HANDSHAKE, 0, 90, &message(FINISHED, seq, &[0; 32]));
        peer.forged = vec![(Part::Message(hello), forged)];
        let session: Session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
    }
}

/// Even if it says what the protected one does.
#[test]
fn encrypted_extensions_in_plaintext_are_not_taken() {
    for before in [SERVER_HELLO, CERTIFICATE] {
        let mut peer = honest();
        let forged = record(HANDSHAKE, 0, 90, &message(ENCRYPTED_EXTENSIONS, 1, &[0, 0]));
        peer.forged = vec![(Part::Message(before), forged)];
        peer.without_messages = vec![ENCRYPTED_EXTENSIONS];
        // They have number 1, so what comes after them is not awaited yet.
        peer.gap_before = Some(CERTIFICATE);
        let session = client(peer);
        assert!(!session.subject.connected);
        assert_eq!(session.subject.error, None);
    }
}

/// Somebody else may have sent it, so the one of the peer counts.
#[test]
fn a_plaintext_message_that_cannot_be_read_makes_way_for_the_real_one() {
    for (start, kind) in [(client as fn(_) -> _, SERVER_HELLO), (server, CLIENT_HELLO)] {
        let mut peer = honest();
        let forged = record(HANDSHAKE, 0, 90, &message(kind, 0, &[1]));
        peer.forged = vec![(Part::Message(kind), forged)];
        let session: Session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
    }
}

/// Only the peer can have sent it (RFC 8446, section 6.2).
#[test]
fn a_protected_message_that_cannot_be_read_ends_the_handshake() {
    for start in SIDES {
        let cut = |body: &mut Vec<u8>| body.truncate(5);
        let session = start(honest().alter(Part::Message(CERTIFICATE), cut));
        let malformed = Error::UnexpectedMessage(MalformedHandshake);
        assert_eq!(session.subject.error, Some(malformed));
    }
}

/// One record has bytes 5 to 25 of a message with 10, and the others are cut short, in the header of the
/// message or in its body.
#[test]
fn a_handshake_record_without_a_fragment_that_can_be_read_is_dropped() {
    for (start, kind) in [(client as fn(_) -> _, SERVER_HELLO), (server, CLIENT_HELLO)] {
        let mut outside = vec![kind, 0, 0, 10, 0, 0, 0, 0, 5, 0, 0, 20];
        outside.extend([0; 20]);
        let whole = message(kind, 0, &[0; 50]);
        for content in [&outside[..], &[], &whole[..5], &whole[..40]] {
            let mut peer = honest();
            peer.forged = vec![(Part::Message(kind), record(HANDSHAKE, 0, 90, content))];
            let session: Session = start(peer);
            assert_eq!(session.subject.error, None);
            assert!(session.subject.connected);
        }
    }
}

/// RFC 8446, section 4.4: CertificateVerify and Finished are of all messages before them, so the endpoint
/// hashes those when such a message has come. No other record leads to that. The hash of the text that
/// CertificateVerify signs (section 4.4.3) is one more.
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
        let hashes = 1 + usize::from(awaited == CERTIFICATE_VERIFY);
        assert_eq!(counting.count(), before + hashes);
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
        // One that comes again asks for the last flight.
        let repeated = message(FINISHED, 1, &[0; 32]);
        session.subject.take();
        for (content_type, content) in [
            (APPLICATION_DATA, &b"plaintext"[..]),
            (ALERT, &[2, 40]),
            (ALERT, &[1, 0]),
            (HANDSHAKE, &finished),
            (HANDSHAKE, &repeated),
            (CHANGE_CIPHER_SPEC, &[1]),
        ] {
            session.subject.give(&record(content_type, 0, 90, content));
        }
        assert!(session.subject.take().is_empty());
        session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
        assert_eq!(session.subject.data, [b"data"]);
        assert_eq!(session.subject.error, None);
        assert!(!session.subject.close_notify);
    }
}

/// The records that dtls-rs has acknowledged so far.
fn acknowledged(session: &mut Session) -> Vec<(u64, u64)> {
    let mut all = Vec::new();
    for (.., content) in session.opened().iter().filter(|record| record.2 == ACK) {
        let (length, numbers) = content.split_at(2);
        assert_eq!(length, (numbers.len() as u16).to_be_bytes());
        let number = |bytes: &[u8]| u64::from_be_bytes(bytes.try_into().expect("8 bytes"));
        let numbers = numbers.chunks(16);
        let numbers: Vec<_> = numbers
            .map(|one| (number(&one[..8]), number(&one[8..])))
            .collect();
        // RFC 9147, section 7: in increasing order.
        assert!(numbers.is_sorted());
        all.extend(numbers);
    }
    all
}

/// RFC 9147, section 7.2: the answer to a hello is what acknowledges it. An ACK in plaintext says nothing.
#[test]
fn an_ack_in_plaintext_does_not_stand_in_for_an_answer() {
    for is_acknowledged in [false, true] {
        let mut client = subject(config().mtu(120), true);
        let lost = client.take();
        assert!(lost.len() > 1, "a hello in parts");
        let acks = if is_acknowledged { lost.len() } else { 0 };
        for seq in 0..acks as u64 {
            client.give(&record(ACK, 0, seq, &ack(&[(0, seq)])));
        }
        client.wait();
        // Each part has to come again, or this peer cannot answer.
        let session = Session::accept(honest(), client);
        assert!(session.subject.connected);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 9147, section 8: the sender of a KeyUpdate goes on with its keys until that is acknowledged.
/// Section 7: the ACK has an epoch as high as that of the record.
#[test]
fn a_key_update_waits_until_its_record_is_acknowledged() {
    for is_client in [false, true] {
        let mut session = SIDES[usize::from(!is_client)](honest());
        // One that asks for one of dtls-rs.
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        session.give(HANDSHAKE, DATA_EPOCH, &request);
        let updates = key_updates(&mut session);
        let &[(epoch, seq)] = &updates[..] else {
            panic!("one KeyUpdate, not {updates:?}");
        };
        assert_eq!(epoch, u64::from(DATA_EPOCH));

        let epoch_of_data = |session: &mut Session| {
            session.subject.take();
            session.subject.send(b"data");
            session.subject.take().concat()[0] & 3
        };
        let mut without_effect = vec![
            (0, (epoch, seq)),
            (DATA_EPOCH, (epoch, seq + 1)),
            (DATA_EPOCH, (epoch + 1, seq)),
        ];
        if !is_client {
            // A client has no keys of the handshake any more.
            without_effect.push((HANDSHAKE_EPOCH, (epoch, seq)));
        }
        for (epoch_of_ack, number) in without_effect {
            session.give(ACK, epoch_of_ack, &ack(&[number]));
            assert_eq!(epoch_of_data(&mut session), DATA_EPOCH as u8);
        }
        session.give(ACK, DATA_EPOCH, &ack(&[(epoch, seq)]));
        assert_eq!(epoch_of_data(&mut session), (DATA_EPOCH as u8 + 1) & 3);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 8446, section 4.6.3: the answer to `update_requested` goes before the next data, though the
/// application makes no other call in between.
#[test]
fn a_key_update_that_is_asked_for_goes_before_the_next_data() {
    for start in SIDES {
        let mut session = start(honest());
        let first = session.opened().len();
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        let request = session.record(HANDSHAKE, DATA_EPOCH, &request);
        let taken = session.subject.dtls.handle_packet(&request);
        assert_eq!(taken, Ok(()));
        session.subject.send(b"data");
        let sent = session.opened()[first..].iter().map(|sent| sent.2);
        let expected = [ACK, HANDSHAKE, APPLICATION_DATA];
        assert_eq!(sent.collect::<Vec<u8>>(), expected);
        assert_eq!(key_updates(&mut session).len(), 1);
    }
}

/// One that wants to be called only after more than this waits for nothing.
const IDLE: Duration = Duration::from_secs(1_000_000);

/// The epoch, the type and the first byte of each protected record since the first `count`.
fn since(session: &mut Session, count: usize) -> Vec<(u16, u8, u8)> {
    let records = session.opened()[count..].iter();
    records.map(|one| (one.0, one.2, one.3[0])).collect()
}

/// RFC 9147, section 5.8.1: the last flight of a client comes again until it is acknowledged. A KeyUpdate
/// of the server is no ACK for it, as a server may send one as soon as it has sent its own Finished (RFC
/// 8446, section 4.6.3). A KeyUpdate of the client goes beside it. A server reads its epoch only after the
/// Finished, so an ACK for it is for both.
#[test]
fn a_key_update_goes_beside_the_last_flight_of_a_client() {
    const LAST_FLIGHT: (u16, u8, u8) = (HANDSHAKE_EPOCH, HANDSHAKE, FINISHED);
    const UPDATE: (u16, u8, u8) = (DATA_EPOCH, HANDSHAKE, KEY_UPDATE);
    for is_asked in [false, true] {
        for acknowledges_flight in [false, true] {
            let config = config().aead_encryption_limit(if is_asked { 1000 } else { 4 });
            let mut session = Session::accept(honest_without_ack(), subject(config, true));
            assert!(session.subject.connected);
            if is_asked {
                let request = message(KEY_UPDATE, session.message_seq, &[1]);
                session.give(HANDSHAKE, DATA_EPOCH, &request);
            }
            for _ in 0..4 {
                session.subject.send(b"data");
            }
            assert_eq!(key_updates(&mut session).len(), 1);

            // Neither an ACK for data nor one for what was not sent says anything.
            let data = session
                .opened()
                .iter()
                .find(|one| one.2 == APPLICATION_DATA);
            let data = data.map(|one| (u64::from(one.0), one.1)).expect("data");
            session.give(ACK, DATA_EPOCH, &ack(&[data, (3, 90), (4, 0)]));
            let count = session.opened().len();
            session.subject.wait();
            assert_eq!(since(&mut session, count), [LAST_FLIGHT, UPDATE]);

            if acknowledges_flight {
                session.acknowledge_flight();
                let count = session.opened().len();
                session.subject.wait();
                assert_eq!(since(&mut session, count), [UPDATE]);
            }
            // Any of its records will do.
            let first = key_updates(&mut session)[0];
            session.give(ACK, DATA_EPOCH, &ack(&[first]));
            session.has_acknowledged_keys();
            let count = session.opened().len();
            session.subject.pass(Duration::from_secs(60));
            session.subject.send(b"data");
            let expected = [(DATA_EPOCH + 1, APPLICATION_DATA, b'd')];
            assert_eq!(since(&mut session, count), expected);
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 9147, section 5.8.1: a server acknowledges the last flight of a client as often as that comes, also
/// while its own KeyUpdate is on its way. That does not go more often for it.
#[test]
fn a_finished_that_comes_again_is_acknowledged_each_time() {
    for update_before_finished in [None, Some(false), Some(true)] {
        let mut peer = honest();
        peer.without_messages = vec![FINISHED];
        let mut session = server(peer);
        let finished = message(FINISHED, session.message_seq, &session.finished_of_client());
        let request = message(KEY_UPDATE, session.message_seq + 1, &[1]);
        if update_before_finished == Some(true) {
            session.give(HANDSHAKE, DATA_EPOCH, &request);
        }
        session.finish();
        if update_before_finished == Some(false) {
            session.give(HANDSHAKE, DATA_EPOCH, &request);
        }
        assert!(session.subject.connected);
        let updates = key_updates(&mut session).len();
        assert_eq!(updates, usize::from(update_before_finished.is_some()));
        for _ in 0..20 {
            let number = (2, session.seq[usize::from(HANDSHAKE_EPOCH)]);
            let before = acknowledged(&mut session).len();
            session.give(HANDSHAKE, HANDSHAKE_EPOCH, &finished);
            assert_eq!(acknowledged(&mut session)[before..], [number]);
        }
        assert_eq!(key_updates(&mut session).len(), updates);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 9147, section 5.8.1: it does so after its own close_notify too, as the client can still send.
#[test]
fn a_server_that_has_closed_acknowledges_a_finished_that_comes_again() {
    let mut session = server(honest());
    let finished = message(FINISHED, session.message_seq - 1, &[0; 32]);
    session.subject.dtls.close().expect("close");
    session.subject.pass(Duration::ZERO);
    let count = session.opened().len();
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &finished);
    assert_eq!(since(&mut session, count), [(DATA_EPOCH, ACK, 0)]);
}

/// RFC 9147, section 5.8.1: it does so for twice the maximum segment lifetime, 4 minutes. After that it
/// reads nothing of the epoch of the handshake. Nobody has to call it for that.
#[test]
fn a_server_reads_the_epoch_of_the_handshake_for_four_minutes() {
    const TIME: Duration = Duration::from_secs(240);
    for is_late in [false, true] {
        let mut session = server(honest());
        assert!(session.subject.rests_for() > IDLE);
        let finished = message(FINISHED, session.message_seq - 1, &[0; 32]);
        let before = acknowledged(&mut session).len();
        let early = if is_late { 0 } else { 1 };
        session.subject.pass(TIME - Duration::from_millis(early));
        session.give(HANDSHAKE, HANDSHAKE_EPOCH, &finished);
        assert_eq!(acknowledged(&mut session).len() == before, is_late);
        session.give(ALERT, HANDSHAKE_EPOCH, &[2, 40]);
        assert_eq!(session.subject.error.is_none(), is_late);
        assert_eq!(session.subject.dtls.poll_alert().is_none(), is_late);
    }
}

/// RFC 8446, section 6.1: a peer that has sent close_notify sends nothing more, and so no ACK. The other
/// side can go on to send. Its KeyUpdate is not repeated then, and none begins.
#[test]
fn nobody_waits_for_an_ack_of_a_peer_that_has_closed() {
    for is_client in [false, true] {
        for is_on_its_way in [false, true] {
            let config = config().aead_encryption_limit(4);
            let subject = subject(config, is_client);
            let mut session = match is_client {
                true => Session::accept(honest(), subject),
                false => Session::connect(honest(), subject),
            };
            if is_on_its_way {
                (0..4).for_each(|_| session.subject.send(b"data"));
            }
            session.give(ALERT, DATA_EPOCH, &[1, 0]);
            assert!(session.subject.close_notify);
            assert!(session.subject.rests_for() > IDLE);
            let count = session.opened().len();
            for _ in 0..10 {
                session.subject.pass(Duration::from_secs(60));
                session.subject.send(b"data");
            }
            let expected = [(DATA_EPOCH, APPLICATION_DATA, b'd'); 10];
            assert_eq!(since(&mut session, count), expected);
            let updates = key_updates(&mut session).len();
            assert_eq!(updates, usize::from(is_on_its_way));
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 9147, section 5.8.1: a server that has closed after its own Finished may lack the one of the client,
/// without which it reads no data. So that goes again until the ACK comes that the server sent before it
/// closed, or the retries are used up. That is no error: the server may have it, and send no ACK any more. A
/// KeyUpdate beside it goes once.
#[test]
fn the_last_flight_goes_again_to_a_server_that_has_closed() {
    const LAST_FLIGHT: (u16, u8, u8) = (HANDSHAKE_EPOCH, HANDSHAKE, FINISHED);
    // What the server sends in its last records, and what it has asked for.
    let request = |session: &Session| message(KEY_UPDATE, session.message_seq, &[1]);
    for (is_asked, asks_late) in [(false, false), (true, false), (false, true)] {
        for has_ack in [false, true] {
            let config = config().flight_retries(3);
            let mut session = Session::accept(honest_without_ack(), subject(config, true));
            if is_asked {
                session.give(HANDSHAKE, DATA_EPOCH, &request(&session));
            }
            let late_request = request(&session);
            let late_request = session.record(HANDSHAKE, DATA_EPOCH, &late_request);
            let records = session.opened().iter();
            let finished = records.filter(|one| one.0 == HANDSHAKE_EPOCH && one.2 == HANDSHAKE);
            let finished: Vec<_> = finished.map(|one| (u64::from(one.0), one.1)).collect();
            let late_ack = session.record(ACK, DATA_EPOCH, &ack(&finished));
            session.give(ALERT, DATA_EPOCH, &[1, 0]);
            if asks_late {
                session.subject.give(&late_request);
            }
            let updates = key_updates(&mut session).len();
            assert_eq!(updates, usize::from(is_asked || asks_late));

            let count = session.opened().len();
            session.subject.wait();
            assert_eq!(since(&mut session, count), [LAST_FLIGHT]);
            if has_ack {
                session.subject.give(&late_ack);
                assert!(session.subject.rests_for() > IDLE);
            }
            for _ in 0..10 {
                session.subject.pass(Duration::from_secs(60));
            }
            let times = if has_ack { 1 } else { 3 };
            assert_eq!(since(&mut session, count), vec![LAST_FLIGHT; times]);
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 9147, section 5.8.1: a client that closes before its last flight is acknowledged sends that again,
/// and close_notify behind it, as a server without the flight can read neither. It is closed once both ends
/// have said so, and nothing goes again.
#[test]
fn the_last_flight_goes_again_after_our_close() {
    const AGAIN: [(u16, u8, u8); 2] = [
        (HANDSHAKE_EPOCH, HANDSHAKE, FINISHED),
        (DATA_EPOCH, ALERT, 1),
    ];
    for is_asked in [false, true] {
        for has_ack in [false, true] {
            for closes_first in [false, true] {
                let config = config().flight_retries(3);
                let mut session = Session::accept(honest_without_ack(), subject(config, true));
                if is_asked {
                    let request = message(KEY_UPDATE, session.message_seq, &[1]);
                    session.give(HANDSHAKE, DATA_EPOCH, &request);
                    assert_eq!(key_updates(&mut session).len(), 1);
                }
                if closes_first {
                    session.give(ALERT, DATA_EPOCH, &[1, 0]);
                }
                session.subject.dtls.close().expect("close");
                let count = session.opened().len();
                session.subject.wait();
                let first = since(&mut session, count);
                assert_eq!(first[first.len() - 2..], AGAIN);
                let count = session.opened().len();
                assert!(!session.subject.dtls.is_closed());

                // Until then it takes no more data from the application, and gives it none that the peer
                // sent after its own close_notify.
                let more = session.subject.dtls.send_application_data(b"more");
                assert_eq!(more, Err(Error::ConnectionClosed));
                session.give(APPLICATION_DATA, DATA_EPOCH, b"from the peer");
                let came = usize::from(!closes_first);
                assert_eq!(session.subject.data.len(), came);

                if has_ack && !closes_first {
                    session.acknowledge_flight();
                }
                for _ in 0..10 {
                    session.subject.pass(Duration::from_secs(60));
                }
                let times = if has_ack && !closes_first { 0 } else { 2 };
                assert_eq!(since(&mut session, count), AGAIN.repeat(times));
                if !closes_first {
                    assert!(!session.subject.dtls.is_closed());
                    session.give(ALERT, DATA_EPOCH, &[1, 0]);
                }
                assert!(session.subject.dtls.is_closed());
                assert_eq!(session.subject.error, None);
            }
        }
    }
}

/// RFC 9147, section 5.10: close_notify goes once, and nothing after it. So a KeyUpdate that was on its way
/// does not go again.
#[test]
fn nothing_goes_again_after_our_close() {
    for start in SIDES {
        let mut session = start(honest());
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        session.give(HANDSHAKE, DATA_EPOCH, &request);
        assert_eq!(key_updates(&mut session).len(), 1);
        let count = session.opened().len();
        session.subject.dtls.close().expect("close");
        for _ in 0..10 {
            session.subject.pass(Duration::from_secs(60));
        }
        assert_eq!(since(&mut session, count), [(DATA_EPOCH, ALERT, 1)]);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 8446, section 6.1: once both ends have closed, the session is over, also if a KeyUpdate got no ACK.
#[test]
fn a_session_that_both_ends_close_is_over() {
    for start in SIDES {
        let mut session = start(honest());
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        session.give(HANDSHAKE, DATA_EPOCH, &request);
        assert_eq!(key_updates(&mut session).len(), 1);
        let close_notify = session.record(ALERT, DATA_EPOCH, &[1, 0]);
        session.subject.dtls.close().expect("close");
        // Nothing but this happens between the two, so no timer has run out.
        session.subject.take_output();
        let taken = session.subject.dtls.handle_packet(&close_notify);
        taken.expect("a close_notify");
        session.subject.take_output();
        assert!(session.subject.dtls.is_closed());
    }
}

/// The two go together, so a KeyUpdate has all of its retries, also if the last flight has none left.
#[test]
fn a_key_update_beside_the_last_flight_has_all_retries() {
    const RETRIES: usize = 2;
    let config = config().flight_retries(RETRIES);
    let mut session = Session::accept(honest_without_ack(), subject(config, true));
    (0..RETRIES).for_each(|_| session.subject.wait());
    let request = message(KEY_UPDATE, session.message_seq, &[1]);
    session.give(HANDSHAKE, DATA_EPOCH, &request);
    (0..RETRIES).for_each(|_| session.subject.wait());
    assert_eq!(key_updates(&mut session).len(), 1 + RETRIES);
    assert_eq!(session.subject.error, None);
}

/// RFC 9147, section 5.10: what has a lower number than a close_notify counts, also if it comes after it.
#[test]
fn what_a_peer_sent_before_it_closed_counts() {
    for start in SIDES {
        // Its ACK for our KeyUpdate
        let mut session = start(honest());
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        session.give(HANDSHAKE, DATA_EPOCH, &request);
        let updates = key_updates(&mut session);
        let late = session.record(ACK, DATA_EPOCH, &ack(&updates));
        session.give(ALERT, DATA_EPOCH, &[1, 0]);
        session.subject.give(&late);
        session.has_acknowledged_keys();
        let count = session.opened().len();
        session.subject.send(b"data");
        let expected = [(DATA_EPOCH + 1, APPLICATION_DATA, b'd')];
        assert_eq!(since(&mut session, count), expected);

        // What it asks for goes before the next data (RFC 8446, section 4.6.3), once.
        let mut session = start(honest());
        let request = message(KEY_UPDATE, session.message_seq, &[1]);
        let late = session.record(HANDSHAKE, DATA_EPOCH, &request);
        session.give(ALERT, DATA_EPOCH, &[1, 0]);
        let count = session.opened().len();
        session.subject.give(&late);
        session.subject.send(b"data");
        assert!(session.subject.rests_for() > IDLE);
        for _ in 0..10 {
            session.subject.pass(Duration::from_secs(60));
        }
        let expected = [
            (DATA_EPOCH, ACK, 0),
            (DATA_EPOCH, HANDSHAKE, KEY_UPDATE),
            (DATA_EPOCH, APPLICATION_DATA, b'd'),
        ];
        assert_eq!(since(&mut session, count), expected);
        assert_eq!(session.subject.error, None);
    }
}

/// Nor does it stand in for the ServerHello, which goes again.
#[test]
fn an_ack_in_plaintext_acknowledges_no_server_hello() {
    let mut peer = honest();
    peer.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
    let mut session = server(peer);
    session.give(ACK, 0, &ack(&[(0, 0)]));
    session.subject.take();
    session.subject.pass(Duration::from_secs(2));
    let again = session.subject.take();
    assert_eq!(again[0][0], HANDSHAKE, "a record in plaintext");
    assert_eq!(again[0][RECORD_HEADER], SERVER_HELLO);
}

/// RFC 9147, section 3.1: a retry is only the answer to a ClientHello, also if it has no cookie. Anyone can
/// send a part of the second ClientHello in plaintext, and that is no reason to forget the answer.
#[test]
fn a_retry_goes_again_with_each_repeated_hello() {
    let mut hello = first_hello();
    key_share_of_no_known_group(&mut hello);
    for uses_cookie in [false, true] {
        let mut server = subject(config().use_server_cookie(uses_cookie), false);
        let whole = message(CLIENT_HELLO, 0, &hello);
        server.give(&record(HANDSHAKE, 0, 0, &whole));
        let retry = server.take();
        assert_eq!(retry.len(), 1, "a HelloRetryRequest");
        let second = message(CLIENT_HELLO, 1, &[0; 100]);
        let part = [&second[..11], &[10], &second[12..22]].concat();
        server.give(&record(HANDSHAKE, 0, 9, &part));
        server.pass(Duration::from_secs(10));
        assert_eq!(server.take(), [[0; 0]; 0], "nothing by itself");
        for seq in 10..13 {
            server.give(&record(HANDSHAKE, 0, seq, &whole));
            let again = server.take();
            assert_eq!(again.len(), 1);
            assert_eq!(again[0][RECORD_HEADER..], retry[0][RECORD_HEADER..]);
        }
        assert_eq!(server.error, None);
    }
}

/// RFC 9147, section 7.1: the flight of a client acknowledges that of the server, from its first message
/// on. An ACK for a part of it does not, nor an alert, nor a message that came before.
#[test]
fn a_server_repeats_its_flight_until_the_client_answers() {
    for answer in 0..5 {
        let mut peer = honest();
        peer.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
        let mut session = server(peer);
        // Not what is checked here: its parts may come in any order.
        let certificate = message(CERTIFICATE, session.message_seq, &[0; 100]);
        let first = [&certificate[..11], &[10], &certificate[12..22]].concat();
        match answer {
            0 => {}
            1 => session.give(ACK, HANDSHAKE_EPOCH, &ack(&[(2, 0)])),
            2 => session.give(ALERT, HANDSHAKE_EPOCH, &[1, 90]),
            3 => session.give(HANDSHAKE, HANDSHAKE_EPOCH, &message(CERTIFICATE, 0, &[0])),
            _ => session.give(HANDSHAKE, HANDSHAKE_EPOCH, &first),
        }
        session.subject.take();
        session.subject.pass(Duration::from_secs(2));
        let is_repeated = !session.subject.take().is_empty();
        assert_eq!(is_repeated, answer < 4, "{answer}");
        assert_eq!(session.subject.error, None, "{answer}");
    }
}

/// RFC 9147, section 7.2: an ACK that has only a part of a flight sends the rest at once. That goes once
/// until the timer runs out, which sends it as before, and it is no retry.
#[test]
fn an_ack_for_a_part_of_a_flight_sends_the_rest() {
    let mut peer = honest();
    peer.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
    let subject = subject(config().flight_retries(2), false);
    let mut session = Session::connect(peer, subject);
    let flight = since(&mut session, 0);
    assert!(flight.len() == 5 && flight.iter().all(|one| one.0 == HANDSHAKE_EPOCH));

    let mut left = &flight[..];
    for round in 0..2 {
        // Nothing new, and then one more message each time.
        if round > 0 {
            let count = session.opened().len();
            session.give(ACK, HANDSHAKE_EPOCH, &ack(&[(2, 0), (2, 1), (2, 90)]));
            assert_eq!(since(&mut session, count), []);
        }
        for goes in [true, false] {
            let next = (flight.len() - left.len()) as u64;
            left = &left[1..];
            let count = session.opened().len();
            session.give(ACK, HANDSHAKE_EPOCH, &ack(&[(2, next)]));
            let expected = if goes { left } else { &[] };
            assert_eq!(since(&mut session, count), expected);
        }
        let count = session.opened().len();
        session.subject.wait();
        assert_eq!(since(&mut session, count), left);
        assert_eq!(session.subject.error, None);
    }
    session.subject.wait();
    let error = Error::Timeout(TimeoutError::Handshake);
    assert_eq!(session.subject.error, Some(error));
}

/// RFC 9147, section 7.2: a client with keys has the ServerHello, whatever its ACK names.
#[test]
fn an_ack_for_only_the_server_hello_sends_the_rest() {
    for numbers in [&[(0, 0)][..], &[]] {
        let mut peer = honest();
        peer.without_messages = vec![CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
        let mut session = server(peer);
        let flight = since(&mut session, 0);
        assert_eq!(flight.len(), 5);
        for expected in [&flight[..], &[]] {
            let count = session.opened().len();
            session.subject.take();
            session.give(ACK, HANDSHAKE_EPOCH, &ack(numbers));
            assert_eq!(since(&mut session, count), expected);
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 9147, section 7.2: that the rest goes at once is no reason to lose what comes with the ACK. What has
/// no room goes when there is some.
#[test]
fn an_ack_for_a_part_takes_no_room_from_what_is_behind_it() {
    let mut peer = honest_without_ack();
    peer.requested = vec![ECDSA_SECP256R1_SHA256];
    let mut session = Session::accept(peer, subject(config().max_queue_tx(3), true));
    let flight = since(&mut session, 0);
    assert_eq!(flight.len(), 3);
    for _ in 0..3 {
        let sent = session.subject.dtls.send_application_data(&[7; 1100]);
        sent.expect("room for data");
    }
    let count = session.opened().len();
    let first = session.record(ACK, DATA_EPOCH, &ack(&[(2, 0)]));
    let data = session.record(APPLICATION_DATA, DATA_EPOCH, b"data");
    let taken = session.subject.dtls.handle_packet(&[first, data].concat());
    assert_eq!(taken, Ok(()));
    session.subject.take_output();
    assert_eq!(session.subject.data, [b"data"]);
    session.subject.pass(Duration::ZERO);
    assert_eq!(session.subject.error, None);
    let mut expected = vec![(DATA_EPOCH, APPLICATION_DATA, 7); 3];
    expected.extend(&flight[1..]);
    assert_eq!(since(&mut session, count), expected);
}

/// RFC 9147, sections 5.8 and 7.1: while the rest of the flight of the server does not come, a client has
/// something to send each time that it wakes, until its retries end the handshake. An ACK names no record of
/// which something was dropped (section 7).
///
/// The times are drawn, so both clients have the same seed. With the second one an ACK is due at the moment
/// when the retries end, and the client gives up without it.
#[test]
fn a_client_that_waits_for_a_flight_goes_on_until_its_retries_end() {
    for (has_gap, seed, expected) in [(false, 0, 5), (true, 0, 25), (true, 362, 24)] {
        let mut sent = Vec::new();
        for is_followed in [false, true] {
            let mut peer = honest();
            peer.is_followed = is_followed;
            peer.without_messages = vec![CERTIFICATE_VERIFY, FINISHED];
            if has_gap {
                peer.gap_before = Some(ENCRYPTED_EXTENSIONS);
            } else {
                peer.without_messages
                    .extend([ENCRYPTED_EXTENSIONS, CERTIFICATE]);
            }
            let config = config().dangerously_set_rng_seed(seed);
            let mut session = Session::accept(peer, subject(config, true));
            let mut wakes = 0;
            while session.subject.error.is_none() {
                assert!(session.subject.rests_for() > Duration::ZERO, "{wakes}");
                session.subject.wait();
                wakes += 1;
                assert!(wakes < 100);
            }
            let error = Error::Timeout(TimeoutError::Handshake);
            assert_eq!(session.subject.error, Some(error));
            assert_eq!(acknowledged(&mut session).is_empty(), is_followed);
            sent.push(session.opened().len());
        }
        assert_eq!(sent, [expected; 2], "seed {seed}");
    }
}

/// RFC 9147, section 7.2: the ServerHello is the answer to the ClientHello, which does not go again. The
/// client sends an ACK in its place while the rest does not come: after a quarter of the timeout (section
/// 7.1), and each time that the timer runs out. That is protected, as anyone could send one that is not.
#[test]
fn a_client_acknowledges_a_server_hello_with_nothing_behind_it() {
    for retries in [false, true] {
        let mut peer = honest();
        peer.retries = retries;
        peer.without_messages = vec![
            ENCRYPTED_EXTENSIONS,
            CERTIFICATE,
            CERTIFICATE_VERIFY,
            FINISHED,
        ];
        let start = Duration::from_secs(1);
        let config = config().flight_start_rto(start).flight_retries(2);
        let mut session = Session::accept(peer, subject(config, true));
        assert!(session.opened().is_empty());
        let rest = session.subject.rests_for();
        assert!(rest > start / 6 && rest < start / 3, "{rest:?}");

        // A HelloRetryRequest had number 0. No ACK is for that.
        let hello = (0, u64::from(retries));
        let forged = message(SERVER_HELLO, u16::from(retries), &[0; 40]);
        session.subject.give(&record(HANDSHAKE, 0, 77, &forged));
        for count in 1..=3 {
            session.subject.wait();
            let sent = since(&mut session, 0);
            assert_eq!(sent, vec![(HANDSHAKE_EPOCH, ACK, 0); count]);
            assert_eq!(acknowledged(&mut session), vec![hello; count]);
        }
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 9147, section 7.1: the Finished of a client acknowledges the flight of the server, also when its
/// record gets no ACK, as something else in it was not kept. So a KeyUpdate does not wait for one.
#[test]
fn a_server_updates_its_keys_after_finished() {
    let mut peer = honest();
    peer.without_messages = vec![FINISHED];
    let mut session = server_without_certificate(peer);
    let finished = message(FINISHED, session.message_seq, &session.finished_of_client());
    let dropped = message(KEY_UPDATE, session.message_seq + 1000, &[0]);
    let both = [finished, dropped].concat();
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &both);
    assert!(session.subject.connected);
    assert_eq!(acknowledged(&mut session), []);

    let request = message(KEY_UPDATE, session.message_seq + 1, &[1]);
    session.give(HANDSHAKE, DATA_EPOCH, &request);
    assert_eq!(key_updates(&mut session).len(), 1);
    assert_eq!(session.subject.error, None);
}

/// The KeyUpdates of dtls-rs so far, each with its epoch and its number.
fn key_updates(session: &mut Session) -> Vec<(u64, u64)> {
    let sent = session.opened().iter();
    sent.filter(|(_, _, kind, content)| *kind == HANDSHAKE && content[0] == KEY_UPDATE)
        .map(|(epoch, seq, ..)| (u64::from(*epoch), *seq))
        .collect()
}

/// RFC 9147, section 8: there is no other KeyUpdate until the one before it is acknowledged. Here the peer
/// asks for one while the limit of dtls-rs is near.
#[test]
fn only_one_key_update_waits_for_its_ack() {
    const LIMIT: u64 = 8;
    for is_client in [false, true] {
        for records in 0..=LIMIT {
            // The seed sets where below the limit it starts one itself.
            let config = config()
                .aead_encryption_limit(LIMIT)
                .dangerously_set_rng_seed(0);
            let subject = subject(config, is_client);
            let mut session = match is_client {
                true => Session::accept(honest(), subject),
                false => Session::connect(honest(), subject),
            };
            for _ in 0..records {
                session.subject.send(b"data");
            }
            let request = message(KEY_UPDATE, session.message_seq, &[1]);
            session.give(HANDSHAKE, DATA_EPOCH, &request);
            session.subject.send(b"data");
            let updates = key_updates(&mut session);
            assert_eq!(updates.len(), 1, "after {records} records");

            // What was asked for can still come then, with the next keys.
            session.give(ACK, DATA_EPOCH, &ack(&updates));
            session.subject.send(b"data");
            assert_eq!(session.subject.error, None);
        }
    }
}

/// Whether each KeyUpdate of dtls-rs so far asks for one of the peer.
fn requests(session: &mut Session) -> Vec<bool> {
    let sent = session.opened().iter();
    sent.filter(|(_, _, kind, content)| *kind == HANDSHAKE && content[0] == KEY_UPDATE)
        .map(|(.., content)| content[MESSAGE_HEADER] == 1)
        .collect()
}

/// Sessions as a client and as a server, in which dtls-rs changes its keys after a few records.
fn with_few_records() -> [Session; 2] {
    let subject = |is_client| subject(config().aead_encryption_limit(8), is_client);
    [
        Session::accept(honest(), subject(true)),
        Session::connect(honest(), subject(false)),
    ]
}

/// Send data until dtls-rs begins a KeyUpdate at its limit.
#[track_caller]
fn reach_limit(session: &mut Session) {
    let before = key_updates(session).len();
    for _ in 0..20 {
        session.subject.send(b"data");
        if key_updates(session).len() > before {
            return;
        }
    }
    panic!("no KeyUpdate");
}

/// The peer acknowledges the last KeyUpdate of dtls-rs, in the epoch that it sends in.
fn acknowledge_update(session: &mut Session, epoch: u16) {
    let last = key_updates(session).pop().expect("a KeyUpdate");
    session.give(ACK, epoch, &ack(&[last]));
    session.has_acknowledged_keys();
}

/// RFC 9846, section 4.7.3: until a KeyUpdate of the peer has come, no second one of ours asks for it.
#[test]
fn a_peer_is_asked_once_until_its_key_update_has_come() {
    for mut session in with_few_records() {
        reach_limit(&mut session);
        // The same message again is no other request.
        session.subject.pass(session.subject.rests_for());
        assert_eq!(requests(&mut session), [true, true]);
        acknowledge_update(&mut session, DATA_EPOCH);
        for _ in 0..2 {
            reach_limit(&mut session);
            acknowledge_update(&mut session, DATA_EPOCH);
        }
        assert_eq!(requests(&mut session), [true, true, false, false]);

        session.update_keys();
        reach_limit(&mut session);
        assert_eq!(requests(&mut session), [true, true, false, false, true]);
        // Our keys are of a later epoch by now than those of the peer.
        acknowledge_update(&mut session, DATA_EPOCH + 1);
        reach_limit(&mut session);
        let last = requests(&mut session).pop();
        assert_eq!(last, Some(false));
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 9846, section 4.7.3: a KeyUpdate of the peer that comes when dtls-rs is at its limit counts before
/// the one that dtls-rs then sends.
#[test]
fn a_key_update_of_the_peer_counts_before_our_own_at_the_limit() {
    for is_request in [false, true] {
        for mut session in with_few_records() {
            for _ in 0..8 {
                let sent = session.subject.dtls.send_application_data(b"data");
                sent.expect("send data");
            }
            let update = message(KEY_UPDATE, session.message_seq, &[u8::from(is_request)]);
            session.give(HANDSHAKE, DATA_EPOCH, &update);
            // The answer to a request, or a request of its own.
            assert_eq!(requests(&mut session), [!is_request]);
            acknowledge_update(&mut session, DATA_EPOCH);

            reach_limit(&mut session);
            assert_eq!(requests(&mut session), [!is_request, is_request]);
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 9846, section 4.7.3: the answer to a request asks for nothing. The KeyUpdate that has asked for it
/// is one of the peer, so that the next one at the limit may ask.
#[test]
fn both_sides_ask_for_a_key_update_at_once() {
    for is_acknowledged in [false, true] {
        for mut session in with_few_records() {
            reach_limit(&mut session);
            if is_acknowledged {
                acknowledge_update(&mut session, DATA_EPOCH);
            }
            let request = message(KEY_UPDATE, session.message_seq, &[1]);
            session.give(HANDSHAKE, DATA_EPOCH, &request);
            if !is_acknowledged {
                // The answer waits for the ACK of the one that is on its way (RFC 9147, section 8).
                assert_eq!(requests(&mut session), [true]);
                acknowledge_update(&mut session, DATA_EPOCH);
            }
            assert_eq!(requests(&mut session), [true, false]);
            acknowledge_update(&mut session, DATA_EPOCH);
            assert_eq!(requests(&mut session), [true, false]);

            reach_limit(&mut session);
            assert_eq!(requests(&mut session), [true, false, true]);
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 9147, section 7: what is acknowledged never comes again.
#[test]
fn a_record_is_acknowledged_if_all_of_it_was_kept() {
    let mut session = client(honest());
    let next = session.message_seq;
    let ticket = |seq| message(NEW_SESSION_TICKET, seq, &[7; 20]);
    // A message can come before those that it follows, but not from any distance.
    let far = [&ticket(next + 1)[..], &ticket(next + 9)].concat();
    let cut = [&ticket(next + 1)[..], &ticket(next)[..20]].concat();
    for (content, is_kept) in [
        (&ticket(next + 8)[..], true),
        (&ticket(next + 9), false),
        (&far, false),
        (&cut, false),
        (&ticket(next), true),
        // They came before.
        (&ticket(next), true),
        (&[ticket(next), ticket(next + 1)].concat(), true),
    ] {
        let number = (u64::from(DATA_EPOCH), session.seq[usize::from(DATA_EPOCH)]);
        session.give(HANDSHAKE, DATA_EPOCH, content);
        // What is kept but not awaited is acknowledged with the next that is.
        session.give(HANDSHAKE, DATA_EPOCH, &ticket(next - 1));
        assert_eq!(acknowledged(&mut session).contains(&number), is_kept);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 9147, section 7: an ACK is for the current flight, with its record numbers in order. Here none is
/// for a record in plaintext.
#[test]
fn an_ack_has_the_right_records_in_order() {
    let mut session = client(honest_without_ack());
    let [ticket, update] = [(NEW_SESSION_TICKET, &[7; 20][..]), (KEY_UPDATE, &[0])].map(|one| {
        session.message_seq += 1;
        let message = message(one.0, session.message_seq - 1, one.1);
        session.record(HANDSHAKE, DATA_EPOCH, &message)
    });
    assert_eq!(acknowledged(&mut session), []);
    session.subject.give(&update);
    session.subject.give(&ticket);
    assert_eq!(acknowledged(&mut session), [(3, 0), (3, 1)]);

    let mut session = server(honest());
    let last = session.message_seq - 1;
    let of_flight = acknowledged(&mut session);
    assert_eq!(of_flight, [(2, 0), (2, 1), (2, 2)]);
    // A certificate that came before, whose ACK may have been lost, and then something new.
    let old = message(CERTIFICATE, last - 2, &[7; 20]);
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &old);
    session.update_keys();
    let since = &acknowledged(&mut session)[of_flight.len()..];
    assert_eq!(since, [(2, 3), (3, 0)]);
}

/// RFC 9147, section 7.1: the next flight of the client acknowledges that of the server. So there is no ACK
/// for it while it comes in, also if an ACK has no room for the numbers of all its records.
#[test]
fn a_client_sends_no_ack_while_the_flight_of_the_server_comes_in() {
    // More records than an ACK has room for, and more than the client keeps numbers of.
    for (most, least) in [(50, 8), (10, 33)] {
        let mut peer = honest();
        peer.requested = vec![ECDSA_SECP256R1_SHA256];
        peer.most_in_part = Some(most);
        let config = config().mtu(150).max_queue_tx(30);
        let mut session = Session::accept(peer, subject(config, true));
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
        assert!(session.seq[usize::from(HANDSHAKE_EPOCH)] >= least);
        assert_eq!(acknowledged(&mut session), []);
    }
}

/// RFC 9147, section 7.1: if the rest of a flight does not come, the ACK has the numbers of as many records
/// as it has room for. Those that came last were in no ACK before.
#[test]
fn an_ack_for_a_part_of_a_long_flight_has_the_newest_records() {
    let mut peer = honest();
    peer.most_in_part = Some(10);
    peer.without_messages = vec![FINISHED];
    let mut session = Session::accept(peer, subject(config().mtu(150), true));
    assert_eq!(acknowledged(&mut session), []);
    session.subject.wait();
    let came = session.seq[usize::from(HANDSHAKE_EPOCH)];
    // 150 bytes without 5 and 2 for the headers, one for the type and 16 for the tag
    let newest: Vec<_> = (came - 7..came).map(|number| (2, number)).collect();
    assert_eq!(acknowledged(&mut session), newest);
    assert_eq!(session.subject.error, None);
}

/// RFC 9147, section 7.1: no flight of the server acknowledges the last one of the client. So each of its
/// records is in an ACK, also if one has no room for all.
#[test]
fn a_server_acknowledges_each_record_of_a_long_flight() {
    let mut peer = honest();
    peer.most_in_part = Some(10);
    let mut session = Session::connect(peer, subject(config().mtu(150), false));
    assert!(session.subject.connected);
    let came = session.seq[usize::from(HANDSHAKE_EPOCH)];
    assert!(came > 32);
    let all: Vec<_> = (0..came).map(|number| (2, number)).collect();
    assert_eq!(acknowledged(&mut session), all);
}

/// RFC 9147, section 7.1: what comes after a gap is acknowledged at once.
#[test]
fn a_gap_is_answered_with_an_ack_at_once() {
    let mut peer = honest();
    peer.gap_before = Some(CERTIFICATE);
    let mut session = client(peer);
    assert_eq!(session.subject.error, None);
    // It has EncryptedExtensions, and no time has passed.
    assert!(acknowledged(&mut session).contains(&(2, 0)));
}

/// A KeyUpdate changes the keys and not what waits, as that was acknowledged.
#[test]
fn a_ticket_from_before_a_key_update_is_still_there_after_it() {
    let mut session = client(honest());
    let next = session.message_seq;
    let ticket = message(NEW_SESSION_TICKET, next + 1, &[7; 20]);
    session.give(HANDSHAKE, DATA_EPOCH, &ticket);
    session.update_keys();
    // The next message is awaited only if the ticket was read.
    session.message_seq += 1;
    session.update_keys();
    session.give(APPLICATION_DATA, DATA_EPOCH + 2, b"data");
    assert_eq!(session.subject.data, [b"data"]);
    assert_eq!(session.subject.error, None);
}

/// A server whose client has sent this KeyUpdate before its Finished.
fn server_with_an_early_key_update() -> Session {
    let mut peer = honest();
    peer.without_messages = vec![FINISHED];
    let mut session = server(peer);
    let update = message(KEY_UPDATE, session.message_seq + 1, &[0]);
    session.give(HANDSHAKE, DATA_EPOCH, &update);
    assert_eq!(session.subject.error, None);
    assert!(session.subject.take().is_empty(), "no answer to it yet");
    session
}

const EARLY_KEY_UPDATE: (u64, u64) = (DATA_EPOCH as u64, 0);
/// Certificate, CertificateVerify and Finished of a client.
const FLIGHT_OF_CLIENT: [(u64, u64); 3] = [(2, 0), (2, 1), (2, 2)];

/// RFC 9147, section 6.1: messages of epoch 3 come after the handshake. If one overtakes the Finished, it
/// waits for it, and is only acknowledged then.
#[test]
fn a_key_update_from_before_finished_waits_for_it() {
    for is_ack_lost in [false, true] {
        let mut session = server_with_an_early_key_update();
        let finished = message(FINISHED, session.message_seq, &session.finished_of_client());
        session.finish();
        assert!(session.subject.connected);
        if is_ack_lost {
            // The client sends its Finished again, as nobody has acknowledged it.
            assert!(!session.subject.take().is_empty());
            session.give(HANDSHAKE, HANDSHAKE_EPOCH, &finished);
            assert_eq!(acknowledged(&mut session), [(2, 3)]);
        } else {
            let expected = [&FLIGHT_OF_CLIENT[..], &[EARLY_KEY_UPDATE]].concat();
            assert_eq!(acknowledged(&mut session), expected);
        }

        session.has_updated_keys();
        session.give(APPLICATION_DATA, DATA_EPOCH + 1, b"data");
        session.update_keys();
        session.give(APPLICATION_DATA, DATA_EPOCH + 2, b"more");
        assert_eq!(session.subject.data, [&b"data"[..], b"more"]);
        session.subject.send(b"to the client");
        let last = session.opened().last().expect("a record");
        assert_eq!(last.3, b"to the client");
        assert_eq!(session.subject.error, None);
    }
}

/// Only the newest of what comes too early waits. What it takes the place of has to come again, so it is
/// not acknowledged.
#[test]
fn a_key_update_that_lost_its_place_has_to_come_again() {
    let mut session = server_with_an_early_key_update();
    session.give(APPLICATION_DATA, DATA_EPOCH, b"early");
    session.finish();
    assert!(session.subject.connected);
    assert_eq!(acknowledged(&mut session), FLIGHT_OF_CLIENT);
    assert_eq!(session.subject.data, [b"early"]);
    session.update_keys();
    session.give(APPLICATION_DATA, DATA_EPOCH + 1, b"data");
    assert_eq!(session.subject.data, [&b"early"[..], b"data"]);
    assert_eq!(session.subject.error, None);
}

/// RFC 9147, section 4.3: one datagram can have several records. Here data is before the Finished, and
/// behind it. It waits until the handshake is complete, and nothing waits for it.
#[test]
fn a_record_that_is_too_early_holds_back_no_other() {
    let mut peer = honest();
    peer.without_messages = vec![FINISHED];
    let mut session = server(peer);
    let finished = message(FINISHED, session.message_seq, &session.finished_of_client());
    let first = session.record(APPLICATION_DATA, DATA_EPOCH, b"first");
    session.subject.give(&first);
    assert!(session.subject.data.is_empty() && !session.subject.connected);

    let alert = record(ALERT, 0, 90, &[1, 90]);
    let finished = session.record(HANDSHAKE, HANDSHAKE_EPOCH, &finished);
    let second = session.record(APPLICATION_DATA, DATA_EPOCH, b"second");
    session
        .subject
        .give(&[first, alert, finished, second].concat());
    assert!(session.subject.connected);
    // What waited comes last.
    assert_eq!(session.subject.data, [&b"second"[..], b"first"]);
    // The alert is read once.
    assert!(session.subject.dtls.poll_alert().is_some());
    assert!(session.subject.dtls.poll_alert().is_none());
    assert_eq!(session.subject.error, None);
}

/// RFC 9147, section 4.2.1: it waits for the keys.
#[test]
fn a_client_reads_data_from_before_finished_once_that_has_come() {
    let mut peer = honest();
    peer.data_before_finished = Some(b"early".to_vec());
    let mut session = client(peer);
    assert!(session.subject.connected);
    assert_eq!(session.subject.data, [b"early"]);
    session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
    assert_eq!(session.subject.data, [&b"early"[..], b"data"]);
}

/// RFC 9147, section 6.1: only epoch 2 has messages of the handshake, and nothing of it counts later.
#[test]
fn what_is_left_of_the_handshake_is_dropped_with_finished() {
    let mut peer = honest();
    peer.without_messages = vec![FINISHED];
    let mut session = server(peer);
    let after_finished = message(CERTIFICATE, session.message_seq + 1, &[7; 20]);
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &after_finished);
    session.finish();
    assert!(session.subject.connected);
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &after_finished);
    session.update_keys();
    session.give(APPLICATION_DATA, DATA_EPOCH + 1, b"data");
    assert_eq!(session.subject.error, None);
    assert_eq!(session.subject.data, [b"data"]);
}

/// RFC 9147, section 6.1: the keys of the handshake protect no data.
#[test]
fn data_with_the_keys_of_the_handshake_is_dropped() {
    let mut session = server(honest());
    session.give(APPLICATION_DATA, HANDSHAKE_EPOCH, b"wrong keys");
    session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
    assert_eq!(session.subject.data, [b"data"]);
    assert_eq!(session.subject.error, None);
}

/// RFC 9147, section 7: an ACK has an epoch as high as that of the records in it, or higher. The last
/// flight is protected, so an ACK for it is too.
#[test]
fn an_ack_for_the_last_flight_is_protected() {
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
        [client(honest_without_ack()), server(peer)]
    };
    for session in waiting() {
        assert!(!with_ack(session, 0).is_empty());
    }
    // This one counts.
    for (session, epoch) in waiting().into_iter().zip([DATA_EPOCH, HANDSHAKE_EPOCH]) {
        assert!(with_ack(session, epoch).is_empty(), "in epoch {epoch}");
    }
}

/// The last record of dtls-rs is this alert, and the session is over.
#[track_caller]
fn assert_ended_with(session: &mut Session, error: Error, description: u8) {
    assert_eq!(session.subject.error, Some(error));
    let last = session.opened().last().expect("an alert");
    assert_eq!((last.0, last.2), (DATA_EPOCH, ALERT));
    assert_eq!(last.3, [2, description]);
    session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
    assert!(session.subject.data.is_empty());
    let sent = session.subject.dtls.send_application_data(b"data");
    assert_eq!(sent, Err(Error::ConnectionClosed));
}

/// RFC 8446, sections 5.1 and 5.4: a record with no type, and an alert or a handshake record with nothing
/// in it. Data can be empty.
#[test]
fn a_record_that_must_not_be_empty_ends_the_session() {
    const UNEXPECTED_MESSAGE: u8 = 10;
    for start in SIDES {
        for inner in [&[0; 20][..], &[ALERT, 0, 0], &[HANDSHAKE]] {
            let mut session = start(honest());
            session.give(APPLICATION_DATA, DATA_EPOCH, b"");
            assert_eq!(session.subject.data.pop().as_deref(), Some(&b""[..]));
            let seq = session.seq[usize::from(DATA_EPOCH)];
            session.seq[usize::from(DATA_EPOCH)] += 1;
            let empty = session.ours(DATA_EPOCH).seal_inner(seq, inner);
            session.subject.give(&empty);
            let error = Error::UnexpectedMessage(EmptyRecord);
            assert_ended_with(&mut session, error, UNEXPECTED_MESSAGE);
        }
    }
}

/// RFC 8446, section 6.1: nothing follows our close_notify. The session ends all the same.
#[test]
fn no_alert_follows_close_notify() {
    for start in SIDES {
        let mut session = start(honest());
        session.subject.take();
        session.subject.dtls.close().expect("close it");
        session.subject.wait();
        assert_eq!(session.subject.take().len(), 1, "close_notify");
        let seq = session.seq[usize::from(DATA_EPOCH)];
        let empty = session.ours(DATA_EPOCH).seal_inner(seq, &[HANDSHAKE]);
        session.subject.give(&empty);
        let error = Error::UnexpectedMessage(EmptyRecord);
        assert_eq!(session.subject.error, Some(error));
        session.subject.wait();
        assert!(session.subject.take().is_empty());
    }
}

/// RFC 8446, section 6.2: also no ACK, though messages of the server are missing.
#[test]
fn nothing_is_sent_after_the_end_of_a_handshake() {
    for is_closed in [false, true] {
        let mut peer = honest();
        peer.gap_before = Some(CERTIFICATE);
        let mut session = client(peer);
        assert!(!session.subject.connected);
        session.subject.take();
        if is_closed {
            session.subject.dtls.close().expect("close it");
        } else {
            let seq = session.seq[usize::from(HANDSHAKE_EPOCH)];
            session.seq[usize::from(HANDSHAKE_EPOCH)] += 1;
            let keys = session.ours(HANDSHAKE_EPOCH);
            let empty = keys.seal_inner(seq, &[HANDSHAKE]);
            session.subject.give(&empty);
            let error = Error::UnexpectedMessage(EmptyRecord);
            assert_eq!(session.subject.error, Some(error));
            assert_eq!(session.subject.take().len(), 1, "an alert");
        }
        for _ in 0..20 {
            session.subject.wait();
            assert!(session.subject.take().is_empty());
        }
    }
}

/// Anyone can send one in plaintext.
#[test]
fn an_empty_record_in_plaintext_is_dropped() {
    for (start, kind) in [(client as fn(_) -> _, SERVER_HELLO), (server, CLIENT_HELLO)] {
        let mut peer = honest();
        peer.forged = [0, ALERT, HANDSHAKE]
            .map(|content_type| (Part::Message(kind), record(content_type, 0, 90, &[])))
            .to_vec();
        let session: Session = start(peer);
        assert!(session.subject.connected);
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 8446, sections 5.1 to 5.4: with its type and padding it has one byte more.
#[test]
fn a_record_has_at_most_2_14_bytes_of_content() {
    let most = vec![b'x'; 1 << 14];
    let more = vec![b'x'; most.len() + 1];
    let mut padded = vec![0; most.len() + 2];
    padded[..2].copy_from_slice(&[b'x', APPLICATION_DATA]);
    const RECORD_OVERFLOW: u8 = 22;
    for start in SIDES {
        for suite in SUITES {
            for too_long in [&padded[..], &[&more[..], &[APPLICATION_DATA]].concat()] {
                let mut session = start(peer(suite));
                session.give(APPLICATION_DATA, DATA_EPOCH, &most);
                assert_eq!(session.subject.data.pop().as_ref(), Some(&most));

                let sent = session.subject.dtls.send_application_data(&more);
                assert_eq!(sent, Err(Error::RecordTooLarge));
                session.subject.send(&most);
                assert_eq!(session.opened().last().expect("a record").3, most);

                let seq = session.seq[usize::from(DATA_EPOCH)];
                session.seq[usize::from(DATA_EPOCH)] += 1;
                let record = session.ours(DATA_EPOCH).seal_inner(seq, too_long);
                session.subject.give(&record);
                let error = Error::SecurityError(RecordOverflow);
                assert_ended_with(&mut session, error, RECORD_OVERFLOW);
            }
        }
    }
}

/// It is not sent later either.
#[test]
fn too_much_data_for_a_record_is_refused_before_there_is_a_session() {
    for is_client in [true, false] {
        let mut subject = subject(config(), is_client);
        let more = vec![b'x'; (1 << 14) + 1];
        let sent = subject.dtls.send_application_data(&more);
        assert_eq!(sent, Err(Error::RecordTooLarge));
        assert!(subject.dtls.send_application_data(&more[1..]).is_ok());
    }
}

/// RFC 9147, section 6.1: a client repeats its last flight there, and can say that it has failed. All else
/// belongs in later epochs. That an ACK there is for no KeyUpdate has a test of its own.
#[test]
fn only_an_alert_of_the_epoch_of_the_handshake_counts_after_it() {
    let mut session = server(honest());
    let update = message(KEY_UPDATE, session.message_seq, &[0]);
    session.give(HANDSHAKE, HANDSHAKE_EPOCH, &update);
    session.give(APPLICATION_DATA, HANDSHAKE_EPOCH, b"no data");
    assert_eq!(acknowledged(&mut session), FLIGHT_OF_CLIENT);
    session.update_keys();
    session.give(APPLICATION_DATA, DATA_EPOCH + 1, b"data");
    assert_eq!(session.subject.data, [b"data"]);
    assert_eq!(session.subject.error, None);

    session.give(ALERT, HANDSHAKE_EPOCH, &[2, 40]);
    let alert = FatalAlert { description: 40 };
    assert_eq!(session.subject.error, Some(Error::SecurityError(alert)));
}

/// RFC 9147, section 6.1: the server has nothing more to say there.
#[test]
fn a_client_reads_nothing_of_the_epoch_of_the_handshake_after_it() {
    let mut session = client(honest());
    session.give(ALERT, HANDSHAKE_EPOCH, &[2, 40]);
    assert_eq!(session.subject.error, None);
    assert!(session.subject.dtls.poll_alert().is_none());
    session.give(APPLICATION_DATA, DATA_EPOCH, b"data");
    assert_eq!(session.subject.data, [b"data"]);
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

/// RFC 8446, section 6.2: the application ends the session with an alert of its choice. Before a server has a
/// ClientHello there is nobody to tell (RFC 9147, section 5.1).
#[test]
fn an_application_chooses_the_alert_that_ends_its_session() {
    const HANDSHAKE_FAILURE: u8 = 40;
    for start in [client as fn(Peer) -> Session, server] {
        let mut session = start(honest());
        assert!(session.subject.connected);
        // Those of DTLS 1.2 only, and user_canceled, which ends nothing (RFC 8446, section 6.1, and appendix B.2).
        for description in [21, 30, 41, 60, 90, 100, 111, 114] {
            let told = session.subject.dtls.close_with_alert(description);
            assert_eq!(told, Err(Error::AlertNotToSend(description)));
            assert!(!session.subject.dtls.is_closed());
        }
        let told = session.subject.dtls.close_with_alert(HANDSHAKE_FAILURE);
        assert_eq!(told, Ok(()));
        session.subject.take_output();
        let opened = session.opened();
        let (.., last) = opened.last().expect("an alert");
        assert_eq!(last[..], [2, HANDSHAKE_FAILURE]);
        assert!(session.subject.dtls.is_closed());
        let sent = session.subject.dtls.send_application_data(b"data");
        assert_eq!(sent, Err(Error::ConnectionClosed));
    }
    let mut waiting = subject(config(), false);
    assert_eq!(waiting.dtls.close_with_alert(HANDSHAKE_FAILURE), Ok(()));
    waiting.take_output();
    assert!(!waiting.has_sent());
    assert!(waiting.dtls.is_closed());
}

/// RFC 9147, section 4.4: an application can learn how much fits in the datagrams of its path.
#[test]
fn an_application_learns_how_much_fits_in_a_datagram() {
    for start in [client as fn(Peer) -> Session, server] {
        let mut session = start(honest());
        session.subject.take();
        for size in [100, 1200] {
            let most = session.subject.dtls.max_data_in(size).expect("room");
            session.subject.send(&vec![7; most]);
            let sent = session.subject.take();
            let sizes: Vec<usize> = sent.iter().map(Vec::len).collect();
            assert_eq!(sizes, [size]);
        }
        assert_eq!(session.subject.dtls.max_data_in(10), None);
    }
    let waiting = subject(config(), true);
    assert_eq!(waiting.dtls.max_data_in(1200), None);
}
