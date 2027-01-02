//! A handshake that goes on with a session (RFC 5246, section 7.3), with a peer that may not keep to the rules.
//! What can be resumed, and when, is in `sessions`.

use std::sync::atomic::{AtomicUsize, Ordering};

use dtls::SecurityError::{
    ClientFinishedVerificationFailed, ExtendedMasterSecretNotNegotiated,
    ServerFinishedVerificationFailed, ServerSelectedDisallowedCipherSuite, WrongMaxFragmentLength,
};
use dtls::crypto::{HashAlgorithm, HmacProvider};
use dtls::{Credentials, DtlsCertificate, MaxFragmentLength, MemorySessionStore};
use dtls::{PeerRejected, PeerVerifier, SessionStore};

use super::alerts::assert_silent;
use super::server_name::asking_for;
use super::srtp::{asking, with_profiles};
use super::*;
use crate::srtp::AES_128_GCM;

const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;

const PSK: u16 = ECDHE_PSK_CHACHA20_POLY1305_SHA256;
const SIZE: MaxFragmentLength = MaxFragmentLength::Bytes512;
/// Its value in the extension (RFC 6066, section 4).
const SIZE_VALUE: u8 = 1;

/// Trusts each client.
struct Everybody;

impl PeerVerifier for Everybody {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// Our end, with the same certificate in each connection.
struct Ours {
    store: Arc<MemorySessionStore>,
    config: Box<dyn Fn() -> ConfigBuilder>,
    certificate: DtlsCertificate,
}

impl Ours {
    fn new(config: impl Fn() -> ConfigBuilder + 'static) -> Self {
        Ours {
            store: Arc::new(MemorySessionStore::new(4)),
            config: Box::new(config),
            certificate: generate_self_signed_certificate().expect("certificate"),
        }
    }

    fn dtls(&self, peer: &Peer, is_client: bool) -> Dtls {
        let now = Instant::now();
        let config = (self.config)();
        let config = match is_client {
            true => config.keep_session(true),
            false => config.session_store(self.store.clone()),
        };
        let mut dtls = match peer.psk {
            Some(_) => {
                let config = match is_client {
                    true => config.with_psk_client(IDENTITY.to_vec(), Arc::new(Keys)),
                    false => config.with_psk_server(None, Arc::new(Keys)),
                };
                Dtls::new_12_psk(Arc::new(config.build().expect("config")), now)
            }
            None => {
                let config = Arc::new(config.build().expect("config"));
                let credentials = Credentials::new(Arc::new(Everybody));
                let credentials = credentials.with_certificate(self.certificate.clone());
                Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
            }
        };
        dtls.set_active(is_client);
        dtls
    }

    /// Our server, with this client.
    fn serve(&self, peer: Peer) -> Session {
        let server = Subject::new(self.dtls(&peer, false), false, Instant::now());
        Session::connect(peer, server)
    }

    /// Our client, with this server. It asks to go on with the session if there is one.
    fn connect(&self, peer: Peer, session: Option<&dtls::Session>) -> Session {
        let mut client = self.dtls(&peer, true);
        if let Some(session) = session {
            assert!(client.resume(session), "the client still has all of it");
        }
        Session::accept(peer, Subject::new(client, true, Instant::now()))
    }

    /// A client that our server knows, as `first` has connected before.
    fn known_client(&self, suite: u16, first: Peer) -> Peer {
        let mut first = self.serve(first);
        assert_connected(&mut first);
        assert!(!first.is_resumed && !first.subject.dtls.is_resumed());
        let mut peer = honest_with(suite);
        peer.session = Some(first.kept);
        peer
    }

    /// A server that our client knows, and the session.
    fn known_server(&self, suite: u16, mut first: Peer) -> (Peer, dtls::Session) {
        first.new_id = vec![7; 32];
        let mut first = self.connect(first, None);
        assert_connected(&mut first);
        assert!(!first.is_resumed && !first.subject.dtls.is_resumed());
        let session = first.subject.dtls.session().expect("a session");
        assert_eq!(session.id(), [7; 32]);
        let mut peer = honest_with(suite);
        peer.session = Some(first.kept);
        (peer, session)
    }

    /// Both roles go on with a session of an honest peer, which then is as `change` makes it.
    fn resume(&self, is_client: bool, suite: u16, change: impl FnOnce(&mut Peer)) -> Session {
        if is_client {
            let (mut peer, session) = self.known_server(suite, honest_with(suite));
            change(&mut peer);
            self.connect(peer, Some(&session))
        } else {
            let mut peer = self.known_client(suite, honest_with(suite));
            change(&mut peer);
            self.serve(peer)
        }
    }

    fn has(&self, id: &[u8]) -> bool {
        self.store.get(id).is_some()
    }
}

/// The types of the messages that both have sent.
fn messages(session: &Session) -> Vec<u8> {
    let mut rest = &session.transcript[..];
    let mut kinds = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
        kinds.push(rest[0]);
        rest = &rest[MESSAGE_HEADER + len..];
    }
    kinds
}

const ABBREVIATED: [u8; 4] = [CLIENT_HELLO, SERVER_HELLO, FINISHED, FINISHED];

/// RFC 5246, section 7.3.
#[test]
fn both_sides_go_on_with_a_session() {
    for suite in suites() {
        for is_client in [true, false] {
            let ours = Ours::new(config);
            let mut session = ours.resume(is_client, suite, |peer| peer.random = [9; 32]);
            let why = format!("{suite:04x}, client {is_client}");
            assert!(session.is_resumed, "{why}");
            assert_connected(&mut session);
            assert!(session.subject.dtls.is_resumed(), "{why}");
            assert_eq!(messages(&session), ABBREVIATED, "{why}");
        }
    }
}

/// The server asks for a cookie, which is also for the session ID (RFC 6347, section 4.2.1).
#[test]
fn a_server_goes_on_with_a_session_after_its_cookie() {
    let ours = Ours::new(|| config().use_server_cookie(true));
    let mut session = ours.resume(false, PSK, |_| {});
    assert!(session.is_resumed);
    assert_connected(&mut session);
}

/// RFC 5246, section 7.3: a client is ready for a full handshake, and gets the new session.
#[test]
fn a_client_goes_on_when_the_server_does_not_have_the_session() {
    for suite in suites() {
        for new_id in [vec![], vec![8; 32], vec![7; 31]] {
            let ours = Ours::new(config);
            let mut session = ours.resume(true, suite, |peer| {
                peer.session = None;
                peer.new_id.clone_from(&new_id);
            });
            assert!(!session.is_resumed);
            assert_connected(&mut session);
            assert!(!session.subject.dtls.is_resumed());
            let kept = session.subject.dtls.session();
            let kept = kept.map(|session| session.id().to_vec());
            assert_eq!(kept, (!new_id.is_empty()).then_some(new_id));
        }
    }
}

/// RFC 5246, section 7.4.1.2: an ID that a client makes up does no harm.
#[test]
fn a_server_does_a_full_handshake_for_an_id_that_it_does_not_know() {
    let ours = Ours::new(config);
    for id in [vec![1], vec![1; 32]] {
        let mut session = ours.resume(false, PSK, |peer| {
            peer.session = Some((id.clone(), vec![0; 48]));
        });
        assert!(!session.is_resumed);
        assert_connected(&mut session);
        // RFC 5246, section 7.4.1.3
        assert_ne!(session.kept.0, id);
        assert_eq!(session.kept.0.len(), 32);
    }
}

/// Each session has an ID of its own, which says nothing of it (RFC 5246, section 7.4.1.2).
#[test]
fn a_server_names_only_the_sessions_that_it_keeps() {
    let ours = Ours::new(config);
    let ids: Vec<Vec<u8>> = (0..3).map(|_| ours.serve(honest_psk()).kept.0).collect();
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(id.len(), 32);
        assert!(!ids[..i].contains(id));
    }
    assert!(server(honest_psk()).kept.0.is_empty());
}

/// RFC 5246, section 7.4.9: only who has the secret of the session has the right Finished.
#[test]
fn neither_side_goes_on_with_a_peer_that_does_not_have_the_secret() {
    for suite in suites() {
        for is_client in [true, false] {
            let ours = Ours::new(config);
            let session = ours.resume(is_client, suite, |peer| {
                let (_, master) = peer.session.as_mut().expect("a session");
                damage(master);
            });
            // What it sends cannot be decrypted, so it is as if nothing had come.
            assert!(!session.subject.connected, "{suite:04x}");
            assert_eq!(session.subject.error, None);
        }
    }
}

/// RFC 5246, section 7.4.9.
#[test]
fn neither_side_goes_on_after_a_wrong_finished() {
    for suite in suites() {
        for is_client in [true, false] {
            for damage in DAMAGE {
                let ours = Ours::new(config);
                let session = ours.resume(is_client, suite, |peer| {
                    let change = Box::new(move |part, bytes: &mut Vec<u8>| {
                        if part == Part::Message(FINISHED) {
                            damage(bytes);
                        }
                    });
                    peer.alter = change;
                });
                let error = match is_client {
                    true => ServerFinishedVerificationFailed,
                    false => ClientFinishedVerificationFailed,
                };
                assert_refused_for(&session, error);
                assert!(!ours.has(&session.kept.0));
            }
        }
    }
}

/// RFC 7627, section 5.3: both end the handshake, and do not do a full one.
#[test]
fn neither_side_resumes_without_extended_master_secret() {
    for is_client in [true, false] {
        let ours = Ours::new(config);
        let mut session = ours.resume(is_client, PSK, |peer| {
            peer.without_extensions.push(EXTENDED_MASTER_SECRET);
        });
        let error = ExtendedMasterSecretNotNegotiated;
        assert_refused_with(&mut session, error, HANDSHAKE_FAILURE);
    }
}

/// RFC 5746, sections 3.4 and 3.6, hold for these handshakes too.
#[test]
fn neither_side_takes_a_renegotiation_info_with_content() {
    for is_client in [true, false] {
        let ours = Ours::new(config);
        let mut session = ours.resume(is_client, PSK, |peer| {
            peer.without_extensions.push(RENEGOTIATION_INFO);
            let with_content = (RENEGOTIATION_INFO, vec![1, 0]);
            peer.more_extensions.push(with_content);
        });
        assert!(!session.subject.connected);
        assert_eq!(session.alerts(), [(0, vec![2, HANDSHAKE_FAILURE])]);
    }
}

/// RFC 5246, section 7.4.1.3.
#[test]
fn a_client_takes_only_the_suite_of_the_session() {
    let other = ECDHE_ECDSA_CHACHA20_POLY1305_SHA256;
    let ours = Ours::new(config);
    let mut session = ours.resume(true, ECDHE_ECDSA_AES128_GCM_SHA256, |peer| {
        peer.suite = other;
    });
    let error = ServerSelectedDisallowedCipherSuite(Dtls12CipherSuite::from_u16(other));
    assert_refused_with(&mut session, error, ILLEGAL_PARAMETER);
}

/// RFC 5246, section 7.4.1.2: the client has to offer the suite of the session.
#[test]
fn a_server_goes_on_only_with_a_suite_that_the_client_offers() {
    let ours = Ours::new(config);
    let mut session = ours.resume(false, ECDHE_ECDSA_AES128_GCM_SHA256, |peer| {
        peer.suite = ECDHE_ECDSA_CHACHA20_POLY1305_SHA256;
    });
    assert!(!session.is_resumed);
    assert_connected(&mut session);
}

/// RFC 6066, section 1.1, and RFC 8422, section 4. Only renegotiation_info and extended_master_secret are of each
/// handshake (RFC 5746, section 3.6, and RFC 7627, section 5.3).
#[test]
fn a_server_ignores_the_extensions_of_a_first_handshake() {
    let ours = Ours::new(config);
    let extensions = [
        (MAX_FRAGMENT_LENGTH, vec![SIZE_VALUE]),
        (
            SERVER_NAME,
            with_len::<2>(&[&[0], &with_len::<2>(b"a")[..]].concat()),
        ),
        // Without the uncompressed one, a server refuses a first handshake.
        (EC_POINT_FORMATS, vec![1, 1]),
    ];
    let mut first = honest_psk();
    first.more_extensions = extensions[..2].to_vec();
    let mut peer = ours.known_client(PSK, first);
    peer.more_extensions = extensions.to_vec();
    let mut session = ours.serve(peer);
    assert!(session.is_resumed);
    for (kind, _) in &extensions {
        assert_eq!(session.extension_of_hello(*kind), None);
    }
    for kind in [RENEGOTIATION_INFO, EXTENDED_MASTER_SECRET] {
        assert!(session.extension_of_hello(kind).is_some());
    }
    assert_connected(&mut session);
    // The size still holds (RFC 6066, section 4).
    assert_eq!(session.subject.dtls.max_fragment_length(), Some(SIZE));
    assert_eq!(session.subject.dtls.server_name(), Some("a"));
}

/// RFC 6066, sections 1.1 and 4: a server says nothing of it, and the size of the session holds. Some repeat it.
#[test]
fn a_client_goes_on_with_the_size_of_the_session() {
    let asks = || config().max_fragment_length(SIZE);
    let answer = |value: u8| (MAX_FRAGMENT_LENGTH, vec![value]);
    let first = |agrees: bool| {
        let mut first = honest_psk();
        first
            .more_extensions
            .extend(agrees.then(|| answer(SIZE_VALUE)));
        first
    };
    for agrees in [true, false] {
        for (told, is_right) in [
            (None, true),
            (Some(SIZE_VALUE), agrees),
            (Some(SIZE_VALUE + 1), false),
        ] {
            let ours = Ours::new(asks);
            let (mut peer, session) = ours.known_server(PSK, first(agrees));
            peer.more_extensions.extend(told.map(answer));
            let mut session = ours.connect(peer, Some(&session));
            let why = format!("agrees {agrees}, told {told:?}");
            if is_right {
                assert_connected(&mut session);
                let size = session.subject.dtls.max_fragment_length();
                assert_eq!(size, agrees.then_some(SIZE), "{why}");
            } else {
                let error = WrongMaxFragmentLength(told.expect("a value"));
                assert_refused_with(&mut session, error, ILLEGAL_PARAMETER);
            }
        }
    }
}

/// RFC 7301, section 3.1: what the two spoke before does not count.
#[test]
fn a_server_chooses_the_protocol_anew() {
    let list = |name: &[u8]| {
        let data = with_len::<2>(&with_len::<1>(name));
        (APPLICATION_LAYER_PROTOCOL_NEGOTIATION, data)
    };
    let ours = Ours::new(|| config().alpn_protocols(&[b"a", b"b"]));
    let mut first = honest_psk();
    first.more_extensions.push(list(b"a"));
    let mut peer = ours.known_client(PSK, first);
    peer.more_extensions.push(list(b"b"));
    let mut session = ours.serve(peer);
    assert!(session.is_resumed);
    assert_connected(&mut session);
    assert_eq!(session.subject.dtls.alpn_protocol(), Some(&b"b"[..]));
}

/// RFC 6347, section 4.2.4: in this handshake the client has the last flight, so it has to send it again when that
/// of the server comes again.
#[test]
fn a_client_sends_its_last_flight_again_for_four_minutes() {
    for (after, is_there) in [(0, true), (239, true), (241, false)] {
        let ours = Ours::new(config);
        let mut session = ours.resume(true, PSK, |_| {});
        assert!(session.subject.connected);
        session.subject.take();
        session.subject.pass(std::time::Duration::from_secs(after));
        let finished = session.finished_again();
        session.give(HANDSHAKE, 1, &finished);
        let sent = records(&session.subject.take());
        let kinds: Vec<u8> = sent.iter().map(|record| record[0]).collect();
        let expected = [CHANGE_CIPHER_SPEC, HANDSHAKE];
        assert_eq!(kinds, if is_there { &expected[..] } else { &[] });
        assert_eq!(session.subject.error, None);
    }
}

/// RFC 6347, section 4.2.4: for four minutes, whoever sent the last flight answers the Finished of the peer with it.
/// Data does not say that the peer has it: one that does not wait for our Finished can send data before (RFC 7918).
#[test]
fn the_last_flight_goes_again_after_data() {
    for is_client in [false, true] {
        for (after, is_there) in [(0, true), (230, true), (241, false)] {
            let ours = Ours::new(config);
            let mut session = match is_client {
                true => ours.resume(true, PSK, |_| {}),
                false => ours.serve(honest_psk()),
            };
            assert!(session.subject.connected);
            // It gets lost.
            session.subject.take();
            session.give(APPLICATION_DATA, 1, b"early");
            assert_eq!(session.subject.data, [b"early"]);
            session.subject.pass(std::time::Duration::from_secs(after));

            let finished = session.finished_again();
            let mut answers = 0;
            // Each is a record of its own. Only the time lets another answer go.
            for is_late in [false, false, true] {
                if is_late {
                    session.subject.wait();
                }
                session.give(HANDSHAKE, 1, &finished);
                session.give(APPLICATION_DATA, 1, b"more");
                let sent = records(&session.subject.take());
                let count = |kind: u8| sent.iter().filter(|record| record[0] == kind).count();
                assert_eq!(count(CHANGE_CIPHER_SPEC), count(HANDSHAKE));
                answers += count(HANDSHAKE);
            }
            let why = format!("client: {is_client}, after {after} s");
            assert_eq!(answers, if is_there { 2 } else { 0 }, "{why}");
            assert_eq!(session.subject.error, None, "{why}");
        }
    }
}

/// The server waits for the Finished of the client, and sends its own flight again until that comes (RFC 6347,
/// section 4.2.4).
#[test]
fn a_server_sends_its_flight_again_until_the_client_has_finished() {
    let ours = Ours::new(config);
    let mut session = ours.resume(false, PSK, |peer| peer.held_back = Some(FINISHED));
    assert!(!session.subject.connected);
    session.subject.take();
    session.subject.wait();
    let sent = records(&session.subject.take());
    let kinds: Vec<u8> = sent.iter().map(|record| record[0]).collect();
    assert_eq!(kinds, [HANDSHAKE, CHANGE_CIPHER_SPEC, HANDSHAKE]);

    let held = session.held.clone();
    session.subject.give(&held);
    assert!(session.subject.connected);
    // Then nothing goes again.
    session.subject.take();
    session.subject.wait();
    assert!(session.subject.take().is_empty());
    // The last flight is that of the client, and it can come again.
    let finished = session.finished_again();
    session.give(HANDSHAKE, 1, &finished);
    assert!(session.subject.take().is_empty());
    assert_eq!(session.subject.error, None);
}

/// RFC 5246, section 7.4.1.2: an ID is valid once the handshake that it is from has completed.
#[test]
fn a_server_keeps_a_session_once_the_client_has_finished() {
    let ours = Ours::new(config);
    for damaged in [PSK, ECDHE_ECDSA_AES128_GCM_SHA256] {
        let mut peer = honest_with(damaged).alter(Part::Message(FINISHED), damage);
        peer.requested = vec![];
        let session = ours.serve(peer);
        assert!(session.subject.error.is_some());
        assert!(!ours.has(&session.kept.0));
    }
    let mut peer = honest_psk();
    peer.held_back = Some(FINISHED);
    let mut session = ours.serve(peer);
    assert!(!ours.has(&session.kept.0));
    let held = session.held.clone();
    session.subject.give(&held);
    assert!(ours.has(&session.kept.0));
}

/// RFC 5246, section 7.2.2: a session whose connection has failed is not resumed. Only an alert that the peer has
/// protected says that it has failed.
#[test]
fn a_session_goes_with_a_fatal_alert_of_its_peer() {
    const FATAL: [u8; 2] = [2, HANDSHAKE_FAILURE];
    for is_resumed in [false, true] {
        let ours = Ours::new(|| config().ignore_unprotected_alerts(false));
        let mut peer = honest_psk();
        if is_resumed {
            peer = ours.known_client(PSK, peer);
        }
        let mut session = ours.serve(peer);
        assert_eq!(session.is_resumed, is_resumed);
        let id = session.kept.0.clone();
        // A warning and a plaintext alert change nothing, and neither does the end of a connection.
        session.give(ALERT, 0, &FATAL);
        session.give(ALERT, 1, &[1, 90]);
        assert!(ours.has(&id));
        session.give(ALERT, 1, &FATAL);
        assert!(session.subject.error.is_some());
        assert!(!ours.has(&id));

        let (peer, kept) = ours.known_server(PSK, honest_psk());
        let mut session = ours.connect(peer, Some(&kept));
        session.give(ALERT, 0, &FATAL);
        assert!(session.subject.dtls.session().is_some());
        let mut client = ours.dtls(&honest_psk(), true);
        assert!(client.resume(&kept));
        session.give(ALERT, 1, &FATAL);
        assert!(session.subject.dtls.session().is_none());
        // Neither is one that the application has taken before.
        assert!(!client.resume(&kept));
    }
}

/// RFC 5246, section 7.2.2: the same before Finished, as nobody but the peer of the session has the keys.
#[test]
fn a_session_goes_with_a_protected_alert_before_finished() {
    const FATAL: [u8; 2] = [2, HANDSHAKE_FAILURE];
    for is_client in [true, false] {
        let ours = Ours::new(|| config().ignore_unprotected_alerts(false));
        let first = honest_psk();
        let (mut peer, kept) = if is_client {
            let (peer, kept) = ours.known_server(PSK, first);
            (peer, Some(kept))
        } else {
            (ours.known_client(PSK, first), None)
        };
        let id = peer.session.as_ref().expect("a session").0.clone();
        peer.held_back = Some(FINISHED);
        let mut session = match &kept {
            Some(kept) => ours.connect(peer, Some(kept)),
            None => ours.serve(peer),
        };
        assert!(session.is_resumed && !session.subject.connected);
        let is_there = || match &kept {
            Some(kept) => ours.dtls(&honest_psk(), true).resume(kept),
            None => ours.has(&id),
        };
        session.give(ALERT, 0, &FATAL);
        assert!(session.subject.dtls.session().is_none());
        assert!(is_there() && session.subject.error.is_none());
        session.give(ALERT, 1, &FATAL);
        assert!(!is_there() && session.subject.error.is_some());
        assert!(session.subject.dtls.session().is_none());
    }
}

/// An application has ended the connection with an alert of its own. An ID alone does not say that the client has the
/// session, so that stays at a server until something has come under its keys.
#[test]
fn a_session_goes_with_our_own_alert_once_the_client_has_its_keys() {
    for has_shown_keys in [false, true] {
        let ours = Ours::new(config);
        let mut peer = ours.known_client(PSK, honest_psk());
        let id = peer.session.as_ref().expect("a session").0.clone();
        peer.held_back = Some(FINISHED);
        let mut session = ours.serve(peer);
        assert!(session.is_resumed && !session.subject.connected);
        if has_shown_keys {
            session.give(ALERT, 1, &[1, 100]);
        }
        let told = session.subject.dtls.close_with_alert(HANDSHAKE_FAILURE);
        assert_eq!(told, Ok(()));
        assert_eq!(ours.has(&id), !has_shown_keys);
    }
}

/// RFC 5246, section 7.2.1: a close_notify of the peer closes at once, also when the Finished before it was lost or
/// is late. The application gets no data of a handshake that never ended, and nobody goes on with its session.
#[test]
fn a_close_notify_closes_a_handshake_whose_finished_was_lost() {
    for is_client in [true, false] {
        for resumes in [true, false] {
            let ours = Ours::new(config);
            let mut session = match (is_client, resumes) {
                (_, true) => ours.resume(is_client, PSK, |peer| peer.held_back = Some(FINISHED)),
                (true, false) => {
                    let mut peer = honest_psk();
                    peer.held_back = Some(FINISHED);
                    ours.connect(peer, None)
                }
                (false, false) => {
                    let mut peer = honest_psk();
                    peer.held_back = Some(FINISHED);
                    ours.serve(peer)
                }
            };
            session.give(APPLICATION_DATA, 1, b"before Finished");
            // Anybody can have sent this one.
            session.give(ALERT, 0, &[1, 0]);
            assert!(!session.subject.connected && !session.subject.dtls.is_closed());
            session.give(ALERT, 1, &[1, 0]);
            let subject = &session.subject;
            assert!(subject.close_notify && subject.error.is_none());
            assert!(subject.dtls.is_closed() && !subject.connected);
            assert!(subject.data.is_empty() && subject.dtls.session().is_none());
            assert!(!ours.has(&session.kept.0));
            // Before our own ChangeCipherSpec the answer has no protection.
            let epoch = u16::from(is_client != resumes);
            assert_eq!(session.alerts(), [(epoch, vec![1, 0])]);
            let late = session.held.clone();
            session.subject.give(&late);
            assert!(!session.subject.connected && session.subject.data.is_empty());
            assert_silent(&mut session.subject, "a close_notify");
        }
    }
}

/// Counts what the default provider does.
#[derive(Debug)]
struct CountingHmac(&'static dyn HmacProvider, AtomicUsize);

impl HmacProvider for CountingHmac {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.hmac(hash, key, data, out)
    }
}

/// RFC 4279, section 2, and RFC 7925, section 6: a server with a store does the same for both.
#[test]
fn a_server_does_as_much_for_an_unknown_identity_as_for_a_wrong_key() {
    for suite in PSK_SUITES
        .into_iter()
        .filter(|suite| suites().any(|s| s == *suite))
    {
        let counts = [IDENTITY, b"nobody"].map(|identity| {
            let default = Config::default().crypto_provider().clone();
            let counting = CountingHmac(default.hmac_provider, AtomicUsize::new(0));
            let counting: &'static CountingHmac = Box::leak(Box::new(counting));
            let ours = Ours::new(move || {
                config().with_crypto_provider(CryptoProvider {
                    hmac_provider: counting,
                    ..default.clone()
                })
            });
            let session = ours.serve(peer(suite, Some((identity, b"another key"))));
            assert!(!session.subject.connected);
            counting.1.load(Ordering::Relaxed)
        });
        assert_eq!(counts[0], counts[1], "{suite:04x}");
    }
}

/// A session stays when a connection of it is closed (RFC 5246, section 7.2.1).
#[test]
fn a_session_outlives_its_connection() {
    let ours = Ours::new(config);
    let mut session = ours.serve(honest_psk());
    session.give(ALERT, 1, &[1, 0]);
    assert!(session.subject.close_notify);
    assert!(ours.has(&session.kept.0));

    let (peer, kept) = ours.known_server(PSK, honest_psk());
    let mut session = ours.connect(peer, Some(&kept));
    session.give(ALERT, 1, &[1, 0]);
    assert!(session.subject.dtls.is_closed());
    assert!(session.subject.dtls.session().is_some());
}

/// RFC 5246, sections 7.2 and 7.2.1: an alert that is fatal takes the session with it, whatever it says. A
/// close_notify is still answered, and ends the connection without an error.
#[test]
fn a_session_goes_with_a_close_notify_that_is_fatal() {
    const FATAL: [u8; 2] = [2, 0];
    for we_close_first in [false, true] {
        let ours = Ours::new(config);
        let mut session = ours.serve(honest_psk());
        let id = session.kept.0.clone();
        if we_close_first {
            session.subject.dtls.close().expect("to close");
        }
        session.give(ALERT, 0, &FATAL);
        assert!(ours.has(&id));
        session.give(ALERT, 1, &FATAL);
        assert!(session.subject.close_notify && session.subject.error.is_none());
        assert!(session.subject.dtls.is_closed());
        assert!(!ours.has(&id));

        let (peer, kept) = ours.known_server(PSK, honest_psk());
        let mut session = ours.connect(peer, Some(&kept));
        if we_close_first {
            session.subject.dtls.close().expect("to close");
        }
        session.give(ALERT, 1, &FATAL);
        assert!(session.subject.close_notify && session.subject.error.is_none());
        assert!(session.subject.dtls.is_closed());
        assert!(session.subject.dtls.session().is_none());
        assert!(!ours.dtls(&honest_psk(), true).resume(&kept));
    }
}

/// Anybody can ask for an ID that went over the network. That takes nothing from the client that it is of.
#[test]
fn a_session_stays_when_somebody_else_asks_for_it() {
    for ignores in [true, false] {
        let ours = Ours::new(move || config().ignore_unprotected_alerts(ignores));
        let (id, master) = ours.known_client(PSK, honest_psk()).session.expect("one");
        let asking = || {
            let mut peer = honest_psk();
            peer.session = Some((id.clone(), vec![0; 48]));
            peer
        };
        // It has no right Finished, it stops with an alert, or its hello is refused.
        for (alert, without) in [
            (false, None),
            (true, None),
            (false, Some(EXTENDED_MASTER_SECRET)),
        ] {
            let mut peer = asking();
            peer.without_extensions.extend(without);
            let mut session = ours.serve(peer);
            if alert {
                session.give(ALERT, 0, &[2, HANDSHAKE_FAILURE]);
            }
            for _ in 0..8 {
                session.subject.wait();
            }
            assert!(!session.subject.connected);
            assert!(session.subject.error.is_some());
            assert!(ours.has(&id));
        }
        let mut peer = asking();
        peer.session = Some((id.clone(), master));
        let mut session = ours.serve(peer);
        assert!(session.is_resumed);
        assert_connected(&mut session);
    }
}

/// It is not told that its key is wrong (RFC 7925, section 6), as it has not named one.
#[test]
fn a_server_ends_a_handshake_that_goes_on_with_no_secret() {
    let ours = Ours::new(config);
    let mut session = ours.resume(false, PSK, |peer| {
        let (_, master) = peer.session.as_mut().expect("a session");
        damage(master);
    });
    for _ in 0..8 {
        session.subject.wait();
    }
    assert!(matches!(session.subject.error, Some(Error::Timeout(_))));
    let alerts = session.received.iter().filter(|record| record[0] == ALERT);
    assert_eq!(alerts.count(), 0);
}

/// RFC 6066, section 3: a server that goes on with a session says nothing of the name.
#[test]
fn a_server_does_not_answer_the_name_of_a_session() {
    let ours = Ours::new(config);
    let suite = ECDHE_ECDSA_AES128_GCM_SHA256;
    let name = Some("one.example");
    let peer = ours.known_client(suite, asking_for(honest_with(suite), name));
    let mut session = ours.serve(asking_for(peer, name));
    assert!(session.is_resumed);
    assert_eq!(session.extension_of_hello(SERVER_NAME), None);
    assert_connected(&mut session);
}

/// RFC 5764, section 4.1: what both sides have shown in the full handshake counts.
#[test]
fn a_session_without_both_certificates_has_no_srtp() {
    let suite = ECDHE_ECDSA_AES128_GCM_SHA256;
    for asks in [true, false] {
        let ours = Ours::new(move || {
            let config = config().srtp_profiles(SrtpProfile::ALL);
            config.require_client_certificate(asks)
        });
        let with_srtp = |peer| with_profiles(peer, &[AES_128_GCM]);

        let peer = ours.known_client(suite, honest_with(suite));
        let mut session = ours.serve(with_srtp(peer));
        assert!(session.is_resumed);
        assert_eq!(session.extension_of_hello(USE_SRTP).is_some(), asks);
        assert_connected(&mut session);
        assert_eq!(session.subject.srtp.is_some(), asks);

        let first = match asks {
            true => asking(honest_with(suite)),
            false => honest_with(suite),
        };
        let (peer, kept) = ours.known_server(suite, first);
        let mut session = ours.connect(with_srtp(peer), Some(&kept));
        if asks {
            assert!(session.is_resumed);
            assert_connected(&mut session);
            assert!(session.subject.srtp.is_some());
        } else {
            let error = SecurityError::SrtpWithoutCertificates;
            assert_refused_with(&mut session, error, HANDSHAKE_FAILURE);
        }
    }
}
