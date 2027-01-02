//! DTLS 1.2, by RFC 5246 and 6347.

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use dtls::SecurityError::{FatalAlert, RecordOverflow};
use dtls::UnexpectedMessageError::HandshakeOutOfOrder;
use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{CryptoProvider, Dtls12CipherSuite, NamedGroup, SecureRandom};
use dtls::{
    CertificateError, Config, ConfigBuilder, Credentials, CryptoError, Dtls, Error, PeerRejected,
    PeerVerifier, PskError, PskResolver, SecurityError, SrtpProfile,
};

use crate::hashes::{CountingHashes, provider_without_sha384};
use crate::peer::dtls12::*;
use crate::peer::*;
use crate::{SRTP_WITH_AES_128_GCM, assert_each_record_is_taken_once};

mod alerts;
mod alpn;
mod cached_info;
mod certificate_events;
mod certificate_url;
mod fragment_length;
mod new_handshake;
mod own_alert;
mod own_curve;
mod point_formats;
mod renegotiation;
mod repeated;
mod resumption;
mod server_name;
mod sessions;
mod shared_key;
mod shared_secret;
mod signatures;
mod sizes;
mod srtp;
mod suites;
mod tickets;
mod unasked;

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

/// Gives this key for each identity.
struct FixedKey(&'static [u8]);

impl PskResolver for FixedKey {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.to_vec())
    }
}

fn config() -> ConfigBuilder {
    Config::builder()
        .use_server_cookie(false)
        .kx_groups(&[NamedGroup::Secp256r1])
}

/// For the signatures of messages: our end shows its certificate also if the peer does not list how that is
/// signed.
fn any_chain() -> ConfigBuilder {
    config().send_chain_not_listed(true)
}

fn with_certificate(config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(
        Dtls::new_12(config, certificate, now).expect("a certificate"),
        is_client,
        now,
    )
}

fn with_identity(config: ConfigBuilder, identity: Identity, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config.build().expect("config"));
    let certificate = dtls::DtlsCertificate {
        certificate: identity.certificate,
        private_key: identity.private_key,
    };
    Subject::new(
        Dtls::new_12(config, certificate, now).expect("a certificate"),
        is_client,
        now,
    )
}

fn with_psk(config: ConfigBuilder, is_client: bool) -> Subject {
    with_psk_of(Arc::new(Keys), config, is_client)
}

fn with_psk_of(keys: Arc<dyn PskResolver>, config: ConfigBuilder, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = match is_client {
        true => config.with_psk_client(IDENTITY.to_vec(), keys),
        false => config.with_psk_server(None, keys),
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

/// It also tells the peer so in plaintext, and closes the session.
#[track_caller]
fn assert_refused_with(session: &mut Session, error: impl Into<Error>, alert: u8) {
    assert_refused_for(session, error);
    assert_eq!(session.alerts(), [(0, vec![2, alert])]);
    assert!(session.subject.dtls.is_closed());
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

/// What is between two parts of a message has not come yet, so it waits for that.
#[test]
fn a_message_in_parts_is_read_once_all_of_it_has_come() {
    for start in SIDES {
        let mut peer = honest();
        peer.in_parts = true;
        let session = start(peer);
        assert_eq!(session.subject.error, None);
        assert!(session.subject.connected);
    }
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

/// RFC 5246, sections 7.4.1.4.1, 7.4.3, 7.4.4 and 7.4.8.
#[test]
fn neither_side_lists_or_takes_an_algorithm_whose_hash_the_provider_does_not_have() {
    let without_sha384 = || config().with_crypto_provider(provider_without_sha384());
    let lists = |packets: &[Vec<u8>], list: &[u8]| {
        let mut packets = packets.iter();
        packets.any(|packet| packet.windows(list.len()).any(|bytes| bytes == list))
    };
    let mut client = with_certificate(without_sha384(), true);
    let mut server = with_certificate(without_sha384(), false);
    client.wait();
    let hello = client.take();
    // The number of the extension, two lengths, and ecdsa_secp256r1_sha256
    assert!(lists(&hello, &[0, 13, 0, 4, 0, 2, 4, 3]));

    // A client that lists both
    let mut client = with_certificate(config(), true);
    client.wait();
    for packet in client.take() {
        server.give(&packet);
    }
    // One type of certificate, one algorithm, and any issuer
    assert!(lists(&server.take(), &[1, 64, 0, 2, 4, 3, 0, 0]));

    let client = |peer| Session::accept(peer, with_certificate(without_sha384(), true));
    let server = |peer| Session::connect(peer, with_certificate(without_sha384(), false));
    assert_connected(&mut client(honest()));
    assert_connected(&mut server(honest()));
    let error = CryptoError::SignatureAlgorithmNotOfferedByClient;
    assert_refused_for(&client(honest_with_p384()), error);
    let error = CryptoError::SignatureAlgorithmNotRequested;
    assert_refused_for(&server(honest_with_p384()), error);
}

/// The client lists SHA-384 first for this key, and SHA-256 too (RFC 5246, section 7.4.1.4.1). A key of
/// aws-lc-rs signs with the hash of its own curve only.
#[cfg(not(feature = "aws-lc-rs"))]
#[test]
fn a_server_signs_with_a_hash_that_its_provider_has() {
    let config = config().with_crypto_provider(provider_without_sha384());
    let server = with_identity(config, Identity::with_p384(), false);
    assert_connected(&mut Session::connect(honest(), server));
}

/// Where each hash of a signature goes with each of a suite, and with each curve, so the digest can be
/// longer or shorter than the order of the curve (RFC 5246, section 7.4.8, and RFC 8422, section 5.10).
#[test]
fn the_hash_of_a_signature_is_not_that_of_the_suite_or_the_curve() {
    let curves: [fn() -> Identity; 2] = [Identity::new, Identity::with_p384];
    for suite in [ECDHE_ECDSA_AES128_GCM_SHA256, ECDHE_ECDSA_AES256_GCM_SHA384] {
        for scheme in [ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384] {
            for (theirs, ours) in curves.iter().flat_map(|a| curves.map(|b| (a, b))) {
                let peer = || Peer {
                    identity: theirs(),
                    listed: vec![scheme],
                    requested: vec![scheme],
                    signs_with: Some(scheme),
                    ..honest_with(suite)
                };
                // A key of aws-lc-rs signs with the hash of its own curve only.
                let ours = || {
                    Some(ours()).filter(|o| !cfg!(feature = "aws-lc-rs") || o.scheme() == scheme)
                };
                if let Some(ours) = ours() {
                    let client = with_identity(any_chain(), ours, true);
                    assert_connected(&mut Session::accept(peer(), client));
                }
                if let Some(ours) = ours() {
                    let server = with_identity(any_chain(), ours, false);
                    assert_connected(&mut Session::connect(peer(), server));
                }
            }
        }
    }
}

/// Its CertificateVerify begins with the algorithm.
#[test]
fn a_client_signs_with_the_hash_of_its_curve_if_the_server_lists_it() {
    let both = [ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384];
    for requested in [both, [both[1], both[0]]] {
        for identity in [Identity::new(), Identity::with_p384()] {
            let scheme = identity.scheme().to_be_bytes();
            let mut peer = honest();
            peer.requested = requested.to_vec();
            let session = Session::accept(peer, with_identity(config(), identity, true));
            assert!(session.subject.connected);
            // Certificate, ClientKeyExchange, CertificateVerify and Finished have the numbers from 1.
            let mut messages = session.transcript.windows(MESSAGE_HEADER + 2);
            let verify =
                messages.find(|m| m[0] == CERTIFICATE_VERIFY && m[4..9] == [0, 3, 0, 0, 0]);
            assert_eq!(
                verify.expect("a CertificateVerify")[MESSAGE_HEADER..],
                scheme
            );
        }
    }
}

/// A server only takes a signature algorithm that it listed (RFC 5246, section 7.4.8).
#[test]
fn a_server_refuses_a_signature_algorithm_that_it_did_not_list() {
    for suite in [ECDHE_ECDSA_AES128_GCM_SHA256, ECDHE_ECDSA_AES256_GCM_SHA384] {
        for signs_with in [0x0203, 0x0603, 0x0401] {
            let peer = Peer {
                signs_with: Some(signs_with),
                ..honest_with(suite)
            };
            let session =
                Session::connect(peer, with_identity(any_chain(), Identity::new(), false));
            assert_refused_for(&session, CryptoError::SignatureAlgorithmNotRequested);
            let refused = session.received.last().expect("an alert");
            assert_eq!(refused[..], record(ALERT, 0, seq(refused), &[2, 47]));
        }
    }
}

/// RFC 5246, section 7.4.4: what the server can verify, in its own order, whatever the client lists.
#[test]
fn a_server_lists_all_signature_algorithms_that_it_has() {
    let ours = [ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384];
    for (listed, signs_with) in [(vec![ours[0]], ours[1]), (vec![ours[1], ours[0]], ours[0])] {
        let peer = Peer {
            listed,
            signs_with: Some(signs_with),
            ..honest()
        };
        let mut session = server(peer);
        assert_connected(&mut session);
        // ecdsa_sign, the algorithms, and any authority
        let request = [1, 64, 0, 4, 4, 3, 5, 3, 0, 0];
        let mut parts = session.transcript.windows(request.len());
        assert!(parts.any(|part| part == request));
    }
}

/// With a pre-shared key that of the suite. With certificates two, and one of ServerKeyExchange at the same
/// time. None after Finished (RFC 5246, sections 7.4.8 and 7.4.9).
#[test]
fn the_messages_are_hashed_only_for_as_long_as_somebody_needs_it() {
    for is_client in [true, false] {
        let with_certificate = Peer {
            requested: vec![ECDSA_SECP256R1_SHA256],
            ..honest()
        };
        for (peer, limit) in [(honest_psk(), 1), (with_certificate, 3)] {
            let counting = CountingHashes::new();
            let subject = new(
                &peer,
                config().with_crypto_provider(counting.provider()),
                is_client,
            );
            assert_eq!(counting.running(), 0, "before the cipher suite is known");
            counting.most_running();
            let session = match is_client {
                true => Session::accept(peer, subject),
                false => Session::connect(peer, subject),
            };
            assert!(session.subject.connected);
            assert_eq!(counting.running(), 0, "after the handshake");
            let most = counting.most_running();
            assert!((1..=limit).contains(&most), "{most}");
        }
    }
}

/// The hash of the suite is SHA-256, and each key can sign with SHA-384. It stops once the server has not
/// asked for a signature, or the signature is made or checked.
#[test]
fn the_hash_for_a_signature_stops_when_nobody_needs_it() {
    let start = |is_client, requested| {
        let counting = CountingHashes::new();
        let config = any_chain().with_crypto_provider(counting.provider());
        let subject = with_identity(config, Identity::with_p384(), is_client);
        let peer = Peer {
            requested,
            without_messages: vec![FINISHED],
            ..honest_with_p384()
        };
        let session = match is_client {
            true => Session::accept(peer, subject),
            false => Session::connect(peer, subject),
        };
        assert_eq!(session.subject.error, None);
        counting.running()
    };
    assert_eq!(start(true, vec![]), 1);
    assert_eq!(start(true, vec![ECDSA_SECP384R1_SHA384]), 1);
    assert_eq!(start(false, vec![]), 1);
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

/// RFC 7627, sections 5.1 and 5.2.
#[test]
fn each_hello_has_an_empty_extended_master_secret() {
    let now = Instant::now();
    let certificate = generate_self_signed_certificate().expect("certificate");
    let config = Arc::new(config().build().expect("config"));
    let of_both_versions = Subject::new(
        Dtls::new_auto(config, certificate, now).expect("a certificate"),
        true,
        now,
    );
    for session in [
        Session::accept(honest(), of_both_versions),
        client(honest()),
        client(honest_psk()),
        server(honest()),
        server(honest_psk()),
        server_with_cookie(honest()),
    ] {
        let extension = session.extension_of_hello(EXTENDED_MASTER_SECRET);
        assert_eq!(extension, Some(vec![]));
    }
}

/// RFC 7627, section 5.1. A server waits for another hello then, as with each that it cannot read.
#[test]
fn neither_side_takes_an_extended_master_secret_with_content() {
    for start in SIDES {
        for peer in [honest, honest_psk] {
            for (data, connects) in [(vec![], true), (vec![0], false), (vec![7; 48], false)] {
                let mut peer = peer();
                peer.without_extensions = vec![EXTENDED_MASTER_SECRET];
                peer.more_extensions = vec![(EXTENDED_MASTER_SECRET, data)];
                assert_eq!(start(peer).subject.connected, connects);
            }
        }
    }
}

/// RFC 5746, section 3.6, and RFC 5246, section 7.4.1.4.
#[test]
fn a_server_passes_over_an_extension_that_it_does_not_know() {
    const UNKNOWN: u16 = 0xfafa;
    for start in [server, server_with_cookie] {
        for data in [vec![], vec![7; 300]] {
            let mut peer = honest();
            peer.more_extensions = vec![(UNKNOWN, data)];
            let mut session = start(peer);
            assert_eq!(session.extension_of_hello(UNKNOWN), None);
            assert_connected(&mut session);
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
    for (identity, keys) in [
        (&b"nobody"[..], Arc::new(Keys) as Arc<dyn PskResolver>),
        // An empty key counts as an unknown identity.
        (IDENTITY, Arc::new(FixedKey(b""))),
    ] {
        for peer in psk_peers((identity, &[0x42; 32])) {
            let config = config().with_crypto_provider(provider.clone());
            let subject = with_psk_of(Arc::clone(&keys), config, false);
            assert_refused(&Session::connect(peer, subject));
        }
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

/// It is as if the identity was not known (RFC 4279, section 2).
#[test]
fn a_server_refuses_an_empty_key() {
    for peer in psk_peers((IDENTITY, b"")) {
        let subject = with_psk_of(Arc::new(FixedKey(b"")), config(), false);
        let mut session = Session::connect(peer, subject);
        assert!(!session.subject.connected);
        assert_eq!(session.subject.error, None);
        assert_eq!(session.subject.dtls.peer_psk_identity(), None);
        while session.subject.error.is_none() {
            session.subject.wait();
        }
        assert!(matches!(session.subject.error, Some(Error::Timeout(_))));
        let mut alerts = records(&session.subject.take());
        alerts.retain(|record| record[0] == ALERT);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0][RECORD_HEADER..], [2, 51]);
    }
}

/// How long a key has to be is for the application to say (RFC 4279, section 5.3).
#[test]
fn a_key_of_one_byte_is_taken() {
    for peer in psk_peers((IDENTITY, b"k")) {
        let subject = with_psk_of(Arc::new(FixedKey(b"k")), config(), false);
        assert!(Session::connect(peer, subject).subject.connected);
    }
    for peer in psk_peers((IDENTITY, b"k")) {
        let subject = with_psk_of(Arc::new(FixedKey(b"k")), config(), true);
        assert!(Session::accept(peer, subject).subject.connected);
    }
}

#[test]
fn a_client_refuses_an_empty_key_before_its_key_exchange() {
    for peer in psk_peers((IDENTITY, b"")) {
        let subject = with_psk_of(Arc::new(FixedKey(b"")), config(), true);
        let mut session = Session::accept(peer, subject);
        assert_refused_for(&session, PskError::ResolverReturnedNoKey);
        let internal_error = vec![2, 80];
        assert_eq!(session.alerts(), [(0, internal_error)]);
        let sent = session.received.iter().filter(|record| record[0] != ALERT);
        let sent = sent.map(|record| record[RECORD_HEADER]);
        assert_eq!(Vec::from_iter(sent), [CLIENT_HELLO]);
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

/// It is not part of choosing the version (RFC 6347, section 4.2.1).
#[test]
fn a_client_takes_a_hello_verify_request_of_any_version() {
    for version in [DTLS_1_2, 0xfeff, 0x0303, 0] {
        let mut client = with_certificate(config(), true);
        client.take();
        let body = [&u16::to_be_bytes(version)[..], &[1, 7]].concat();
        let message = message(HELLO_VERIFY_REQUEST, 0, &body);
        client.give(&record(HANDSHAKE, 0, 0, &message));
        assert_eq!(client.error, None, "{version:04x}");
        let answer = records(&client.take());
        assert_eq!(answer.len(), 1, "{version:04x}");
        assert_eq!(answer[0][RECORD_HEADER], CLIENT_HELLO);
    }
}

/// Trusts each client, and has a name for it.
struct Names;

impl PeerVerifier for Names {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(Some("a client".into()))
    }
}

/// The application can still ask who it was, however the session ended.
#[test]
fn a_server_knows_its_client_after_the_session() {
    let with_name = || {
        let config = Arc::new(config().build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let credentials = Credentials::new(Arc::new(Names)).with_certificate(certificate);
        let now = Instant::now();
        let server = Dtls::new_12_with_credentials(config, credentials, now).expect("server");
        Session::connect(honest(), Subject::new(server, false, now))
    };
    let with_identity = || server(honest_psk());
    let ends: [fn(&mut Session); 3] = [
        |session| session.subject.dtls.close().expect("close"),
        |session| session.give(ALERT, 1, &[1, 0]),
        // A message that is wrong here.
        |session| {
            let wrong = message(CERTIFICATE, FINISHED_SEQ_OF_CLIENT + 1, &[0; 12]);
            session.give(HANDSHAKE, 1, &wrong);
        },
    ];
    for end in ends {
        for (mut session, identity, name) in [
            (with_identity(), Some(IDENTITY), None),
            (with_name(), None, Some("a client")),
        ] {
            assert_connected(&mut session);
            end(&mut session);
            session.subject.wait();
            let server = &session.subject.dtls;
            assert!(server.is_closed());
            assert_eq!(server.peer_psk_identity(), identity);
            assert_eq!(server.peer_name(), name);
        }
    }
}

/// RFC 5246, section 7.4.6: if the key does not go with a hash or a type that the server takes, the client
/// sends a Certificate message without a certificate, and no CertificateVerify. Then the server decides.
#[test]
fn a_client_without_a_suitable_certificate_sends_an_empty_list() {
    const ECDSA_SHA1: u16 = 0x0203;
    const RSA_PKCS1_SHA256: u16 = 0x0401;
    const ECDSA_SECP521R1_SHA512: u16 = 0x0603;
    const RSA_SIGN: u8 = 1;
    const ECDSA_SIGN: u8 = 64;
    let ours = ECDSA_SECP256R1_SHA256;
    for (types, requested, is_suitable) in [
        (&[ECDSA_SIGN][..], ours, true),
        (&[RSA_SIGN, ECDSA_SIGN], ours, true),
        (&[RSA_SIGN], ours, false),
        (&[ECDSA_SIGN], ECDSA_SHA1, false),
        (&[ECDSA_SIGN], RSA_PKCS1_SHA256, false),
        (&[ECDSA_SIGN], ECDSA_SECP521R1_SHA512, false),
    ] {
        for suite in suites().filter(|suite| !PSK_SUITES.contains(suite)) {
            let mut peer = honest_with(suite);
            peer.requested = vec![requested];
            let request = Part::Message(CERTIFICATE_REQUEST);
            let peer = peer.alter(request, |body| {
                body.splice(..2, with_len::<1>(types));
            });
            let mut session = Session::accept(peer, with_certificate(any_chain(), true));
            assert_connected(&mut session);
            // The numbers of its messages show what it sent. ClientHello has 0.
            let sent = |kind, number| {
                let header = [kind, 0, 0, 3, 0, number, 0, 0, 0, 0, 0, 3, 0, 0, 0];
                session.transcript.windows(15).any(|bytes| bytes == header)
            };
            assert_eq!(
                sent(CERTIFICATE, 1),
                !is_suitable,
                "{types:?}, {requested:04x}"
            );
            let finished = if is_suitable { 4 } else { 3 };
            let finished = [FINISHED, 0, 0, 12, 0, finished, 0, 0, 0, 0, 0, 12];
            let mut messages = session.transcript.windows(12);
            assert!(
                messages.any(|bytes| bytes == finished),
                "{types:?}, {requested:04x}"
            );
        }
    }
}

#[test]
fn neither_side_takes_an_extension_twice() {
    for start in SIDES {
        let mut peer = honest();
        peer.more_extensions = vec![(EXTENDED_MASTER_SECRET, vec![])];
        assert!(!start(peer).subject.connected);
    }

    // RFC 5246, section 7.4.1.4: also of a type that the server does not know.
    let unknown = (0xfafa, vec![7]);
    let listed = (SIGNATURE_ALGORITHMS_CERT, vec![0, 2, 4, 3]);
    for (extension, other) in [(&listed, &unknown), (&unknown, &listed)] {
        for count in [1, 2] {
            let mut peer = honest();
            peer.more_extensions = vec![extension.clone(); count];
            peer.more_extensions.insert(1, other.clone());
            assert_eq!(server(peer).subject.connected, count == 1);
        }
    }

    let versions = (SUPPORTED_VERSIONS, vec![2, 0xfe, 0xfd]);
    for new in [Dtls::new_12, Dtls::new_auto] {
        for count in [1, 2] {
            let now = Instant::now();
            let certificate = generate_self_signed_certificate().expect("certificate");
            let config = Arc::new(config().build().expect("config"));
            let subject = Subject::new(
                new(config, certificate, now).expect("a certificate"),
                false,
                now,
            );
            let mut peer = honest();
            peer.more_extensions = vec![versions.clone(); count];
            let session = Session::connect(peer, subject);
            assert_eq!(session.subject.connected, count == 1);
        }
    }
}

/// AES-GCM shows the key of its MAC when a nonce is used again. So the nonce is the epoch and the number
/// (RFC 5288, section 3, and RFC 6655, section 3), or made from them (RFC 7905, section 2).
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
        // The epoch and the number, and for some the same behind the header, as the nonce.
        let has_nonce = ![
            ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
            ECDHE_PSK_CHACHA20_POLY1305_SHA256,
        ]
        .contains(&suite);
        let places = [3..11, RECORD_HEADER..RECORD_HEADER + 8];
        for place in places.into_iter().take(1 + usize::from(has_nonce)) {
            let of = |record: &Vec<u8>| record[place.clone()].to_vec();
            let numbers: Vec<_> = protected.iter().map(of).collect();
            let expected = (0..protected.len() as u64).map(|seq| (1 << 48 | seq).to_be_bytes());
            assert_eq!(numbers, expected.collect::<Vec<_>>());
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

/// Whenever it comes, with the number that Finished has.
#[test]
fn a_plaintext_finished_from_before_there_are_keys_does_no_harm() {
    let forged = || record(HANDSHAKE, 0, 90, &message(FINISHED, 4, &[0; 12]));
    let of_server = [SERVER_HELLO, CERTIFICATE, SERVER_HELLO_DONE].map(Part::Message);
    let of_client = [CERTIFICATE, CLIENT_KEY_EXCHANGE, CERTIFICATE_VERIFY].map(Part::Message);
    assert_eq!((FINISHED_SEQ_OF_SERVER, FINISHED_SEQ_OF_CLIENT), (4, 4));
    for (start, parts) in [(client as fn(_) -> _, of_server), (server, of_client)] {
        for before in parts.into_iter().chain([Part::ChangeCipherSpec]) {
            let mut peer = honest();
            peer.forged = vec![(before, forged())];
            let session: Session = start(peer);
            assert_eq!(session.subject.error, None, "before {before:?}");
            assert!(session.subject.connected, "before {before:?}");
        }
    }
}

/// Somebody else may have sent it, so the one of the peer counts.
#[test]
fn a_plaintext_message_that_cannot_be_read_makes_way_for_the_real_one() {
    let of_server = [
        SERVER_HELLO,
        CERTIFICATE,
        SERVER_KEY_EXCHANGE,
        SERVER_HELLO_DONE,
    ];
    let of_client = [
        CLIENT_HELLO,
        CERTIFICATE,
        CLIENT_KEY_EXCHANGE,
        CERTIFICATE_VERIFY,
    ];
    for (start, kinds) in [(client as fn(_) -> _, of_server), (server, of_client)] {
        for (seq, kind) in (0..).zip(kinds) {
            let mut peer = honest();
            let forged = record(HANDSHAKE, 0, 90, &message(kind, seq, &[1]));
            peer.forged = vec![(Part::Message(kind), forged)];
            let session: Session = start(peer);
            assert_eq!(session.subject.error, None, "message {kind}");
            assert!(session.subject.connected, "message {kind}");
        }
    }
}

/// RFC 6347, section 4.1.2.7. One record has bytes 5 to 25 of a message with 10, and the others are cut
/// short, in the header of the message or in its body.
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

/// Anyone can have sent it (RFC 6347, section 4.1.2.7). The application still sees it.
#[test]
fn a_fatal_alert_in_plaintext_ends_no_handshake() {
    let of_server = [
        SERVER_HELLO,
        CERTIFICATE,
        SERVER_KEY_EXCHANGE,
        SERVER_HELLO_DONE,
        FINISHED,
    ];
    let of_client = [
        CLIENT_HELLO,
        CERTIFICATE,
        CLIENT_KEY_EXCHANGE,
        CERTIFICATE_VERIFY,
        FINISHED,
    ];
    for (start, kinds) in [(client as fn(_) -> _, of_server), (server, of_client)] {
        for before in kinds
            .map(Part::Message)
            .into_iter()
            .chain([Part::ChangeCipherSpec])
        {
            let mut peer = honest();
            peer.forged = vec![(before, record(ALERT, 0, 90, &[2, 40]))];
            let mut session: Session = start(peer);
            assert_connected(&mut session);
            let alert = session.subject.dtls.poll_alert().expect("the alert");
            assert_eq!((alert.level(), alert.description()), (2, 40));
            assert!(!alert.is_protected());
        }
    }
}

#[test]
fn a_verify_request_after_the_server_hello_changes_nothing() {
    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xff, 1, 7]);
    for before in [
        Part::Message(CERTIFICATE),
        Part::Message(SERVER_KEY_EXCHANGE),
        Part::Message(SERVER_HELLO_DONE),
        Part::ChangeCipherSpec,
        Part::Message(FINISHED),
    ] {
        for number in 0..6 {
            let mut request = request.clone();
            request[5] = number;
            let mut peer = honest();
            peer.forged = vec![(before, record(HANDSHAKE, 0, 90, &request))];
            assert_connected(&mut client(peer));
        }
    }
}

/// Nobody can tell who sent it. Only the newest is kept, so it takes no place that ChangeCipherSpec needs.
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
    // Both sides show a certificate, as SRTP needs.
    peer.requested = vec![ECDSA_SECP256R1_SHA256];
    peer.more_extensions = vec![(USE_SRTP, SRTP_WITH_AES_128_GCM.to_vec())];
    let session = Session::accept(peer, with_certificate(srtp, true));
    let gcm = SrtpProfile::AEAD_AES_128_GCM;
    assert_refused_for(
        &session,
        SecurityError::ServerSelectedDisallowedSrtpProfile(gcm),
    );

    // The algorithm comes after the curve and the public key: SHA-1 in place of SHA-256.
    let sha1 = |body: &mut Vec<u8>| body[4 + 65] = 2;
    let session = client(honest().alter(Part::Message(SERVER_KEY_EXCHANGE), sha1));
    assert_refused_for(&session, CryptoError::SignatureAlgorithmNotOfferedByClient);
}

/// RFC 5246, sections 7.4.1.2 and 7.4.1.3: the time, and 28 bytes of which no part comes again.
#[test]
fn each_random_is_a_new_one() {
    let seconds = || {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        since.expect("a time").as_secs()
    };
    let mut seen = Vec::new();
    let begin = seconds();
    for (start, is_client) in [(client as fn(_) -> _, true), (server, false)] {
        for _ in 0..2 {
            let session: Session = start(honest());
            assert!(session.subject.connected);
            let first = &session.transcript[..];
            let len = usize::from(u16::from_be_bytes([first[2], first[3]]));
            let second = &first[MESSAGE_HEADER + len..];
            assert_eq!((first[0], second[0]), (CLIENT_HELLO, SERVER_HELLO));
            // It comes after the version.
            let [first, second] = [first, second].map(|m| &m[MESSAGE_HEADER + 2..][..32]);
            assert_ne!(first[4..], second[4..]);
            let ours = if is_client { first } else { second };
            let (time, random) = ours.split_first_chunk().expect("the time");
            let time = u64::from(u32::from_be_bytes(*time));
            // Both clocks have parts of a second.
            assert!((begin - 1..=seconds() + 1).contains(&time), "{time}");
            seen.extend(random.as_chunks::<4>().0.to_vec());
        }
    }
    let parts = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!((parts, seen.len()), (4 * 7, 4 * 7));
}

/// RFC 5246, section 7.2.1, and RFC 6347, section 4.1.2.7: anybody can have sent a close_notify that is not
/// protected. Before there are keys the application can have it count: then it is answered, and nothing follows.
#[test]
fn a_close_notify_in_plaintext_closes_a_handshake_only_if_that_is_wanted() {
    for ignored in [true, false] {
        for (is_client, before) in [
            (true, SERVER_HELLO),
            (true, CERTIFICATE),
            (true, FINISHED),
            (false, CLIENT_KEY_EXCHANGE),
            (false, FINISHED),
        ] {
            let mut peer = honest();
            peer.forged = vec![(Part::Message(before), record(ALERT, 0, 90, &[1, 0]))];
            let config = config().ignore_unprotected_alerts(ignored);
            let subject = with_certificate(config, is_client);
            let mut session = match is_client {
                true => Session::accept(peer, subject),
                false => Session::connect(peer, subject),
            };
            // Behind the ChangeCipherSpec of the peer there are keys.
            if ignored || before == FINISHED {
                assert_connected(&mut session);
                assert_eq!(session.alerts(), []);
                continue;
            }
            assert_eq!(session.alerts(), [(0, vec![1, 0])]);
            let subject = &mut session.subject;
            assert!(!subject.connected && subject.dtls.is_closed());
            assert_eq!(subject.error, None);
            let hello = record(HANDSHAKE, 0, 91, &message(CLIENT_HELLO, 0, &[7; 60]));
            assert_eq!(subject.dtls.handle_packet(&hello), Ok(()));
            subject.wait();
            assert!(subject.take().is_empty());
        }
    }
}

/// RFC 6347, section 4.2.1: it only comes before the ServerHello.
#[test]
fn a_verify_request_after_the_hello_of_the_server_is_ignored() {
    let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xff, 1, 7]);
    for before in [CERTIFICATE, SERVER_HELLO_DONE, FINISHED] {
        let mut peer = honest();
        peer.forged = vec![(Part::Message(before), record(HANDSHAKE, 0, 90, &request))];
        assert_connected(&mut client(peer));
    }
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
    assert_refused(&server(compression));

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

/// If another one comes in its place, that ends the handshake (RFC 5246, section 7.4).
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
            // Nothing comes in the flight after the others, or only what the keys protect.
            if [CERTIFICATE, SERVER_KEY_EXCHANGE, CLIENT_KEY_EXCHANGE].contains(&kind) {
                assert_refused_for(&session, Error::UnexpectedMessage(HandshakeOutOfOrder));
            }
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
            // Nor is it read as one of the epoch that there is.
            let mut record = session.ours().seal(APPLICATION_DATA, 9, b"data");
            record[3..5].copy_from_slice(&epoch.to_be_bytes());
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

/// RFC 5246, section 6.2.1. One that is too long gets a record_overflow alert.
#[test]
fn a_record_has_at_most_2_14_bytes_of_content() {
    let most = vec![b'x'; 1 << 14];
    let more = vec![b'x'; most.len() + 1];
    for start in SIDES {
        for suite in suites() {
            let mut session = start(honest_with(suite));
            session.give(APPLICATION_DATA, 0, &more);
            session.give(APPLICATION_DATA, 1, &most);
            assert_eq!(session.subject.data, [&most[..]]);

            let sent = session.subject.dtls.send_application_data(&more);
            assert_eq!(sent, Err(Error::RecordTooLarge));
            session.subject.send(&most);
            let opened = session.opened();
            assert_eq!(opened.last(), Some(&most), "{suite:04x}");
            assert!(!opened.contains(&more));

            session.give(APPLICATION_DATA, 1, &more);
            assert_eq!(session.subject.data, [&most[..]], "{suite:04x}");
            assert_eq!(session.subject.error, Some(RecordOverflow.into()));
            assert_eq!(session.alerts().last(), Some(&(1, vec![2, 22])));
        }
    }
}

/// It is not sent later either.
#[test]
fn too_much_data_for_a_record_is_refused_before_there_is_a_session() {
    for is_client in [true, false] {
        let mut subject = with_psk(config(), is_client);
        let more = vec![b'x'; (1 << 14) + 1];
        let sent = subject.dtls.send_application_data(&more);
        assert_eq!(sent, Err(Error::RecordTooLarge));
        assert!(subject.dtls.send_application_data(&more[1..]).is_ok());
    }
}

/// RFC 6347, section 4.1: the version is that of the session. What is authenticated has the right one, so
/// the header is compared. That is no failure to authenticate.
#[test]
fn a_protected_record_of_another_version_is_dropped() {
    let config = || config().authentication_failure_limit(0);
    for is_client in [true, false] {
        for suite in suites() {
            let peer = honest_with(suite);
            let subject = new(&peer, config(), is_client);
            let mut session = match is_client {
                true => Session::accept(peer, subject),
                false => Session::connect(peer, subject),
            };
            let record = session.record(APPLICATION_DATA, 1, b"data");
            for version in [[0xfe, 0xff], [0xfe, 0xfc], [0x03, 0x03]] {
                let mut other = record.clone();
                other[1..3].copy_from_slice(&version);
                session.subject.give(&other);
                assert!(session.subject.data.is_empty(), "{version:x?}");
                assert_eq!(session.subject.error, None);
            }
            session.subject.give(&record);
            assert_eq!(session.subject.data, [b"data"]);
        }
    }
}

/// Nothing vouches for a number in plaintext, so none keeps out those that are lower.
#[test]
fn a_plaintext_record_with_the_highest_number_changes_nothing() {
    const LAST: u64 = (1 << 48) - 1;
    let forged = record(ALERT, 0, LAST, &[1, 90]);
    for (start, first) in [
        (client as fn(Peer) -> Session, SERVER_HELLO),
        (server, CLIENT_HELLO),
    ] {
        let mut peer = honest();
        peer.forged = vec![(Part::Message(first), forged.clone())];
        assert_connected(&mut start(peer));
    }
}

/// RFC 6347, section 4.1.2.7: the session ends when more records than the limit do not authenticate, and
/// the peer is told.
#[test]
fn the_session_ends_after_too_many_forged_records() {
    for limit in [0, 5] {
        ends_after_forged_records(limit);
    }
}

fn ends_after_forged_records(limit: usize) {
    let config = || config().authentication_failure_limit(limit as u64);
    for is_client in [true, false] {
        for suite in suites() {
            let peer = honest_with(suite);
            let subject = new(&peer, config(), is_client);
            let mut session = match is_client {
                true => Session::accept(peer, subject),
                false => Session::connect(peer, subject),
            };
            let mut forged = session.record(APPLICATION_DATA, 1, b"data");
            damage(&mut forged);
            let repeated = session.record(APPLICATION_DATA, 1, b"first");
            session.subject.give(&repeated);
            // Neither of these counts: it came before, or nothing protects it.
            let mut changed = repeated.clone();
            damage(&mut changed);
            for _ in 0..2 * limit {
                session.subject.give(&changed);
                session.subject.give(&record(HANDSHAKE, 0, 90, &[0; 40]));
            }
            // Those that authenticate do not set the number back.
            for _ in 0..limit {
                session.subject.give(&forged);
                session.give(APPLICATION_DATA, 1, b"good");
            }
            assert_eq!(session.subject.data.len(), 1 + limit, "{suite:04x}");
            assert_eq!(session.subject.error, None);

            session.subject.give(&forged);
            let error = SecurityError::AuthenticationFailureLimit;
            assert_eq!(session.subject.error, Some(error.into()));
            let bad_record_mac = [2, 20];
            assert_eq!(session.opened().last(), Some(&bad_record_mac.to_vec()));
            session.give(APPLICATION_DATA, 1, b"late");
            assert_eq!(session.subject.data.len(), 1 + limit);
            let sent = session.subject.dtls.send_application_data(b"late");
            assert_eq!(sent, Err(Error::ConnectionClosed));
        }
    }
}

/// Nothing that a server sends is protected before its ChangeCipherSpec (RFC 5246, section 7.1).
#[test]
fn a_server_that_ends_before_its_finished_says_so_in_plaintext() {
    for suite in suites() {
        let mut peer = honest_with(suite);
        let forged = record(HANDSHAKE, 1, 0, &[0; 64]);
        peer.forged = vec![(Part::Message(FINISHED), forged)];
        let server = new(&peer, config().authentication_failure_limit(0), false);
        let mut session = Session::connect(peer, server);
        let error = SecurityError::AuthenticationFailureLimit;
        assert_eq!(session.subject.error, Some(error.into()));
        assert!(session.opened().is_empty(), "{suite:04x}");
        let last = session.received.last().expect("an alert");
        let bad_record_mac = record(ALERT, 0, seq(last), &[2, 20]);
        assert_eq!(*last, bad_record_mac);
    }
}

/// The client can only read the answer once it has the Finished of the server. A handshake that ends is
/// no data that waits (RFC 5246, section 7.2.1). Before the Finished of the client, the handshake is closed at once.
#[test]
fn a_server_sends_its_finished_before_it_answers_close_notify() {
    for suite in suites() {
        let mut peer = honest_with(suite);
        peer.close = Some(Close::AfterFinished);
        let mut session = server(peer);
        assert!(session.subject.close_notify, "{suite:04x}");
        let opened = session.opened();
        let kinds: Vec<_> = opened.iter().map(|content| content[0]).collect();
        assert_eq!(kinds, [FINISHED, 1], "{suite:04x}");
        let last = session.received.iter().rposition(|record| record[4] == 0);
        assert_eq!(
            session.received[last.expect("a record")][0],
            CHANGE_CIPHER_SPEC
        );

        let mut peer = honest_with(suite);
        peer.close = Some(Close::BeforeFinished);
        let mut session = server(peer);
        assert!(session.subject.close_notify && !session.subject.connected);
        assert!(session.opened().is_empty(), "{suite:04x}");
        assert_eq!(session.alerts(), [(0, vec![1, 0])]);
    }
}

/// RFC 6347, section 4.1: data is only in records of an epoch with keys.
#[test]
fn data_in_plaintext_is_dropped_during_the_handshake() {
    for start in SIDES {
        let mut peer = honest();
        let data = record(APPLICATION_DATA, 0, 90, b"plaintext");
        peer.forged = vec![(Part::ChangeCipherSpec, data)];
        assert_connected(&mut start(peer));
    }
}

#[test]
fn nothing_in_plaintext_counts_after_the_handshake() {
    // Alerts that are not protected can only count before there are keys.
    let config = || config().ignore_unprotected_alerts(false);
    let client = Session::accept(honest(), with_certificate(config(), true));
    let server = Session::connect(honest(), with_certificate(config(), false));
    for mut session in [client, server] {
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

/// RFC 5246, section 7.4.9: it is of all messages before it, so the endpoint hashes them when Finished
/// has come. No other record leads to that.
#[test]
fn the_finished_to_expect_is_computed_once_when_finished_has_come() {
    for is_client in [false, true] {
        let counting = CountingHashes::new();
        let config = config().with_crypto_provider(counting.provider());
        let subject = with_psk(config, is_client);
        let mut peer = honest_psk();
        peer.without_messages = vec![FINISHED];
        let mut session = match is_client {
            true => Session::accept(peer, subject),
            false => Session::connect(peer, subject),
        };
        // The next number of the peer: after ServerHello, ServerKeyExchange and ServerHelloDone, or after
        // ClientHello and ClientKeyExchange.
        let next = if is_client { 3 } else { 2 };

        let before = counting.count();
        let others = [
            record(HANDSHAKE, 0, 90, &[]),
            record(CHANGE_CIPHER_SPEC, 0, 91, &[1]),
            record(ALERT, 0, 92, &[1, 90]),
            session.record(HANDSHAKE, 1, &message(FINISHED, next + 2, &[0; 12])),
        ];
        session.subject.give(&others.concat().repeat(20));
        assert_eq!(session.subject.error, None);
        assert_eq!(counting.count(), before);

        session.give(HANDSHAKE, 1, &message(FINISHED, next, &[0; 12]));
        assert!(session.subject.error.is_some());
        assert_eq!(counting.count(), before + 1);
    }
}

/// RFC 5246, section 7.4.8: it is of all messages before it. No other record leads to a hash of them.
#[test]
fn the_hash_of_what_a_client_signs_is_computed_once() {
    let counting = CountingHashes::new();
    let config = config().with_crypto_provider(counting.provider());
    let mut peer = honest();
    peer.without_messages = vec![CERTIFICATE_VERIFY, FINISHED];
    let mut session = Session::connect(peer, with_certificate(config, false));
    let before = counting.count();
    let others = [
        record(HANDSHAKE, 0, 90, &[]),
        record(CHANGE_CIPHER_SPEC, 0, 91, &[1]),
        // Not the next one: that is 3, after ClientHello, Certificate and ClientKeyExchange.
        record(
            HANDSHAKE,
            0,
            92,
            &message(CERTIFICATE_VERIFY, 4, &[4, 3, 0, 1, 0]),
        ),
    ];
    session.subject.give(&others.concat().repeat(20));
    assert_eq!(session.subject.error, None);
    assert_eq!(counting.count(), before);

    let forged = message(CERTIFICATE_VERIFY, 3, &[4, 3, 0, 1, 0]);
    session.give(HANDSHAKE, 0, &forged);
    assert!(session.subject.error.is_some());
    // SHA-256 and SHA-384, as only the message says which
    assert_eq!(counting.count(), before + 2);
}

#[test]
fn data_that_the_application_does_not_take_has_a_limit() {
    let config = config().max_queue_rx(3);
    let mut session = Session::connect(honest_psk(), with_psk(config, false));
    let datagram: Vec<_> = (0..5)
        .flat_map(|i| session.record(APPLICATION_DATA, 1, &[i]))
        .collect();
    session.subject.give(&datagram);
    assert_eq!(session.subject.data, [[0], [1], [2]]);
}

/// Only alerts that are not protected do not count.
#[test]
fn protected_alerts_count_as_what_a_peer_has_sent() {
    let config = config().max_handshake_bytes(3000);
    let mut peer = honest_psk();
    peer.without_messages = vec![FINISHED];
    let mut session = Session::connect(peer, with_psk(config, false));
    let warning = [1, 90];
    for _ in 0..100 {
        session.give(ALERT, 1, &warning);
    }
    // It has read all that it may, so a fatal one is not read.
    session.give(ALERT, 1, &[2, 40]);
    assert_eq!(session.subject.error, None);
}
