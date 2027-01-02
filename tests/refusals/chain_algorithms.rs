//! What dtls-rs says that it takes in the chain of the peer (RFC 8446, section 4.2.3, and RFC 5246, sections
//! 7.4.1.4.1 and 7.4.4), and what the peer may still sign its messages with.

use std::sync::Arc;
use std::time::Instant;

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{Dtls12CipherSuite, NamedGroup, SignatureScheme};
use dtls::{Config, ConfigBuilder, ConfigError, Credentials, CryptoError, Dtls, DtlsCertificate};
use dtls::{Error, PeerRejected, PeerVerifier, SecurityError};

use crate::peer::*;

const RSA_PKCS1_SHA1: u16 = 0x0201;
const RSA_PKCS1_SHA256: u16 = 0x0401;
const RSA_PKCS1_SHA512: u16 = 0x0601;
const ECDSA_SECP521R1_SHA512: u16 = 0x0603;
const RSA_PSS_RSAE_SHA256: u16 = 0x0804;

const OURS: [u16; 2] = [ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384];

/// One of each kind: one that is ours, those that may also be in `signature_algorithms`, and those that may not.
const CHAIN: [u16; 5] = [
    RSA_PSS_RSAE_SHA256,
    RSA_PKCS1_SHA512,
    ECDSA_SECP384R1_SHA384,
    ECDSA_SECP521R1_SHA512,
    RSA_PKCS1_SHA256,
];
/// The one with SHA-1 is only for certificates (RFC 9155, sections 2 and 3).
const CHAIN_WITH_SHA1: [u16; 3] = [ECDSA_SECP256R1_SHA256, RSA_PKCS1_SHA256, RSA_PKCS1_SHA1];
const WITH_RSA: [u16; 4] = [
    ECDSA_SECP256R1_SHA256,
    ECDSA_SECP384R1_SHA384,
    RSA_PKCS1_SHA512,
    RSA_PKCS1_SHA256,
];

/// The content of `signature_algorithms`, and of `signature_algorithms_cert`.
type Lists = (Vec<u16>, Option<Vec<u16>>);

type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, Error>;

struct TrustAll(Option<Vec<SignatureScheme>>);

impl PeerVerifier for TrustAll {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }

    fn verify_raw_public_key(&self, _: &[u8]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }

    fn chain_signature_algorithms(&self) -> Option<&[SignatureScheme]> {
        self.0.as_deref()
    }
}

fn schemes(algorithms: &[u16]) -> Vec<SignatureScheme> {
    let algorithms = algorithms.iter().copied();
    algorithms.map(SignatureScheme::from_u16).collect()
}

fn config(listed: Option<&[u16]>) -> ConfigBuilder {
    let config = Config::builder()
        .use_server_cookie(false)
        .kx_groups(&[NamedGroup::Secp256r1]);
    match listed {
        Some(listed) => config.with_chain_signature_algorithms(&schemes(listed)),
        None => config,
    }
}

fn subject(new: New, listed: Option<&[u16]>, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Arc::new(config(listed).build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    Subject::new(
        new(config, certificate, now).expect("a certificate"),
        is_client,
        now,
    )
}

/// One of DTLS 1.2 that has a verifier. The first list is that of the config.
fn with_verifier(
    listed: Option<&[u16]>,
    of_verifier: Option<&[u16]>,
    is_client: bool,
) -> Result<Subject, Error> {
    let now = Instant::now();
    let config = Arc::new(config(listed).build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let verifier = Arc::new(TrustAll(of_verifier.map(schemes)));
    let credentials = Credentials::new(verifier).with_certificate(certificate);
    let dtls = Dtls::new_12_with_credentials(config, credentials, now)?;
    Ok(Subject::new(dtls, is_client, now))
}

fn peer_of_12() -> Peer {
    dtls12::peer(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256, None)
}

fn peer_of_13() -> Peer {
    dtls13::peer(dtls13::AES_128_GCM_SHA256)
}

/// Read a list of 16-bit numbers, with its length in front.
fn numbers(data: &[u8]) -> Vec<u16> {
    let (length, list) = data.split_first_chunk().expect("a length");
    assert_eq!(usize::from(u16::from_be_bytes(*length)), list.len());
    let (list, rest) = list.as_chunks();
    assert!(rest.is_empty());
    list.iter().map(|one| u16::from_be_bytes(*one)).collect()
}

fn lists_of_hello(hello: &Hello) -> Lists {
    let of = |kind| hello.extension(kind).map(numbers);
    let signed = of(SIGNATURE_ALGORITHMS).expect("signature_algorithms");
    (signed, of(SIGNATURE_ALGORITHMS_CERT))
}

/// The body of the first message of this type that either side sent. The header of a message is shorter in the
/// transcript of DTLS 1.3.
fn message(mut transcript: &[u8], header: usize, kind: u8) -> Vec<u8> {
    loop {
        let len = u32::from_be_bytes([0, transcript[1], transcript[2], transcript[3]]);
        let (message, rest) = transcript.split_at(header + len as usize);
        if message[0] == kind {
            return message[header..].to_vec();
        }
        transcript = rest;
    }
}

/// What a server lists in the CertificateRequest of DTLS 1.2, behind its types of certificates.
fn requested_of_12(client: Peer, server: Subject) -> Vec<u16> {
    let session = dtls12::Session::connect(client, server);
    assert!(session.subject.connected, "{:?}", session.subject.error);
    let body = message(&session.transcript, MESSAGE_HEADER, CERTIFICATE_REQUEST);
    // Only ecdsa_sign, so that a client does not sign with an RSA key, and any authority
    assert_eq!(body[..2], [1, 64]);
    assert_eq!(body[body.len() - 2..], [0, 0]);
    numbers(&body[2..body.len() - 2])
}

/// The same for DTLS 1.3, where it has extensions.
fn requested_of_13(server: Subject) -> Lists {
    let session = dtls13::Session::connect(peer_of_13(), server);
    assert!(session.subject.connected, "{:?}", session.subject.error);
    let body = message(&session.transcript, 4, CERTIFICATE_REQUEST);
    assert_eq!(body[0], 0, "no context");
    lists_of_hello(&Hello {
        random: Vec::new(),
        session_id: Vec::new(),
        suite: 0,
        extensions: Hello::parse_extensions(&body[1..]),
    })
}

fn lists_of_client(client: Subject, is_12: bool) -> Lists {
    let transcript = match is_12 {
        true => {
            let session = dtls12::Session::accept(peer_of_12(), client);
            assert!(session.subject.connected, "{:?}", session.subject.error);
            message(&session.transcript, MESSAGE_HEADER, CLIENT_HELLO)
        }
        false => {
            let session = dtls13::Session::accept(peer_of_13(), client);
            assert!(session.subject.connected, "{:?}", session.subject.error);
            message(&session.transcript, 4, CLIENT_HELLO)
        }
    };
    lists_of_hello(&Hello::parse(&transcript, true))
}

#[test]
fn a_client_says_what_it_takes_in_a_chain() {
    let not_told = (OURS.to_vec(), None);
    let without_rsa = &CHAIN[2..4];
    let with_rsa = [&OURS[..], &[RSA_PKCS1_SHA256]].concat();
    for (listed, expected) in [
        (None, not_told.clone()),
        // The same for both, so there is nothing to add.
        (Some(&OURS[..]), not_told),
        (Some(&CHAIN), (WITH_RSA.to_vec(), Some(CHAIN.to_vec()))),
        (
            Some(without_rsa),
            (OURS.to_vec(), Some(without_rsa.to_vec())),
        ),
        (
            Some(&CHAIN_WITH_SHA1),
            (with_rsa.clone(), Some(CHAIN_WITH_SHA1.to_vec())),
        ),
        (Some(&OURS[..1]), (OURS.to_vec(), Some(OURS[..1].to_vec()))),
    ] {
        for (new, is_12) in [
            (Dtls::new_12 as New, true),
            (Dtls::new_13, false),
            (Dtls::new_auto, true),
            (Dtls::new_auto, false),
        ] {
            let lists = lists_of_client(subject(new, listed, true), is_12);
            assert_eq!(lists, expected, "{listed:x?}, DTLS 1.2 {is_12}");
        }
        let client = with_verifier(listed, None, true).expect("credentials");
        assert_eq!(lists_of_client(client, true), expected, "{listed:x?}");
    }
}

#[test]
fn a_server_says_what_it_takes_in_a_chain() {
    for (listed, in_12, in_13) in [
        (None, OURS.to_vec(), (OURS.to_vec(), None)),
        (
            Some(&CHAIN[..]),
            WITH_RSA.to_vec(),
            (OURS.to_vec(), Some(CHAIN.to_vec())),
        ),
        (
            Some(&CHAIN_WITH_SHA1),
            [&OURS[..], &[RSA_PKCS1_SHA256]].concat(),
            (OURS.to_vec(), Some(CHAIN_WITH_SHA1.to_vec())),
        ),
    ] {
        for new in [Dtls::new_12 as New, Dtls::new_auto] {
            let requested = requested_of_12(peer_of_12(), subject(new, listed, false));
            assert_eq!(requested, in_12);
        }
        let server = with_verifier(listed, None, false).expect("credentials");
        assert_eq!(requested_of_12(peer_of_12(), server), in_12);
        for new in [Dtls::new_13 as New, Dtls::new_auto] {
            assert_eq!(requested_of_13(subject(new, listed, false)), in_13);
        }
    }
}

/// As with the name of a server, only one of the two counts.
#[test]
fn the_list_of_the_verifier_goes_before_that_of_the_config() {
    let rsa = [RSA_PKCS1_SHA256];
    let with_rsa = [&OURS[..], &rsa].concat();
    for (of_verifier, in_messages, in_chain) in [
        (&rsa[..], with_rsa, Some(rsa.to_vec())),
        // It takes no more than the messages have, whatever the config says.
        (&OURS, OURS.to_vec(), None),
    ] {
        let end = |is_client| with_verifier(Some(&CHAIN), Some(of_verifier), is_client);
        let client = end(true).expect("credentials");
        let expected = (in_messages.clone(), in_chain);
        assert_eq!(lists_of_client(client, true), expected);
        let server = end(false).expect("credentials");
        assert_eq!(requested_of_12(peer_of_12(), server), in_messages);
    }
}

/// The unit tests of the list have more that are wrong.
#[test]
fn a_list_that_cannot_be_sent_is_refused_at_once() {
    let twice = [RSA_PKCS1_SHA256, RSA_PKCS1_SHA256];
    for wrong in [&[][..], &twice] {
        let error = Error::from(ConfigError::InvalidChainSignatureAlgorithms);
        let config = config(Some(wrong)).build();
        assert_eq!(config.err(), Some(error.clone()));
        assert_eq!(with_verifier(None, Some(wrong), true).err(), Some(error));
    }
}

/// RFC 7250, section 3: a raw public key has no chain.
#[test]
fn who_takes_only_raw_public_keys_says_nothing_of_a_chain() {
    let now = Instant::now();
    let identity = Identity::new();
    let config = Arc::new(config(Some(&CHAIN)).build().expect("config"));
    let credentials = Credentials::new(Arc::new(TrustAll(None)))
        .with_raw_public_key(identity.public_key(), identity.private_key.clone());
    let new = || {
        let credentials = credentials.clone();
        Dtls::new_12_with_credentials(config.clone(), credentials, now).expect("credentials")
    };
    let mut client = Subject::new(new(), true, now);
    let mut server = Subject::new(new(), false, now);
    let (mut from_client, mut from_server) = (Vec::new(), Vec::new());
    while !(client.connected && server.connected) {
        let (ours, theirs) = (client.take(), server.take());
        assert!(!ours.is_empty() || !theirs.is_empty(), "nothing more");
        ours.iter().for_each(|datagram| server.give(datagram));
        theirs.iter().for_each(|datagram| client.give(datagram));
        from_client.extend(ours);
        from_server.extend(theirs);
    }
    let hello = &from_client[0][RECORD_HEADER + MESSAGE_HEADER..];
    let lists = lists_of_hello(&Hello::parse(hello, true));
    assert_eq!(lists, (OURS.to_vec(), None));

    // ecdsa_sign, our two, and any authority
    let request = [&[1, 64, 0, 4, 4, 3, 5, 3, 0, 0][..]].concat();
    let flight = from_server.concat();
    assert!(flight.windows(request.len()).any(|part| part == request));
}

/// What is only for a chain is not for the messages of the peer, also where one list has both.
#[test]
fn the_peer_cannot_sign_its_messages_with_what_is_only_for_a_chain() {
    let [client, server] = [true, false];
    for scheme in CHAIN.into_iter().filter(|scheme| !OURS.contains(scheme)) {
        let relabel = move |at: usize, body: &mut Vec<u8>| {
            body[at..at + 2].copy_from_slice(&scheme.to_be_bytes());
        };
        for new in [Dtls::new_12 as New, Dtls::new_auto] {
            let peer = peer_of_12().alter(Part::Message(SERVER_KEY_EXCHANGE), move |body| {
                // After the type of the curve, the curve and the key share
                relabel(4 + usize::from(body[3]), body);
            });
            let session = dtls12::Session::accept(peer, subject(new, Some(&CHAIN), client));
            assert!(!session.subject.connected, "{scheme:04x}");
            let error = session.subject.error;
            let expected = CryptoError::SignatureAlgorithmNotOfferedByClient;
            assert_eq!(error, Some(expected.into()), "{scheme:04x}");

            let change = move |body: &mut Vec<u8>| relabel(0, body);
            let peer = peer_of_12().alter(Part::Message(CERTIFICATE_VERIFY), change);
            let session = dtls12::Session::connect(peer, subject(new, Some(&CHAIN), server));
            assert!(!session.subject.connected, "{scheme:04x}");
            let error = session.subject.error;
            let expected = CryptoError::SignatureAlgorithmNotRequested;
            assert_eq!(error, Some(expected.into()), "{scheme:04x}");
        }
        for new in [Dtls::new_13 as New, Dtls::new_auto] {
            let peer = || {
                let change = move |body: &mut Vec<u8>| relabel(0, body);
                peer_of_13().alter(Part::Message(CERTIFICATE_VERIFY), change)
            };
            for session in [
                dtls13::Session::accept(peer(), subject(new, Some(&CHAIN), client)),
                dtls13::Session::connect(peer(), subject(new, Some(&CHAIN), server)),
            ] {
                assert!(!session.subject.connected, "{scheme:04x}");
                let scheme = SignatureScheme::from_u16(scheme);
                let expected = SecurityError::SignatureSchemeNotOffered(scheme);
                assert_eq!(session.subject.error, Some(expected.into()));
            }
        }
    }
}

/// RFC 9155, sections 4 and 5: a signature with MD5 or SHA-1 ends the handshake with illegal_parameter, also
/// if the list for the chain has SHA-1.
#[test]
fn a_message_with_an_old_hash_is_refused() {
    let [client, server] = [true, false];
    for scheme in [0x0101_u16, 0x0103, 0x0201, 0x0203] {
        let relabel = move |at: usize, body: &mut Vec<u8>| {
            body[at..at + 2].copy_from_slice(&scheme.to_be_bytes());
        };
        for listed in [None, Some(&CHAIN_WITH_SHA1[..])] {
            for new in [Dtls::new_12 as New, Dtls::new_auto] {
                let peer = peer_of_12().alter(Part::Message(SERVER_KEY_EXCHANGE), move |body| {
                    relabel(4 + usize::from(body[3]), body);
                });
                let of_server = dtls12::Session::accept(peer, subject(new, listed, client));
                let change = move |body: &mut Vec<u8>| relabel(0, body);
                let peer = peer_of_12().alter(Part::Message(CERTIFICATE_VERIFY), change);
                let of_client = dtls12::Session::connect(peer, subject(new, listed, server));
                for mut session in [of_server, of_client] {
                    assert!(!session.subject.connected, "{scheme:04x}");
                    assert_eq!(session.alerts(), [(0, vec![2, 47])], "{scheme:04x}");
                }
            }
        }
    }
}

/// Who has set all that adds an extension sends all of them.
#[test]
fn a_hello_of_dtls_12_has_room_for_every_extension() {
    let now = Instant::now();
    let identity = Identity::new();
    let suites = [
        #[cfg(feature = "cbc")]
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_CBC_SHA256,
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
    ];
    let config = config(Some(&CHAIN)).dtls12_cipher_suites(&suites);
    let config = config.srtp_profiles(dtls::SrtpProfile::ALL);
    let config = config.with_server_name("server.example").build();
    let credentials = Credentials::new(Arc::new(TrustAll(None)))
        .with_certificate(generate_self_signed_certificate().expect("certificate"))
        .with_raw_public_key(identity.public_key(), identity.private_key.clone());
    let config = Arc::new(config.expect("config"));
    let dtls = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
    let hello = Subject::new(dtls, true, now).take().concat();
    let hello = Hello::parse(&hello[RECORD_HEADER + MESSAGE_HEADER..], true);
    let count = 10 + usize::from(cfg!(feature = "cbc"));
    assert_eq!(hello.extensions.len(), count, "{:?}", hello.extensions);
}

/// RFC 8446, section 4.2: a server of DTLS 1.3 asks for it in its CertificateRequest, and in no other message.
#[test]
fn a_client_takes_the_list_of_a_server_only_where_it_belongs() {
    let listed = [
        &SIGNATURE_ALGORITHMS_CERT.to_be_bytes()[..],
        &[0, 4, 0, 2, 4, 1],
    ]
    .concat();
    // Behind the other extensions of the message, whose length is `at` this place.
    let add = |at: usize| {
        let listed = listed.clone();
        move |body: &mut Vec<u8>| {
            body.extend(&listed);
            let len = (body.len() - at - 2) as u16;
            body[at..at + 2].copy_from_slice(&len.to_be_bytes());
        }
    };
    let mut peer = peer_of_13().alter(Part::Message(CERTIFICATE_REQUEST), add(1));
    peer.requested = OURS.to_vec();
    let session = dtls13::Session::accept(peer, subject(Dtls::new_13, Some(&CHAIN), true));
    assert!(session.subject.connected, "{:?}", session.subject.error);

    let peer = peer_of_13().alter(Part::Message(ENCRYPTED_EXTENSIONS), add(0));
    let session = dtls13::Session::accept(peer, subject(Dtls::new_13, Some(&CHAIN), true));
    let error = SecurityError::ExtensionInWrongMessage(SIGNATURE_ALGORITHMS_CERT);
    assert_eq!(session.subject.error, Some(error.into()));
}
