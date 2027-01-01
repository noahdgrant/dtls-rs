//! DTLS 1.2 with [`Credentials`]: raw public keys (RFC 7250) and certificates that the
//! application checks during the handshake.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dtls::PskResolver;
use dtls::SecurityError;
use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{CryptoProvider, Digest, Dtls12CipherSuite};
use dtls::crypto::{SignatureAlgorithm, SignatureScheme, SignatureVerifier};
use dtls::{CertificateError, CertificateType, Config, ConfigBuilder, ConfigError, Credentials};
use dtls::{CryptoError, Dtls, DtlsCertificate, Error, MaxFragmentLength, NamedGroup};
use dtls::{MemorySessionStore, PeerRejected, PeerVerifier, Session, SessionTicketKey};
use openssl::ssl::SslOptions;

use CertificateType::{RawPublicKey, X509};

use crate::common::{DrainedOutputs, SERVER_HELLO, drain_outputs, handshake_body_mut};
use crate::common::{raw_key_pair, server_key_exchange_body_mut};
use crate::ossl_helper::{
    CertificateTypes, DtlsCertOptions, DtlsEvent, DtlsPKeyType, OsslDtlsCert,
};
use crate::ossl_helper::{OsslDtlsImpl, ask_for_512_bytes, set_certificate_types};

const CLIENT_HELLO: u8 = 1;
const CERTIFICATE_VERIFY: u8 = 15;
const SERVER_NAME: u16 = 0;
const CLIENT_CERTIFICATE_TYPE: u16 = 19;
const SERVER_CERTIFICATE_TYPE: u16 = 20;

/// Trusts what it is told to, and keeps what it was asked about.
#[derive(Default)]
pub struct Known {
    keys: Vec<Vec<u8>>,
    certificates: Vec<Vec<u8>>,
    pub asked: Mutex<Vec<(CertificateType, Vec<Vec<u8>>)>>,
}

impl PeerVerifier for Known {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        let asked = (RawPublicKey, vec![public_key.to_vec()]);
        self.asked.lock().unwrap().push(asked);
        let known = self.keys.iter().any(|key| key == public_key);
        let name = known.then(|| Some("key".into()));
        name.ok_or(PeerRejected::CertificateUnknown)
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let asked = (X509, chain.iter().map(|der| der.to_vec()).collect());
        self.asked.lock().unwrap().push(asked);
        let known = self.certificates.iter().any(|der| der == chain[0]);
        let name = known.then(|| Some("certificate".into()));
        name.ok_or(PeerRejected::UnknownCa)
    }
}

/// Both kinds of identity, each with a key of its own.
struct Identity {
    public_key: Vec<u8>,
    private_key: Vec<u8>,
    certificate: DtlsCertificate,
}

impl Identity {
    fn new() -> Self {
        let (public_key, private_key) = raw_key_pair();
        Identity {
            public_key,
            private_key,
            certificate: generate_self_signed_certificate().expect("certificate"),
        }
    }

    /// Credentials with these types, that trust all of `peer`.
    fn credentials(&self, types: &[CertificateType], peer: &Identity) -> (Credentials, Arc<Known>) {
        let known = Arc::new(Known {
            keys: vec![peer.public_key.clone()],
            certificates: vec![peer.certificate.certificate.clone()],
            asked: Mutex::default(),
        });
        (self.show(types, known.clone()), known)
    }

    fn show(&self, types: &[CertificateType], verifier: Arc<dyn PeerVerifier>) -> Credentials {
        let mut credentials = Credentials::new(verifier);
        for certificate_type in types {
            credentials = match certificate_type {
                RawPublicKey => credentials
                    .with_raw_public_key(self.public_key.clone(), self.private_key.clone()),
                _ => credentials.with_certificate(self.certificate.clone()),
            };
        }
        credentials
    }

    fn shown(&self, certificate_type: CertificateType) -> &[u8] {
        match certificate_type {
            RawPublicKey => &self.public_key,
            _ => &self.certificate.certificate,
        }
    }
}

/// A plaintext alert is an error, so that a test sees what the other end was told.
fn config(builder: ConfigBuilder) -> Arc<Config> {
    let builder = builder.ignore_unprotected_alerts(false);
    Arc::new(builder.build().expect("config"))
}

fn endpoint(credentials: Credentials, active: bool) -> Dtls {
    endpoint_with(Config::builder(), credentials, active)
}

/// Says that every signature is right.
#[derive(Debug)]
struct Gullible;

impl SignatureVerifier for Gullible {
    fn verify_signature(
        &self,
        _cert_der: &[u8],
        _digest: &Digest,
        _signature: &[u8],
        _sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        Ok(())
    }

    fn verify_signature_with_public_key(
        &self,
        _public_key: &[u8],
        _digest: &Digest,
        _signature: &[u8],
        _sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        Ok(())
    }

    fn check_public_key(&self, _public_key: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// An endpoint that shows a public key that is not its own. Without its own check of the
/// signature, dtls-rs does not notice.
fn impostor(credentials: Credentials, active: bool) -> Dtls {
    let provider = CryptoProvider {
        signature_verification: &Gullible,
        ..Config::default().crypto_provider().clone()
    };
    let builder = Config::builder().with_crypto_provider(provider);
    endpoint_with(builder, credentials, active)
}

fn endpoint_with(builder: ConfigBuilder, credentials: Credentials, active: bool) -> Dtls {
    let mut dtls = Dtls::new_12_with_credentials(config(builder), credentials, Instant::now())
        .expect("credentials");
    dtls.set_active(active);
    dtls
}

/// What came of a handshake, on each end.
#[derive(Default, Debug)]
struct Outcome {
    client: DrainedOutputs,
    server: DrainedOutputs,
    client_error: Option<Error>,
    server_error: Option<Error>,
}

impl Outcome {
    fn is_connected(&self) -> bool {
        self.client.connected && self.server.connected
    }

    fn nobody_connected(&self) -> bool {
        !self.client.connected && !self.server.connected
    }
}

fn keep(all: &mut DrainedOutputs, new: DrainedOutputs) -> Vec<Vec<u8>> {
    all.connected |= new.connected;
    all.intermediates.extend(new.intermediates);
    all.peer_cert = all.peer_cert.take().or(new.peer_cert);
    all.peer_raw_public_key = all.peer_raw_public_key.take().or(new.peer_raw_public_key);
    all.app_data.extend(new.app_data);
    new.packets
}

fn handshake(client: &mut Dtls, server: &mut Dtls) -> Outcome {
    tampered_handshake(client, server, |_, _| {})
}

/// Run a handshake until nobody has anything to say. `tamper` gets each datagram, and whether it
/// is from the server.
fn tampered_handshake(
    client: &mut Dtls,
    server: &mut Dtls,
    mut tamper: impl FnMut(bool, &mut Vec<u8>),
) -> Outcome {
    let mut outcome = Outcome::default();
    let now = Instant::now();
    outcome.client_error = client.handle_timeout(now).err();
    outcome.server_error = server.handle_timeout(now).err();
    loop {
        let from_client = keep(&mut outcome.client, drain_outputs(client));
        let from_server = keep(&mut outcome.server, drain_outputs(server));
        if from_client.is_empty() && from_server.is_empty() {
            return outcome;
        }
        for mut packet in from_client {
            tamper(false, &mut packet);
            let error = server.handle_packet(&packet).err();
            outcome.server_error = outcome.server_error.or(error);
        }
        for mut packet in from_server {
            tamper(true, &mut packet);
            let error = client.handle_packet(&packet).err();
            outcome.client_error = outcome.client_error.or(error);
        }
    }
}

fn assert_data_passes(client: &mut Dtls, server: &mut Dtls) {
    client.send_application_data(b"ping").expect("send");
    server.send_application_data(b"pong").expect("send");
    let outcome = handshake(client, server);
    assert_eq!(outcome.server.app_data, [b"ping"]);
    assert_eq!(outcome.client.app_data, [b"pong"]);
}

fn rejected(reason: PeerRejected) -> Option<Error> {
    Some(CertificateError::PeerRejected(reason).into())
}

fn alert(description: u8) -> Option<Error> {
    Some(Error::SecurityError(SecurityError::FatalAlert {
        description,
    }))
}

/// The data of an extension in a hello, if it is there. `skip` is what comes before the
/// extensions.
fn extension(hello: &mut [u8], skip: usize, wanted: u16) -> Option<&mut [u8]> {
    let mut at = skip + 2;
    while at < hello.len() {
        let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
        let length = usize::from(u16::from_be_bytes([hello[at + 2], hello[at + 3]]));
        if kind == wanted {
            return Some(&mut hello[at + 4..at + 4 + length]);
        }
        at += 4 + length;
    }
    None
}

fn client_hello_extension(packet: &mut [u8], wanted: u16) -> Option<&mut [u8]> {
    let hello = handshake_body_mut(packet, CLIENT_HELLO)?;
    let mut at = 34;
    at += 1 + usize::from(hello[at]);
    at += 1 + usize::from(hello[at]);
    at += 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    at += 1 + usize::from(hello[at]);
    extension(hello, at, wanted)
}

fn server_hello_extension(packet: &mut [u8], wanted: u16) -> Option<&mut [u8]> {
    let hello = handshake_body_mut(packet, SERVER_HELLO)?;
    let skip = 35 + usize::from(hello[34]) + 3;
    extension(hello, skip, wanted)
}

#[test]
fn the_types_are_the_first_of_the_client_that_the_server_has() {
    let (client, server) = (Identity::new(), Identity::new());
    let both = [RawPublicKey, X509];
    let certificate_first = [X509, RawPublicKey];
    for (client_types, server_types, chosen) in [
        (&[RawPublicKey][..], &[RawPublicKey][..], RawPublicKey),
        (&[X509], &[X509], X509),
        (&both, &both, RawPublicKey),
        (&certificate_first, &both, X509),
        (&both, &certificate_first, RawPublicKey),
        (&both, &[X509], X509),
        (&[X509], &both, X509),
        (&certificate_first, &[RawPublicKey], RawPublicKey),
        (&[RawPublicKey], &certificate_first, RawPublicKey),
    ] {
        let (credentials, client_known) = client.credentials(client_types, &server);
        let mut client_end = endpoint(credentials, true);
        let (credentials, server_known) = server.credentials(server_types, &client);
        let mut server_end = endpoint(credentials, false);

        let outcome = handshake(&mut client_end, &mut server_end);
        let what = format!("client {client_types:?}, server {server_types:?}: {outcome:?}");
        assert!(outcome.is_connected(), "{what}");
        assert_data_passes(&mut client_end, &mut server_end);

        for (outputs, known, peer) in [
            (&outcome.client, &client_known, &server),
            (&outcome.server, &server_known, &client),
        ] {
            let shown = peer.shown(chosen).to_vec();
            let asked = known.asked.lock().unwrap();
            assert_eq!(asked[..], [(chosen, vec![shown.clone()])], "{what}");
            let (key, certificate) = match chosen {
                RawPublicKey => (Some(shown), None),
                _ => (None, Some(shown)),
            };
            assert_eq!(outputs.peer_raw_public_key, key, "{what}");
            assert_eq!(outputs.peer_cert, certificate, "{what}");
        }
        let name = match chosen {
            RawPublicKey => "key",
            _ => "certificate",
        };
        for end in [&client_end, &server_end] {
            assert_eq!(end.peer_name(), Some(name), "{what}");
            assert_eq!(end.peer_psk_identity(), None, "{what}");
        }
    }
}

/// The application can ask for it after the session, whichever way that ended.
#[test]
fn a_client_knows_its_server_after_the_session() {
    let (client, server) = (Identity::new(), Identity::new());
    for closes_itself in [true, false] {
        let (credentials, _) = client.credentials(&[X509], &server);
        let mut client_end = endpoint(credentials, true);
        assert_eq!(client_end.peer_name(), None);
        let (credentials, _) = server.credentials(&[X509], &client);
        let mut server_end = endpoint(credentials, false);
        assert!(handshake(&mut client_end, &mut server_end).is_connected());
        let closing = match closes_itself {
            true => &mut client_end,
            false => &mut server_end,
        };
        closing.close().expect("close");
        handshake(&mut client_end, &mut server_end);
        assert!(client_end.is_closed());
        assert_eq!(client_end.peer_name(), Some("certificate"));
    }
}

#[test]
fn each_direction_has_its_own_type() {
    let (client, server) = (Identity::new(), Identity::new());
    let (credentials, _) = client.credentials(&[RawPublicKey], &server);
    let mut client_end = endpoint(credentials.accept(&[X509]), true);
    let (credentials, _) = server.credentials(&[X509], &client);
    let mut server_end = endpoint(credentials.accept(&[RawPublicKey]), false);

    let outcome = handshake(&mut client_end, &mut server_end);
    assert!(outcome.is_connected(), "{outcome:?}");
    let certificate = Some(server.certificate.certificate);
    assert_eq!(outcome.client.peer_cert, certificate);
    assert_eq!(outcome.server.peer_raw_public_key, Some(client.public_key));
}

/// Says nothing about whom it trusts.
struct Silent;

impl PeerVerifier for Silent {}

#[test]
fn a_verifier_that_says_nothing_trusts_nobody() {
    let (client, server) = (Identity::new(), Identity::new());
    for (certificate_type, reason, description) in [
        (RawPublicKey, PeerRejected::CertificateUnknown, 40),
        (X509, PeerRejected::UnknownCa, 48),
    ] {
        let types = [certificate_type];

        // The client does not trust the server
        let mut client_end = endpoint(client.show(&types, Arc::new(Silent)), true);
        let mut server_end = endpoint(server.credentials(&types, &client).0, false);
        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        assert_eq!(outcome.client_error, rejected(reason));
        assert_eq!(outcome.server_error, alert(description));
        assert!(client_end.is_closed());

        // The server does not trust the client
        let mut client_end = endpoint(client.credentials(&types, &server).0, true);
        let mut server_end = endpoint(server.show(&types, Arc::new(Silent)), false);
        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        assert_eq!(outcome.server_error, rejected(reason));
        assert_eq!(outcome.client_error, alert(description));
        assert!(server_end.is_closed());
        assert_eq!(outcome.server.peer_raw_public_key, None);
        assert_eq!(outcome.server.peer_cert, None);
    }
}

#[test]
fn a_trusted_key_is_not_enough_without_its_private_key() {
    let (client, server) = (Identity::new(), Identity::new());
    // Shows what another has, with a private key of its own
    let thief = |of: &Identity| Identity {
        public_key: of.public_key.clone(),
        private_key: raw_key_pair().1,
        certificate: DtlsCertificate {
            certificate: of.certificate.certificate.clone(),
            private_key: raw_key_pair().1,
        },
    };
    let is_wrong_signature = |error: &Option<Error>| {
        let crypto = match error {
            Some(Error::CryptoError(error)) => error,
            _ => return false,
        };
        matches!(crypto, CryptoError::SignatureVerificationFailed { .. })
    };
    for types in [[RawPublicKey], [X509]] {
        let mut client_end = endpoint(client.credentials(&types, &server).0, true);
        let credentials = thief(&server).credentials(&types, &client).0;
        let mut server_end = impostor(credentials, false);
        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        assert!(is_wrong_signature(&outcome.client_error), "{outcome:?}");
        assert_eq!(outcome.server_error, alert(51));
        assert!(client_end.is_closed());

        let credentials = thief(&client).credentials(&types, &server).0;
        let mut client_end = impostor(credentials, true);
        let mut server_end = endpoint(server.credentials(&types, &client).0, false);
        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        assert!(is_wrong_signature(&outcome.server_error), "{outcome:?}");
        assert_eq!(outcome.client_error, alert(51));
        assert!(server_end.is_closed());
        // The server does not name a client that has proved nothing
        assert_eq!(outcome.server.peer_raw_public_key, None);
        assert_eq!(outcome.server.peer_cert, None);
    }
}

#[test]
fn damaged_proofs_are_refused() {
    let (client, server) = (Identity::new(), Identity::new());
    for types in [[RawPublicKey], [X509]] {
        for from_server in [true, false] {
            let mut client_end = endpoint(client.credentials(&types, &server).0, true);
            let mut server_end = endpoint(server.credentials(&types, &client).0, false);
            let mut damaged = false;
            let outcome = tampered_handshake(&mut client_end, &mut server_end, |server, packet| {
                let proof = match from_server {
                    true => server_key_exchange_body_mut(packet),
                    false => handshake_body_mut(packet, CERTIFICATE_VERIFY),
                };
                if server == from_server
                    && let Some(last) = proof.and_then(|body| body.last_mut())
                {
                    *last ^= 1;
                    damaged = true;
                }
            });
            assert!(damaged);
            assert!(outcome.nobody_connected(), "{outcome:?}");
            let (error, told, end) = match from_server {
                true => (outcome.client_error, outcome.server_error, client_end),
                false => (outcome.server_error, outcome.client_error, server_end),
            };
            assert!(matches!(error, Some(Error::CryptoError(_))), "{error:?}");
            assert_eq!(told, alert(51));
            assert!(end.is_closed());
        }
    }
}

#[test]
fn a_proof_with_an_algorithm_that_was_not_offered_is_refused() {
    // SHA-1 and ECDSA, and SHA-256 and RSA
    for algorithm in [[2, 3], [4, 1]] {
        for from_server in [true, false] {
            let (client, server) = (Identity::new(), Identity::new());
            let mut client_end = endpoint(client.credentials(&[X509], &server).0, true);
            let mut server_end = endpoint(server.credentials(&[X509], &client).0, false);
            let outcome = tampered_handshake(&mut client_end, &mut server_end, |server, packet| {
                let algorithm_at = match from_server {
                    // After the type and the number of the curve, and the public key
                    true => server_key_exchange_body_mut(packet)
                        .map(|body| body.split_at_mut(4 + usize::from(body[3])).1),
                    false => handshake_body_mut(packet, CERTIFICATE_VERIFY),
                };
                if server == from_server
                    && let Some(at) = algorithm_at
                {
                    at[..2].copy_from_slice(&algorithm);
                }
            });
            assert!(outcome.nobody_connected(), "{outcome:?}");
            let (error, told, end) = match from_server {
                true => (outcome.client_error, outcome.server_error, client_end),
                false => (outcome.server_error, outcome.client_error, server_end),
            };
            assert!(matches!(error, Some(Error::CryptoError(_))), "{error:?}");
            assert_eq!(told, alert(47));
            assert!(end.is_closed());
        }
    }
}

/// Take the messages of one kind out of a datagram without encryption. Those after it get the
/// number of the one before, as if it had never been sent.
fn leave_out(packet: &mut Vec<u8>, kind: u8) {
    let mut out = Vec::new();
    let mut left_out = None;
    let mut rest = &packet[..];
    while !rest.is_empty() {
        let length = 13 + usize::from(u16::from_be_bytes([rest[11], rest[12]]));
        let mut record = rest[..length].to_vec();
        rest = &rest[length..];
        let seq = u16::from_be_bytes([record[17], record[18]]);
        if record[13] == kind {
            left_out = Some(seq);
            continue;
        }
        if left_out.is_some_and(|left_out| seq > left_out) {
            record[17..19].copy_from_slice(&(seq - 1).to_be_bytes());
        }
        out.extend(record);
    }
    *packet = out;
}

#[test]
fn a_server_cannot_leave_out_its_certificate_or_its_proof() {
    const CERTIFICATE: u8 = 11;
    const SERVER_KEY_EXCHANGE: u8 = 12;
    let (us, peer) = (Identity::new(), Identity::new());
    for certificate_type in [RawPublicKey, X509] {
        for kind in [CERTIFICATE, SERVER_KEY_EXCHANGE] {
            let mut client = endpoint(us.credentials(&[certificate_type], &peer).0, true);
            let mut server = endpoint(peer.credentials(&[certificate_type], &us).0, false);
            let outcome = tampered_handshake(&mut client, &mut server, |from_server, packet| {
                let is_flight = server_hello_extension(packet, 0xff01).is_some();
                if from_server && is_flight {
                    leave_out(packet, kind);
                }
            });
            let what = format!("{certificate_type:?} without {kind}: {client:?}, {outcome:?}");
            assert!(outcome.nobody_connected(), "{what}");
            assert!(client.is_closed(), "{what}");
            // unexpected_message
            assert_eq!(outcome.server_error, alert(10), "{what}");
            assert_eq!(outcome.client.peer_cert, None, "{what}");
            assert_eq!(outcome.client.peer_raw_public_key, None, "{what}");
        }
    }
}

#[test]
fn no_type_in_common_ends_the_handshake() {
    let (client, server) = (Identity::new(), Identity::new());
    let nothing = Some(CertificateError::NoCommonCertificateType.into());
    for (client_type, server_type) in [(RawPublicKey, X509), (X509, RawPublicKey)] {
        let mut client_end = endpoint(client.credentials(&[client_type], &server).0, true);
        let mut server_end = endpoint(server.credentials(&[server_type], &client).0, false);
        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        assert_eq!(outcome.server_error, nothing);
        assert_eq!(outcome.client_error, alert(43));
    }

    // Only the client's own type is missing. The server takes the one it can show.
    let (credentials, _) = client.credentials(&[X509], &server);
    let mut client_end = endpoint(credentials.accept(&[RawPublicKey]), true);
    let mut server_end = endpoint(server.credentials(&[RawPublicKey], &client).0, false);
    let outcome = handshake(&mut client_end, &mut server_end);
    assert!(outcome.nobody_connected(), "{outcome:?}");
    assert_eq!(outcome.server_error, nothing);
}

#[test]
fn a_server_cannot_select_what_was_not_offered() {
    let (client, server) = (Identity::new(), Identity::new());
    let not_offered = Some(CertificateError::CertificateTypeNotOffered.into());
    // 1 is OpenPGP, which dtls-rs does not know
    for (types, selected, description) in [
        (&[RawPublicKey][..], 0, 47),
        (&[RawPublicKey], 1, 47),
        (&[RawPublicKey, X509], 1, 47),
    ] {
        for kind in [CLIENT_CERTIFICATE_TYPE, SERVER_CERTIFICATE_TYPE] {
            let mut client_end = endpoint(client.credentials(types, &server).0, true);
            let mut server_end = endpoint(server.credentials(types, &client).0, false);
            let outcome = tampered_handshake(&mut client_end, &mut server_end, |_, packet| {
                if let Some(data) = server_hello_extension(packet, kind) {
                    data.copy_from_slice(&[selected]);
                }
            });
            assert!(outcome.nobody_connected(), "{outcome:?}");
            assert_eq!(outcome.client_error, not_offered);
            assert_eq!(outcome.server_error, alert(description));
        }
    }
}

#[test]
fn a_client_that_only_does_certificates_sends_no_types() {
    let (client, server) = (Identity::new(), Identity::new());
    let kinds = [CLIENT_CERTIFICATE_TYPE, SERVER_CERTIFICATE_TYPE];
    let expected = [
        (&[X509][..], None),
        (&[RawPublicKey], Some(vec![1, 2])),
        (&[X509, RawPublicKey], Some(vec![2, 0, 2])),
        (&[RawPublicKey, X509], Some(vec![2, 2, 0])),
    ];
    for (types, data) in expected {
        let mut client_end = endpoint(client.credentials(types, &server).0, true);
        client_end.handle_timeout(Instant::now()).expect("start");
        let packet = &mut drain_outputs(&mut client_end).packets[0];
        for kind in kinds {
            let found = client_hello_extension(packet, kind).map(|data| data.to_vec());
            assert_eq!(found, data, "{types:?}");
        }
    }

    // The two are separate: here only the type of the server needs saying
    let (credentials, _) = client.credentials(&[X509], &server);
    let mut client_end = endpoint(credentials.accept(&[RawPublicKey]), true);
    client_end.handle_timeout(Instant::now()).expect("start");
    let packet = &mut drain_outputs(&mut client_end).packets[0];
    let found = kinds.map(|kind| client_hello_extension(packet, kind).map(|data| data.to_vec()));
    assert_eq!(found, [None, Some(vec![1, 2])]);
}

#[test]
fn endpoints_without_credentials_only_take_certificates() {
    let (client, server) = (Identity::new(), Identity::new());
    let plain = |identity: &Identity, active| {
        let certificate = identity.certificate.clone();
        let mut dtls = Dtls::new_12(config(Config::builder()), certificate, Instant::now());
        dtls.set_active(active);
        dtls
    };

    let mut client_end = plain(&client, true);
    let (credentials, known) = server.credentials(&[RawPublicKey, X509], &client);
    let mut server_end = endpoint(credentials, false);
    assert!(handshake(&mut client_end, &mut server_end).is_connected());
    assert_eq!(known.asked.lock().unwrap().len(), 1);

    let (credentials, known) = client.credentials(&[RawPublicKey, X509], &server);
    let mut client_end = endpoint(credentials, true);
    assert!(handshake(&mut client_end, &mut plain(&server, false)).is_connected());
    assert_eq!(known.asked.lock().unwrap().len(), 1);

    let mut client_end = endpoint(client.credentials(&[RawPublicKey], &server).0, true);
    let outcome = handshake(&mut client_end, &mut plain(&server, false));
    assert!(outcome.nobody_connected(), "{outcome:?}");
    let mut server_end = endpoint(server.credentials(&[RawPublicKey], &client).0, false);
    let outcome = handshake(&mut plain(&client, true), &mut server_end);
    assert!(outcome.nobody_connected(), "{outcome:?}");
}

#[test]
fn a_server_that_does_not_ask_connects_without_a_client_key() {
    let (client, server) = (Identity::new(), Identity::new());
    for types in [[RawPublicKey], [X509]] {
        let (credentials, known) = server.credentials(&types, &client);
        let builder = Config::builder().require_client_certificate(false);
        let mut server_end = endpoint_with(builder, credentials, false);
        let mut client_end = endpoint(client.credentials(&types, &server).0, true);
        let mut selected = None;
        let outcome = tampered_handshake(&mut client_end, &mut server_end, |_, packet| {
            if handshake_body_mut(packet, SERVER_HELLO).is_some() {
                let data = server_hello_extension(packet, CLIENT_CERTIFICATE_TYPE);
                selected = Some(data.map(|data| data.to_vec()));
            }
        });
        assert!(outcome.is_connected(), "{outcome:?}");
        assert_eq!(selected, Some(None), "RFC 7250, section 4.2");
        assert!(known.asked.lock().unwrap().is_empty());
        assert_eq!(outcome.server.peer_raw_public_key, None);
        assert_eq!(outcome.server.peer_cert, None);
    }
}

/// Knows one device.
struct OnePsk;

impl PskResolver for OnePsk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == b"device").then(|| b"0123456789abcdef".to_vec())
    }
}

/// `decrypt_error` for a Finished is about pre-shared keys. Without them the server can say what is
/// wrong with what the client shows, and nothing about a Finished that anyone can have forged.
#[test]
fn without_a_pre_shared_key_a_forged_finished_gets_no_alert() {
    let (own, peer) = (Identity::new(), Identity::new());
    for shown in [RawPublicKey, X509] {
        let mut client = endpoint(own.credentials(&[shown], &peer).0, true);
        let mut server = endpoint(peer.credentials(&[shown], &own).0, false);
        let mut forged = 0;
        let outcome = tampered_handshake(&mut client, &mut server, |from_server, packet| {
            // The record with the Finished is the last one, and the only one that is encrypted
            let mut at = 0;
            while !from_server && at < packet.len() {
                let length = usize::from(u16::from_be_bytes([packet[at + 11], packet[at + 12]]));
                if packet[at + 3..at + 5] == [0, 1] {
                    packet[at + 12 + length] ^= 1;
                    forged += 1;
                }
                at += 13 + length;
            }
        });
        assert_eq!(forged, 1);
        assert!(!outcome.server.connected);
        // It has only said who it is.
        assert_eq!(server.peer_name(), None);
        assert_eq!(outcome.server_error, None);
        let later = Instant::now() + Duration::from_secs(60);
        let result = server.handle_timeout(later);
        assert!(matches!(result, Err(Error::Timeout(_))));
        let told = drain_outputs(&mut server).packets;
        assert_eq!(told.len(), 1);
        // A close_notify in plaintext, as nobody has said what is wrong
        assert_eq!(
            (told[0][0], told[0][4], &told[0][13..]),
            (21, 0, &[1, 0][..])
        );
    }
}

/// Its verifier has said yes by then, but the Finished of the server is not the right one.
#[test]
fn a_client_does_not_name_a_server_that_has_not_proved_who_it_is() {
    let (own, peer) = (Identity::new(), Identity::new());
    for shown in [RawPublicKey, X509] {
        let (credentials, known) = own.credentials(&[shown], &peer);
        let mut client = endpoint(credentials, true);
        let mut server = endpoint(peer.credentials(&[shown], &own).0, false);
        let mut forged = 0;
        let outcome = tampered_handshake(&mut client, &mut server, |from_server, packet| {
            let mut at = 0;
            while from_server && at < packet.len() {
                let length = usize::from(u16::from_be_bytes([packet[at + 11], packet[at + 12]]));
                if packet[at + 3..at + 5] == [0, 1] {
                    packet[at + 12 + length] ^= 1;
                    forged += 1;
                }
                at += 13 + length;
            }
        });
        assert_eq!(forged, 1);
        assert!(outcome.server.connected && !outcome.client.connected);
        assert_eq!(known.asked.lock().unwrap().len(), 1);
        assert_eq!(client.peer_name(), None);
    }
}

#[test]
fn a_server_takes_pre_shared_keys_beside_raw_public_keys() {
    let (client, server) = (Identity::new(), Identity::new());
    let server_end = || {
        let (credentials, known) = server.credentials(&[RawPublicKey], &client);
        let builder = Config::builder().with_psk_server(None, Arc::new(OnePsk));
        (endpoint_with(builder, credentials, false), known)
    };
    let psk_client = |identity: &[u8]| {
        let builder = Config::builder().with_psk_client(identity.to_vec(), Arc::new(AnyPsk));
        let mut dtls = Dtls::new_12_psk(config(builder), Instant::now());
        dtls.set_active(true);
        dtls
    };

    let (mut with_key, known) = server_end();
    let mut client_end = endpoint(client.credentials(&[RawPublicKey], &server).0, true);
    let outcome = handshake(&mut client_end, &mut with_key);
    assert!(outcome.is_connected(), "{outcome:?}");
    assert_eq!(known.asked.lock().unwrap().len(), 1);

    let (mut with_psk, known) = server_end();
    let mut client_end = psk_client(b"device");
    let outcome = handshake(&mut client_end, &mut with_psk);
    assert!(outcome.is_connected(), "{outcome:?}");
    assert!(known.asked.lock().unwrap().is_empty());
    assert_eq!(with_psk.peer_psk_identity(), Some(&b"device"[..]));
    assert_eq!(with_psk.peer_name(), None);
    assert_eq!(client_end.peer_psk_identity(), None);
    assert_data_passes(&mut client_end, &mut with_psk);

    let (mut with_psk, _) = server_end();
    let outcome = handshake(&mut psk_client(b"another"), &mut with_psk);
    assert!(outcome.nobody_connected(), "{outcome:?}");
    assert_eq!(with_psk.peer_psk_identity(), None);

    // A client whose types do not match can still use its pre-shared key
    let (mut with_psk, _) = server_end();
    let builder = Config::builder().with_psk_client(b"device".to_vec(), Arc::new(OnePsk));
    let mut client_end = endpoint_with(builder, client.credentials(&[X509], &server).0, true);
    let outcome = handshake(&mut client_end, &mut with_psk);
    assert!(outcome.is_connected(), "{outcome:?}");
    assert_eq!(outcome.client.peer_cert, None);
}

/// Has the key of the known device for every identity.
struct AnyPsk;

impl PskResolver for AnyPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        OnePsk.resolve(b"device")
    }
}

/// Without credentials, a configuration with pre-shared keys changes nothing for `new_12`.
#[test]
fn a_certificate_only_server_takes_no_pre_shared_key() {
    let builder = Config::builder().with_psk_server(None, Arc::new(OnePsk));
    let certificate = Identity::new().certificate;
    let mut server_end = Dtls::new_12(config(builder), certificate, Instant::now());
    let builder = Config::builder().with_psk_client(b"device".to_vec(), Arc::new(OnePsk));
    let mut client_end = Dtls::new_12_psk(config(builder), Instant::now());
    client_end.set_active(true);
    assert!(handshake(&mut client_end, &mut server_end).nobody_connected());
}

/// Trusts every raw public key, and that it is one.
struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_raw_public_key(&self, _public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

#[test]
fn a_public_key_that_is_not_one_is_refused() {
    let (client, server) = (Identity::new(), Identity::new());
    let mut trailing = server.public_key.clone();
    trailing.push(0);
    let certificate = server.certificate.certificate.clone();
    for public_key in [trailing, certificate, vec![0x30], vec![0; 91]] {
        let credentials = Credentials::new(Arc::new(TrustAll))
            .with_raw_public_key(public_key, server.private_key.clone());
        let mut server_end = impostor(credentials, false);
        let mut client_end = endpoint(client.show(&[RawPublicKey], Arc::new(TrustAll)), true);
        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        let error = Error::CryptoError(CryptoError::InvalidSubjectPublicKey);
        assert_eq!(outcome.client_error, Some(error));
        // Not bad_certificate, which is only for certificates (RFC 7925, section 6)
        assert_eq!(outcome.server_error, alert(40));
    }
}

#[test]
fn credentials_without_a_usable_key_are_refused_at_once() {
    let new = |credentials| {
        Dtls::new_12_with_credentials(config(Config::builder()), credentials, Instant::now()).err()
    };
    let nothing: Option<Error> = Some(CertificateError::NoCredentials.into());
    let empty = || Credentials::new(Arc::new(Silent));
    let identity = Identity::new();
    let certificate = DtlsCertificate {
        certificate: Vec::new(),
        ..identity.certificate.clone()
    };
    assert_eq!(new(empty()), nothing);
    assert_eq!(new(empty().with_certificate(certificate)), nothing);
    let credentials = empty().with_raw_public_key(Vec::new(), identity.private_key.clone());
    assert_eq!(new(credentials), nothing);
    let credentials = identity.show(&[RawPublicKey], Arc::new(Silent)).accept(&[]);
    assert_eq!(new(credentials), nothing);

    let credentials = empty().with_raw_public_key(identity.public_key, vec![1, 2, 3]);
    let error = Error::CryptoError(CryptoError::InvalidPrivateKey);
    assert_eq!(new(credentials), Some(error));
}

#[test]
fn a_raw_public_key_has_to_belong_to_its_private_key() {
    let new = |public_key: &[u8], private_key: &[u8]| {
        let credentials = Credentials::new(Arc::new(Silent))
            .with_raw_public_key(public_key.to_vec(), private_key.to_vec());
        Dtls::new_12_with_credentials(config(Config::builder()), credentials, Instant::now()).err()
    };
    let (own, other) = (Identity::new(), Identity::new());
    assert_eq!(new(&own.public_key, &own.private_key), None);
    let mismatch: Option<Error> = Some(CertificateError::PrivateKeyMismatch.into());
    assert_eq!(new(&other.public_key, &own.private_key), mismatch);

    let not_a_key = Some(Error::CryptoError(CryptoError::InvalidSubjectPublicKey));
    let trailing = [&own.public_key[..], &[0]].concat();
    for public_key in [&[1, 2, 3], &trailing[..], &own.certificate.certificate] {
        assert_eq!(new(public_key, &own.private_key), not_a_key);
    }

    // The same key with a compressed point is the same key (RFC 5480, section 2.2), but not one that DTLS 1.2 can
    // show (RFC 8422, section 5.1.2).
    let x = &own.public_key[27..59];
    let compressed = |sign| {
        let mut key = own.public_key[..26].to_vec();
        key[1] -= 32;
        key[24] -= 32;
        key.push(sign);
        key.extend_from_slice(x);
        key
    };
    let sign = 2 + (own.public_key[90] & 1);
    let is_compressed = Some(CertificateError::CompressedPublicKey.into());
    assert_eq!(new(&compressed(sign), &own.private_key), is_compressed);
    assert_eq!(new(&compressed(sign ^ 1), &own.private_key), mismatch);
}

/// An identity that OpenSSL has.
fn ossl_identity() -> (Identity, OsslDtlsCert) {
    ossl_identity_with(DtlsPKeyType::EcDsaP256)
}

fn ossl_identity_with(pkey_type: DtlsPKeyType) -> (Identity, OsslDtlsCert) {
    let cert = OsslDtlsCert::new(DtlsCertOptions {
        pkey_type,
        ..DtlsCertOptions::default()
    });
    let private_key = cert.pkey.private_key_to_der().expect("private key");
    let identity = Identity {
        public_key: cert.pkey.public_key_to_der().expect("public key"),
        private_key: private_key.clone(),
        certificate: DtlsCertificate {
            certificate: cert.x509.to_der().expect("certificate"),
            private_key,
        },
    };
    (identity, cert)
}

#[test]
fn private_keys_of_openssl_load_in_all_their_forms() {
    let (identity, cert) = ossl_identity();
    let ec_key = cert.pkey.ec_key().expect("EC key");
    let config = Config::default();
    let keys = config.crypto_provider().key_provider;
    for form in [
        cert.pkey.private_key_to_pkcs8(),
        cert.pkey.private_key_to_pem_pkcs8(),
        ec_key.private_key_to_der(),
        ec_key.private_key_to_pem(),
    ] {
        let key = keys.load_private_key(&form.expect("encode"));
        let public_key = key.expect("private key").public_key();
        assert_eq!(public_key.as_ref(), Some(&identity.public_key));
    }
}

/// Run a handshake with OpenSSL, and send data both ways. Returns what dtls-rs said, and whether
/// the data passed. It does not if OpenSSL refuses us.
fn handshake_with_ossl(dtls_rs: &mut Dtls, ossl: &mut OsslDtlsImpl) -> (DrainedOutputs, bool) {
    let mut outputs = DrainedOutputs::default();
    let mut events = VecDeque::new();
    let now = Instant::now();
    dtls_rs.handle_timeout(now).expect("start");
    ossl.set_active(!dtls_rs.is_active());
    let mut sent = false;
    loop {
        let from_dtls_rs = keep(&mut outputs, drain_outputs(dtls_rs));
        if !ossl.is_connected() && ossl.handle_handshake(&mut events).is_err() {
            return (outputs, false);
        }
        let mut idle = from_dtls_rs.is_empty();
        for packet in from_dtls_rs {
            if ossl.handle_receive(&packet, &mut events).is_err() {
                return (outputs, false);
            }
        }
        while let Some(packet) = ossl.poll_datagram() {
            idle = false;
            dtls_rs.handle_packet(&packet).expect("dtls-rs");
        }
        if outputs.connected && ossl.is_connected() && !sent {
            sent = true;
            idle = false;
            dtls_rs.send_application_data(b"ping").expect("send");
            ossl.handle_input(b"pong").expect("send");
        }
        if idle {
            break;
        }
    }
    let got = |event: &DtlsEvent| matches!(event, DtlsEvent::Data(data) if data == b"ping");
    let passed = events.iter().any(got) && outputs.app_data == [b"pong"];
    (outputs, passed)
}

/// The suite of small devices, which only the RustCrypto provider has.
#[cfg(feature = "rust-crypto")]
const OSSL_SUITE: &str = "ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0";
#[cfg(not(feature = "rust-crypto"))]
const OSSL_SUITE: &str = "ECDHE-ECDSA-AES128-GCM-SHA256";

/// A config with the same suite.
fn one_suite() -> ConfigBuilder {
    #[cfg(feature = "rust-crypto")]
    let builder = Config::builder()
        .with_crypto_provider(dtls::crypto::rust_crypto::default_provider())
        .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8]);
    #[cfg(not(feature = "rust-crypto"))]
    let builder =
        Config::builder().dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256]);
    builder
}

#[test]
fn both_types_work_with_openssl_in_both_roles() {
    let _ = env_logger::try_init();
    let us = Identity::new();
    for active in [true, false] {
        for (certificate_type, number) in [(RawPublicKey, 2), (X509, 0)] {
            let (peer, cert) = ossl_identity();
            let mut ossl = OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
                set_certificate_types(ctx, CertificateTypes::OfClient, &[number]);
                set_certificate_types(ctx, CertificateTypes::OfServer, &[number]);
            })
            .expect("OpenSSL endpoint");
            let (credentials, _) = us.credentials(&[X509, RawPublicKey], &peer);
            let mut dtls_rs = endpoint_with(one_suite(), credentials, active);

            let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
            let what = format!("client {active}, {certificate_type:?}: {outputs:?}");
            assert!(passed, "{what}");
            let shown = Some(peer.shown(certificate_type).to_vec());
            match certificate_type {
                RawPublicKey => assert_eq!(outputs.peer_raw_public_key, shown, "{what}"),
                _ => assert_eq!(outputs.peer_cert, shown, "{what}"),
            }
        }
    }
}

/// Both sign with the only hash that OpenSSL lists. It need not be that of the cipher suite, nor go with
/// the curve of a key, so the digest can be longer or shorter than the order of the curve (RFC 5246,
/// section 7.4.8, and RFC 8422, section 5.10).
#[test]
fn openssl_and_we_sign_with_each_hash_and_curve() {
    use DtlsPKeyType::{EcDsaP256, EcDsaP384};

    let suites = [
        (
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
        ),
        (
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
        ),
    ];
    let mut passes = 0;
    for active in [true, false] {
        for (name, suite) in suites {
            for (hash, of_hash) in [("ECDSA+SHA256", 256), ("ECDSA+SHA384", 384)] {
                for (our_curve, theirs) in [
                    (256, EcDsaP256),
                    (256, EcDsaP384),
                    (384, EcDsaP256),
                    (384, EcDsaP384),
                ] {
                    // A key of aws-lc-rs signs with the hash of its own curve only.
                    if cfg!(feature = "aws-lc-rs") && our_curve != of_hash {
                        continue;
                    }
                    let what = format!("client {active}, {name}, {hash}, {our_curve}, {theirs:?}");
                    let ours = if our_curve == 256 {
                        EcDsaP256
                    } else {
                        EcDsaP384
                    };
                    let (us, _) = ossl_identity_with(ours);
                    let (peer, cert) = ossl_identity_with(theirs);
                    let mut ossl = OsslDtlsImpl::new_configured(cert, name, |ctx| {
                        ctx.set_sigalgs_list(hash).expect("a signature algorithm");
                    })
                    .expect("OpenSSL endpoint");
                    let (credentials, _) = us.credentials(&[X509], &peer);
                    // Our certificate is signed with the hash of its own key.
                    let config = Config::builder()
                        .dtls12_cipher_suites(&[suite])
                        .send_chain_not_listed(true);
                    let mut dtls_rs = endpoint_with(config, credentials, active);
                    let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
                    assert!(passed, "{what}: {outputs:?}");
                    passes += 1;
                }
            }
        }
    }
    assert_eq!(passes, if cfg!(feature = "aws-lc-rs") { 16 } else { 32 });
}

/// A server that only knows certificates may ask for one that the client does not have. The
/// client says so (RFC 5246, section 7.4.6), and the server decides.
#[test]
fn a_client_without_the_type_that_openssl_asks_for_sends_none() {
    let us = Identity::new();
    let (peer, cert) = ossl_identity();
    let mut ossl = OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
        ctx.set_verify(openssl::ssl::SslVerifyMode::PEER);
    })
    .expect("OpenSSL endpoint");
    let (credentials, _) = us.credentials(&[RawPublicKey], &peer);
    let mut dtls_rs = endpoint_with(one_suite(), credentials.accept(&[X509]), true);
    let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
    assert!(passed, "{outputs:?}");
}

#[test]
fn the_server_learns_the_name_that_the_client_asks_for() {
    let (us, peer) = (Identity::new(), Identity::new());
    for name in [None, Some("leshan.example.org")] {
        let (mut credentials, _) = us.credentials(&[X509], &peer);
        if let Some(name) = name {
            credentials = credentials.with_server_name(name);
        }
        let mut client = endpoint(credentials, true);
        let (credentials, _) = peer.credentials(&[X509], &us);
        let mut server = endpoint(credentials.with_server_name("not.sent"), false);
        assert_eq!(server.server_name(), None);

        let mut answers = 0;
        let outcome = tampered_handshake(&mut client, &mut server, |from_server, packet| {
            if from_server {
                answers += server_hello_extension(packet, SERVER_NAME).iter().len();
            } else if let Some(data) = client_hello_extension(packet, SERVER_NAME) {
                let name = name.expect("no name to send");
                // The length of the list, the type of the name, and its length.
                assert_eq!(data[..5], [0, 21, 0, 0, 18]);
                assert_eq!(&data[5..], name.as_bytes());
            }
        });
        assert!(outcome.is_connected(), "{outcome:?}");
        assert_eq!(server.server_name(), name);
        assert_eq!(client.server_name(), None);
        // RFC 6066, section 3: the server says that it uses the name.
        assert_eq!(answers, usize::from(name.is_some()));
    }
}

/// Never both, as there is one name at most (RFC 6066, section 3).
#[test]
fn the_name_in_the_credentials_goes_before_that_in_the_config() {
    let (us, peer) = (Identity::new(), Identity::new());
    for name in [None, Some("leshan.example.org")] {
        let (mut credentials, _) = us.credentials(&[RawPublicKey], &peer);
        if let Some(name) = name {
            credentials = credentials.with_server_name(name);
        }
        let builder = one_suite().with_server_name("config.example");
        let mut client = endpoint_with(builder, credentials, true);
        let (credentials, _) = peer.credentials(&[RawPublicKey], &us);
        let mut server = endpoint_with(one_suite(), credentials, false);
        assert!(handshake(&mut client, &mut server).is_connected());
        assert_eq!(server.server_name(), name.or(Some("config.example")));
    }
}

#[test]
fn a_malformed_server_name_ends_the_handshake() {
    let (us, peer) = (Identity::new(), Identity::new());
    let run = |data: &[u8]| {
        // Room for the data. What is left goes in a name of a type that nobody knows.
        let name = "a".repeat(40);
        let (credentials, _) = us.credentials(&[X509], &peer);
        let mut client = endpoint(credentials.with_server_name(name), true);
        let mut server = endpoint(peer.credentials(&[X509], &us).0, false);
        let outcome = tampered_handshake(&mut client, &mut server, |from_server, packet| {
            if !from_server && let Some(at) = client_hello_extension(packet, SERVER_NAME) {
                let rest = at.len() - 2 - data.len();
                at[2..2 + data.len()].copy_from_slice(data);
                let other = &mut at[2 + data.len()..];
                other[..3].copy_from_slice(&[9, 0, (rest - 3) as u8]);
            }
        });
        (outcome, server)
    };
    for (data, error, description) in [
        // An empty name
        (&[0, 0, 0][..], SecurityError::MalformedServerName, 50),
        // Two names of one type
        (
            &[0, 0, 1, b'a', 0, 0, 1, b'b'],
            SecurityError::ServerNameNotPermitted,
            47,
        ),
        // Names that are not in ASCII, and with a dot at the end
        (
            &[0, 0, 2, 0xc3, 0xa4],
            SecurityError::ServerNameNotPermitted,
            47,
        ),
        (
            &[0, 0, 2, b'a', b'.'],
            SecurityError::ServerNameNotPermitted,
            47,
        ),
    ] {
        let (outcome, server) = run(data);
        assert!(outcome.nobody_connected(), "{outcome:?}");
        assert_eq!(outcome.server_error, Some(error.into()));
        assert_eq!(outcome.client_error, alert(description));
        assert_eq!(server.server_name(), None);
        assert!(server.is_closed());
    }

    // The server goes on without a name that is an address. Finished then notices the change.
    let (outcome, server) = run(b"\0\0\x09192.0.2.1");
    let error = outcome.server_error.expect("changed hello");
    assert_ne!(error, SecurityError::MalformedServerName.into());
    assert_ne!(error, SecurityError::ServerNameNotPermitted.into());
    assert_eq!(server.server_name(), None);
}

#[test]
fn a_client_with_a_name_that_cannot_be_sent_is_refused_at_once() {
    let us = Identity::new();
    for name in ["", "192.0.2.1", "2001:db8::1", "example.org."] {
        let (credentials, _) = us.credentials(&[X509], &us);
        let credentials = credentials.with_server_name(name);
        let dtls =
            Dtls::new_12_with_credentials(config(Config::builder()), credentials, Instant::now());
        assert_eq!(
            dtls.err(),
            Some(ConfigError::InvalidServerName.into()),
            "{name}"
        );
    }
}

#[test]
fn openssl_reads_our_server_name_and_we_read_its_own() {
    let us = Identity::new();
    for active in [true, false] {
        let (peer, cert) = ossl_identity();
        let seen = Arc::new(Mutex::new(None));
        let seen_by_ossl = Arc::clone(&seen);
        let mut ossl = OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
            // OpenSSL then says in its ServerHello that it used the name.
            ctx.set_servername_callback(move |ssl, _alert| {
                let name = ssl.servername(openssl::ssl::NameType::HOST_NAME);
                *seen_by_ossl.lock().unwrap() = name.map(String::from);
                Ok(())
            });
        })
        .expect("OpenSSL endpoint");
        let (credentials, _) = us.credentials(&[X509], &peer);
        let credentials = credentials.with_server_name("from.dtls-rs.example");
        let mut dtls_rs = endpoint_with(one_suite(), credentials, active);
        if !active {
            ossl.set_host_name("from.openssl.example").expect("name");
        }

        let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
        assert!(passed, "client {active}: {outputs:?}");
        if active {
            assert_eq!(
                seen.lock().unwrap().as_deref(),
                Some("from.dtls-rs.example")
            );
        } else {
            assert_eq!(dtls_rs.server_name(), Some("from.openssl.example"));
        }
    }
}

/// RFC 7301.
#[test]
fn openssl_agrees_with_us_on_a_protocol() {
    const THEIRS: &[u8] = b"\x01x\x04coap";
    let us = Identity::new();
    for active in [true, false] {
        let (peer, cert) = ossl_identity();
        let mut ossl = OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
            ctx.set_alpn_protos(THEIRS).expect("protocols");
            ctx.set_alpn_select_callback(|_, offered| {
                let chosen = openssl::ssl::select_next_proto(THEIRS, offered);
                chosen.ok_or(openssl::ssl::AlpnError::ALERT_FATAL)
            });
        })
        .expect("OpenSSL endpoint");
        let config = one_suite().alpn_protocols(&[b"y", b"coap"]);
        let (credentials, _) = us.credentials(&[X509], &peer);
        let mut dtls_rs = endpoint_with(config, credentials, active);

        let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
        assert!(passed, "client {active}: {outputs:?}");
        assert_eq!(dtls_rs.alpn_protocol(), Some(&b"coap"[..]));
    }
}

/// RFC 6066, section 4: OpenSSL takes our answer and our size, and we take its own.
#[test]
fn openssl_agrees_with_us_on_the_size_of_records() {
    let us = Identity::new();
    let size = MaxFragmentLength::Bytes512;
    for active in [true, false] {
        let (peer, cert) = ossl_identity();
        let mut ossl = OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
            if !active {
                ask_for_512_bytes(ctx);
            }
        })
        .expect("OpenSSL endpoint");
        // They are too long for one record.
        let chain = vec![us.certificate.certificate.clone(); 4];
        let config = one_suite().intermediates(chain).send_chain_not_listed(true);
        let config = match active {
            true => config.max_fragment_length(size),
            false => config,
        };
        let (credentials, _) = us.credentials(&[X509], &peer);
        let mut dtls_rs = endpoint_with(config, credentials, active);

        let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
        assert!(passed, "client {active}: {outputs:?}");
        assert_eq!(dtls_rs.max_fragment_length(), Some(size));
    }
}

/// RFC 5246, section 7.3: each of the two goes on with the session of the other, and what it knows of the peer
/// stays. That is with an ID, and with a ticket (RFC 5077).
#[test]
fn openssl_goes_on_with_a_session_and_so_do_we() {
    let us = Identity::new();
    for active in [true, false] {
        let kinds = [Some(X509), Some(RawPublicKey), None];
        for (kind, has_ticket) in kinds
            .iter()
            .flat_map(|kind| [(*kind, false), (*kind, true)])
        {
            let what = format!("client {active}, {kind:?}, ticket {has_ticket}");
            let options = match has_ticket {
                true => SslOptions::empty(),
                false => SslOptions::NO_TICKET,
            };
            let (peer, cert) = ossl_identity();
            let mut ossl = match kind {
                Some(kind) => OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
                    let number = if kind == X509 { 0 } else { 2 };
                    set_certificate_types(ctx, CertificateTypes::OfClient, &[number]);
                    set_certificate_types(ctx, CertificateTypes::OfServer, &[number]);
                    ctx.set_options(options);
                    ctx.set_session_id_context(b"dtls-rs").expect("context");
                }),
                None => {
                    let list = "ECDHE-PSK-CHACHA20-POLY1305";
                    let (identity, key) = (b"device", b"0123456789abcdef");
                    OsslDtlsImpl::new_psk_with_options(list, identity, key, options)
                }
            }
            .expect("OpenSSL endpoint");
            let store = Arc::new(MemorySessionStore::new(1));
            let provider = one_suite().build().unwrap().crypto_provider().clone();
            let key = SessionTicketKey::new(&provider, Instant::now()).expect("a key");
            let connect = |ossl: &mut OsslDtlsImpl, session: Option<&Session>| {
                let config = match (kind, active) {
                    (Some(_), _) => one_suite(),
                    (None, true) => {
                        Config::builder().with_psk_client(b"device".to_vec(), Arc::new(OnePsk))
                    }
                    (None, false) => Config::builder().with_psk_server(None, Arc::new(OnePsk)),
                };
                let config = match active {
                    true => config.keep_session(true),
                    false if has_ticket => config.session_ticket_keys(std::slice::from_ref(&key)),
                    false => config.session_store(store.clone()),
                };
                let mut dtls_rs = match kind {
                    Some(_) => {
                        let (credentials, _) = us.credentials(&[X509, RawPublicKey], &peer);
                        endpoint_with(config, credentials, active)
                    }
                    None => {
                        let mut dtls_rs =
                            Dtls::new_12_psk(Arc::new(config.build().unwrap()), Instant::now());
                        dtls_rs.set_active(active);
                        dtls_rs
                    }
                };
                assert!(session.is_none_or(|session| dtls_rs.resume(session)));
                let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, ossl);
                assert!(passed, "{what}: {outputs:?}");
                match kind {
                    Some(RawPublicKey) => assert!(outputs.peer_raw_public_key.is_some()),
                    Some(_) => assert!(outputs.peer_cert.is_some()),
                    None => {
                        let identity = (!active).then_some(&b"device"[..]);
                        assert_eq!(dtls_rs.peer_psk_identity(), identity);
                    }
                }
                dtls_rs
            };
            let first = connect(&mut ossl, None);
            assert!(!first.is_resumed() && !ossl.is_resumed(), "{what}");
            let session = first.session();
            let has_id = session.as_ref().map(|session| !session.id().is_empty());
            assert_eq!(has_id, active.then_some(!has_ticket), "{what}");
            let mut another = ossl.another().expect("OpenSSL endpoint");
            let second = connect(&mut another, session.as_ref());
            assert!(second.is_resumed() && another.is_resumed(), "{what}");
        }
    }
}

/// Certificates that nobody looks at but the verifier: dtls-rs only reads the first.
fn intermediates(count: usize, size: usize) -> Vec<Vec<u8>> {
    (0..count).map(|i| vec![i as u8; size]).collect()
}

/// An endpoint that sends these after its certificate, or after `shown` in place of it. It does so whatever
/// they are.
fn endpoint_with_chain(
    own: &Identity,
    shown: &DtlsCertificate,
    intermediates: &[Vec<u8>],
    peer: &Identity,
    active: bool,
) -> (Dtls, Arc<Known>) {
    let (credentials, known) = own.credentials(&[], peer);
    let credentials = credentials.with_certificate(shown.clone());
    let config = Config::builder()
        .intermediates(intermediates.to_vec())
        .send_chain_not_listed(true);
    (endpoint_with(config, credentials, active), known)
}

#[test]
fn the_verifier_gets_the_whole_chain_in_its_order() {
    let (client, server) = (Identity::new(), Identity::new());
    // The first is long enough for a peer that needs several datagrams for a certificate.
    for (others, size) in [(1, 3000), (3, 600), (31, 1)] {
        let mut client_chain = intermediates(others, size);
        let mut server_chain = intermediates(others, size + 1);
        let (mut client_end, client_known) =
            endpoint_with_chain(&client, &client.certificate, &client_chain, &server, true);
        let (mut server_end, server_known) =
            endpoint_with_chain(&server, &server.certificate, &server_chain, &client, false);

        let outcome = handshake(&mut client_end, &mut server_end);
        assert!(outcome.is_connected(), "{others}: {outcome:?}");
        assert_data_passes(&mut client_end, &mut server_end);
        let reversed = |chain: &[Vec<u8>]| chain.iter().rev().cloned().collect::<Vec<_>>();
        assert_eq!(outcome.client.intermediates, reversed(&server_chain));
        assert_eq!(outcome.server.intermediates, reversed(&client_chain));
        client_chain.insert(0, client.certificate.certificate.clone());
        server_chain.insert(0, server.certificate.certificate.clone());
        let asked = std::mem::take(&mut *client_known.asked.lock().unwrap());
        assert_eq!(asked, [(X509, server_chain)]);
        let asked = std::mem::take(&mut *server_known.asked.lock().unwrap());
        assert_eq!(asked, [(X509, client_chain)]);
        // The event has the certificate of the peer itself, as before.
        let own = Some(server.certificate.certificate.clone());
        assert_eq!(outcome.client.peer_cert, own);
    }
}

/// The proof is for the first certificate, whatever else is in the chain.
#[test]
fn a_chain_is_only_as_good_as_the_key_of_its_first_certificate() {
    let (us, peer, thief) = (Identity::new(), Identity::new(), Identity::new());
    for thief_is_client in [true, false] {
        let stolen = DtlsCertificate {
            certificate: peer.certificate.certificate.clone(),
            private_key: thief.certificate.private_key.clone(),
        };
        let own = [thief.certificate.certificate.clone()];
        let (mut thief_end, _) = endpoint_with_chain(&thief, &stolen, &own, &us, thief_is_client);
        let (credentials, known) = us.credentials(&[X509], &peer);
        let mut our_end = endpoint(credentials, !thief_is_client);

        let (ours, error) = if thief_is_client {
            let outcome = handshake(&mut thief_end, &mut our_end);
            (outcome.server, outcome.server_error)
        } else {
            let outcome = handshake(&mut our_end, &mut thief_end);
            (outcome.client, outcome.client_error)
        };
        assert_eq!(known.asked.lock().unwrap().len(), 1);
        assert!(!ours.connected);
        let wrong_proof = matches!(
            error,
            Some(Error::CryptoError(
                CryptoError::SignatureVerificationFailed { .. }
            ))
        );
        assert!(wrong_proof, "{error:?}");
    }
}

#[test]
fn a_chain_that_is_too_long_to_send_ends_the_handshake() {
    let (client, server) = (Identity::new(), Identity::new());
    let long = intermediates(10, 2000);
    let (mut server_end, _) =
        endpoint_with_chain(&server, &server.certificate, &long, &client, false);
    let (credentials, _) = client.credentials(&[X509], &server);
    let mut client_end = endpoint(credentials, true);
    let outcome = handshake(&mut client_end, &mut server_end);
    assert!(outcome.nobody_connected());
    assert_eq!(outcome.server_error, Some(Error::TransmitQueueFull));
}

/// A handshake over a link that loses what `is_lost` says, with whether it is from the server.
fn handshake_with_loss(
    client: &mut Dtls,
    server: &mut Dtls,
    mut is_lost: impl FnMut(bool, &[u8]) -> bool,
) -> Outcome {
    let mut outcome = Outcome::default();
    let mut now = Instant::now();
    while !outcome.is_connected() {
        outcome.client_error = client.handle_timeout(now).err();
        outcome.server_error = server.handle_timeout(now).err();
        if outcome.client_error.is_some() || outcome.server_error.is_some() {
            break;
        }
        let from_client = drain_outputs(client);
        let from_server = drain_outputs(server);
        let next = [from_client.timeout, from_server.timeout];
        let from_client = keep(&mut outcome.client, from_client);
        let from_server = keep(&mut outcome.server, from_server);
        if from_client.is_empty() && from_server.is_empty() {
            now = next.into_iter().flatten().min().expect("a timer");
        }
        for packet in from_client.iter().filter(|packet| !is_lost(false, packet)) {
            server.handle_packet(packet).expect("the server takes it");
        }
        for packet in from_server.iter().filter(|packet| !is_lost(true, packet)) {
            client.handle_packet(packet).expect("the client takes it");
        }
    }
    outcome
}

/// RFC 6347, section 4.1.1.1.
#[test]
fn chains_get_through_a_link_for_small_datagrams() {
    let (client, server) = (Identity::new(), Identity::new());
    let chain = intermediates(2, 900);
    let (mut client_end, _) =
        endpoint_with_chain(&client, &client.certificate, &chain, &server, true);
    let (mut server_end, _) =
        endpoint_with_chain(&server, &server.certificate, &chain, &client, false);
    let mut lost = [0, 0];
    let outcome = handshake_with_loss(&mut client_end, &mut server_end, |from_server, packet| {
        lost[usize::from(from_server)] += u32::from(packet.len() > 508);
        packet.len() > 508
    });
    assert!(outcome.is_connected(), "{outcome:?}");
    // The client can know by then that only small ones come through, as its ClientHello had no answer so often.
    assert!(lost[1] > 0, "{lost:?}");
    // The size of what comes after the handshake is not changed.
    let long = [b'x'; 1000];
    server_end.send_application_data(&long).expect("send");
    let outcome = handshake(&mut client_end, &mut server_end);
    assert_eq!(outcome.client.app_data, [long]);
}

#[test]
fn a_flight_with_too_many_small_datagrams_keeps_its_size() {
    let (client, server) = (Identity::new(), Identity::new());
    let chain = intermediates(3, 2000);
    let (mut server_end, _) =
        endpoint_with_chain(&server, &server.certificate, &chain, &client, false);
    let (credentials, _) = client.credentials(&[X509], &server);
    let mut client_end = endpoint(credentials, true);
    // The flight begins with a ServerHello. It gets through when it comes for the fourth time.
    let mut flights = 0;
    let mut largest = 0;
    let outcome = handshake_with_loss(&mut client_end, &mut server_end, |from_server, packet| {
        flights += u32::from(from_server && packet[0] == 22 && packet[13] == 2);
        if flights == 4 {
            largest = largest.max(packet.len());
        }
        from_server && (1..4).contains(&flights)
    });
    assert!(outcome.is_connected(), "{outcome:?}");
    assert!(largest > 508, "{largest}");
}

/// OpenSSL checks our chain against the authority alone, and we get its chain.
#[test]
fn chains_work_with_openssl_in_both_roles() {
    let root = OsslDtlsCert::authority("root", None);
    let between = OsslDtlsCert::authority("between", Some(&root));
    let der = |cert: &OsslDtlsCert| cert.x509.to_der().expect("DER");
    for active in [true, false] {
        for with_chain in [true, false] {
            let ours = OsslDtlsCert::signed("dtls-rs", &between);
            let theirs = OsslDtlsCert::signed("openssl", &between);
            let intermediates = with_chain.then(|| der(&between));

            let mut ossl = OsslDtlsImpl::new_configured(theirs.clone(), OSSL_SUITE, |ctx| {
                let mode = openssl::ssl::SslVerifyMode::PEER
                    | openssl::ssl::SslVerifyMode::FAIL_IF_NO_PEER_CERT;
                ctx.set_verify_callback(mode, |ok, _ctx| ok);
                ctx.cert_store_mut()
                    .add_cert(root.x509.clone())
                    .expect("root");
                ctx.add_extra_chain_cert(between.x509.clone())
                    .expect("between");
            })
            .expect("OpenSSL endpoint");
            let known = Arc::new(Known {
                certificates: vec![der(&theirs)],
                ..Known::default()
            });
            let credentials = Credentials::new(known.clone()).with_certificate(DtlsCertificate {
                certificate: der(&ours),
                private_key: ours.pkey.private_key_to_pkcs8().expect("private key"),
            });
            let config = one_suite().intermediates(intermediates);
            let mut dtls_rs = endpoint_with(config, credentials, active);

            let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
            // Without the certificate in between, OpenSSL does not get to the authority.
            assert_eq!(passed, with_chain, "client {active}: {outputs:?}");
            assert_eq!(ossl.is_connected(), with_chain);
            let chain = vec![der(&theirs), der(&between)];
            if with_chain {
                assert_eq!(*known.asked.lock().unwrap(), [(X509, chain)]);
            }
        }
    }
}

/// RFC 5246, section 7.4.2: the client lists nothing of an authority with an RSA key. A raw public key has no
/// chain (RFC 7250, section 3).
#[test]
fn a_client_that_cannot_check_a_chain_gets_a_raw_public_key() {
    let (client, mut server) = (Identity::new(), Identity::new());
    let signed = OsslDtlsCert::signed("server", &OsslDtlsCert::rsa_authority("root"));
    server.certificate = DtlsCertificate {
        certificate: signed.x509.to_der().expect("DER"),
        private_key: signed.pkey.private_key_to_pkcs8().expect("private key"),
    };
    let rsa = SignatureScheme::RSA_PKCS1_SHA256;
    let ecdsa = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let shown_as = |types: &[CertificateType], listed: &[SignatureScheme]| {
        let (credentials, _) = client.credentials(&[X509, RawPublicKey], &server);
        // The server takes the first type of the client that it has: a certificate.
        let config = Config::builder().with_chain_signature_algorithms(listed);
        let mut client_end = endpoint_with(config, credentials, true);
        let (credentials, _) = server.credentials(types, &client);
        let mut server_end = endpoint(credentials, false);
        handshake(&mut client_end, &mut server_end)
    };
    let outcome = shown_as(&[X509, RawPublicKey], &[ecdsa, rsa]);
    assert!(outcome.is_connected(), "{outcome:?}");
    let certificate = Some(server.certificate.certificate.clone());
    assert_eq!(outcome.client.peer_cert, certificate);

    let outcome = shown_as(&[X509, RawPublicKey], &[ecdsa]);
    assert!(outcome.is_connected(), "{outcome:?}");
    assert_eq!(outcome.client.peer_cert, None);
    let public_key = Some(server.public_key.clone());
    assert_eq!(outcome.client.peer_raw_public_key, public_key);

    let outcome = shown_as(&[X509], &[ecdsa]);
    assert!(outcome.nobody_connected());
    let error = CertificateError::ChainNotListedByPeer(0);
    assert_eq!(outcome.server_error, Some(error.into()));

    // As a client it has both too, and this server takes only a raw public key.
    let (credentials, _) = server.credentials(&[X509, RawPublicKey], &client);
    let mut client_end = endpoint(credentials, true);
    let (credentials, _) = client.credentials(&[X509], &server);
    let mut server_end = endpoint(credentials.accept(&[RawPublicKey]), false);
    let outcome = handshake(&mut client_end, &mut server_end);
    assert!(outcome.is_connected(), "{outcome:?}");
    assert_eq!(outcome.server.peer_raw_public_key, Some(server.public_key));
}

/// RFC 8422, section 5.3: the key is on a curve that the client lists, also if it is a raw public key.
#[test]
fn a_client_gets_the_type_whose_key_is_on_a_curve_of_its_own() {
    let client = Identity::new();
    let [(p256, _), (p384, _)] =
        [DtlsPKeyType::EcDsaP256, DtlsPKeyType::EcDsaP384].map(ossl_identity_with);
    let server = Identity {
        certificate: p256.certificate,
        ..p384
    };
    let shown_as = |types: &[CertificateType], curves: &[NamedGroup]| {
        let groups = [&[NamedGroup::X25519], curves].concat();
        let (credentials, _) = client.credentials(&[X509, RawPublicKey], &server);
        let mut client_end = endpoint_with(Config::builder().kx_groups(&groups), credentials, true);
        let (credentials, _) = server.credentials(types, &client);
        let mut server_end = endpoint(credentials, false);
        handshake(&mut client_end, &mut server_end)
    };
    let both = [X509, RawPublicKey];
    let [p256, p384] = [NamedGroup::Secp256r1, NamedGroup::Secp384r1];
    // The server takes the first type of the client that it can show: a certificate.
    for (types, curves, shown) in [
        (&both[..], &[p256, p384][..], Some(X509)),
        (&both, &[p256], Some(X509)),
        (&both, &[p384], Some(RawPublicKey)),
        (&both, &[], None),
        (&[X509], &[p384], None),
        (&[RawPublicKey], &[p384], Some(RawPublicKey)),
        (&[RawPublicKey], &[p256], None),
    ] {
        let outcome = shown_as(types, curves);
        let what = format!("{types:?}, {curves:?}: {outcome:?}");
        assert_eq!(outcome.is_connected(), shown.is_some(), "{what}");
        let of = |kind| (shown == Some(kind)).then(|| server.shown(kind).to_vec());
        assert_eq!(outcome.client.peer_cert, of(X509), "{what}");
        assert_eq!(
            outcome.client.peer_raw_public_key,
            of(RawPublicKey),
            "{what}"
        );
        if shown.is_none() {
            assert!(outcome.nobody_connected(), "{what}");
            let error = CertificateError::CurveNotListedByPeer;
            assert_eq!(outcome.server_error, Some(error.into()), "{what}");
            assert_eq!(outcome.client_error, alert(40), "{what}");
        }
    }
}

/// OpenSSL has a certificate with P-256, and holds to the same rule as a server.
#[test]
fn openssl_shows_its_certificate_only_to_a_client_that_lists_the_curve() {
    let us = Identity::new();
    let [x25519, p256] = [NamedGroup::X25519, NamedGroup::Secp256r1];
    for (groups, connects) in [(&[x25519][..], false), (&[x25519, p256], true)] {
        let (peer, cert) = ossl_identity();
        let mut ossl =
            OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |_| {}).expect("OpenSSL endpoint");
        let (credentials, _) = us.credentials(&[X509], &peer);
        let mut dtls_rs = endpoint_with(one_suite().kx_groups(groups), credentials, true);
        let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
        assert_eq!(passed, connects, "{groups:?}: {outputs:?}");
    }
}

/// The other way round, OpenSSL says what it takes in its ClientHello and in its CertificateRequest.
#[test]
fn openssl_gets_a_certificate_of_an_authority_with_an_rsa_key_if_it_lists_it() {
    let authority = OsslDtlsCert::rsa_authority("root");
    let der = |cert: &OsslDtlsCert| cert.x509.to_der().expect("DER");
    for active in [true, false] {
        for (takes, is_shown) in [("ECDSA+SHA256:RSA+SHA256", true), ("ECDSA+SHA256", false)] {
            // Our server ends the handshake then. The test before this one has that.
            if !active && !is_shown {
                continue;
            }
            let ours = OsslDtlsCert::signed("dtls-rs", &authority);
            let (peer, cert) = ossl_identity();
            let mut ossl = OsslDtlsImpl::new_configured(cert, OSSL_SUITE, |ctx| {
                ctx.set_sigalgs_list(takes).expect("signature algorithms");
                let mode = openssl::ssl::SslVerifyMode::PEER
                    | openssl::ssl::SslVerifyMode::FAIL_IF_NO_PEER_CERT;
                ctx.set_verify_callback(mode, |_, _| true);
            })
            .expect("OpenSSL endpoint");
            let known = Arc::new(Known {
                certificates: vec![peer.certificate.certificate.clone()],
                ..Known::default()
            });
            let credentials = Credentials::new(known).with_certificate(DtlsCertificate {
                certificate: der(&ours),
                private_key: ours.pkey.private_key_to_pkcs8().expect("private key"),
            });
            let mut dtls_rs = endpoint_with(one_suite(), credentials, active);
            let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
            assert_eq!(passed, is_shown, "client {active}: {outputs:?}");
            assert_eq!(ossl.is_connected(), is_shown);
        }
    }
}

/// Checks that the certificate of the peer is signed by an authority with an RSA key.
struct SignedByRsa {
    authority: OsslDtlsCert,
    takes: Vec<SignatureScheme>,
}

impl PeerVerifier for SignedByRsa {
    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let own = openssl::x509::X509::from_der(chain[0]).expect("a certificate");
        assert_eq!(
            own.signature_algorithm().object().nid(),
            openssl::nid::Nid::SHA256WITHRSAENCRYPTION
        );
        let is_right = own.verify(&self.authority.pkey).expect("a key");
        is_right.then_some(None).ok_or(PeerRejected::BadCertificate)
    }

    fn chain_signature_algorithms(&self) -> Option<&[SignatureScheme]> {
        Some(&self.takes)
    }
}

/// OpenSSL only shows a certificate that is signed in a way that `signature_algorithms_cert` has, if a client
/// sends that. So it has read ours.
#[test]
fn openssl_shows_a_certificate_of_an_authority_with_an_rsa_key_if_we_take_it() {
    let authority = OsslDtlsCert::rsa_authority("root");
    let der = |cert: &OsslDtlsCert| cert.x509.to_der().expect("DER");
    for active in [true, false] {
        for (takes, is_taken) in [
            (SignatureScheme::RSA_PKCS1_SHA256, true),
            (SignatureScheme::ECDSA_SECP521R1_SHA512, false),
        ] {
            // A server of DTLS 1.2 has no way to say the second.
            if !active && !is_taken {
                continue;
            }
            let ours = OsslDtlsCert::signed("dtls-rs", &authority);
            let theirs = OsslDtlsCert::signed("openssl", &authority);
            let mut ossl = OsslDtlsImpl::new_configured(theirs.clone(), OSSL_SUITE, |_| {})
                .expect("OpenSSL endpoint");
            let verifier = Arc::new(SignedByRsa {
                authority: authority.clone(),
                takes: vec![takes],
            });
            let credentials = Credentials::new(verifier).with_certificate(DtlsCertificate {
                certificate: der(&ours),
                private_key: ours.pkey.private_key_to_pkcs8().expect("private key"),
            });
            let mut dtls_rs = endpoint_with(one_suite(), credentials, active);
            let (outputs, passed) = handshake_with_ossl(&mut dtls_rs, &mut ossl);
            assert_eq!(passed, is_taken, "client {active}: {outputs:?}");
            let shown = is_taken.then(|| der(&theirs));
            assert_eq!(outputs.peer_cert, shown);
        }
    }
}
