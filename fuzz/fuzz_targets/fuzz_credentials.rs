#![no_main]

//! Fuzz target for an endpoint with `Credentials`, beside a peer that is the one it trusts, has a
//! stolen public key, or is a stranger.
//!
//! The input chooses roles, types of certificate and key, and then steps: datagrams of the peer
//! as they are, changed, repeated or left out, forged messages, and time. The endpoint goes on
//! after errors, as a careless application would.
//!
//! Both can have the extensions that are off by default, and go on with a session of before.
//!
//! Only the trusted peer may ever be connected, and the verifier has to have been asked.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::crypto::{CryptoProvider, Digest, HashAlgorithm, SignatureAlgorithm, SignatureVerifier};
use dtls::{CachedCertificate, CertificateError, CertificateType, Config, Credentials};
use dtls::{
    ClientCertificateUrl, MaxFragmentLength, MemorySessionStore, Session, SessionTicketKey,
};
use dtls::{
    CryptoError, Dtls, DtlsCertificate, Error, Output, PeerRejected, PeerVerifier, PskResolver,
};
use libfuzzer_sys::fuzz_target;

const MAX_STEPS: usize = 60;
const FROM_PEER: &[u8] = b"from peer";
const SECRET: &[u8] = b"secret";
const PSK: &[u8] = b"0123456789abcdef";
const WRONG_PSK: &[u8] = b"fedcba9876543210";

/// A certificate, and the public key in it.
struct Identity {
    public_key: Vec<u8>,
    certificate: DtlsCertificate,
}

struct Identities {
    victim: Identity,
    peer: Identity,
    thief: Identity,
}

static IDENTITIES: OnceLock<Identities> = OnceLock::new();

fn identity() -> Identity {
    let certificate = generate_self_signed_certificate().expect("certificate");
    let config = Config::default();
    let keys = config.crypto_provider().key_provider;
    let private_key = keys.load_private_key(&certificate.private_key);
    Identity {
        public_key: private_key
            .expect("private key")
            .public_key()
            .expect("public key"),
        certificate,
    }
}

fn identities() -> &'static Identities {
    IDENTITIES.get_or_init(|| Identities {
        victim: identity(),
        peer: identity(),
        thief: identity(),
    })
}

/// Trusts one peer, or all.
struct Trust {
    known: &'static Identity,
    all: bool,
    asked: AtomicUsize,
    refused: AtomicBool,
}

impl Trust {
    fn new(known: &'static Identity, all: bool) -> Arc<Self> {
        Arc::new(Trust {
            known,
            all,
            asked: AtomicUsize::new(0),
            refused: AtomicBool::new(false),
        })
    }

    fn decide(&self, is_known: bool) -> Result<Option<String>, PeerRejected> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        if self.all || is_known {
            return Ok(None);
        }
        self.refused.store(true, Ordering::Relaxed);
        Err(PeerRejected::CertificateUnknown)
    }
}

impl PeerVerifier for Trust {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        self.decide(public_key == self.known.public_key)
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        assert!((1..=32).contains(&chain.len()));
        self.decide(chain[0] == self.known.certificate.certificate)
    }
}

/// Says that every signature is right. With it, an endpoint can show a key that is not its own.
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

struct FixedPsk(&'static [u8]);

impl PskResolver for FixedPsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.to_vec())
    }
}

/// What is left of the input. It gives zeros at its end.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }

    fn number(&mut self) -> usize {
        self.byte().into()
    }

    fn choose<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.number() % from.len()]
    }

    fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (bytes, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        bytes
    }
}

/// Credentials that show one identity, with the private key of another. The input chooses the
/// types.
fn credentials(
    input: &mut Input,
    shown: &Identity,
    signer: &Identity,
    trust: Arc<Trust>,
) -> Credentials {
    use CertificateType::{RawPublicKey, X509};

    let types = input.choose(&[
        &[RawPublicKey][..],
        &[X509],
        &[RawPublicKey, X509],
        &[X509, RawPublicKey],
    ]);
    let private_key = &signer.certificate.private_key;
    let mut credentials = Credentials::new(trust)
        .with_server_name("a.example")
        .accept(&[RawPublicKey, X509]);
    for certificate_type in types {
        credentials = if *certificate_type == RawPublicKey {
            credentials.with_raw_public_key(shown.public_key.clone(), private_key.clone())
        } else {
            credentials.with_certificate(DtlsCertificate {
                certificate: shown.certificate.certificate.clone(),
                private_key: private_key.clone(),
            })
        };
    }
    credentials
}

/// A record with one handshake message.
fn forged_message(input: &mut Input, message_seq: u8) -> Vec<u8> {
    const CERTIFICATE: u8 = 11;
    let kind = input.choose(&[1, 2, 3, CERTIFICATE, 12, 13, 14, 15, 16, 20, 4, 0]);
    let length = input.number() * 2;
    let mut body = input.bytes(length).to_vec();
    // Shapes of a Certificate message that get past the outer lengths
    if kind == CERTIFICATE {
        match input.number() % 4 {
            0 => {}
            // One item
            1 => prepend_length(&mut body),
            // A list of one
            2 => {
                prepend_length(&mut body);
                prepend_length(&mut body);
            }
            // The trusted public key, or one close to it
            _ => {
                body = identities().peer.public_key.clone();
                let at = input.number() % body.len();
                body[at] ^= input.byte();
                prepend_length(&mut body);
            }
        }
    }

    let length = (body.len() as u16).to_be_bytes();
    let mut out = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 1, input.byte(), input.byte()];
    out.extend((body.len() as u16 + 12).to_be_bytes());
    out.extend([kind, 0, length[0], length[1], 0, message_seq]);
    out.extend([0, 0, 0, 0, length[0], length[1]]);
    out.extend(body);
    out
}

fn prepend_length(body: &mut Vec<u8>) {
    let length = (body.len() as u32).to_be_bytes();
    body.splice(0..0, length[1..].iter().copied());
}

/// This datagram with one more extension in its first message, if that is a whole hello.
fn with_extension(packet: &[u8], kind: u16, data: &[u8]) -> Option<Vec<u8>> {
    const BODY: usize = 13 + 12;
    let length = usize::from(u16::from_be_bytes(*packet.get(11..)?.first_chunk()?));
    let (record, rest) = packet.split_at_checked(13 + length)?;
    let is_client = *record.get(13)? == 1;
    let is_hello = record[0] == 22 && record[4] == 0 && (is_client || record[13] == 2);
    if !is_hello || record.len() < BODY || record[14..17] != record[22..25] {
        return None;
    }
    // The version, the random and the ID
    let behind = |at: usize| Some(at + 1 + usize::from(*record.get(at)?));
    let mut at = behind(BODY + 34)?;
    if is_client {
        at = behind(at)?;
        at += 2 + usize::from(u16::from_be_bytes(*record.get(at..)?.first_chunk()?));
        at = behind(at)?;
    } else {
        at += 3;
    }
    let mut out = record.to_vec();
    out.extend(kind.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    let more = (4 + data.len()) as u16;
    // The record, the message, its only fragment and the extensions
    for at in [11, 15, 23, at] {
        let length = out.get_mut(at..at + 2)?;
        let longer = u16::from_be_bytes([length[0], length[1]]).checked_add(more)?;
        length.copy_from_slice(&longer.to_be_bytes());
    }
    Some([&out, rest].concat())
}

/// The session of two ends where nothing is wrong.
fn session(mut client: Dtls, mut server: Dtls, now: Instant) -> Option<Session> {
    client.set_active(true);
    server.set_active(false);
    client.handle_timeout(now).ok()?;
    server.handle_timeout(now).ok()?;
    let mut buffer = [0; 4096];
    for _ in 0..10 {
        for is_client in [true, false] {
            let (from, to) = match is_client {
                true => (&mut client, &mut server),
                false => (&mut server, &mut client),
            };
            loop {
                match from.poll_output(&mut buffer) {
                    Output::Packet(packet) => to.handle_packet(packet).ok()?,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
        }
    }
    client.session()
}

/// Keys and certificates that nobody has a private key for, or that are none.
fn verify_forged(data: &[u8]) {
    let peer = &identities().peer;
    let mut key = peer.public_key.clone();
    let mut certificate = peer.certificate.certificate.clone();
    for change in data.as_chunks::<3>().0.iter().take(6) {
        let at = usize::from(u16::from_be_bytes([change[0], change[1]]));
        for bytes in [&mut key, &mut certificate] {
            let at = at % bytes.len();
            bytes[at] ^= change[2];
        }
    }
    let config = Config::default();
    let verifier = config.crypto_provider().signature_verification;
    let signature = &data[..data.len().min(72)];
    for hash in [HashAlgorithm::SHA256, HashAlgorithm::SHA384] {
        let ecdsa = SignatureAlgorithm::ECDSA;
        let digest = &config
            .crypto_provider()
            .digest(hash, SECRET)
            .expect("a hash");
        for key in [data, &key] {
            let verified = verifier.verify_signature_with_public_key(key, digest, signature, ecdsa);
            assert!(verified.is_err());
        }
        for certificate in [data, &certificate] {
            let verified = verifier.verify_signature(certificate, digest, signature, ecdsa);
            assert!(verified.is_err());
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Identities {
        victim: own,
        peer: known,
        thief,
    } = identities();
    let mut input = Input(data);
    let mode = input.byte();
    let more = input.byte();
    if mode & 7 == 7 {
        return verify_forged(input.0);
    }
    let victim_is_client = mode & 1 == 1;
    let small_datagrams = mode & 32 != 0;
    let with_psk = mode & 64 != 0;
    let (shown, signer) = match (mode >> 1) % 3 {
        0 => (known, known),
        1 => (known, thief),
        _ => (thief, thief),
    };
    let is_honest = std::ptr::eq(signer, known);

    // Both know what the trusted peer shows, if it has no intermediates. Only a client has a use for that.
    let cached = [
        CachedCertificate::x509(&[&known.certificate.certificate]),
        CachedCertificate::raw_public_key(&known.public_key),
    ];
    let cached = if mode & 128 != 0 { &cached[..] } else { &[] };

    let mut now = Instant::now();
    let key = SessionTicketKey::new(Config::default().crypto_provider(), now).expect("a key");
    let store = Arc::new(MemorySessionStore::new(4));

    let config = |intermediates: usize, psk: &'static [u8], provider: Option<CryptoProvider>| {
        let mut builder = Config::builder()
            .intermediates(vec![vec![1; 40]; intermediates])
            .dangerously_set_rng_seed(7)
            .cached_certificates(cached)
            .mtu(if small_datagrams { 200 } else { 1150 });
        if with_psk {
            builder = builder.with_psk_client(b"device".to_vec(), Arc::new(FixedPsk(psk)));
        }
        if more & 1 != 0 {
            builder = builder
                .alpn_protocols(&[b"coap", b"co"])
                .max_fragment_length(MaxFragmentLength::Bytes1024)
                .client_certificate_url(ClientCertificateUrl::pki_path("http://a/b", [7; 20]));
        }
        if more & 2 != 0 {
            builder = builder.keep_session(true);
            builder = match more & 4 != 0 {
                true => builder.session_ticket_keys(std::slice::from_ref(&key)),
                false => builder.session_store(store.clone()),
            };
        }
        if let Some(provider) = provider {
            builder = builder.with_crypto_provider(provider);
        }
        Arc::new(builder.build().expect("config"))
    };

    let trust = Trust::new(known, false);
    let own_types = [input.byte()];
    let own_config = config(input.number() % 4, PSK, None);
    let new_victim = |trust: &Arc<Trust>| {
        let own_credentials = credentials(&mut Input(&own_types), own, own, Arc::clone(trust));
        Dtls::new_12_with_credentials(own_config.clone(), own_credentials, now)
            .expect("credentials")
    };
    let mut victim = new_victim(&trust);
    let gullible = CryptoProvider {
        signature_verification: &Gullible,
        ..Config::default().crypto_provider().clone()
    };
    let intermediates = input.number() % 4;
    let peer_config = match is_honest {
        true => config(intermediates, PSK, None),
        false => config(intermediates, WRONG_PSK, Some(gullible)),
    };
    let peer_types = [input.byte()];
    let new_peer = || {
        let trust = Trust::new(own, true);
        let peer_credentials = credentials(&mut Input(&peer_types), shown, signer, trust);
        Dtls::new_12_with_credentials(peer_config.clone(), peer_credentials, now)
            .expect("credentials")
    };
    let mut peer = new_peer();
    victim.set_active(victim_is_client);
    peer.set_active(!victim_is_client);
    if more & 8 != 0 && more & 2 != 0 && is_honest {
        let (first, other) = (new_victim(&Trust::new(known, false)), new_peer());
        let (client, server) = match victim_is_client {
            true => (first, other),
            false => (other, first),
        };
        if let Some(session) = session(client, server, now) {
            let client = match victim_is_client {
                true => &mut victim,
                false => &mut peer,
            };
            client.resume(&session);
        }
    }
    let _ = victim.handle_timeout(now);
    let _ = peer.handle_timeout(now);
    let _ = victim.send_application_data(SECRET);
    let _ = peer.send_application_data(FROM_PEER);

    let mut buffer = [0; 4096];
    let mut from_peer: Vec<Vec<u8>> = Vec::new();
    let mut next = 0;
    let mut connected = false;
    let mut shown_to_us = false;
    let mut refused = false;

    for _ in 0..MAX_STEPS {
        loop {
            match victim.poll_output(&mut buffer) {
                Output::Packet(packet) => {
                    let _ = peer.handle_packet(packet);
                }
                Output::Connected => {
                    assert!(is_honest, "an impostor is connected");
                    assert!(!connected && !refused);
                    assert!(!trust.refused.load(Ordering::Relaxed));
                    let asked = trust.asked.load(Ordering::Relaxed);
                    match shown_to_us {
                        true => assert_eq!(asked, 1),
                        false => assert!(with_psk),
                    }
                    connected = true;
                }
                Output::ApplicationData(data) => {
                    assert!(connected);
                    assert_eq!(data, FROM_PEER);
                }
                Output::PeerCert(certificate) => {
                    assert!(is_honest && !shown_to_us);
                    assert_eq!(certificate, known.certificate.certificate);
                    shown_to_us = true;
                }
                Output::PeerRawPublicKey(public_key) => {
                    assert!(is_honest && !shown_to_us);
                    assert_eq!(public_key, known.public_key);
                    shown_to_us = true;
                }
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert!(trust.asked.load(Ordering::Relaxed) <= 1);
        // The peer was told why, and nothing is left to do.
        assert!(!refused || victim.is_closed());
        loop {
            match peer.poll_output(&mut buffer) {
                Output::Packet(packet) => from_peer.push(packet.to_vec()),
                Output::ApplicationData(data) => assert!(is_honest, "an impostor got {data:?}"),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        if input.0.is_empty() && next >= from_peer.len() {
            return;
        }

        let packet = from_peer.get(next);
        let result = match (input.number() % 16, packet) {
            (0..=8, Some(packet)) => {
                next += 1;
                victim.handle_packet(packet)
            }
            (9, _) => {
                let message_seq = input.byte() % 10;
                victim.handle_packet(&forged_message(&mut input, message_seq))
            }
            (10 | 11, Some(packet)) => {
                next += 1;
                let mut packet = packet.clone();
                for _ in 0..1 + input.number() % 3 {
                    let at = (input.number() * 256 + input.number()) % packet.len();
                    packet[at] ^= input.byte();
                }
                victim.handle_packet(&packet)
            }
            (12, _) if !from_peer.is_empty() => {
                victim.handle_packet(&from_peer[input.number() % from_peer.len()])
            }
            (13, Some(_)) => {
                next += 1;
                Ok(())
            }
            (15, Some(packet)) if input.0.first().is_some_and(|byte| byte & 1 == 1) => {
                next += 1;
                input.byte();
                let kind = input.choose(&[0, 1, 2, 11, 13, 14, 16, 19, 20, 23, 25, 35, 50, 0xff01]);
                let length = input.number() % 80;
                let changed = with_extension(packet, kind, input.bytes(length));
                victim.handle_packet(changed.as_deref().unwrap_or(packet))
            }
            (14, Some(packet)) => {
                // A forged message, before the one that has its number
                next += 1;
                let message_seq = packet.get(18).copied().unwrap_or(0);
                let mut forged = forged_message(&mut input, message_seq);
                forged.extend_from_slice(packet);
                victim.handle_packet(&forged)
            }
            _ => {
                now += Duration::from_millis(input.number() as u64 * 20);
                let _ = peer.handle_timeout(now);
                victim.handle_timeout(now)
            }
        };
        refused |= matches!(
            result,
            Err(Error::CertificateError(CertificateError::PeerRejected(_))
                | Error::CryptoError(CryptoError::SignatureVerificationFailed { .. }))
        );
    }
});
