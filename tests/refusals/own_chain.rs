//! Which chain of ours a peer gets, by the signatures that it lists (RFC 5246, sections 7.4.2 and 7.4.6, and
//! RFC 8446, sections 4.2.3 and 4.4.2).

use std::sync::Arc;
use std::time::Instant;

use dtls::crypto::{Dtls12CipherSuite, NamedGroup};
use dtls::{CertificateError, Config, Credentials, Dtls, DtlsCertificate, Error};
use dtls::{ConfigBuilder, PeerRejected, PeerVerifier, PskResolver};
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time, Asn1Type};
use openssl::dsa::Dsa;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Extension, X509Name, X509NameBuilder};

use crate::peer::*;

const P256: u16 = ECDSA_SECP256R1_SHA256;
const P384: u16 = ECDSA_SECP384R1_SHA384;
const RSA: u16 = 0x0401;
const SHA1: u16 = 0x0203;

const HANDSHAKE_FAILURE: u8 = 40;
const DECODE_ERROR: u8 = 50;

type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Result<Dtls, Error>;

/// Somebody who has a certificate, or signs one.
struct Party {
    name: &'static str,
    key: PKey<Private>,
    /// What its certificates have as the identifier of its key, if they have one.
    key_id: Option<u8>,
}

impl Party {
    fn with_curve(name: &'static str, curve: Nid) -> Self {
        let group = EcGroup::from_curve_name(curve).expect("a curve");
        let key = EcKey::generate(&group).expect("make a key");
        let key = PKey::from_ec_key(key).expect("a private key");
        let key_id = None;
        Party { name, key, key_id }
    }

    fn with_rsa(name: &'static str) -> Self {
        let key = Rsa::generate(2048).expect("make a key");
        let key = PKey::from_rsa(key).expect("a private key");
        let key_id = None;
        Party { name, key, key_id }
    }

    fn with_dsa(name: &'static str) -> Self {
        let key = Dsa::generate(1024).expect("make a key");
        let key = PKey::from_dsa(key).expect("a private key");
        let key_id = None;
        Party { name, key, key_id }
    }

    fn name(&self) -> X509Name {
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_nid(Nid::COMMONNAME, self.name)
            .expect("name");
        name.build()
    }

    /// The certificate that `issuer` makes for this one.
    fn by(&self, issuer: &Party, digest: MessageDigest) -> Vec<u8> {
        self.made(issuer, digest, 2)
    }

    /// One whose version has this number, which is one less than its name.
    fn of_version(&self, number: i32, issuer: &Party) -> Vec<u8> {
        self.made(issuer, MessageDigest::sha256(), number)
    }

    fn made(&self, issuer: &Party, digest: MessageDigest, version: i32) -> Vec<u8> {
        self.with_names([&self.name(), &issuer.name()], issuer, digest, version)
    }

    /// One that says these names of itself and of its issuer.
    fn with_names(
        &self,
        [own_name, issuer_name]: [&X509Name; 2],
        issuer: &Party,
        digest: MessageDigest,
        version: i32,
    ) -> Vec<u8> {
        let make = || {
            let mut builder = X509::builder()?;
            builder.set_version(version)?;
            builder.set_subject_name(own_name)?;
            builder.set_issuer_name(issuer_name)?;
            let (from, until) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(1)?);
            builder.set_not_before(&from)?;
            builder.set_not_after(&until)?;
            builder.set_pubkey(&self.key)?;
            // RFC 5280, sections 4.2.1.1 and 4.2.1.2
            if let Some((own, authority)) = self.key_id.zip(issuer.key_id) {
                for (id, value) in [
                    ("2.5.29.14", &[4, 1, own][..]),
                    ("2.5.29.35", &[0x30, 3, 0x80, 1, authority]),
                ] {
                    let id = Asn1Object::from_str(id)?;
                    let value = Asn1OctetString::new_from_bytes(value)?;
                    builder.append_extension(X509Extension::new_from_der(&id, false, &value)?)?;
                }
            }
            builder.sign(&issuer.key, digest)?;
            builder.build().to_der()
        };
        make().expect("make a certificate")
    }
}

impl Party {
    /// One that it signs itself, with this key usage if there is one.
    fn with_key_usage(&self, usage: Option<&[u8]>) -> Vec<u8> {
        let make = || {
            let mut builder = X509::builder()?;
            builder.set_version(2)?;
            builder.set_subject_name(&self.name())?;
            builder.set_issuer_name(&self.name())?;
            let (from, until) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(1)?);
            builder.set_not_before(&from)?;
            builder.set_not_after(&until)?;
            builder.set_pubkey(&self.key)?;
            if let Some(usage) = usage {
                let id = Asn1Object::from_str("2.5.29.15")?;
                let value = Asn1OctetString::new_from_bytes(usage)?;
                builder.append_extension(X509Extension::new_from_der(&id, true, &value)?)?;
            }
            builder.sign(&self.key, MessageDigest::sha256())?;
            builder.build().to_der()
        };
        make().expect("make a certificate")
    }
}

/// The certificate of our end comes first. It always has a key with P-256.
struct Chain {
    what: &'static str,
    certificates: Vec<Vec<u8>>,
    private_key: Vec<u8>,
}

/// What a peer lists: `signature_algorithms`, and `signature_algorithms_cert` if it has that.
type Listed = (&'static [u16], Option<&'static [u16]>);

/// What becomes of a chain with one that lists this.
struct Case {
    chain: Chain,
    listed: Listed,
    /// For both roles of DTLS 1.2. Our server gives this error, and our client sends no certificate. There is no
    /// session at all with a chain that is out of order.
    in_12: Result<(), CertificateError>,
    client_of_13: Result<(), CertificateError>,
    server_of_13: Result<(), CertificateError>,
}

impl Case {
    /// What can have a session with this chain that takes this version.
    fn of(&self, version: New) -> Vec<New> {
        match self.in_12 {
            Err(CertificateError::OwnChainNotInOrder(_)) => vec![Dtls::new_13],
            _ => vec![version, Dtls::new_auto],
        }
    }
}

fn cases() -> Vec<Case> {
    let [sha1, sha256, sha384] = [
        MessageDigest::sha1(),
        MessageDigest::sha256(),
        MessageDigest::sha384(),
    ];
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let with_p256 = Party::with_curve("P-256", Nid::X9_62_PRIME256V1);
    let with_p384 = Party::with_curve("P-384", Nid::SECP384R1);
    let with_rsa = Party::with_rsa("RSA");
    let chain = |what, certificates: &[Vec<u8>]| Chain {
        what,
        certificates: certificates.to_vec(),
        private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
    };
    let own = |digest| chain("self-signed", &[us.by(&us, digest)]);
    let not_listed = |position| Err(CertificateError::ChainNotListedByPeer(position));
    let by_p256 = us.by(&with_p256, sha256);

    let mut cases = Vec::new();
    let mut case = |chain, listed, in_12, client_of_13, server_of_13| {
        cases.push(Case {
            chain,
            listed,
            in_12,
            client_of_13,
            server_of_13,
        });
    };
    // One that is self-signed counts in DTLS 1.2 alone.
    case(own(sha256), (&[P256], None), Ok(()), Ok(()), Ok(()));
    let with_sha384 = || own(sha384);
    case(
        with_sha384(),
        (&[P256], None),
        not_listed(0),
        Ok(()),
        Ok(()),
    );
    case(own(sha1), (&[P256], None), not_listed(0), Ok(()), Ok(()));

    // Only `signature_algorithms`, only what goes with the other list, and both
    let one = || chain("SHA-384", &[us.by(&with_p256, sha384)]);
    // P-256 with SHA-384 has no value in DTLS 1.3, but without the issuer nobody can know.
    case(one(), (&[P256], None), not_listed(0), not_listed(0), Ok(()));
    case(one(), (&[P256, P384], None), Ok(()), Ok(()), Ok(()));
    case(one(), (&[P256], Some(&[P384])), Ok(()), Ok(()), Ok(()));
    let listed = (&[P256, P384][..], Some(&[P256][..]));
    case(one(), listed, not_listed(0), not_listed(0), Ok(()));

    // Each certificate counts, and the error says which one it is.
    let one = || chain("RSA", &[us.by(&with_rsa, sha256)]);
    case(one(), (&[P256], None), not_listed(0), not_listed(0), Ok(()));
    case(one(), (&[P256, RSA], None), Ok(()), Ok(()), Ok(()));
    case(one(), (&[P256], Some(&[RSA])), Ok(()), Ok(()), Ok(()));
    let between = with_p256.by(&with_rsa, sha256);
    let two = || chain("RSA above", &[by_p256.clone(), between.clone()]);
    case(two(), (&[P256], None), not_listed(1), not_listed(1), Ok(()));
    case(two(), (&[P256, RSA], None), Ok(()), Ok(()), Ok(()));

    // A root that the peer cannot check, and need not in DTLS 1.3
    for digest in [sha1, sha384] {
        let root = with_p256.by(&with_p256, digest);
        let two = chain("root", &[by_p256.clone(), root]);
        case(two, (&[P256], None), not_listed(1), Ok(()), Ok(()));
    }

    // With P-384, but with SHA-256. No value of DTLS 1.3 says that, and the chain only shows it with the issuer.
    let one = us.by(&with_p384, sha256);
    let alone = chain("P-384", std::slice::from_ref(&one));
    case(alone, (&[P256, P384], None), Ok(()), Ok(()), Ok(()));
    let root = with_p384.by(&with_p384, sha384);
    let with_issuer = chain("P-384 and root", &[one, root]);
    let listed = (&[P256, P384][..], None);
    case(with_issuer, listed, Ok(()), not_listed(0), Ok(()));
    // The same wherever its issuer is
    let one = us.by(&with_p384, sha256);
    let middle = with_p384.by(&with_p256, sha256);
    let root = with_p256.by(&with_p256, sha256);
    let out_of_order = chain("the root before its issuer", &[one, root, middle]);
    let unordered = Err(CertificateError::OwnChainNotInOrder(1));
    case(out_of_order, listed, unordered, not_listed(0), Ok(()));

    // A server of DTLS 1.3 holds back what has SHA-1.
    let one = || chain("SHA-1", &[us.by(&with_p256, sha1)]);
    let refused = || not_listed(0);
    case(one(), (&[P256], None), refused(), refused(), refused());
    case(one(), (&[P256, SHA1], None), Ok(()), Ok(()), Ok(()));
    case(one(), (&[P256], Some(&[SHA1])), Ok(()), Ok(()), Ok(()));
    let listed = (&[P256, SHA1][..], Some(&[P256][..]));
    case(one(), listed, refused(), refused(), refused());

    // The next key of an authority, signed with the one before: the name is the same, and the key is not.
    let mut next = Party::with_curve("authority", Nid::X9_62_PRIME256V1);
    let rsa = Party::with_rsa("authority");
    let mut same_type = Party::with_curve("authority", Nid::X9_62_PRIME256V1);
    (next.key_id, same_type.key_id) = (Some(2), Some(1));
    for (before, digest, is_sha1) in [
        (&rsa, sha1, true),
        (&rsa, sha256, false),
        (&same_type, sha1, true),
        (&same_type, sha384, false),
    ] {
        let two = [us.by(&next, sha256), next.by(before, digest)];
        let server_of_13 = if is_sha1 { not_listed(1) } else { Ok(()) };
        let two = chain("the next key of an authority", &two);
        case(
            two,
            (&[P256], None),
            not_listed(1),
            not_listed(1),
            server_of_13,
        );
    }
    let two = [us.by(&next, sha256), next.by(&next, sha1)];
    let two = chain("the root of its next key", &two);
    case(two, (&[P256], None), not_listed(1), Ok(()), Ok(()));
    let old_root = rsa.by(&rsa, sha1);
    let three = [us.by(&next, sha256), next.by(&rsa, sha1), old_root];
    let three = chain("the next key of an authority, and the old root", &three);
    let refused = || not_listed(1);
    case(three, (&[P256], None), refused(), refused(), refused());

    // Each key of an authority can be the one that has signed, and none has signed itself here.
    let mut before = Party::with_curve("authority", Nid::SECP384R1);
    before.key_id = Some(3);
    let [leaf, middle, root] = [
        us.by(&next, sha256),
        next.by(&before, sha384),
        before.by(&before, sha384),
    ];
    let refused = || not_listed(0);
    for certificates in [
        &[leaf.clone(), middle.clone()][..],
        &[leaf.clone(), middle.clone(), root.clone()],
        &[leaf, root, middle],
    ] {
        let chain = chain("two keys of an authority", certificates);
        case(chain, (&[P256, P384], None), Ok(()), Ok(()), Ok(()));
    }
    // The root shown is not the one that has signed: its key makes no such signature.
    let other_root = chain(
        "the old root alone",
        &[us.by(&next, sha256), rsa.by(&rsa, sha256)],
    );
    case(other_root, (&[P256], None), not_listed(1), Ok(()), Ok(()));
    let namesake = Party::with_rsa("us");
    let one = chain("an authority with our name", &[us.by(&namesake, sha1)]);
    case(one, (&[P256], None), refused(), refused(), refused());

    // These must not be used, also if the peer lists them.
    for (issuer, digest, listed) in [
        (&with_rsa, MessageDigest::md5(), &[P256, 0x0101][..]),
        (&with_rsa, MessageDigest::sha224(), &[P256, 0x0301]),
        (&with_p256, MessageDigest::sha224(), &[P256, 0x0303]),
    ] {
        let one = chain("MD5 or SHA-224", &[us.by(issuer, digest)]);
        case(one, (listed, None), refused(), refused(), refused());
    }

    let with_dsa = Party::with_dsa("DSA");
    for (digest, value) in [(sha1, &[P256, 0x0202][..]), (sha256, &[P256, 0x0402])] {
        let one = chain("DSA", &[us.by(&with_dsa, digest)]);
        case(one, (value, None), refused(), refused(), refused());
    }

    let between = with_p256.by(&with_p384, sha1);
    let two = chain("SHA-1 above", &[by_p256.clone(), between]);
    let refused = || not_listed(1);
    case(two, (&[P256], None), refused(), refused(), refused());
    cases
}

fn subject(new: New, chain: &Chain, sends_any: bool, is_client: bool) -> Subject {
    let now = Instant::now();
    let config = Config::builder()
        .use_server_cookie(false)
        .kx_groups(&[NamedGroup::Secp256r1])
        .intermediates(chain.certificates[1..].to_vec())
        .send_chain_not_listed(sends_any);
    let certificate = DtlsCertificate {
        certificate: chain.certificates[0].clone(),
        private_key: chain.private_key.clone(),
    };
    let config = Arc::new(config.build().expect("config"));
    Subject::new(
        new(config, certificate, now).expect("a certificate"),
        is_client,
        now,
    )
}

fn list(schemes: &[u16]) -> Vec<u8> {
    let schemes = schemes.iter().flat_map(|one| one.to_be_bytes());
    with_len::<2>(&schemes.collect::<Vec<_>>())
}

/// A client that says this in its hello.
fn client((in_messages, in_chain): Listed, mut peer: Peer) -> Peer {
    peer.without_extensions = vec![SIGNATURE_ALGORITHMS];
    peer.more_extensions = vec![(SIGNATURE_ALGORITHMS, list(in_messages))];
    let in_chain = in_chain.map(|listed| (SIGNATURE_ALGORITHMS_CERT, list(listed)));
    peer.more_extensions.extend(in_chain);
    peer
}

/// A server that says this in its CertificateRequest.
fn server((in_messages, in_chain): Listed, mut peer: Peer) -> Peer {
    peer.requested = in_messages.to_vec();
    let Some(in_chain) = in_chain else {
        return peer;
    };
    let more = extension(&list(in_chain));
    peer.alter(Part::Message(CERTIFICATE_REQUEST), move |body| {
        add(body, &more)
    })
}

fn extension(data: &[u8]) -> Vec<u8> {
    let kind = SIGNATURE_ALGORITHMS_CERT.to_be_bytes();
    [&kind[..], &with_len::<2>(data)].concat()
}

/// Put an extension behind the others of a CertificateRequest of DTLS 1.3, which has no context.
fn add(body: &mut Vec<u8>, extension: &[u8]) {
    body.extend(extension);
    let len = (body.len() - 3) as u16;
    body[1..3].copy_from_slice(&len.to_be_bytes());
}

fn peer_of_12() -> Peer {
    dtls12::peer(dtls12::ECDHE_ECDSA_AES128_GCM_SHA256, None)
}

fn peer_of_13() -> Peer {
    dtls13::peer(dtls13::AES_128_GCM_SHA256)
}

/// The bodies of the Certificate messages of both sides, in their order.
fn certificates(mut transcript: &[u8], header: usize) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    while !transcript.is_empty() {
        let len = u32::from_be_bytes([0, transcript[1], transcript[2], transcript[3]]);
        let (message, rest) = transcript.split_at(header + len as usize);
        if message[0] == CERTIFICATE {
            found.push(message[header..].to_vec());
        }
        transcript = rest;
    }
    found
}

/// What a Certificate message with this chain has.
fn message_of(chain: &[Vec<u8>], is_12: bool) -> Vec<u8> {
    // No context, and no extensions
    let (context, after) = if is_12 {
        (vec![], vec![])
    } else {
        (vec![0], vec![0, 0])
    };
    let entries = chain.iter();
    let entries = entries.flat_map(|der| [with_len::<3>(der), after.clone()].concat());
    [context, with_len::<3>(&entries.collect::<Vec<_>>())].concat()
}

/// Our end as a client in both versions, without and with the setting.
fn assert_client(case: &Case) {
    for sends_any in [false, true] {
        let what = format!(
            "{}, {:04x?}, any: {sends_any}",
            case.chain.what, case.listed
        );
        let shown = |result: &Result<_, _>| match sends_any || result.is_ok() {
            true => &case.chain.certificates[..],
            false => &[],
        };
        for new in case.of(Dtls::new_12) {
            // The CertificateRequest of DTLS 1.2 has one list.
            if case.listed.1.is_some() || case.of(new).len() == 1 {
                continue;
            }
            let client = subject(new, &case.chain, sends_any, true);
            let session = dtls12::Session::accept(server(case.listed, peer_of_12()), client);
            assert!(session.subject.connected, "{what}");
            let sent = certificates(&session.transcript, MESSAGE_HEADER).pop();
            assert_eq!(sent, Some(message_of(shown(&case.in_12), true)), "{what}");
        }
        for new in case.of(Dtls::new_13) {
            let client = subject(new, &case.chain, sends_any, true);
            let session = dtls13::Session::accept(server(case.listed, peer_of_13()), client);
            assert!(session.subject.connected, "{what}");
            let sent = certificates(&session.transcript, 4).pop();
            let expected = message_of(shown(&case.client_of_13), false);
            assert_eq!(sent, Some(expected), "{what}");
        }
    }
}

/// The same as a server.
fn assert_server(case: &Case) {
    for sends_any in [false, true] {
        let what = format!(
            "{}, {:04x?}, any: {sends_any}",
            case.chain.what, case.listed
        );
        for (new, is_12) in [
            (Dtls::new_12 as New, true),
            (Dtls::new_auto, true),
            (Dtls::new_13, false),
            (Dtls::new_auto, false),
        ] {
            // Only the one of DTLS 1.3 takes any order.
            if case.of(new).len() == 1 && new as usize != Dtls::new_13 as New as usize {
                continue;
            }
            let server = subject(new, &case.chain, sends_any, false);
            let (subject, sent, alerts) = if is_12 {
                let client = client(case.listed, peer_of_12());
                let mut session = dtls12::Session::connect(client, server);
                let sent = certificates(&session.transcript, MESSAGE_HEADER);
                let alerts = session.alerts();
                (session.subject, sent, alerts)
            } else {
                let client = client(case.listed, peer_of_13());
                let session = dtls13::Session::connect(client, server);
                let sent = certificates(&session.transcript, 4);
                let alerts = session.alerts;
                (session.subject, sent, alerts)
            };
            let expected = if is_12 {
                &case.in_12
            } else {
                &case.server_of_13
            };
            match expected {
                Err(error) if !sends_any => {
                    assert_eq!(subject.error, Some(Error::from(error.clone())), "{what}");
                    assert!(!subject.connected, "{what}");
                    assert!(sent.is_empty(), "{what}");
                    assert_eq!(alerts, [(0, vec![2, HANDSHAKE_FAILURE])], "{what}");
                }
                _ => {
                    assert_eq!(subject.error, None, "{what}");
                    assert!(subject.connected, "{what}");
                    let expected = message_of(&case.chain.certificates, is_12);
                    assert_eq!(sent.first(), Some(&expected), "{what}");
                }
            }
        }
    }
}

#[test]
fn a_client_sends_only_a_chain_that_the_server_lists() {
    cases().iter().for_each(assert_client);
}

#[test]
fn a_server_ends_the_handshake_if_the_client_cannot_get_its_chain() {
    cases().iter().for_each(assert_server);
}

/// Nobody knows how such a certificate is signed. So it fits no list, and it is not known to have SHA-1 or
/// anything older, which is all that a server of DTLS 1.3 asks.
#[test]
fn a_chain_with_a_certificate_that_cannot_be_read_is_held_back() {
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let own = us.by(&us, MessageDigest::sha256());
    for other in [vec![1; 9], own[..own.len() - 1].to_vec()] {
        let unread = Err(CertificateError::OwnCertificateNotRead(1));
        let case = Case {
            chain: Chain {
                what: "not a certificate",
                certificates: vec![own.clone(), other],
                private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
            },
            listed: (&[P256, P384], None),
            in_12: unread.clone(),
            client_of_13: unread,
            server_of_13: Ok(()),
        };
        assert_client(&case);
        assert_server(&case);

        // What comes above it still counts.
        let above = Party::with_curve("above", Nid::X9_62_PRIME256V1);
        let mut case = case;
        let with_sha1 = above.by(&us, MessageDigest::sha1());
        case.chain.certificates.push(with_sha1);
        case.server_of_13 = Err(CertificateError::ChainNotListedByPeer(2));
        assert_client(&case);
        assert_server(&case);
    }
}

/// RFC 8446, section 4.2.3: a list has up to 32,767 values, and those that nobody knows count for nothing. What
/// goes with the chain can be the last one.
#[test]
fn a_long_list_counts_to_its_end() {
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let issuer = Party::with_rsa("RSA");
    let unknown = [0x0a0a, 0xfafa, P384, 0xfe00];
    let mut long: Vec<u16> = [P256].into_iter().chain(unknown.repeat(50)).collect();
    for (last, is_listed) in [(RSA, true), (0x0501, false)] {
        long.push(last);
        let listed: &'static [u16] = long.clone().leak();
        long.pop();
        for listed in [(listed, None), (&[P256][..], Some(listed))] {
            let not_listed = || match is_listed {
                true => Ok(()),
                false => Err(CertificateError::ChainNotListedByPeer(0)),
            };
            let case = Case {
                chain: Chain {
                    what: "a long list",
                    certificates: vec![us.by(&issuer, MessageDigest::sha256())],
                    private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
                },
                listed,
                in_12: not_listed(),
                client_of_13: not_listed(),
                server_of_13: Ok(()),
            };
            assert_client(&case);
            assert_server(&case);
        }
    }

    // A server of DTLS 1.3 needs the last one only for SHA-1, which is to come after all others.
    long.push(SHA1);
    let listed: &'static [u16] = long.leak();
    for listed in [(listed, None), (&[P256][..], Some(listed))] {
        let issuer = Party::with_curve("P-256", Nid::X9_62_PRIME256V1);
        assert_server(&Case {
            chain: Chain {
                what: "a long list with SHA-1",
                certificates: vec![us.by(&issuer, MessageDigest::sha1())],
                private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
            },
            listed,
            in_12: Ok(()),
            client_of_13: Ok(()),
            server_of_13: Ok(()),
        });
    }
}

/// RFC 9147, section 5.1: a server keeps nothing of a client without its cookie, and does no work for it that the
/// answer does not need. So the first ClientHello gets a HelloRetryRequest, whatever the chain of the server is.
#[test]
fn a_server_reads_its_chain_only_for_a_client_with_its_cookie() {
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let issuer = Party::with_curve("P-256", Nid::X9_62_PRIME256V1);
    let certificate = DtlsCertificate {
        certificate: us.by(&issuer, MessageDigest::sha1()),
        private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
    };
    let now = Instant::now();
    for new in [Dtls::new_13 as New, Dtls::new_auto] {
        let config = Config::builder().kx_groups(&[NamedGroup::Secp256r1]);
        let config = Arc::new(config.use_server_cookie(true).build().expect("config"));
        let server = Subject::new(
            new(config, certificate.clone(), now).expect("a certificate"),
            false,
            now,
        );
        let client = client((&[P256], None), peer_of_13());
        let session = dtls13::Session::connect(client, server);
        // After a HelloRetryRequest, the hash of the first ClientHello begins the transcript (RFC 8446, section 4.4.1).
        const MESSAGE_HASH: u8 = 254;
        assert_eq!(session.transcript[0], MESSAGE_HASH);
        assert_eq!(session.subject.refused, []);
        let error = CertificateError::ChainNotListedByPeer(0);
        assert_eq!(session.subject.error, Some(Error::from(error)));
        assert_eq!(session.alerts, [(0, vec![2, HANDSHAKE_FAILURE])]);
        assert!(session.subject.dtls.is_closed());
    }
}

/// RFC 8446, sections 4.2 and 4.2.3: it has two bytes for each value, and one value at least, and it is there
/// once. Section 6.2 has `decode_error` for a message that cannot be read. A server waits for another hello
/// then, as it does for each that it cannot read: anybody can send one (RFC 9147, section 4.5.2).
#[test]
fn a_list_for_the_chain_that_cannot_be_read_is_not_taken() {
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let chain = Chain {
        what: "self-signed",
        certificates: vec![us.by(&us, MessageDigest::sha256())],
        private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
    };
    for (data, is_right) in [
        (&[0, 2, 4, 3][..], true),
        (&[0, 0], false),
        (&[], false),
        (&[0], false),
        (&[0, 1, 4], false),
        (&[0, 3, 4, 3, 5], false),
        (&[0, 4, 4, 3], false),
        (&[0, 2, 4, 3, 5, 3], false),
    ] {
        let what = format!("{data:?}");
        let expected = is_right.then_some(()).ok_or(vec![2, DECODE_ERROR]);
        let hello = |mut peer: Peer| {
            peer.more_extensions = vec![(SIGNATURE_ALGORITHMS_CERT, data.to_vec())];
            peer
        };
        let server = subject(Dtls::new_12, &chain, false, false);
        let session = dtls12::Session::connect(hello(peer_of_12()), server);
        let is_waiting = !session.subject.dtls.is_closed() && session.subject.error.is_none();
        assert_eq!((session.subject.connected, is_waiting), (is_right, true));
        let server = subject(Dtls::new_13, &chain, false, false);
        let session = dtls13::Session::connect(hello(peer_of_13()), server);
        let is_waiting = !session.subject.dtls.is_closed() && session.subject.error.is_none();
        assert_eq!((session.subject.connected, is_waiting), (is_right, true));
        assert_eq!(session.alerts, []);

        let more = extension(data);
        let mut peer = peer_of_13().alter(Part::Message(CERTIFICATE_REQUEST), move |body| {
            add(body, &more)
        });
        peer.requested = vec![P256];
        let client = subject(Dtls::new_13, &chain, false, true);
        let session = dtls13::Session::accept(peer, client);
        let told = session.alerts.first().map(|(_, alert)| alert.clone());
        assert_eq!(told.map_or(Ok(()), Err), expected, "{what}");
        assert_eq!(session.subject.connected, is_right, "{what}");
    }

    for count in [1, 2] {
        let more = extension(&list(&[P256])).repeat(count);
        let mut peer = peer_of_13().alter(Part::Message(CERTIFICATE_REQUEST), move |body| {
            add(body, &more)
        });
        peer.requested = vec![P256];
        let client = subject(Dtls::new_13, &chain, false, true);
        let session = dtls13::Session::accept(peer, client);
        assert_eq!(session.subject.connected, count == 1);
    }
}

struct TrustAll;

impl PeerVerifier for TrustAll {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// RFC 5246, sections 7.4.2 and 7.4.6, and RFC 8446, section 4.4.2.2: if there is a key usage, it has
/// digitalSignature, which is the first bit (RFC 5280, section 4.2.1.3).
#[test]
fn a_certificate_whose_key_must_not_sign_is_refused_at_once() {
    const DIGITAL_SIGNATURE: &[u8] = &[3, 2, 7, 0x80];
    const SIGNATURE_AND_AGREEMENT: &[u8] = &[3, 2, 3, 0x88];
    const KEY_AGREEMENT: &[u8] = &[3, 2, 3, 0x08];
    const ALL_BUT_SIGNATURE: &[u8] = &[3, 3, 7, 0x7F, 0x80];
    const NOTHING: &[u8] = &[3, 1, 0];
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    for (usage, can_sign) in [
        (None, true),
        (Some(DIGITAL_SIGNATURE), true),
        (Some(SIGNATURE_AND_AGREEMENT), true),
        (Some(KEY_AGREEMENT), false),
        (Some(ALL_BUT_SIGNATURE), false),
        (Some(NOTHING), false),
    ] {
        let certificate = DtlsCertificate {
            certificate: us.with_key_usage(usage),
            private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
        };
        let now = Instant::now();
        let credentials =
            Credentials::new(Arc::new(TrustAll)).with_certificate(certificate.clone());
        let error = Dtls::new_12_with_credentials(Arc::default(), credentials, now).err();
        let expected = (!can_sign).then(|| Error::from(CertificateError::KeyUsageForbidsSigning));
        assert_eq!(error, expected, "{usage:?}");
        for new in [Dtls::new_12 as New, Dtls::new_13, Dtls::new_auto] {
            let made = new(Arc::default(), certificate.clone(), now);
            assert_eq!(made.err(), expected, "{usage:?}");
        }
    }
}

/// RFC 5246, section 7.4.2: each certificate is of who has issued the one before it, and of version 3. DTLS 1.3 does
/// not ask for an order, and so an endpoint without a cipher suite of DTLS 1.2 for it does not either.
#[test]
fn a_chain_out_of_order_has_no_session_of_dtls_12() {
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let middle = Party::with_curve("middle", Nid::X9_62_PRIME256V1);
    let root = Party::with_curve("root", Nid::X9_62_PRIME256V1);
    let digest = MessageDigest::sha256();
    let first = us.by(&middle, digest);
    let [middle_by_root, root_by_root] = [middle.by(&root, digest), root.by(&root, digest)];
    let old = |who: &Party, issuer| who.of_version(0, issuer);
    let order = |position| Err(CertificateError::OwnChainNotInOrder(position));
    let version = |position| Err(CertificateError::OwnCertificateNotVersion3(position));
    for (chain, expected) in [
        (vec![first.clone()], Ok(())),
        (vec![first.clone(), middle_by_root.clone()], Ok(())),
        (
            vec![first.clone(), middle_by_root.clone(), root_by_root.clone()],
            Ok(()),
        ),
        (
            vec![first.clone(), root_by_root.clone(), middle_by_root.clone()],
            order(1),
        ),
        (vec![first.clone(), root_by_root.clone()], order(1)),
        (
            vec![first.clone(), middle_by_root.clone(), middle_by_root],
            order(2),
        ),
        (vec![old(&us, &middle)], version(0)),
        (vec![first, old(&middle, &root)], version(1)),
    ] {
        let now = Instant::now();
        let certificate = DtlsCertificate {
            certificate: chain[0].clone(),
            private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
        };
        let config = || Config::builder().intermediates(chain[1..].to_vec());
        let with = |config: ConfigBuilder| Arc::new(config.build().expect("config"));
        let credentials =
            Credentials::new(Arc::new(TrustAll)).with_certificate(certificate.clone());
        let made = Dtls::new_12_with_credentials(with(config()), credentials, now);
        let expected = expected.map_err(Error::from);
        assert_eq!(made.map(drop), expected);
        let only_13 = config().dtls12_cipher_suites(&[]);
        let with_a_secret = config()
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256])
            .with_psk_client(b"us".to_vec(), Arc::new(NoSecret));
        for (new, config, expected) in [
            (Dtls::new_12 as New, config(), &expected),
            (Dtls::new_auto, config(), &expected),
            (Dtls::new_auto, only_13, &Ok(())),
            (Dtls::new_auto, with_a_secret, &Ok(())),
            (Dtls::new_13, config(), &Ok(())),
        ] {
            let made = new(with(config), certificate.clone(), now);
            assert_eq!(&made.map(drop), expected);
        }
    }
}

struct NoSecret;

impl PskResolver for NoSecret {
    fn resolve(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// RFC 5280, section 7.1: two names are the same if they only differ in the case, in the spaces, or in the type of
/// their strings. For characters that are not ASCII nobody compares them here, and the chain is taken.
#[test]
fn a_name_that_is_written_in_another_way_is_the_same_name() {
    let us = Party::with_curve("us", Nid::X9_62_PRIME256V1);
    let now = Instant::now();
    const UTF8: Asn1Type = Asn1Type::UTF8STRING;
    const PRINTABLE: Asn1Type = Asn1Type::PRINTABLESTRING;
    const COUNTRY: Nid = Nid::COUNTRYNAME;
    const NAME: Nid = Nid::COMMONNAME;
    type Attribute = (Nid, Asn1Type, &'static str);
    let issuer: &[Attribute] = &[(COUNTRY, PRINTABLE, "CH"), (NAME, UTF8, "An Issuer")];
    let other = |name| [(COUNTRY, PRINTABLE, "CH"), name];
    let wide = "\0A\0n\0 \0I\0s\0s\0u\0e\0r";
    for (subject, is_same) in [
        (issuer, true),
        (&other((NAME, PRINTABLE, "An Issuer")), true),
        (&other((NAME, Asn1Type::BMPSTRING, wide)), true),
        (&other((NAME, UTF8, "aN iSSUER")), true),
        (&other((NAME, UTF8, "  An   Issuer ")), true),
        (&other((NAME, UTF8, "An Ìssuer")), true),
        (&other((NAME, UTF8, "AnIssuer")), false),
        (&other((NAME, UTF8, "An Issuer 2")), false),
        (&other((NAME, UTF8, "")), false),
        (&other((Nid::ORGANIZATIONNAME, UTF8, "An Issuer")), false),
        (&issuer[1..], false),
        (&issuer[..1], false),
        (&[issuer[1], issuer[0]], false),
        (&[issuer[0], issuer[1], issuer[1]], false),
    ] {
        let named = |attributes: &[Attribute]| {
            let mut name = X509NameBuilder::new().expect("name");
            for (kind, encoding, value) in attributes {
                name.append_entry_by_nid_with_type(*kind, value, *encoding)
                    .expect("name");
            }
            name.build()
        };
        let digest = MessageDigest::sha256();
        let certificate = DtlsCertificate {
            certificate: us.with_names([&us.name(), &named(issuer)], &us, digest, 2),
            private_key: us.key.private_key_to_pkcs8().expect("PKCS #8"),
        };
        let above = us.with_names([&named(subject), &us.name()], &us, digest, 2);
        let config = Config::builder().intermediates(vec![above]);
        let config = Arc::new(config.build().expect("config"));
        let made = Dtls::new_12(config, certificate, now).map(drop);
        let out_of_order = Err(CertificateError::OwnChainNotInOrder(1).into());
        let expected = if is_same { Ok(()) } else { out_of_order };
        assert_eq!(made, expected, "{subject:?}");
    }
}
