//! `cached_info` (RFC 7924): a client that knows the certificate or key of its server gets only a hash of it.

use std::sync::Mutex;

use dtls::SecurityError::{MalformedCachedInfo, UnaskedExtension, WrongCachedInfo};
use dtls::{CachedCertificate, CertificateType, DtlsCertificate, MemorySessionStore};

use super::sessions::{Kind, Pair, exchange};
use super::*;

const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;

/// The types of CachedInformation.
const CERT: u8 = 1;
const CERT_REQ: u8 = 2;

fn knowing(known: &[CachedCertificate]) -> ConfigBuilder {
    config().cached_certificates(known)
}

fn x509(certificate: &[u8]) -> CachedCertificate {
    CachedCertificate::x509(&[certificate])
}

/// A server that sends only the fingerprint if it can.
fn short_server(suite: u16) -> Peer {
    Peer {
        sends_fingerprint: true,
        ..honest_with(suite)
    }
}

/// A server that has this in its hello.
fn answering(mut peer: Peer, data: &[u8]) -> Peer {
    peer.more_extensions.push((CACHED_INFO, data.to_vec()));
    peer
}

fn suites_with_certificate() -> impl Iterator<Item = u16> {
    suites().filter(|suite| !PSK_SUITES.contains(suite))
}

/// Keeps what it was asked about, and trusts all of it, or none.
struct Asked {
    trusts: bool,
    shown: Mutex<Vec<Vec<Vec<u8>>>>,
}

impl Asked {
    fn new(trusts: bool) -> Arc<Self> {
        let shown = Mutex::default();
        Arc::new(Asked { trusts, shown })
    }

    fn answer(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let chain = chain.iter().map(|der| der.to_vec()).collect();
        self.shown.lock().unwrap().push(chain);
        let trusts = self.trusts.then_some(None);
        trusts.ok_or(PeerRejected::CertificateRevoked)
    }
}

impl PeerVerifier for Asked {
    fn verify_raw_public_key(&self, key: &[u8]) -> Result<Option<String>, PeerRejected> {
        self.answer(&[key])
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        self.answer(chain)
    }
}

/// A client that takes these types, and asks a verifier. It has a pre-shared key too.
fn client_of(config: ConfigBuilder, types: &[CertificateType], verifier: Arc<Asked>) -> Subject {
    let now = Instant::now();
    let config = config.with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
    let config = Arc::new(config.build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let credentials = Credentials::new(verifier).with_certificate(certificate);
    let credentials = credentials.accept(types);
    let dtls = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
    Subject::new(dtls, true, now)
}

/// RFC 7924, sections 3 and 5. A raw public key is not in a list (RFC 7250, section 3).
#[test]
fn a_client_sends_the_hash_of_what_it_knows() {
    let chain: [&[u8]; 3] = [b"its own", b"one that signed it", b"one that signed that"];
    let known = [
        CachedCertificate::x509(&chain),
        CachedCertificate::raw_public_key(b"a key"),
        x509(b"another"),
    ];
    let list = |chain: &[&[u8]]| {
        let chain: Vec<_> = chain.iter().map(|der| with_len::<3>(der)).collect();
        fingerprint(&with_len::<3>(&chain.concat()))
    };
    let (chain, other) = (list(&chain), list(&[b"another"]));
    let key = fingerprint(&with_len::<3>(b"a key"));
    let (x509, raw) = (CertificateType::X509, CertificateType::RawPublicKey);
    let sent = |config: ConfigBuilder, types: &[CertificateType]| {
        let client = client_of(config, types, Asked::new(true));
        let session = Session::accept(honest(), client);
        session.extension_of_hello(CACHED_INFO)
    };
    let all = [(CERT, &chain[..]), (CERT, &key), (CERT, &other)];
    assert_eq!(sent(knowing(&known), &[x509, raw]), Some(cached_info(&all)));
    // Those of a type that it does not take are not of use.
    let some = cached_info(&[all[0], all[2]]);
    assert_eq!(sent(knowing(&known), &[x509]), Some(some));
    assert_eq!(sent(knowing(&known), &[raw]), Some(cached_info(&all[1..2])));
    assert_eq!(sent(knowing(&known[..1]), &[raw]), None);
    assert_eq!(sent(config(), &[x509, raw]), None);
}

/// A server that keeps nothing before the cookie takes no fragments (RFC 6347, section 4.2.1). So a client says what
/// it knows only if its hello has room for that, with a cookie.
#[test]
fn a_client_leaves_out_what_its_hello_has_no_room_for() {
    let known = [0, 1, 2, 3].map(|i| x509(&[i]));
    let hello_of = |config: ConfigBuilder| {
        let types = [CertificateType::X509];
        let mut client = client_of(config, &types, Asked::new(true));
        client.take()
    };
    let len = |known: &[CachedCertificate]| hello_of(knowing(known)).concat().len();
    // The extension and its list have a length each, and each hash has its type and its length.
    assert_eq!(len(&known) - len(&[]), 4 + 2 + 4 * (2 + 32));
    // An ID and a cookie have 32 bytes each.
    let most = len(&known) + 32 + 32;
    for (mtu, has_all) in [(most, true), (most - 1, false)] {
        let hello = hello_of(knowing(&known).mtu(mtu));
        let wanted = if has_all { len(&known) } else { len(&[]) };
        let lens: Vec<_> = hello.iter().map(Vec::len).collect();
        assert_eq!(lens, [wanted]);
    }

    // A session with a ticket goes first.
    let mut pair = Pair::with_tickets(Kind::Verified);
    let session = pair.session();
    pair.client.change(move |c| c.cached_certificates(&known));
    let begin = |pair: &Pair| {
        let mut connection = pair.begin(Some(&session), Default::default());
        let hello = connection.client.take();
        (connection, hello)
    };
    let (_, hello) = begin(&pair);
    let (all, mtu) = (hello[0].len(), hello[0].len() + 32 - 1);
    pair.client.change(move |c| c.mtu(mtu));
    let (mut connection, hello) = begin(&pair);
    assert_eq!(hello[0].len(), all - 142);
    connection.server.give(&hello[0]);
    exchange(&mut connection.client, &mut connection.server);
    assert!(connection.is_resumed());
}

/// The next hello can leave out what the client knows, so a ticket can be as long as without it.
#[test]
fn a_ticket_has_the_room_of_what_the_client_knows() {
    let first = |mtu: usize, known: &[CachedCertificate], pair: &mut Pair| {
        let known = known.to_vec();
        pair.client
            .change(move |c| c.cached_certificates(&known).mtu(mtu));
        pair.server.change(move |c| c.mtu(mtu));
        let connection = pair.connect(None);
        assert!(connection.is_connected());
        connection.client.dtls.session()
    };
    let mut pair = Pair::with_tickets(Kind::Verified);
    // The least that gives a session to a client that knows nothing
    let (mut without, mut with) = (200, 1150);
    while with - without > 1 {
        let mtu = (without + with) / 2;
        match first(mtu, &[], &mut pair) {
            Some(_) => with = mtu,
            None => without = mtu,
        }
    }
    let known = [0, 1, 2, 3].map(|i| x509(&[i]));
    let session = first(with, &known, &mut pair).expect("a session");
    // The first hello has all of it, and the next one only the ticket.
    let hello = |session| {
        let hello = pair.begin(session, Default::default()).client.take();
        assert_eq!(hello.len(), 1);
        let hello = &hello[0][RECORD_HEADER + MESSAGE_HEADER..];
        Hello::parse(hello, true).extension(CACHED_INFO).is_some()
    };
    assert!(hello(None) && !hello(Some(&session)));
    assert!(pair.connect(Some(&session)).is_resumed());
}

/// A client of both versions has no such extension, and neither has one with only a pre-shared key.
#[test]
fn another_client_does_not_send_it() {
    let now = Instant::now();
    let peer = honest();
    let config = || knowing(&[x509(&peer.identity.certificate)]);
    let certificate = generate_self_signed_certificate().expect("certificate");
    let built = Arc::new(config().build().expect("config"));
    let client = Subject::new(
        Dtls::new_auto(built, certificate, now).expect("a certificate"),
        true,
        now,
    );
    let mut session = Session::accept(short_server(ECDHE_ECDSA_AES128_GCM_SHA256), client);
    assert_eq!(session.extension_of_hello(CACHED_INFO), None);
    assert_connected(&mut session);

    let mut session = Session::accept(honest_psk(), with_psk(config(), true));
    assert_eq!(session.extension_of_hello(CACHED_INFO), None);
    assert_connected(&mut session);
}

/// RFC 7924, section 4.1. The application gets what it would get of the whole message.
#[test]
fn a_client_takes_the_certificate_that_it_knows() {
    for suite in suites_with_certificate() {
        for before in 0..4 {
            let peer = short_server(suite);
            let certificate = peer.identity.certificate.clone();
            let mut known = vec![x509(b"of another server"); before];
            known.push(CachedCertificate::raw_public_key(&certificate));
            known.truncate(3);
            known.push(x509(&certificate));
            let client = with_certificate(knowing(&known), true);
            let mut session = Session::accept(peer, client);
            assert_connected(&mut session);
            assert_eq!(session.subject.shown, [Shown::Certificate(certificate)]);
        }
    }
}

/// RFC 7924, section 4: the server has another certificate, so it sends that whole. The application gets to see it.
#[test]
fn a_client_gets_all_of_what_it_does_not_know() {
    let old = Identity::new().certificate;
    let peer = short_server(ECDHE_ECDSA_AES128_GCM_SHA256);
    let certificate = peer.identity.certificate.clone();
    let client = with_certificate(knowing(&[x509(&old)]), true);
    let mut session = Session::accept(peer, client);
    assert!(session.extension_of_hello(CACHED_INFO).is_some());
    assert_connected(&mut session);
    assert_eq!(session.subject.shown, [Shown::Certificate(certificate)]);
}

/// RFC 7924, section 5: what the server signs is checked with the key that the client knows.
#[test]
fn a_client_checks_the_signature_with_what_it_knows() {
    for suite in suites_with_certificate() {
        let mut peer = short_server(suite);
        // The private key is not that of the certificate.
        peer.identity.certificate = Identity::new().certificate;
        let known = [x509(&peer.identity.certificate)];
        let client = with_certificate(knowing(&known), true);
        let mut session = Session::accept(peer, client);
        assert_refused(&session);
        assert_eq!(session.alerts(), [(0, vec![2, DECRYPT_ERROR])]);
        assert_eq!(session.subject.shown, []);
    }
}

/// RFC 7924, section 5: of several that it knows, the hash says which one the server has to have the key of.
#[test]
fn a_client_checks_the_signature_with_the_certificate_of_the_hash() {
    for suite in suites_with_certificate() {
        let peer = short_server(suite);
        let other = Identity::new().certificate;
        let known = [x509(&peer.identity.certificate), x509(&other)];
        let hash = fingerprint(&with_len::<3>(&with_len::<3>(&other)));
        let change = move |body: &mut Vec<u8>| *body = with_len::<1>(&hash);
        let peer = peer.alter(Part::Message(CERTIFICATE), change);
        let client = with_certificate(knowing(&known), true);
        let mut session = Session::accept(peer, client);
        assert_refused(&session);
        assert_eq!(session.alerts(), [(0, vec![2, DECRYPT_ERROR])]);
        assert_eq!(session.subject.shown, []);
    }
}

/// RFC 5246, section 7.4.1.4: there is no extension twice.
#[test]
fn a_client_refuses_two_answers() {
    let peer = short_server(ECDHE_ECDSA_AES128_GCM_SHA256);
    let known = known_by(&peer);
    let peer = answering(answering(peer, &[0, 1, CERT]), &[0, 1, CERT]);
    let client = with_certificate(knowing(&known), true);
    let session = Session::accept(peer, client);
    assert!(!session.subject.connected);
    assert_eq!(session.subject.shown, []);
}

/// What a client knows that knows the certificate of this server
fn known_by(peer: &Peer) -> [CachedCertificate; 1] {
    [x509(&peer.identity.certificate)]
}

/// RFC 7924, section 4, and RFC 5246, section 7.4.1.4.
#[test]
fn a_client_refuses_an_answer_about_something_else() {
    let peer = || short_server(ECDHE_ECDSA_AES128_GCM_SHA256);
    for data in [&[0, 1, CERT][..], &[0, 1, CERT_REQ]] {
        let client = with_certificate(config(), true);
        let mut session = Session::accept(answering(peer(), data), client);
        let error = UnaskedExtension(CACHED_INFO);
        assert_refused_with(&mut session, error, 110);
    }
    // It knows the certificate, and had no room to say so.
    let known = known_by(&peer());
    let len = |config| with_certificate(config, true).take().concat().len();
    let mtu = len(config()) + 64;
    assert_eq!(len(knowing(&known).mtu(mtu)), len(config()));
    let client = with_certificate(knowing(&known).mtu(mtu), true);
    let mut session = Session::accept(answering(peer(), &[0, 1, CERT]), client);
    assert_refused_with(&mut session, UnaskedExtension(CACHED_INFO), 110);
    for (data, error, alert) in [
        (&[0, 1, CERT_REQ][..], WrongCachedInfo, ILLEGAL_PARAMETER),
        (&[0, 1, 0], WrongCachedInfo, ILLEGAL_PARAMETER),
        (&[0, 2, CERT, CERT_REQ], WrongCachedInfo, ILLEGAL_PARAMETER),
        (&[0, 2, CERT, CERT], WrongCachedInfo, ILLEGAL_PARAMETER),
        (&[], MalformedCachedInfo, DECODE_ERROR),
        (&[0], MalformedCachedInfo, DECODE_ERROR),
        (&[0, 0], MalformedCachedInfo, DECODE_ERROR),
        (&[0, 2, CERT], MalformedCachedInfo, DECODE_ERROR),
        (&[0, 1, CERT, CERT], MalformedCachedInfo, DECODE_ERROR),
    ] {
        let mut peer = answering(peer(), data);
        peer.sends_fingerprint = false;
        let known = [x509(&peer.identity.certificate)];
        let client = with_certificate(knowing(&known), true);
        let mut session = Session::accept(peer, client);
        assert_refused_with(&mut session, error, alert);
    }
}

/// RFC 7924, section 4.1: it is one of those that the client has sent, for the type that the two agreed on.
#[test]
fn a_client_refuses_a_hash_that_it_did_not_send() {
    let other = Identity::new().certificate;
    let other_type = fingerprint(&with_len::<3>(&other));
    type Change = Box<dyn Fn(&mut Vec<u8>)>;
    let changes: [Change; 7] = [
        Box::new(|body| DAMAGE[1](body)),
        Box::new(|body| DAMAGE[2](body)),
        Box::new(|body| *body = with_len::<1>(&body[1..32])),
        Box::new(|body| *body = with_len::<1>(&[&body[1..], &[0]].concat())),
        Box::new(|body| *body = vec![0]),
        Box::new(|body| *body = with_len::<1>(&[0; 32])),
        Box::new(move |body| *body = with_len::<1>(&other_type)),
    ];
    for change in changes {
        let peer = short_server(ECDHE_ECDSA_AES128_GCM_SHA256);
        let known = [
            x509(&peer.identity.certificate),
            CachedCertificate::raw_public_key(&other),
        ];
        let peer = peer.alter(Part::Message(CERTIFICATE), change);
        let client = with_certificate(knowing(&known), true);
        let mut session = Session::accept(peer, client);
        assert_refused_with(&mut session, WrongCachedInfo, ILLEGAL_PARAMETER);
    }
}

/// What is not a hash with its length is passed over, as each message that cannot be read.
#[test]
fn a_client_does_not_go_on_without_a_whole_hash() {
    let changes: [fn(&mut Vec<u8>); 4] = [
        Vec::clear,
        |body| body.truncate(32),
        |body| body.push(0),
        |body| body[0] = 33,
    ];
    for change in changes {
        let peer = short_server(ECDHE_ECDSA_AES128_GCM_SHA256);
        let known = [x509(&peer.identity.certificate)];
        let peer = peer.alter(Part::Message(CERTIFICATE), change);
        let client = with_certificate(knowing(&known), true);
        let session = Session::accept(peer, client);
        assert!(!session.subject.connected);
        assert_eq!(session.subject.shown, []);
    }
}

/// It is about a Certificate message, and there is none with a pre-shared key or an old session.
#[test]
fn a_client_refuses_an_answer_where_there_is_no_certificate() {
    let answer = [0, 1, CERT];
    let client = |keeps| {
        let known = knowing(&[x509(b"a certificate")]).keep_session(keeps);
        client_of(known, &[CertificateType::X509], Asked::new(true))
    };
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        assert_connected(&mut Session::accept(honest_with(suite), client(false)));
        let peer = answering(honest_with(suite), &answer);
        let mut session = Session::accept(peer, client(false));
        assert_refused_with(&mut session, WrongCachedInfo, ILLEGAL_PARAMETER);
    }
    for is_wrong in [false, true] {
        let first = Peer {
            new_id: vec![7; 32],
            ..honest()
        };
        let now = Instant::now();
        let known = knowing(&[x509(&first.identity.certificate)]).keep_session(true);
        let known = Arc::new(known.build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let new = || Dtls::new_12(known.clone(), certificate.clone(), now).expect("a certificate");
        let mut first = Session::accept(first, Subject::new(new(), true, now));
        assert_connected(&mut first);
        let mut again = new();
        again.set_active(true);
        assert!(again.resume(&first.subject.dtls.session().expect("a session")));
        let mut peer = honest();
        peer.session = Some(first.kept);
        if is_wrong {
            peer = answering(peer, &answer);
        }
        let mut session = Session::accept(peer, Subject::new(again, true, now));
        assert!(session.extension_of_hello(CACHED_INFO).is_some());
        if is_wrong {
            assert_refused_with(&mut session, WrongCachedInfo, ILLEGAL_PARAMETER);
        } else {
            assert!(session.is_resumed);
            assert_connected(&mut session);
        }
    }
}

/// Our server, and a client that knows its certificate unless `change` changes that.
fn serve(peer: Peer, config: ConfigBuilder, change: impl FnOnce(&mut Peer, &[u8])) -> Session {
    let identity = Identity::new();
    let certificate = identity.certificate.clone();
    let mut peer = Peer {
        known: Some(certificate.clone()),
        ..peer
    };
    change(&mut peer, &certificate);
    Session::connect(peer, with_identity(config, identity, false))
}

/// RFC 7924, section 4.1. The peer checks the hash, and the signature with the certificate that it knows.
#[test]
fn a_server_sends_only_the_hash_of_what_a_client_knows() {
    for suite in suites_with_certificate() {
        for has_cookie in [false, true] {
            let config = config().use_server_cookie(has_cookie);
            let mut session = serve(honest_with(suite), config, |_, _| {});
            assert_connected(&mut session);
            let answer = session.extension_of_hello(CACHED_INFO);
            assert_eq!(answer, Some(vec![0, 1, CERT]));
        }
    }
    // It is one of several, and there are types that the server does not know.
    let mut session = serve(honest(), config(), |peer, certificate| {
        let hash = fingerprint(&with_len::<3>(&with_len::<3>(certificate)));
        let objects: [(u8, &[u8]); 5] = [
            (CERT, &[0; 32]),
            (CERT_REQ, &[1]),
            (99, &[2; 255]),
            (CERT, &hash),
            (CERT, &[3]),
        ];
        peer.without_extensions.push(CACHED_INFO);
        let extension = (CACHED_INFO, cached_info(&objects));
        peer.more_extensions.push(extension);
    });
    assert_connected(&mut session);
    let answer = session.extension_of_hello(CACHED_INFO);
    assert_eq!(answer, Some(vec![0, 1, CERT]));
}

/// RFC 7924, section 4: it does not answer, and sends all of it. The peer then reads the certificate from there.
#[test]
fn a_server_sends_all_to_a_client_that_knows_something_else() {
    type Objects = fn(&[u8]) -> Vec<(u8, Vec<u8>)>;
    let objects: [Objects; 6] = [
        |_| vec![(CERT, vec![0; 32])],
        |hash| vec![(CERT_REQ, hash.to_vec())],
        |hash| vec![(0, hash.to_vec()), (99, hash.to_vec())],
        |hash| vec![(CERT, hash[..31].to_vec()), (CERT, hash[..1].to_vec())],
        |hash| vec![(CERT, [hash, &[0]].concat())],
        // That of the whole message in DTLS
        |_| vec![(CERT, vec![1; 32])],
    ];
    for (i, objects) in objects.into_iter().enumerate() {
        let mut session = serve(honest(), config(), |peer, certificate| {
            let body = with_len::<3>(&with_len::<3>(certificate));
            let mut objects = objects(&fingerprint(&body));
            if i == 5 {
                let len = &(body.len() as u32).to_be_bytes()[1..];
                // It comes after the ServerHello, and in one part.
                let header = [&[CERTIFICATE], len, &[0, 1, 0, 0, 0], len].concat();
                let message = [header, body].concat();
                objects = vec![(CERT, openssl::sha::sha256(&message).to_vec())];
            }
            let objects: Vec<_> = objects
                .iter()
                .map(|(kind, hash)| (*kind, &hash[..]))
                .collect();
            peer.without_extensions.push(CACHED_INFO);
            let extension = (CACHED_INFO, cached_info(&objects));
            peer.more_extensions.push(extension);
        });
        assert_connected(&mut session);
        assert_eq!(session.extension_of_hello(CACHED_INFO), None, "{i}");
    }
}

/// RFC 7924, section 3: there is one object at least, and each has a hash.
#[test]
fn a_server_refuses_what_it_cannot_read() {
    let malformed: [&[u8]; 9] = [
        &[],
        &[0],
        &[0, 0],
        &[0, 1, CERT],
        &[0, 2, CERT, 0],
        &[0, 3, CERT, 2, 7],
        &[0, 5, CERT, 1, 7, CERT, 0],
        &[0, 4, CERT, 1, 7],
        &[0, 2, CERT, 1, 7],
    ];
    for suite in suites() {
        for data in malformed {
            let mut peer = honest_with(suite);
            peer.more_extensions.push((CACHED_INFO, data.to_vec()));
            let mut session = server(peer);
            assert_refused_with(&mut session, MalformedCachedInfo, DECODE_ERROR);
        }
    }
}

/// There is no Certificate message with a pre-shared key, nor with an old session.
#[test]
fn a_server_does_not_answer_where_there_is_no_certificate() {
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        let mut peer = honest_with(suite);
        let data = cached_info(&[(CERT, &[0; 32])]);
        peer.more_extensions.push((CACHED_INFO, data));
        let mut session = server(peer);
        assert_connected(&mut session);
        assert_eq!(session.extension_of_hello(CACHED_INFO), None);

        // This server has a certificate too, and the client knows it.
        let now = Instant::now();
        let certificate = generate_self_signed_certificate().expect("certificate");
        let mut peer = honest_with(suite);
        peer.known = Some(certificate.certificate.clone());
        let credentials = Credentials::new(Asked::new(true)).with_certificate(certificate);
        let config = config().with_psk_server(None, Arc::new(Keys));
        let config = Arc::new(config.build().expect("config"));
        let server = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
        let mut session = Session::connect(peer, Subject::new(server, false, now));
        assert_connected(&mut session);
        assert_eq!(session.extension_of_hello(CACHED_INFO), None);
    }

    let identity = Identity::new();
    let certificate = DtlsCertificate {
        certificate: identity.certificate.clone(),
        private_key: identity.private_key.clone(),
    };
    let now = Instant::now();
    let config = config().session_store(Arc::new(MemorySessionStore::new(4)));
    let config = Arc::new(config.require_client_certificate(false).build().unwrap());
    let connect = |session, hash: Option<Vec<u8>>| {
        let mut peer = Peer {
            known: Some(identity.certificate.clone()),
            session,
            ..honest()
        };
        if let Some(hash) = hash {
            peer.known = None;
            let data = cached_info(&[(CERT, &hash)]);
            peer.more_extensions.push((CACHED_INFO, data));
        }
        let server = Dtls::new_12(config.clone(), certificate.clone(), now).expect("a certificate");
        let mut session = Session::connect(peer, Subject::new(server, false, now));
        assert_connected(&mut session);
        session
    };
    let first = connect(None, None);
    assert!(first.extension_of_hello(CACHED_INFO).is_some());
    // Nor is it about a message with no certificate in it.
    for hash in [None, Some(fingerprint(&[0, 0, 0]).to_vec())] {
        let again = connect(Some(first.kept.clone()), hash);
        assert!(again.is_resumed);
        assert_eq!(again.extension_of_hello(CACHED_INFO), None);
    }
}

const SHOWN: [Kind; 3] = [Kind::Certificate, Kind::Verified, Kind::RawPublicKey];

/// Two ends of ours, where the server sends intermediates, and what it shows.
fn pair(kind: Kind) -> (Pair, Vec<Vec<u8>>) {
    let mut pair = Pair::new(kind);
    let intermediates = [Identity::new(), Identity::with_p384()].map(|one| one.certificate);
    let identity = &pair.server.identity;
    let shown = match kind {
        Kind::RawPublicKey => vec![identity.public_key()],
        _ => [std::slice::from_ref(&identity.certificate), &intermediates].concat(),
    };
    let sent = intermediates.clone();
    // So that each message stays in one record
    pair.server
        .change(move |c| c.intermediates(sent.clone()).mtu(4096));
    (pair, shown)
}

fn known_of(kind: Kind, shown: &[Vec<u8>]) -> CachedCertificate {
    let shown: Vec<&[u8]> = shown.iter().map(Vec::as_slice).collect();
    match kind {
        Kind::RawPublicKey => CachedCertificate::raw_public_key(shown[0]),
        _ => CachedCertificate::x509(&shown),
    }
}

/// Whether two flights have the same length. Their signatures can differ by a few bytes.
fn is_as_long(a: usize, b: usize) -> bool {
    a.abs_diff(b) <= 8
}

/// How many bytes the server has sent in its first flight.
fn first_flight(pair: &Pair) -> usize {
    let mut connection = pair.begin(None, Default::default());
    let hello = connection.client.take();
    hello
        .iter()
        .for_each(|packet| connection.server.give(packet));
    connection.server.take().iter().map(Vec::len).sum()
}

/// What the application of the client gets is the same, and so is what the session keeps.
#[test]
fn two_ends_save_the_bytes_of_the_certificate() {
    for kind in SHOWN {
        let (mut pair, shown) = pair(kind);
        let whole = pair.connect(None);
        let bytes = first_flight(&pair);
        let known = known_of(kind, &shown);
        pair.client
            .change(move |c| c.cached_certificates(std::slice::from_ref(&known)));
        // The chain with its lengths, without the hash and the extension
        let list = if kind == Kind::RawPublicKey { 0 } else { 3 };
        let len = list + shown.iter().map(|der| 3 + der.len()).sum::<usize>();
        let expected = bytes - len + 33 + 7;
        assert!(is_as_long(first_flight(&pair), expected), "{kind:?}");

        let mut short = pair.connect(None);
        assert!(!short.is_resumed());
        assert_eq!(short.client.shown, whole.client.shown);
        assert_eq!(short.client.shown.len(), shown.len());
        let session = short.session();
        assert!(session.has_peer_of(&whole.session()));
        let mut again = pair.connect(Some(&session));
        assert!(again.is_asked && again.is_resumed());
        assert_eq!(again.client.shown, whole.client.shown);
    }
}

/// RFC 7924, section 4: the two do a handshake as without it, and the client can tell that it knows the wrong one.
#[test]
fn two_ends_get_along_when_the_certificate_has_changed() {
    for kind in SHOWN {
        let (mut pair, shown) = pair(kind);
        let mut old = shown.clone();
        *old.last_mut().unwrap() = b"an old one".to_vec();
        let known = known_of(kind, &old);
        let whole = first_flight(&pair);
        pair.client
            .change(move |c| c.cached_certificates(std::slice::from_ref(&known)));
        assert!(is_as_long(first_flight(&pair), whole));
        let mut connection = pair.connect(None);
        assert!(!connection.is_resumed());
        let got = connection
            .client
            .shown
            .iter()
            .rev()
            .map(|shown| match shown {
                Shown::Intermediate(der) | Shown::Certificate(der) | Shown::RawPublicKey(der) => {
                    der
                }
            });
        assert!(got.eq(&shown));
    }
}

/// The verifier decides each time, and gets all that the client knows.
#[test]
fn the_verifier_is_asked_about_what_the_client_knows() {
    for trusts in [true, false] {
        for kind in [Kind::Verified, Kind::RawPublicKey] {
            let (pair, shown) = pair(kind);
            let now = pair.start;
            let asked = Asked::new(trusts);
            let config = knowing(&[known_of(kind, &shown)]);
            let config = Arc::new(config.build().expect("config"));
            let own = Identity::new();
            let credentials = Credentials::new(asked.clone());
            let credentials = match kind {
                Kind::RawPublicKey => {
                    credentials.with_raw_public_key(own.public_key(), own.private_key)
                }
                _ => credentials.with_certificate(DtlsCertificate {
                    certificate: own.certificate,
                    private_key: own.private_key,
                }),
            };
            let client = Dtls::new_12_with_credentials(config, credentials, now);
            let mut client = Subject::new(client.expect("credentials"), true, now);
            let mut server = Subject::new(pair.server.dtls(kind, false, now), false, now);
            exchange(&mut client, &mut server);
            assert_eq!(*asked.shown.lock().unwrap(), [shown]);
            assert_eq!(client.connected, trusts);
            assert_eq!(server.connected, trusts);
            if !trusts {
                let error = CertificateError::PeerRejected(PeerRejected::CertificateRevoked);
                assert_eq!(client.error, Some(error.into()));
            }
        }
    }
}
