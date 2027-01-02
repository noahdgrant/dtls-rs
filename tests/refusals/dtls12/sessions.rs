//! Which session two ends of dtls-rs go on with, and when. How they do it is in `resumption`.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use dtls::{CertificateError, CertificateType, Credentials, DtlsCertificate, MaxFragmentLength};
use dtls::{MemorySessionStore, PeerRejected, PeerVerifier, PskClient, Session as Kept};
use dtls::{SessionStore, SessionTicketKey, SrtpProfile};

use super::*;

pub(super) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(super) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub(super) const NAME: &str = "server.example.org";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Psk,
    /// The application of the client looks at the certificate of the server.
    Certificate,
    /// A verifier does.
    Verified,
    RawPublicKey,
}

pub(super) const KINDS: [Kind; 4] = [
    Kind::Psk,
    Kind::Certificate,
    Kind::Verified,
    Kind::RawPublicKey,
];

/// The pre-shared key that an end has for now.
pub(super) struct Key(Mutex<Vec<u8>>);

impl PskResolver for Key {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.lock().unwrap().clone())
    }
}

/// Whether an end trusts the other for now, and how often it was asked.
pub(super) struct Trust(AtomicBool, AtomicUsize);

impl Trust {
    fn answer(&self) -> Result<Option<String>, PeerRejected> {
        self.1.fetch_add(1, Ordering::Relaxed);
        let trusts = self.0.load(Ordering::Relaxed);
        let name = trusts.then(|| Some("peer".into()));
        name.ok_or(PeerRejected::CertificateRevoked)
    }
}

impl PeerVerifier for Trust {
    fn verify_raw_public_key(&self, _: &[u8]) -> Result<Option<String>, PeerRejected> {
        self.answer()
    }

    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        self.answer()
    }
}

type Change = Box<dyn Fn(ConfigBuilder) -> ConfigBuilder>;

/// All that one end has, which stays the same from one connection to the next unless a test changes it.
pub(super) struct End {
    /// What the configuration has beside the usual.
    changes: Vec<Change>,
    psk_identity: &'static [u8],
    key: Arc<Key>,
    trust: Arc<Trust>,
    pub(super) identity: Identity,
}

impl End {
    pub(super) fn new() -> Self {
        End {
            changes: Vec::new(),
            psk_identity: IDENTITY,
            key: Arc::new(Key(Mutex::new(KEY.to_vec()))),
            trust: Arc::new(Trust(AtomicBool::new(true), AtomicUsize::new(0))),
            identity: Identity::new(),
        }
    }

    pub(super) fn change(&mut self, change: impl Fn(ConfigBuilder) -> ConfigBuilder + 'static) {
        self.changes.push(Box::new(change));
    }

    pub(super) fn config(&self) -> ConfigBuilder {
        let changes = self.changes.iter();
        changes.fold(config(), |config, change| change(config))
    }

    fn certificate(&self) -> DtlsCertificate {
        DtlsCertificate {
            certificate: self.identity.certificate.clone(),
            private_key: self.identity.private_key.clone(),
        }
    }

    pub(super) fn dtls(&self, kind: Kind, is_client: bool, now: Instant) -> Dtls {
        let config = match (kind, is_client) {
            (Kind::Psk, true) => {
                let identity = self.psk_identity.to_vec();
                self.config().with_psk_client(identity, self.key.clone())
            }
            (Kind::Psk, false) => self.config().with_psk_server(None, self.key.clone()),
            _ => self.config(),
        };
        let config = Arc::new(config.build().expect("config"));
        let credentials = Credentials::new(self.trust.clone());
        let mut dtls = match kind {
            Kind::Psk => Dtls::new_12_psk(config, now),
            Kind::Certificate if is_client => {
                Dtls::new_12(config, self.certificate(), now).expect("a certificate")
            }
            Kind::Certificate | Kind::Verified => {
                let credentials = credentials.with_certificate(self.certificate());
                Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
            }
            Kind::RawPublicKey => {
                let key = self.identity.private_key.clone();
                let credentials = credentials.with_raw_public_key(self.identity.public_key(), key);
                Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
            }
        };
        dtls.set_active(is_client);
        dtls
    }
}

pub(super) struct Pair {
    pub(super) kind: Kind,
    pub(super) store: Arc<MemorySessionStore>,
    /// Whether the server has tickets in place of the store.
    has_tickets: bool,
    pub(super) client: End,
    pub(super) server: End,
    pub(super) start: Instant,
}

pub(super) fn ticket_key(now: Instant) -> SessionTicketKey {
    SessionTicketKey::new(config().build().unwrap().crypto_provider(), now).expect("a key")
}

/// How a session gets from one connection to the next: its server keeps it, or its client has a ticket.
const WAYS: [fn(Kind) -> Pair; 2] = [Pair::new, Pair::with_tickets];

/// What came of a connection.
pub(super) struct Connection {
    /// Whether the client has asked for the session.
    pub(super) is_asked: bool,
    pub(super) client: Subject,
    pub(super) server: Subject,
}

impl Connection {
    pub(super) fn is_connected(&self) -> bool {
        self.client.connected && self.server.connected
    }

    /// Both say the same, and can talk to each other.
    #[track_caller]
    pub(super) fn is_resumed(&mut self) -> bool {
        assert!(
            self.is_connected(),
            "{:?} {:?}",
            self.client.error,
            self.server.error
        );
        self.client.send(b"ping");
        self.server.send(b"pong");
        exchange(&mut self.client, &mut self.server);
        assert_eq!(self.server.data, [b"ping"]);
        assert_eq!(self.client.data, [b"pong"]);
        let is_resumed = self.client.dtls.is_resumed();
        assert_eq!(self.server.dtls.is_resumed(), is_resumed);
        is_resumed
    }

    pub(super) fn session(&self) -> Kept {
        self.client.dtls.session().expect("a session")
    }
}

/// Until neither has anything to say.
pub(super) fn exchange(client: &mut Subject, server: &mut Subject) {
    loop {
        let (from_client, from_server) = (client.take(), server.take());
        if from_client.is_empty() && from_server.is_empty() {
            return;
        }
        from_client.iter().for_each(|packet| server.give(packet));
        from_server.iter().for_each(|packet| client.give(packet));
    }
}

impl Pair {
    pub(super) fn new(kind: Kind) -> Self {
        let store = Arc::new(MemorySessionStore::new(8));
        let (mut client, mut server) = (End::new(), End::new());
        client.change(|c| c.keep_session(true));
        let kept = store.clone();
        server.change(move |c| c.session_store(kept.clone()));
        Pair {
            kind,
            client,
            server,
            store,
            has_tickets: false,
            start: Instant::now(),
        }
    }

    /// The same with a ticket for the client (RFC 5077), and no store.
    pub(super) fn with_tickets(kind: Kind) -> Self {
        let mut pair = Pair {
            server: End::new(),
            has_tickets: true,
            ..Pair::new(kind)
        };
        pair.change_ticket_key();
        pair
    }

    /// The server does not have the old one any more.
    pub(super) fn change_ticket_key(&mut self) {
        let key = ticket_key(self.start);
        self.server
            .change(move |c| c.session_ticket_keys(std::slice::from_ref(&key)));
    }

    /// Begin a connection some time after the start.
    pub(super) fn begin(&self, session: Option<&Kept>, at: Duration) -> Connection {
        let now = self.start + at;
        let mut client = self.client.dtls(self.kind, true, now);
        let is_asked = session.is_some_and(|session| client.resume(session));
        Connection {
            is_asked,
            client: Subject::new(client, true, now),
            server: Subject::new(self.server.dtls(self.kind, false, now), false, now),
        }
    }

    pub(super) fn connect_at(&self, session: Option<&Kept>, at: Duration) -> Connection {
        let mut connection = self.begin(session, at);
        exchange(&mut connection.client, &mut connection.server);
        connection
    }

    pub(super) fn connect(&self, session: Option<&Kept>) -> Connection {
        self.connect_at(session, Duration::ZERO)
    }

    /// The session of a first connection.
    pub(super) fn session(&self) -> Kept {
        let mut first = self.connect(None);
        assert!(!first.is_resumed());
        first.session()
    }
}

/// RFC 5246, section 7.3. The peer and what the application gets to know of it are the same each time.
#[test]
fn two_ends_go_on_with_a_session() {
    for new_pair in WAYS {
        for kind in KINDS {
            for has_cookie in [false, true] {
                let mut pair = new_pair(kind);
                pair.server.change(move |c| c.use_server_cookie(has_cookie));
                let first = pair.connect(None);
                let mut session = first.session();
                for _ in 0..2 {
                    let mut again = pair.connect(Some(&session));
                    assert!(again.is_asked && again.is_resumed(), "{kind:?}");
                    for (first, again) in [
                        (&first.client, &again.client),
                        (&first.server, &again.server),
                    ] {
                        assert_eq!(first.shown, again.shown);
                        assert_eq!(first.shown.is_empty(), kind == Kind::Psk);
                        assert_eq!(first.dtls.peer_name(), again.dtls.peer_name());
                        let identity = again.dtls.peer_psk_identity();
                        assert_eq!(first.dtls.peer_psk_identity(), identity);
                    }
                    // It is the same one, and no younger.
                    let before = session;
                    session = again.session();
                    assert_eq!(session.id(), before.id());
                    assert_eq!(session.started_at(), before.started_at());
                }
                // Each end asks each time.
                let [client, server] = match kind {
                    Kind::Psk => [0, 0],
                    Kind::Certificate => [0, 3],
                    Kind::Verified | Kind::RawPublicKey => [3, 3],
                };
                for (end, asked) in [(&pair.client, client), (&pair.server, server)] {
                    assert_eq!(end.trust.1.load(Ordering::Relaxed), asked, "{kind:?}");
                }
            }
        }
    }
}

/// Both ends only go on with a session if they still have all that it was made with. Otherwise there is a full
/// handshake.
#[test]
fn two_ends_do_not_go_on_with_what_has_changed() {
    const BOTH: [Kind; 1] = [Kind::Certificate];
    const PSK: [Kind; 1] = [Kind::Psk];
    const SHOWN: [Kind; 3] = [Kind::Certificate, Kind::Verified, Kind::RawPublicKey];
    let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
    let chacha = Dtls12CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256;
    let with_name = |config: ConfigBuilder| config.with_server_name("other.example.org");
    let with_size = |config: ConfigBuilder| {
        let size = MaxFragmentLength::Bytes1024;
        config.max_fragment_length(size)
    };
    let set_key = |end: &End, key: &[u8]| *end.key.0.lock().unwrap() = key.to_vec();

    // What changes, for whom, whether the client still asks, and whether the two go on.
    type ChangePair<'a> = Box<dyn Fn(&mut Pair) + 'a>;
    let changes: [(&str, &[Kind], ChangePair, bool, bool); 14] = [
        ("nothing", &KINDS, Box::new(|_| {}), true, true),
        (
            "the case of the name",
            &KINDS,
            Box::new(|pair| {
                pair.client
                    .change(|c| c.with_server_name("SERVER.example.org"))
            }),
            true,
            true,
        ),
        (
            "the name",
            &KINDS,
            Box::new(|pair| pair.client.change(with_name)),
            false,
            false,
        ),
        (
            "the size",
            &KINDS,
            Box::new(|pair| pair.client.change(with_size)),
            false,
            false,
        ),
        (
            "the suites of the client",
            &BOTH,
            Box::new(|pair| {
                pair.client
                    .change(move |c| c.dtls12_cipher_suites(&[chacha]))
            }),
            false,
            false,
        ),
        (
            "the suites of the server",
            &BOTH,
            Box::new(|pair| {
                pair.server
                    .change(move |c| c.dtls12_cipher_suites(&[chacha]))
            }),
            true,
            false,
        ),
        (
            "the key of both",
            &PSK,
            Box::new(|pair| {
                set_key(&pair.client, b"another");
                set_key(&pair.server, b"another");
            }),
            false,
            false,
        ),
        (
            "the identity of the client",
            &PSK,
            Box::new(|pair| pair.client.psk_identity = b"device-02"),
            false,
            false,
        ),
        (
            "what the client shows",
            &SHOWN,
            Box::new(|pair| pair.client.identity = Identity::new()),
            false,
            false,
        ),
        (
            "what the server shows",
            &SHOWN,
            Box::new(|pair| pair.server.identity = Identity::new()),
            true,
            false,
        ),
        (
            "the lifetime of the client",
            &KINDS,
            Box::new(|pair| pair.client.change(|c| c.session_lifetime(HOUR))),
            false,
            false,
        ),
        (
            "the lifetime of the server",
            &KINDS,
            Box::new(|pair| pair.server.change(|c| c.session_lifetime(HOUR))),
            true,
            false,
        ),
        (
            "the store or the key for tickets",
            &KINDS,
            Box::new(|pair| {
                if pair.has_tickets {
                    return pair.change_ticket_key();
                }
                let other = Arc::new(MemorySessionStore::new(8));
                pair.server.change(move |c| c.session_store(other.clone()));
            }),
            true,
            false,
        ),
        (
            "the limit of the client is right",
            &KINDS,
            Box::new(|pair| {
                let more = HOUR + Duration::from_nanos(1);
                pair.client.change(move |c| c.session_lifetime(more));
            }),
            true,
            true,
        ),
    ];
    for (what, kinds, change, is_asked, is_resumed) in changes {
        for (kind, new_pair) in kinds.iter().flat_map(|kind| WAYS.map(|way| (kind, way))) {
            let mut pair = new_pair(*kind);
            pair.client.change(|c| c.with_server_name(NAME));
            if *kinds == BOTH {
                pair.client
                    .change(move |c| c.dtls12_cipher_suites(&[gcm, chacha]));
                pair.server
                    .change(move |c| c.dtls12_cipher_suites(&[gcm, chacha]));
            }
            let session = pair.session();
            change(&mut pair);
            let mut again = pair.connect_at(Some(&session), HOUR);
            assert_eq!(again.is_asked, is_asked, "{what}, {kind:?}");
            assert_eq!(again.is_resumed(), is_resumed, "{what}, {kind:?}");
            // What is there then is good for the next one.
            let session = again.session();
            let mut next = pair.connect_at(Some(&session), HOUR);
            assert!(next.is_resumed(), "{what}, {kind:?}");
        }
    }
}

/// The server asks for another key than before, and a client that still has the old one does not connect.
#[test]
fn a_server_does_not_go_on_with_a_key_that_it_has_no_longer() {
    for new_pair in WAYS {
        let pair = new_pair(Kind::Psk);
        let session = pair.session();
        *pair.server.key.0.lock().unwrap() = b"another".to_vec();
        let again = pair.connect(Some(&session));
        assert!(again.is_asked);
        assert!(!again.client.connected && !again.server.connected);
    }
}

/// RFC 5246, appendix F.1.4: a certificate may have been revoked since.
#[test]
fn neither_end_goes_on_with_a_peer_that_it_trusts_no_longer() {
    for new_pair in WAYS {
        for kind in [Kind::Verified, Kind::RawPublicKey] {
            for is_client in [true, false] {
                let pair = new_pair(kind);
                let session = pair.session();
                let end = if is_client {
                    &pair.client
                } else {
                    &pair.server
                };
                end.trust.0.store(false, Ordering::Relaxed);
                let again = pair.connect(Some(&session));
                assert_eq!(again.is_asked, !is_client);
                assert!(!again.client.connected && !again.server.connected);
                let subject = if is_client {
                    &again.client
                } else {
                    &again.server
                };
                let error = CertificateError::PeerRejected(PeerRejected::CertificateRevoked);
                assert_eq!(subject.error, Some(error.into()));
            }
        }
    }
}

/// A server that asks its clients who they are does not go on with one that was not asked. The other way round it
/// does.
#[test]
fn a_server_goes_on_if_it_knows_enough_of_the_client() {
    for new_pair in WAYS {
        for asks_first in [false, true] {
            let mut pair = new_pair(Kind::Verified);
            pair.server
                .change(move |c| c.require_client_certificate(asks_first));
            let session = pair.session();
            let mut again = pair.connect(Some(&session));
            assert!(again.is_resumed());
            pair.server
                .change(move |c| c.require_client_certificate(!asks_first));
            let mut again = pair.connect(Some(&session));
            assert!(again.is_asked);
            assert_eq!(again.is_resumed(), asks_first);
            assert_eq!(again.server.dtls.peer_name(), Some("peer"));
        }
    }
}

/// RFC 5246, appendix F.1.4. To go on with a session does not make it younger.
#[test]
fn a_session_is_good_for_a_day_after_its_full_handshake() {
    for new_pair in WAYS {
        is_good_for_a_day(new_pair(Kind::Psk));
    }
}

fn is_good_for_a_day(pair: Pair) {
    let mut session = pair.session();
    let last = DAY - Duration::from_nanos(1);
    for at in [HOUR, 23 * HOUR, last] {
        let mut again = pair.connect_at(Some(&session), at);
        assert!(again.is_resumed(), "{at:?}");
        session = again.session();
    }
    let again = pair.connect_at(Some(&session), DAY);
    assert!(!again.is_asked);

    // The time that it is before the first hello goes counts.
    let now = pair.start + HOUR;
    let mut client = pair.client.dtls(Kind::Psk, true, now);
    assert!(client.resume(&session));
    let now = pair.start + DAY;
    let server = Subject::new(pair.server.dtls(Kind::Psk, false, now), false, now);
    let client = Subject::new(client, true, now);
    let mut again = Connection {
        is_asked: true,
        client,
        server,
    };
    exchange(&mut again.client, &mut again.server);
    assert!(!again.is_resumed());
}

/// Neither end can take a session of the other role.
#[test]
fn a_session_is_of_one_role() {
    for kind in KINDS {
        let pair = Pair::new(kind);
        let of_client = pair.session();
        let of_server = pair.store.get(of_client.id()).expect("a session");
        assert!(!pair.connect(Some(&of_server)).is_asked);

        pair.store.remove(of_client.id());
        pair.store.insert(of_client.clone());
        let mut again = pair.connect(Some(&of_client));
        assert!(again.is_asked);
        assert!(!again.is_resumed(), "{kind:?}");
    }
}

#[test]
fn only_a_client_before_its_handshake_can_ask_for_a_session() {
    let pair = Pair::new(Kind::Certificate);
    let session = pair.session();
    let now = pair.start;
    let mut client = pair.client.dtls(Kind::Certificate, true, now);
    assert!(client.resume(&session));
    client.handle_timeout(now).expect("start");
    assert!(!client.resume(&session));
    assert!(!client.is_resumed());

    let mut server = pair.client.dtls(Kind::Certificate, false, now);
    assert!(!server.resume(&session));
    let config = Arc::new(pair.client.config().build().expect("config"));
    for new in [Dtls::new_13, Dtls::new_auto] {
        let mut client =
            new(config.clone(), pair.client.certificate(), now).expect("a certificate");
        client.set_active(true);
        assert!(!client.resume(&session));
        assert!(client.session().is_none());
    }
}

/// It is off unless the application wants it.
#[test]
fn a_session_is_only_kept_if_the_application_says_so() {
    let mut pair = Pair::new(Kind::Psk);
    pair.client.change(|c| c.keep_session(false));
    let first = pair.connect(None);
    assert!(first.is_connected());
    assert!(first.client.dtls.session().is_none());
    // A server has its own in the store.
    assert!(first.server.dtls.session().is_none());

    let mut pair = Pair::new(Kind::Psk);
    pair.server = End::new();
    let first = pair.connect(None);
    assert!(first.is_connected());
    assert!(first.client.dtls.session().is_none());
}

/// One with CBC is for old peers, and always has a full handshake.
#[cfg(feature = "cbc")]
#[test]
fn a_session_with_cbc_is_not_kept() {
    for new_pair in WAYS {
        let cbc = Dtls12CipherSuite::PSK_AES128_CBC_SHA256;
        let mut pair = new_pair(Kind::Psk);
        for end in [&mut pair.client, &mut pair.server] {
            end.change(move |c| c.dtls12_cipher_suites(&[cbc]));
        }
        let mut first = pair.connect(None);
        assert!(!first.is_resumed());
        assert!(first.client.dtls.session().is_none());
    }
}

/// The last flight is lost, or that of the server before it (RFC 6347, section 4.2.4).
#[test]
fn a_lost_flight_goes_again() {
    for new_pair in WAYS {
        for lost_of_server in [false, true] {
            let pair = new_pair(Kind::Psk);
            let session = pair.session();
            let Connection {
                mut client,
                mut server,
                ..
            } = pair.begin(Some(&session), Duration::ZERO);
            client.take().iter().for_each(|hello| server.give(hello));
            if lost_of_server {
                assert!(!server.take().is_empty());
                client.wait();
            } else {
                server.take().iter().for_each(|packet| client.give(packet));
                assert!(client.connected);
                // Data can come before the Finished that is lost, and waits for it.
                assert!(!client.take().is_empty());
                client.send(b"early");
                client.take().iter().for_each(|packet| server.give(packet));
                assert!(!server.connected && server.data.is_empty());
                server.wait();
            }
            exchange(&mut client, &mut server);
            assert!(client.connected && server.connected);
            assert!(client.dtls.is_resumed() && server.dtls.is_resumed());
            assert_eq!((&client.error, &server.error), (&None, &None));
        }
    }
}

/// Two ends with the same clock, where this datagram is lost. Gives how many they have sent.
fn lose(
    mut connection: Connection,
    lost: usize,
    is_reversed: bool,
    is_resumed: bool,
    why: &str,
) -> usize {
    let Connection { client, server, .. } = &mut connection;
    let mut sent = 0;
    // Each end has given up after a minute.
    let mut left = Duration::from_secs(60);
    loop {
        for is_client in [true, false] {
            let (from, to) = match is_client {
                true => (&mut *client, &mut *server),
                false => (&mut *server, &mut *client),
            };
            let mut packets = from.take();
            if is_reversed {
                packets.reverse();
            }
            for packet in packets {
                if sent != lost {
                    to.give(&packet);
                }
                sent += 1;
            }
        }
        let errors = (&client.error, &server.error);
        assert_eq!(errors, (&None, &None), "{why}, without {lost}");
        if client.has_sent() || server.has_sent() {
            continue;
        }
        if client.connected && server.connected {
            assert_eq!(connection.is_resumed(), is_resumed, "{why}, without {lost}");
            return sent;
        }
        let time = client.rests_for().min(server.rests_for());
        left = left.checked_sub(time).unwrap_or_else(|| {
            let ends = (client.connected, server.connected);
            panic!("{why}, without {lost}: {ends:?}")
        });
        client.pass(time);
        server.pass(time);
    }
}

/// RFC 6347, section 4.2.4: whichever datagram is lost, its flight goes again until both ends are there.
#[test]
fn a_handshake_gets_along_without_any_one_datagram() {
    let cases = [
        (Kind::Psk, 200, false),
        (Kind::Psk, 1150, true),
        (Kind::Verified, 400, true),
        (Kind::Verified, 1150, false),
    ];
    for (way, new_pair) in WAYS.into_iter().enumerate() {
        for (kind, mtu, has_cookie) in cases {
            let mut pair = new_pair(kind);
            pair.server.change(move |c| c.use_server_cookie(has_cookie));
            let session = pair.session();
            for end in [&mut pair.client, &mut pair.server] {
                end.change(move |c| c.mtu(mtu));
            }
            // A full handshake comes last, as the store then has its session in place of this one. A ticket only fits
            // in a long datagram.
            let has_room = way == 0 || mtu == 1150;
            for (session, is_resumed) in [(Some(&session), has_room), (None, false)] {
                // With long datagrams a flight mostly has only one.
                for is_reversed in [false, true].into_iter().take(1 + usize::from(mtu < 1150)) {
                    let why = format!("{kind:?}, {mtu}, way {way}, {is_resumed}, {is_reversed}");
                    let begin = || pair.begin(session, Duration::ZERO);
                    let mut lost = 0;
                    while lose(begin(), lost, is_reversed, is_resumed, &why) > lost {
                        lost += 1;
                    }
                }
            }
        }
    }
}

/// RFC 5764, section 4.1.1: a profile is for one connection, so both sides agree on one each time. RFC 5246, appendix
/// F.1.4: each connection has keys of its own.
#[test]
fn the_profile_and_the_keys_for_srtp_are_new_each_time() {
    for new_pair in WAYS {
        use SrtpProfile::{AEAD_AES_128_GCM, AEAD_AES_256_GCM};
        let mut pair = new_pair(Kind::Certificate);
        let set = |pair: &mut Pair, profiles: &[SrtpProfile]| {
            for end in [&mut pair.client, &mut pair.server] {
                let profiles = profiles.to_vec();
                end.change(move |c| c.srtp_profiles(&profiles));
            }
        };
        set(&mut pair, &[AEAD_AES_128_GCM]);
        let first = pair.connect(None);
        let session = first.session();
        let mut seen = vec![first.client.srtp.clone().expect("keys")];
        for profiles in [&[AEAD_AES_128_GCM][..], &[AEAD_AES_256_GCM], &[]] {
            set(&mut pair, profiles);
            let mut again = pair.connect(Some(&session));
            assert!(again.is_resumed());
            assert_eq!(again.client.srtp, again.server.srtp);
            let profile = again.client.srtp.as_ref().map(|(_, profile)| *profile);
            assert_eq!(profile, profiles.first().copied());
            if let Some(keys) = again.client.srtp {
                assert!(!seen.contains(&keys));
                seen.push(keys);
            }
        }
    }
}

/// The client with the least code can do it too (RFC 7925, section 7).
#[test]
fn a_psk_client_goes_on_with_a_session() {
    for new_pair in WAYS {
        let pair = new_pair(Kind::Psk);
        let client = pair.client.config();
        let client = client.with_psk_client(IDENTITY.to_vec(), pair.client.key.clone());
        let config = Arc::new(client.build().expect("config"));
        let now = pair.start;
        let mut session = None;
        for is_resumed in [false, true] {
            let mut client = PskClient::new(config.clone(), now);
            if let Some(session) = &session {
                assert!(client.resume(session));
            }
            client.handle_timeout(now).expect("start");
            let mut server = Subject::new(pair.server.dtls(Kind::Psk, false, now), false, now);
            let mut buffer = vec![0; 2048];
            for _ in 0..8 {
                while let dtls::Output::Packet(packet) | dtls::Output::ApplicationData(packet) =
                    client.poll_output(&mut buffer)
                {
                    server.give(packet);
                }
                for packet in server.take() {
                    client.handle_packet(&packet).expect("a packet");
                }
            }
            assert!(server.connected);
            assert_eq!(client.is_resumed(), is_resumed);
            session = client.session();
        }
    }
}

/// A server of both versions has them in DTLS 1.2. It has no verifier.
#[test]
fn a_server_of_both_versions_goes_on_with_a_session() {
    for new_pair in WAYS {
        let mut pair = new_pair(Kind::Certificate);
        pair.server.change(|c| c.require_client_certificate(false));
        let config = Arc::new(pair.server.config().build().expect("config"));
        let mut session = None;
        for is_resumed in [false, true] {
            let now = pair.start;
            let server = Dtls::new_auto(config.clone(), pair.server.certificate(), now)
                .expect("a certificate");
            let mut connection = Connection {
                server: Subject::new(server, false, now),
                ..pair.begin(session.as_ref(), Duration::ZERO)
            };
            exchange(&mut connection.client, &mut connection.server);
            assert_eq!(connection.is_resumed(), is_resumed);
            session = Some(connection.session());
        }
    }
}

/// One session for each client, and not more than there is room for. The oldest goes first.
#[test]
fn a_store_has_a_limit() {
    let store = Arc::new(MemorySessionStore::new(2));
    let mut pair = Pair::new(Kind::Certificate);
    let kept = store.clone();
    pair.server.change(move |c| c.session_store(kept.clone()));
    let mut connect = |identity: Option<Identity>, at: Duration| {
        if let Some(identity) = identity {
            pair.client.identity = identity;
        }
        pair.connect_at(None, at).session().id().to_vec()
    };
    let has = |id: &Vec<u8>| store.get(id).is_some();

    let a = connect(None, Duration::ZERO);
    let b = connect(Some(Identity::new()), Duration::ZERO);
    assert!(has(&a) && has(&b));
    // The same client again takes only its own place.
    let b2 = connect(None, Duration::ZERO);
    assert!(has(&a) && !has(&b) && has(&b2));
    let b = b2;
    let b2 = connect(None, Duration::ZERO);
    assert!(has(&a) && !has(&b) && has(&b2));
    let c = connect(Some(Identity::new()), Duration::ZERO);
    assert!(!has(&a) && has(&b2) && has(&c));
    store.remove(&b2);
    assert!(!has(&b2) && has(&c));
    // One that nobody can use any more does not stay.
    let d = connect(Some(Identity::new()), DAY);
    assert!(!has(&c) && has(&d));

    // The same one again is still one.
    let again = store.get(&d).expect("a session");
    store.insert(again);
    assert!(has(&d));

    let none = MemorySessionStore::new(0);
    none.insert(store.get(&d).expect("a session"));
    assert!(none.get(&d).is_none());
}

/// A server forgets a session that is too old when its client asks for it.
#[test]
fn a_server_forgets_a_session_that_is_too_old() {
    let mut pair = Pair::new(Kind::Psk);
    pair.server.change(|c| c.session_lifetime(HOUR));
    let session = pair.session();
    let mut connection = pair.begin(Some(&session), HOUR);
    let hello = connection.client.take();
    hello.iter().for_each(|hello| connection.server.give(hello));
    assert!(pair.store.get(session.id()).is_none());
}

/// RFC 5246, appendix F.1.4. Nobody has to ask for a session for it to go, and the order does not matter.
#[test]
fn a_store_forgets_what_is_too_old_when_it_is_told_the_time() {
    let pair = Pair::new(Kind::Psk);
    let store = MemorySessionStore::new(8);
    let now = |at: Duration| (pair.start + at).into();
    assert_eq!(store.remove_over(now(DAY)), None);

    let mut other = Pair::new(Kind::Psk);
    other.client.psk_identity = b"another";
    other.start = pair.start;
    let later = other.connect_at(None, HOUR);
    let (first, second) = (pair.connect(None).session(), later.session());
    // What the client has is the same session for this.
    store.insert(second.clone());
    store.insert(first.clone());
    assert_eq!(first.ends_at(), now(DAY));
    assert_eq!(second.ends_at(), now(DAY + HOUR));

    let moment = Duration::from_nanos(1);
    assert_eq!(store.remove_over(now(DAY - moment)), Some(now(DAY)));
    assert!(store.get(first.id()).is_some());
    assert_eq!(store.remove_over(now(DAY)), Some(now(DAY + HOUR)));
    assert!(store.get(first.id()).is_none() && store.get(second.id()).is_some());
    assert_eq!(store.remove_over(now(DAY + HOUR)), None);
    assert!(store.get(second.id()).is_none());
}

/// RFC 5246, appendix F.1.4. The connection asks to be called for that, and stays open.
#[test]
fn an_open_connection_forgets_a_session_that_is_too_old() {
    for new_pair in WAYS {
        let mut pair = new_pair(Kind::Psk);
        pair.client.change(|c| c.session_lifetime(HOUR));
        let mut connection = pair.connect(None);
        let client = &mut connection.client;
        let moment = Duration::from_nanos(1);
        client.pass(HOUR - moment);
        assert!(client.dtls.session().is_some());
        assert_eq!(client.rests_for(), moment);
        client.wait();
        assert!(client.dtls.session().is_none());
        assert!(client.rests_for() > HOUR);
        assert!(!connection.is_resumed());
    }
}

/// RFC 5246, appendix F.1.4.
#[test]
fn a_closed_connection_forgets_a_session_that_is_too_old() {
    let pair = Pair::new(Kind::Psk);
    let mut connection = pair.connect(None);
    connection.client.dtls.close().expect("a close");
    connection.client.poll();
    exchange(&mut connection.client, &mut connection.server);
    assert!(connection.client.dtls.is_closed());
    assert!(connection.client.dtls.session().is_some());
    connection.client.pass(DAY);
    assert!(connection.client.dtls.session().is_none());
}

/// A server whose clock is behind that of another with the same store cannot say how old a session is.
#[test]
fn a_session_of_a_later_time_stays_in_the_store() {
    for new_pair in WAYS {
        let pair = new_pair(Kind::Psk);
        let session = pair.connect_at(None, HOUR).session();
        let hello = pair.begin(Some(&session), HOUR).client.take().concat();
        let now = pair.start;
        let mut server = Subject::new(pair.server.dtls(Kind::Psk, false, now), false, now);
        server.give(&hello);
        let sent = records(&server.take());
        let mut kinds = sent.iter().map(|record| record[0]);
        // It is a full handshake, without ChangeCipherSpec for now.
        assert!(!sent.is_empty() && kinds.all(|kind| kind != CHANGE_CIPHER_SPEC));
        assert!(pair.connect_at(Some(&session), HOUR).is_resumed());
    }
}

/// Whoever shows a certificate has a session if a verifier has accepted that, and who was not asked has one too.
#[test]
fn a_server_keeps_the_sessions_of_clients_that_its_verifier_accepts() {
    for (new_pair, asks) in WAYS.into_iter().flat_map(|way| [(way, true), (way, false)]) {
        let mut pair = new_pair(Kind::Certificate);
        pair.server
            .change(move |c| c.require_client_certificate(asks));
        let session = pair.session();
        let without_verifier = || {
            let now = pair.start;
            let config = Arc::new(pair.server.config().build().expect("config"));
            let server =
                Dtls::new_12(config, pair.server.certificate(), now).expect("a certificate");
            Subject::new(server, false, now)
        };
        for session in [None, Some(&session)] {
            let mut connection = Connection {
                server: without_verifier(),
                ..pair.begin(session, Duration::ZERO)
            };
            exchange(&mut connection.client, &mut connection.server);
            let is_resumed = session.is_some() && !asks;
            assert_eq!(connection.is_resumed(), is_resumed);
            let has_session = connection.client.dtls.session().is_some();
            assert_eq!(has_session, !asks);
        }
        assert!(pair.connect(Some(&session)).is_resumed());
    }
}

/// RFC 7250, section 4.2: what an end accepts counts for a session too.
#[test]
fn neither_end_goes_on_with_a_type_that_it_accepts_no_longer() {
    for new_pair in WAYS {
        accepts_no_longer(new_pair(Kind::RawPublicKey));
    }
}

fn accepts_no_longer(pair: Pair) {
    use CertificateType::{RawPublicKey, X509};
    let connect = |types: [&[CertificateType]; 2], session: Option<&Kept>| {
        let now = pair.start;
        let [mut client, server] =
            [(&pair.client, types[0]), (&pair.server, types[1])].map(|(end, types)| {
                let config = Arc::new(end.config().build().expect("config"));
                let key = end.identity.private_key.clone();
                let credentials = Credentials::new(end.trust.clone())
                    .with_raw_public_key(end.identity.public_key(), key)
                    .with_certificate(end.certificate())
                    .accept(types);
                Dtls::new_12_with_credentials(config, credentials, now).expect("credentials")
            });
        client.set_active(true);
        let is_asked = session.is_some_and(|session| client.resume(session));
        let mut connection = Connection {
            is_asked,
            client: Subject::new(client, true, now),
            server: Subject::new(server, false, now),
        };
        exchange(&mut connection.client, &mut connection.server);
        connection
    };
    let raw: &[CertificateType] = &[RawPublicKey];
    let both: &[CertificateType] = &[X509, RawPublicKey];
    let session = connect([raw, raw], None).session();
    for (types, is_asked, is_resumed) in [
        ([both, both], true, true),
        ([both, &[X509]], true, false),
        ([&[X509], both], false, false),
    ] {
        let mut again = connect(types, Some(&session));
        assert_eq!(again.is_asked, is_asked, "{types:?}");
        assert_eq!(again.is_resumed(), is_resumed, "{types:?}");
    }
}

/// A client that was not asked still trusts the certificate that it has seen, and no other.
#[test]
fn a_server_with_another_certificate_begins_anew_with_who_was_not_asked() {
    for new_pair in WAYS {
        let mut pair = new_pair(Kind::Verified);
        pair.server.change(|c| c.require_client_certificate(false));
        let session = pair.session();
        assert!(pair.connect(Some(&session)).is_resumed());
        pair.server.identity = Identity::new();
        let mut again = pair.connect(Some(&session));
        assert!(again.is_asked && !again.is_resumed());
    }
}

/// A store that gives the same session for each ID, and how often it was asked.
struct OneForAll(Kept, AtomicUsize);

impl SessionStore for OneForAll {
    fn insert(&self, _: Kept) {}

    fn get(&self, _: &[u8]) -> Option<Kept> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Some(self.0.clone())
    }

    fn remove(&self, _: &[u8]) {}
}

#[test]
fn a_server_goes_on_only_with_the_session_that_the_client_has_named() {
    let mut pair = Pair::new(Kind::Psk);
    let first = pair.session();
    let of_server = pair.store.get(first.id()).expect("a session");
    let second = pair.session();
    let store = Arc::new(OneForAll(of_server, AtomicUsize::new(0)));
    pair.server.change(move |c| c.session_store(store.clone()));
    assert!(pair.connect(Some(&first)).is_resumed());
    let mut again = pair.connect(Some(&second));
    assert!(again.is_asked && !again.is_resumed());
}

/// Before it has its cookie back, a server does nothing for a client (RFC 6347, section 4.2.1).
#[test]
fn a_server_looks_for_a_session_after_its_cookie() {
    let mut pair = Pair::new(Kind::Psk);
    pair.server.change(|c| c.use_server_cookie(true));
    let session = pair.session();
    let of_server = pair.store.get(session.id()).expect("a session");
    let store = Arc::new(OneForAll(of_server, AtomicUsize::new(0)));
    let kept = store.clone();
    pair.server.change(move |c| c.session_store(kept.clone()));
    let mut connection = pair.begin(Some(&session), Duration::ZERO);
    let hello = connection.client.take().concat();
    connection.server.give(&hello);
    assert_eq!(store.1.load(Ordering::Relaxed), 0);
    connection.client.give(&connection.server.take().concat());
    exchange(&mut connection.client, &mut connection.server);
    assert!(connection.is_resumed());
    assert_eq!(store.1.load(Ordering::Relaxed), 1);
}

#[test]
fn a_session_lives_for_a_day_at_most() {
    let build = |lifetime| config().session_lifetime(lifetime).build().map(drop);
    let error = dtls::ConfigError::InvalidSessionLifetime;
    let least = Duration::from_nanos(1);
    for (lifetime, expected) in [
        (Duration::ZERO, Err(error.clone().into())),
        (least, Ok(())),
        (DAY, Ok(())),
        (DAY + least, Err(error.into())),
    ] {
        assert_eq!(build(lifetime), expected);
    }
}

/// The secret does not get into a log.
#[test]
fn a_session_says_nothing_secret_of_itself() {
    let session = Pair::new(Kind::Psk).session();
    let text = format!("{session:?}");
    assert!(text.starts_with("Session { suite: "), "{text}");
    assert!(!text.contains("master"), "{text}");
}
