//! Session tickets (RFC 5077). Which session two ends go on with is in `sessions`, for tickets too.

use std::time::Duration;

use dtls::UnexpectedMessageError::MalformedHandshake;
use dtls::{HelloVerdict, MaxFragmentLength, MemorySessionStore, SessionStore, SessionTicketKey};

use super::sessions::{DAY, End, HOUR, KINDS, Kind, Pair, exchange, ticket_key};
use super::*;

/// That of a configuration which does not say another.
const MTU: usize = 1150;
const SECOND: Duration = Duration::from_secs(1);
/// What has to fit around a ticket: the headers of the record and of the message, and the two lengths that the next
/// ClientHello has more, which are its ID and its cookie.
const AROUND: usize = RECORD_HEADER + MESSAGE_HEADER + 32 + 32;

fn new_session_ticket(hint: u32, ticket: &[u8]) -> Vec<u8> {
    [&hint.to_be_bytes()[..], &with_len::<2>(ticket)].concat()
}

/// A server with pre-shared keys that has this key for tickets.
fn serve(
    key: &SessionTicketKey,
    peer: Peer,
    change: impl Fn(ConfigBuilder) -> ConfigBuilder,
) -> Session {
    let config = change(config()).session_ticket_keys(std::slice::from_ref(key));
    let config = config.with_psk_server(None, Arc::new(Keys));
    let config = Arc::new(config.build().expect("config"));
    let now = Instant::now();
    let server = Subject::new(Dtls::new_12_psk(config, now), false, now);
    Session::connect(peer, server)
}

/// A client that takes tickets.
fn connect(peer: Peer, session: Option<&dtls::Session>) -> Session {
    let config = config().keep_session(true);
    let config = config.with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
    let config = Arc::new(config.build().expect("config"));
    let now = Instant::now();
    let mut client = Dtls::new_12_psk(config, now);
    client.set_active(true);
    if let Some(session) = session {
        assert!(client.resume(session));
    }
    Session::accept(peer, Subject::new(client, true, now))
}

fn usual(config: ConfigBuilder) -> ConfigBuilder {
    config
}

/// A client that asks for a ticket, or has one and its session.
fn asking(ticket: &[u8], session: Option<(Vec<u8>, Vec<u8>)>) -> Peer {
    let mut peer = honest_psk();
    if ticket.is_empty() {
        peer.more_extensions.push((SESSION_TICKET, vec![]));
    }
    peer.ticket = ticket.to_vec();
    peer.session = session;
    peer
}

/// The hint and the ticket of a server.
fn parts(session: &Session) -> (u32, Vec<u8>) {
    let body = session.new_ticket.as_ref().expect("a ticket");
    let (hint, mut rest) = body.split_first_chunk().expect("a hint");
    let ticket = take_with_len::<2>(&mut rest).to_vec();
    assert!(rest.is_empty());
    (u32::from_be_bytes(*hint), ticket)
}

/// RFC 5077, sections 3.2 and 3.3.
#[test]
fn a_server_sends_a_ticket_only_to_who_asks_for_it() {
    let key = ticket_key(Instant::now());
    for asks in [true, false] {
        let peer = if asks {
            asking(&[], None)
        } else {
            honest_psk()
        };
        let mut session = serve(&key, peer, usual);
        assert_connected(&mut session);
        let answer = session.extension_of_hello(SESSION_TICKET);
        assert_eq!(answer, asks.then(Vec::new));
        assert_eq!(session.new_ticket.is_some(), asks);
        // There is no ID without a store (section 3.4).
        assert!(session.kept.0.is_empty());
        if asks {
            let (hint, ticket) = parts(&session);
            assert_eq!(hint, 24 * 60 * 60);
            let secret = &session.kept.1;
            assert!(!ticket.windows(secret.len()).any(|part| part == secret));
            assert!(!ticket.windows(IDENTITY.len()).any(|part| part == IDENTITY));
        }
    }
    let session = serve(&key, asking(&[], None), |c| c.session_lifetime(90 * SECOND));
    assert_eq!(parts(&session).0, 90);
    // Zero would not say that it is over soon (section 3.3).
    let least = Duration::from_millis(500);
    let session = serve(&key, asking(&[], None), |c| c.session_lifetime(least));
    assert_eq!(parts(&session).0, 1);
}

/// What a ticket is encrypted with differs each time (RFC 9325, section 3.4), and a seed for tests does not.
#[test]
fn a_server_with_a_seed_for_tests_makes_different_tickets_and_ids() {
    let key = ticket_key(Instant::now());
    let store = Arc::new(MemorySessionStore::new(8));
    let connect = || {
        let session = serve(&key, asking(&[], None), |c| {
            let store = store.clone();
            c.session_store(store).dangerously_set_rng_seed(1)
        });
        (parts(&session).1[..32].to_vec(), session.kept.0)
    };
    let (first, second) = (connect(), connect());
    assert_ne!(first.0, second.0);
    assert_eq!(first.1.len(), 32);
    assert_ne!(first.1, second.1);
}

/// The client keeps a session with a ticket, so the server does not.
#[test]
fn a_store_gets_only_the_sessions_without_a_ticket() {
    let key = ticket_key(Instant::now());
    for asks in [true, false] {
        let store = Arc::new(MemorySessionStore::new(8));
        let peer = if asks {
            asking(&[], None)
        } else {
            honest_psk()
        };
        let mut session = serve(&key, peer, |c| c.session_store(store.clone()));
        assert_connected(&mut session);
        assert_eq!(session.new_ticket.is_some(), asks);
        assert_eq!(session.kept.0.len(), 32);
        assert_eq!(store.get(&session.kept.0).is_some(), !asks);
    }
}

/// RFC 9325, section 3.4: a key that the application has dropped is not there any more. Then each handshake is a full
/// one.
#[test]
fn a_server_makes_no_tickets_with_a_key_that_was_dropped() {
    let mut pair = Pair::with_tickets(Kind::Psk);
    let session = pair.session();
    let start = pair.start;
    pair.server
        .change(move |c| c.session_ticket_keys(&[ticket_key(start)]));
    let mut again = pair.connect(Some(&session));
    assert!(again.is_asked && !again.is_resumed());
    assert!(again.client.dtls.session().is_none());
}

/// The ID is that of the client, which can be empty (RFC 5077, section 3.4).
#[test]
fn a_server_goes_on_with_its_ticket_whatever_the_id_is() {
    let key = ticket_key(Instant::now());
    let first = serve(&key, asking(&[], None), usual);
    let (_, ticket) = parts(&first);
    for id in [vec![], vec![1], vec![9; 32]] {
        for has_cookie in [true, false] {
            let peer = asking(&ticket, Some((id.clone(), first.kept.1.clone())));
            let mut session = serve(
                &key,
                peer,
                match has_cookie {
                    true => |c: ConfigBuilder| c.use_server_cookie(true),
                    false => usual,
                },
            );
            assert!(session.is_resumed);
            assert_connected(&mut session);
            assert!(session.subject.dtls.is_resumed());
            assert_eq!(session.subject.dtls.peer_psk_identity(), Some(IDENTITY));
            // The old one is still good, so there is no other.
            assert_eq!(session.extension_of_hello(SESSION_TICKET), None);
            assert_eq!(session.new_ticket, None);
        }
    }
}

/// RFC 5077, section 3.2: a full handshake follows, and the client gets another ticket. It is not told what was
/// wrong.
#[test]
fn a_ticket_that_does_not_open_is_as_good_as_none() {
    let key = ticket_key(Instant::now());
    let first = serve(&key, asking(&[], None), usual);
    let (_, ticket) = parts(&first);
    let changed = |at: usize| {
        let mut ticket = ticket.clone();
        ticket[at] ^= 1;
        ticket
    };
    let last = ticket.len() - 1;
    let of_another = {
        let key = ticket_key(Instant::now());
        parts(&serve(&key, asking(&[], None), usual)).1
    };
    let bad = [
        changed(0),
        changed(31),
        changed(32),
        changed(last - 16),
        changed(last),
        ticket[1..].to_vec(),
        ticket[..last].to_vec(),
        ticket[..32].to_vec(),
        ticket[..47].to_vec(),
        [&ticket[..], &[0]].concat(),
        vec![0],
        of_another,
    ];
    let messages = |session: &Session| session.received.len();
    for bad in bad {
        let peer = asking(&bad, Some((vec![9; 32], first.kept.1.clone())));
        let mut session = serve(&key, peer, usual);
        assert!(!session.is_resumed);
        assert_eq!(messages(&session), messages(&first));
        assert_connected(&mut session);
        assert!(!session.subject.dtls.is_resumed());
        assert_eq!(session.alerts(), []);
        assert_eq!(parts(&session).1.len(), ticket.len());
        // Each has a key of its own, which its first 32 bytes tell.
        assert_ne!(parts(&session).1[..32], ticket[..32]);
    }
}

/// RFC 5246, section 7.4.9: who has a ticket, and not the secret of its session, gets nowhere with it.
#[test]
fn a_ticket_is_of_no_use_without_its_secret() {
    let key = ticket_key(Instant::now());
    let first = serve(&key, asking(&[], None), usual);
    let (_, ticket) = parts(&first);
    let peer = asking(&ticket, Some((vec![9; 32], vec![0; 48])));
    let session = serve(&key, peer, usual);
    assert!(session.is_resumed);
    assert!(!session.subject.connected);
    assert!(!session.subject.dtls.is_resumed());
}

/// RFC 5077, section 3.4: with a ticket, the ID is not one of the store.
#[test]
fn a_server_does_not_look_for_the_id_beside_a_ticket() {
    for has_ticket in [false, true] {
        let pair = Pair::new(Kind::Psk);
        let session = pair.session();
        let kept = pair.store.get(session.id()).expect("a session");
        let now = pair.start;
        let mut client = pair.client.dtls(Kind::Psk, true, now);
        assert!(client.resume(&session));
        let mut client = Subject::new(client, true, now);
        let mut hello = client.take().remove(0);
        if has_ticket {
            add_to_ticket(&mut hello);
        }
        let mut server = Subject::new(pair.server.dtls(Kind::Psk, false, now), false, now);
        server.give(&hello);
        let answer = server.take().concat();
        let id = &answer[RECORD_HEADER + MESSAGE_HEADER + 34..][..33];
        let is_same = id[1..] == *kept.id();
        assert_eq!(is_same, !has_ticket);
    }
}

/// Make the empty ticket of this ClientHello one of a byte.
fn add_to_ticket(hello: &mut Vec<u8>) {
    let empty = [0, SESSION_TICKET as u8, 0, 0];
    let mut places = hello.windows(4);
    let at = places
        .position(|part| part == empty)
        .expect("the extension");
    hello.splice(at..at + 4, [0, SESSION_TICKET as u8, 0, 1, 7]);
    let add = |bytes: &mut [u8]| *bytes.last_mut().unwrap() += 1;
    let body = RECORD_HEADER + MESSAGE_HEADER;
    add(&mut hello[11..13]); // the record
    add(&mut hello[RECORD_HEADER + 1..RECORD_HEADER + 4]); // the message
    add(&mut hello[RECORD_HEADER + 9..body]); // its only fragment
    // The version, the random, the ID of 32 bytes and no cookie
    let suites = body + 2 + 32 + 33 + 1;
    let extensions = suites + 2 + usize::from(hello[suites + 1]) + 2;
    add(&mut hello[extensions..extensions + 2]);
}

/// A key makes tickets for a day, and opens them for another. Each is good until its session is a day old.
#[test]
fn a_ticket_outlives_the_day_of_its_key() {
    let least = Duration::from_nanos(1);
    for (sealed_at, has_ticket) in [(HOUR, true), (DAY - least, true), (DAY, false)] {
        let pair = Pair::with_tickets(Kind::Psk);
        let first = pair.connect_at(None, sealed_at);
        assert!(first.is_connected());
        let session = first.client.dtls.session();
        assert_eq!(session.is_some(), has_ticket, "{sealed_at:?}");
        if let Some(session) = session {
            let mut again = pair.connect_at(Some(&session), sealed_at + DAY - least);
            assert!(again.is_asked && again.is_resumed(), "{sealed_at:?}");
            let again = pair.connect_at(Some(&session), sealed_at + DAY);
            assert!(!again.is_asked);
        }
    }
}

/// The server has a new key in front of the last one.
#[test]
fn a_server_opens_the_tickets_of_its_last_key() {
    let mut pair = Pair::with_tickets(Kind::Psk);
    let keys = [0, 1, 2].map(|day| ticket_key(pair.start + day * DAY));
    let set = |pair: &mut Pair, keys: &[SessionTicketKey]| {
        let keys = keys.to_vec();
        pair.server.change(move |c| c.session_ticket_keys(&keys));
    };
    let [first, second, third] = keys;
    set(&mut pair, std::slice::from_ref(&first));
    let session = pair.connect_at(None, DAY - HOUR).session();
    set(&mut pair, &[second.clone(), first]);
    let mut again = pair.connect_at(Some(&session), DAY + HOUR);
    assert!(again.is_resumed());
    let newer = pair.connect_at(None, DAY + HOUR).session();
    set(&mut pair, &[third, second]);
    let mut again = pair.connect_at(Some(&session), DAY + 2 * HOUR);
    assert!(again.is_asked && !again.is_resumed());
    let mut again = pair.connect_at(Some(&newer), 2 * DAY);
    assert!(again.is_resumed());
}

/// A key that is from later than now does nothing, as one of another clock.
#[test]
fn a_key_from_later_makes_no_tickets() {
    let mut pair = Pair::with_tickets(Kind::Psk);
    let key = ticket_key(pair.start + SECOND);
    pair.server
        .change(move |c| c.session_ticket_keys(std::slice::from_ref(&key)));
    let first = pair.connect(None);
    assert!(first.is_connected() && first.client.dtls.session().is_none());
}

/// The next ClientHello has to fit in one datagram with its ticket. If it does not, the server keeps the session
/// itself, if it has a store.
#[test]
fn a_ticket_that_is_too_long_is_not_sent() {
    for kind in [Kind::Certificate, Kind::Verified] {
        for has_store in [true, false] {
            let mut pair = Pair::with_tickets(kind);
            if has_store {
                let store = pair.store.clone();
                pair.server.change(move |c| c.session_store(store.clone()));
            }
            // With a short certificate there is a ticket, and nothing in the store.
            let short = pair.session();
            assert!(short.id().is_empty());
            let other = vec![7; 1000];
            pair.client.change(move |c| {
                c.intermediates(vec![other.clone()])
                    .send_chain_not_listed(true)
            });
            let first = pair.connect(None);
            assert!(first.is_connected());
            let session = first.client.dtls.session();
            assert_eq!(session.is_some(), has_store, "{kind:?}");
            if let Some(session) = session {
                assert_eq!(session.id().len(), 32);
                assert!(pair.store.get(session.id()).is_some());
                assert!(pair.connect(Some(&session)).is_resumed());
            }
        }
    }
}

/// The longest ticket that a client keeps fills the datagram of its next hello, which has a cookie then.
#[test]
fn a_client_keeps_a_ticket_that_fits_in_its_hello() {
    let without = connect(honest_psk(), None);
    let hello = &without.received[0];
    let room = MTU - AROUND - (hello.len() - RECORD_HEADER - MESSAGE_HEADER);
    for (len, is_kept) in [(room, true), (room + 1, false)] {
        let mut peer = honest_psk();
        peer.new_ticket = Some(new_session_ticket(0, &vec![7; len]));
        let mut first = connect(peer, None);
        assert_connected(&mut first);
        let session = first.subject.dtls.session();
        assert_eq!(session.is_some(), is_kept, "{len}");
        let Some(session) = session else { continue };

        let config = config().keep_session(true);
        let config = config.with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
        let now = Instant::now();
        let config = Arc::new(config.build().expect("config"));
        let mut client = Dtls::new_12_psk(config, now);
        client.set_active(true);
        assert!(client.resume(&session));
        let mut client = Subject::new(client, true, now);
        client.take();
        let request = [&[0xfe, 0xfd][..], &with_len::<1>(&[1; 32])].concat();
        let request = message(HELLO_VERIFY_REQUEST, 0, &request);
        client.give(&record(HANDSHAKE, 0, 0, &request));
        let hello = client.take();
        assert_eq!(hello.iter().map(Vec::len).collect::<Vec<_>>(), [MTU]);
    }
}

/// A server that keeps nothing before the cookie takes no fragments (RFC 6347, section 4.2.1). So a hello is without a
/// ticket that it has no room for, and the handshake is a full one.
#[test]
fn a_client_leaves_out_a_ticket_that_does_not_fit_in_its_hello() {
    let long: &[u8] = &[b'a'; 250];
    type Change = fn(ConfigBuilder) -> ConfigBuilder;
    let changes: [(Change, usize, bool); 3] = [
        (usual, MTU, true),
        (|c| c.mtu(700), 700, false),
        (
            |c| c.alpn_protocols(&[&[b'a'; 250], &[b'b'; 250]]),
            MTU,
            false,
        ),
    ];
    for (change, mtu, goes_on) in changes {
        let mut pair = Pair::with_tickets(Kind::Verified);
        let more = long.to_vec();
        pair.client.change(move |c| {
            c.intermediates(vec![more.clone()])
                .send_chain_not_listed(true)
        });
        let session = pair.session();
        pair.client.change(change);
        let mut connection = pair.begin(Some(&session), Duration::ZERO);
        assert!(connection.is_asked);

        let client = &mut connection.client;
        let provider = pair.client.config().build().expect("config");
        let provider = provider.crypto_provider();
        let verify = |client: &mut Subject| {
            let hello = client.take();
            assert!(hello.len() == 1 && hello[0].len() <= mtu);
            dtls::verify_client_hello(provider, &[[1; 32]], b"address", &hello[0])
        };
        let HelloVerdict::SendCookie(request) = verify(client) else {
            panic!("no cookie");
        };
        client.give(&request);
        let HelloVerdict::Verified(hello) = verify(client) else {
            panic!("not verified");
        };
        let server = &mut connection.server;
        let taken = server.dtls.handle_client_hello(&hello, pair.start);
        taken.expect("a hello");
        server.poll();
        exchange(client, server);
        assert_eq!(connection.is_resumed(), goes_on);
    }
}

/// RFC 5077, section 3.4: the client knows by its own ID whether the server goes on. That ID is new each time.
#[test]
fn a_client_goes_on_with_its_ticket() {
    let mut ids = Vec::new();
    for takes in [true, true, false] {
        let mut peer = honest_psk();
        peer.new_ticket = Some(new_session_ticket(0, b"the ticket"));
        peer.new_id = vec![1; 32];
        let mut first = connect(peer, None);
        assert_connected(&mut first);
        let session = first.subject.dtls.session().expect("a session");
        // With a ticket the ID of the server is of no use.
        assert!(session.id().is_empty());

        let mut peer = honest_psk();
        peer.ticket = match takes {
            true => b"the ticket".to_vec(),
            false => b"another".to_vec(),
        };
        peer.session = Some(first.kept);
        let mut again = connect(peer, Some(&session));
        assert_connected(&mut again);
        assert_eq!(again.subject.dtls.is_resumed(), takes);
        let hello = &again.received[0][RECORD_HEADER + MESSAGE_HEADER..];
        let hello = Hello::parse(hello, true);
        assert_eq!(hello.extension(SESSION_TICKET), Some(&b"the ticket"[..]));
        assert_eq!(hello.session_id.len(), 32);
        assert!(!ids.contains(&hello.session_id));
        ids.push(hello.session_id);
    }
}

/// RFC 5077, section 3.3: the server can send another one each time. The session does not get younger with it.
#[test]
fn a_client_goes_on_with_its_newest_ticket() {
    let mut peer = honest_psk();
    peer.new_ticket = Some(new_session_ticket(0, b"first"));
    let first = connect(peer, None);
    let session = first.subject.dtls.session().expect("a session");

    for (new, next) in [(&b"second"[..], &b"second"[..]), (b"", b"first")] {
        let mut peer = honest_psk();
        peer.ticket = b"first".to_vec();
        peer.session = Some(first.kept.clone());
        peer.new_ticket = Some(new_session_ticket(0, new));
        let mut again = connect(peer, Some(&session));
        assert!(again.is_resumed);
        assert_connected(&mut again);
        let newest = again.subject.dtls.session().expect("a session");
        assert_eq!(newest.started_at(), session.started_at());

        let mut peer = honest_psk();
        peer.ticket = next.to_vec();
        peer.session = Some(first.kept.clone());
        let mut again = connect(peer, Some(&newest));
        assert!(again.is_resumed);
        assert_connected(&mut again);
    }
}

/// A server that has changed its mind sends an empty ticket (RFC 5077, section 3.3). Its ID still counts.
#[test]
fn a_client_gets_along_with_an_empty_ticket() {
    for new_id in [vec![], vec![5; 32]] {
        let mut peer = honest_psk();
        peer.new_ticket = Some(new_session_ticket(60, &[]));
        peer.new_id = new_id.clone();
        let mut first = connect(peer, None);
        assert_connected(&mut first);
        let session = first.subject.dtls.session();
        let id = session.as_ref().map(|session| session.id());
        assert_eq!(id, Some(&new_id[..]).filter(|id| !id.is_empty()));
    }
}

/// RFC 5077, section 3.3: the client forgets a ticket when the server says so, and a day after the full handshake
/// at the latest.
#[test]
fn a_client_forgets_a_ticket_in_time() {
    let least = Duration::from_nanos(1);
    for (hint, lasts) in [(1, SECOND), (60, 60 * SECOND), (0, DAY), (u32::MAX, DAY)] {
        let mut peer = honest_psk();
        peer.new_ticket = Some(new_session_ticket(hint, b"ticket"));
        let first = connect(peer, None);
        let session = first.subject.dtls.session().expect("a session");
        let end = End::new();
        for (age, is_asked) in [(lasts - least, true), (lasts, false)] {
            let now = session.started_at() + age;
            let config = end
                .config()
                .with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
            let mut client = Dtls::new_12_psk(Arc::new(config.build().unwrap()), now);
            client.set_active(true);
            assert_eq!(client.resume(&session), is_asked, "{hint} {age:?}");
        }
    }
}

/// RFC 5077, section 3.2.
#[test]
fn a_client_asks_for_a_ticket_only_if_it_keeps_sessions() {
    let mut keeps = connect(honest_psk(), None);
    assert_eq!(keeps.extension_of_hello(SESSION_TICKET), Some(vec![]));
    assert_connected(&mut keeps);
    for peer in [honest(), honest_psk()] {
        let mut does_not = client(peer);
        assert_eq!(does_not.extension_of_hello(SESSION_TICKET), None);
        assert_connected(&mut does_not);
    }
}

/// RFC 5077, section 3.3: a server makes one once it has checked Finished, and a client uses it after that too.
#[test]
fn a_ticket_waits_for_the_finished_of_the_other_side() {
    let key = ticket_key(Instant::now());
    for is_right in [true, false] {
        let change = move |body: &mut Vec<u8>| {
            if !is_right {
                damage(body);
            }
        };
        let peer = asking(&[], None).alter(Part::Message(FINISHED), change);
        let session = serve(&key, peer, usual);
        assert!(session.extension_of_hello(SESSION_TICKET).is_some());
        assert_eq!(session.new_ticket.is_some(), is_right);

        let mut peer = honest_psk().alter(Part::Message(FINISHED), change);
        peer.new_ticket = Some(new_session_ticket(0, b"ticket"));
        let session = connect(peer, None);
        assert_eq!(session.subject.dtls.session().is_some(), is_right);
    }
}

/// RFC 5077, sections 3.2 and 3.3: the ServerHello has the empty extension if a ticket comes, and only then.
#[test]
fn a_client_gets_a_ticket_only_as_the_server_has_said() {
    let with_ticket = || {
        let mut peer = honest_psk();
        peer.new_ticket = Some(new_session_ticket(0, b"ticket"));
        peer
    };

    // It has said so, and there is none.
    let mut peer = with_ticket();
    peer.without_messages = vec![NEW_SESSION_TICKET];
    assert!(!connect(peer, None).subject.connected);

    // It has not said so.
    let mut peer = with_ticket();
    peer.without_extensions = vec![SESSION_TICKET];
    assert!(!connect(peer, None).subject.connected);

    // The extension is not empty.
    let mut peer = honest_psk();
    peer.more_extensions.push((SESSION_TICKET, vec![1]));
    let session = connect(peer, None);
    assert_refused_for(&session, Error::UnexpectedMessage(MalformedHandshake));
}

/// A session ends with a fatal alert for its client, whichever of its tickets the connection had (RFC 5246, section
/// 7.2.2).
#[test]
fn a_client_forgets_all_tickets_of_a_session_that_has_failed() {
    let is_good = |session: &dtls::Session| {
        let config = config().with_psk_client(IDENTITY.to_vec(), Arc::new(Keys));
        let config = Arc::new(config.build().expect("config"));
        let mut client = Dtls::new_12_psk(config, Instant::now());
        client.set_active(true);
        client.resume(session)
    };
    let mut peer = honest_psk();
    peer.new_ticket = Some(new_session_ticket(0, b"first"));
    let first = connect(peer, None);
    let session = first.subject.dtls.session().expect("a session");

    let mut peer = honest_psk();
    peer.ticket = b"first".to_vec();
    peer.session = Some(first.kept.clone());
    peer.new_ticket = Some(new_session_ticket(0, b"second"));
    let mut again = connect(peer, Some(&session));
    assert_connected(&mut again);
    let newest = again.subject.dtls.session().expect("a session");
    assert!(is_good(&session) && is_good(&newest));
    again.give(ALERT, 1, &[2, 80]);
    assert!(!is_good(&session) && !is_good(&newest));
}

/// RFC 5077, section 3.2: the client deletes its ticket if the server takes it and the handshake then fails. An ID
/// stays, and so does a ticket that no server has taken, or whose handshake was only closed.
#[test]
fn a_client_deletes_a_ticket_whose_handshake_has_failed() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Answer {
        Nothing,
        ServerHello,
        AnotherSuite,
    }
    use Answer::*;

    for (new_pair, has_ticket) in [
        (Pair::new as fn(Kind) -> Pair, false),
        (Pair::with_tickets, true),
    ] {
        for (answer, is_closed) in [
            (Nothing, false),
            (ServerHello, false),
            (ServerHello, true),
            (AnotherSuite, false),
        ] {
            let pair = new_pair(Kind::Certificate);
            let session = pair.session();
            let mut begun = pair.begin(Some(&session), Duration::ZERO);
            assert!(begun.is_asked);
            let hello = begun.client.take();
            hello.iter().for_each(|packet| begun.server.give(packet));
            // The first of its flight is the ServerHello.
            let mut server_hello = records(&begun.server.take()).remove(0);
            if answer == AnotherSuite {
                let suite = RECORD_HEADER + MESSAGE_HEADER + 2 + 32 + 1 + 32;
                let all = [
                    Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
                    Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
                ];
                let all = all.map(|suite| suite.as_u16().to_be_bytes());
                let another = all.iter().find(|one| one[..] != server_hello[suite..][..2]);
                let another = *another.expect("another");
                server_hello[suite..][..2].copy_from_slice(&another);
            }
            if answer != Nothing {
                begun.client.give(&server_hello);
            }
            match is_closed {
                true => begun.client.dtls.close().expect("close"),
                false => (0..8).for_each(|_| begun.client.wait()),
            }
            assert_eq!(begun.client.error.is_some(), !is_closed);
            let again = pair.begin(Some(&session), Duration::ZERO);
            let has_failed = has_ticket && answer != Nothing && !is_closed;
            assert_eq!(again.is_asked, !has_failed, "{has_ticket} {answer:?}");
        }
    }
}

/// All that the server would keep is in the ticket, whoever the client is.
#[test]
fn a_ticket_has_all_that_a_session_has() {
    for kind in KINDS {
        let mut pair = Pair::with_tickets(kind);
        pair.client.change(|c| {
            c.with_server_name("server.example.org")
                .max_fragment_length(MaxFragmentLength::Bytes1024)
        });
        let first = pair.connect(None);
        let mut again = pair.connect(Some(&first.session()));
        assert!(again.is_resumed(), "{kind:?}");
        let (first, again) = (first.server.dtls, again.server.dtls);
        assert_eq!(first.server_name(), again.server_name());
        assert_eq!(
            again.max_fragment_length(),
            Some(MaxFragmentLength::Bytes1024)
        );
    }
}

/// The key needs AES-256-GCM, and nobody gets to see it.
#[test]
fn a_ticket_key_is_of_its_provider() {
    let mut provider = config().build().unwrap().crypto_provider().clone();
    let key = SessionTicketKey::new(&provider, Instant::now()).expect("a key");
    let text = format!("{key:?}");
    assert!(text.starts_with("SessionTicketKey { made_at: "), "{text}");
    assert!(text.ends_with(", .. }"), "{text}");
    provider.cipher_suites = &[];
    let error = SessionTicketKey::new(&provider, Instant::now()).map(drop);
    let wanted = Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384;
    assert_eq!(
        error,
        Err(dtls::CryptoError::UnsupportedCipherSuite(wanted))
    );
}
