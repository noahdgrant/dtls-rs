//! What is kept of a DTLS 1.2 session, so that another handshake can go on with it (RFC 5246, section 7.3).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::panic::{RefUnwindSafe, UnwindSafe};
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;

use crate::buffer::Secret;
use crate::crypto::{Digest, Dtls12CipherSuite};
use crate::id::SessionId;
use crate::timer::deadline;
use crate::types::MaxFragmentLength;
use crate::{Arc, CryptoError, Instant};

/// The longest that a session goes on after its full handshake (RFC 5246, appendix F.1.4).
pub(crate) const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// A session of DTLS 1.2 that another handshake can go on with (RFC 5246, section 7.3).
///
/// A handshake that does so needs no certificate, no signature and no key exchange, and only one answer of the
/// server. It makes new keys of the secret of the session. So whoever gets to know that secret can read all
/// that goes on with it: forward secrecy only begins again with the next full handshake.
///
/// A client gets it from [`Dtls::session`](crate::Dtls::session) and gives it to
/// [`Dtls::resume`](crate::Dtls::resume). A server has it in its [`SessionStore`], or gives the client a ticket
/// and keeps nothing ([`SessionTicketKey`](crate::SessionTicketKey)). Those of a client and of a
/// server are not the same: neither end can use the other's.
///
/// A clone is the same session. The secret is wiped when the last one is dropped. It cannot be written anywhere:
/// what runs in an insecure place should not do that (RFC 5246, appendix F.1.4), so a device that has lost its
/// memory begins with a full handshake.
#[derive(Clone)]
pub struct Session(pub(crate) Arc<Kept>);

pub(crate) struct Kept {
    pub id: SessionId,
    pub is_client: bool,
    /// When the full handshake was over. To go on with the session does not change it.
    pub started_at: Instant,
    pub suite: Dtls12CipherSuite,
    /// The master secret, always with extended master secret (RFC 7627)
    pub master: Secret,
    /// The name that the client has asked for
    pub server_name: Option<String>,
    /// What the two have agreed on
    pub max_fragment_length: Option<MaxFragmentLength>,
    /// What we have asked for, if we are the client
    pub asked_max_fragment_length: Option<MaxFragmentLength>,
    /// The hash of our certificate or raw public key, if the suite is for these and we have chosen one
    pub own: Option<Digest>,
    pub peer: Peer,
    /// What the server has made of its own, for a client to give back (RFC 5077). Then there is no ID
    pub ticket: Vec<u8>,
    /// When the client should forget the ticket, if the server has said so
    pub ticket_ends: Option<Instant>,
    /// Whether a connection of this session has failed, with whichever ticket
    pub has_failed: Arc<AtomicBool>,
}

/// Who the other end is.
#[derive(Clone)]
pub(crate) enum Peer {
    /// The identity of the key that both have, and what tells this key from another
    Psk { identity: Vec<u8>, tag: [u8; 32] },
    /// A raw public key, or a certificate and those after it
    Shown { is_raw: bool, chain: Vec<Vec<u8>> },
    /// A client that was not asked
    Unknown,
}

impl Kept {
    pub fn new(is_client: bool, suite: Dtls12CipherSuite, master: Secret, peer: Peer) -> Self {
        Kept {
            id: SessionId::empty(),
            is_client,
            started_at: Instant::from_nanos(0),
            suite,
            master,
            server_name: None,
            max_fragment_length: None,
            asked_max_fragment_length: None,
            own: None,
            peer,
            ticket: Vec::new(),
            ticket_ends: None,
            has_failed: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// A ticket that a client has got.
pub(crate) struct NewTicket {
    pub ticket: Vec<u8>,
    pub ends: Option<Instant>,
}

impl Session {
    /// The same one with another ticket. It is not younger than before.
    pub(crate) fn renew(&self, new: NewTicket) -> Result<Self, CryptoError> {
        let kept = &*self.0;
        let master = Secret::new(kept.master.len(), |out| {
            out.extend_from_slice(&kept.master);
            Ok(())
        });
        Ok(Session(Arc::new(Kept {
            started_at: kept.started_at,
            server_name: kept.server_name.clone(),
            max_fragment_length: kept.max_fragment_length,
            asked_max_fragment_length: kept.asked_max_fragment_length,
            own: kept.own.clone(),
            ticket: new.ticket,
            ticket_ends: new.ends,
            has_failed: kept.has_failed.clone(),
            ..Kept::new(kept.is_client, kept.suite, master?, kept.peer.clone())
        })))
    }

    /// What the hellos call it. Anybody on the way can read it. It is empty for a session with a ticket.
    pub fn id(&self) -> &[u8] {
        &self.0.id
    }

    /// When the full handshake was over that it began with, by the clock that the application gave then.
    pub fn started_at(&self) -> Instant {
        self.0.started_at
    }

    /// When no connection can begin with it any more, by the same clock: 24 hours after the full handshake (RFC 5246,
    /// appendix F.1.4), or when its ticket ends, if the server has said that this is sooner.
    ///
    /// Drop it then, as only that wipes its secret. Its own connection, if that is still open, drops it after
    /// [`session_lifetime`](crate::ConfigBuilder::session_lifetime) in
    /// [`handle_timeout`](crate::Dtls::handle_timeout).
    pub fn ends_at(&self) -> Instant {
        let end = self.ends_after(MAX_LIFETIME);
        self.0.ticket_ends.map_or(end, |ticket| ticket.min(end))
    }

    /// When it is too old, whatever its ticket says.
    pub(crate) fn ends_after(&self, lifetime: Duration) -> Instant {
        deadline(self.0.started_at, lifetime)
    }

    /// Whether it is too old at this time, whatever its ticket says.
    pub(crate) fn is_too_old(&self, now: Instant, lifetime: Duration) -> bool {
        let age = now.checked_duration_since(self.0.started_at);
        age.is_some_and(|age| age >= lifetime)
    }

    /// Whether the peer of the other session has proved to be the same: it has the same certificate, the same
    /// raw public key, or a pre-shared key with the same identity. Never for clients that were not asked who
    /// they are.
    pub fn has_peer_of(&self, other: &Session) -> bool {
        self.who().is_some_and(|who| Some(who) == other.who())
    }

    /// What tells the peer from all others, if it has shown anything, and whether that is the identity of a key.
    fn who(&self) -> Option<(bool, &[u8])> {
        match &self.0.peer {
            Peer::Psk { identity, .. } => Some((true, identity)),
            Peer::Shown { chain, .. } => chain.first().map(|shown| (false, &shown[..])),
            Peer::Unknown => None,
        }
    }

    /// No connection begins with it any more, as one of it has failed (RFC 5246, section 7.2.2).
    pub(crate) fn fail(&self) {
        self.0.has_failed.store(true, Ordering::Release);
    }

    /// Whether another connection can begin with it at this time. Not with one that is from later than that, by
    /// another clock.
    pub(crate) fn is_alive(&self, now: Instant, lifetime: Duration) -> bool {
        now.checked_duration_since(self.0.started_at).is_some() && !self.is_over(now, lifetime)
    }

    /// Whether no connection can begin with it at this time or later.
    pub(crate) fn is_over(&self, now: Instant, lifetime: Duration) -> bool {
        let is_ticket_over = self.0.ticket_ends.is_some_and(|end| now >= end);
        self.is_too_old(now, lifetime)
            || is_ticket_over
            || self.0.has_failed.load(Ordering::Acquire)
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("suite", &self.0.suite)
            .field("started_at", &self.0.started_at)
            .finish_non_exhaustive()
    }
}

/// Where a DTLS 1.2 server keeps its sessions, so that its clients can go on with them. See
/// [`ConfigBuilder::session_store`](crate::ConfigBuilder::session_store).
///
/// A client gets a session in here once it has finished its handshake. One with a certificate or a raw public key has
/// to be accepted by a [`PeerVerifier`](crate::PeerVerifier) for that: without a verifier its session is not kept, as
/// then the application only sees the certificate afterwards. One with a pre-shared key has proved that it has the
/// key. One that was not asked who it is has proved nothing. What is taken out again is as important:
///
/// - It has to have a limit. Each session has the certificates of its client in it.
/// - One client should not be able to take the place of all others. [`Session::has_peer_of`] says whether two
///   sessions are of the same one.
/// - A session that is taken out should be dropped, as only that wipes its secret.
/// - One that is too old has to go at [`Session::ends_at`], also if no client comes any more. Nothing here calls the
///   store for that, as the crate has no clock.
///
/// What a [`get`](Self::get) gives is checked: its age, whether the verifier or the
/// [`PskResolver`](crate::PskResolver) still has the client, and that the hello asks for the same server. So a store
/// does not have to look at any of that.
///
/// All servers with the same store are one server to a client, so they should have the same configuration.
/// [`MemorySessionStore`] is one for a server with the standard library.
pub trait SessionStore: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// Keep a session, by its [`id`](Session::id).
    fn insert(&self, session: Session);

    /// The session with this ID, which stays here. Anybody can ask for any ID.
    fn get(&self, id: &[u8]) -> Option<Session>;

    /// Forget the session with this ID, if it is here. It has failed or is too old.
    fn remove(&self, id: &[u8]);
}

/// Sessions of a DTLS 1.2 server in memory.
///
/// Each client has one, which is its newest. When there is no more room, the oldest goes. Those of clients that
/// were not asked who they are, as with
/// [`require_client_certificate`](crate::ConfigBuilder::require_client_certificate) set to `false`, cannot be told
/// apart, so one such client can take all the room.
///
/// It has no clock. So that no secret stays for longer than its session is good for, call
/// [`remove_over`](Self::remove_over).
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct MemorySessionStore {
    most: usize,
    sessions: std::sync::Mutex<Sessions>,
}

/// Nothing here takes longer because there are many sessions, as anybody can ask for an ID.
#[cfg(feature = "std")]
#[derive(Debug, Default)]
struct Sessions {
    /// By their numbers, so the oldest comes first
    all: std::collections::BTreeMap<u64, Session>,
    ids: std::collections::HashMap<Vec<u8>, u64>,
    /// The session of each client that has shown who it is
    clients: std::collections::HashMap<(bool, Vec<u8>), u64>,
    next: u64,
}

#[cfg(feature = "std")]
impl Sessions {
    fn insert(&mut self, session: Session) {
        let number = self.next;
        self.next += 1;
        if let Some(old) = self.ids.get(session.id()).copied() {
            self.remove(old);
        }
        self.ids.insert(session.id().to_vec(), number);
        let who = session.who().map(|(is_key, who)| (is_key, who.to_vec()));
        let old = who.and_then(|who| self.clients.insert(who, number));
        self.all.insert(number, session);
        if let Some(old) = old {
            self.remove(old);
        }
    }

    fn remove(&mut self, number: u64) {
        let Some(session) = self.all.remove(&number) else {
            return;
        };
        self.ids.remove(session.id());
        let who = session.who().map(|(is_key, who)| (is_key, who.to_vec()));
        // The client can have a newer one.
        if let Some(who) = who
            && self.clients.get(&who) == Some(&number)
        {
            self.clients.remove(&who);
        }
    }
}

#[cfg(feature = "std")]
impl MemorySessionStore {
    /// A store for this many sessions at most.
    pub fn new(most: usize) -> Self {
        MemorySessionStore {
            most,
            sessions: Default::default(),
        }
    }

    /// Forget the sessions that are over by this time, and say when the next one will be (RFC 5246, appendix F.1.4).
    ///
    /// Call it again then. If there is no next one, call it 24 hours after the next handshake. It looks at each
    /// session.
    pub fn remove_over(&self, now: Instant) -> Option<Instant> {
        let mut sessions = self.sessions();
        let all = sessions.all.iter();
        let over = all.filter(|(_, kept)| kept.is_over(now, MAX_LIFETIME));
        let over: Vec<u64> = over.map(|(&number, _)| number).collect();
        over.into_iter().for_each(|number| sessions.remove(number));
        sessions.all.values().map(Session::ends_at).min()
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, Sessions> {
        // Nothing here panics half way.
        let sessions = self.sessions.lock();
        sessions.unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(feature = "std")]
impl SessionStore for MemorySessionStore {
    fn insert(&self, session: Session) {
        let mut sessions = self.sessions();
        let now = session.started_at();
        sessions.insert(session);
        while let Some((&oldest, session)) = sessions.all.first_key_value() {
            let is_over = session.is_over(now, MAX_LIFETIME);
            if !is_over && sessions.all.len() <= self.most {
                break;
            }
            sessions.remove(oldest);
        }
    }

    fn get(&self, id: &[u8]) -> Option<Session> {
        let sessions = self.sessions();
        let number = sessions.ids.get(id)?;
        sessions.all.get(number).cloned()
    }

    fn remove(&self, id: &[u8]) {
        let mut sessions = self.sessions();
        if let Some(number) = sessions.ids.get(id).copied() {
            sessions.remove(number);
        }
    }
}
