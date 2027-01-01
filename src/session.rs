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
use crate::types::MaxFragmentLength;
use crate::{Arc, Instant};

/// The longest that a session goes on after its full handshake (RFC 5246, appendix F.1.4).
pub(crate) const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// A session of DTLS 1.2 that another handshake can go on with (RFC 5246, section 7.3).
///
/// A handshake that does so needs no certificate, no signature and no key exchange, and only one answer of the
/// server. It makes new keys of the secret of the session. So whoever gets to know that secret can read all
/// that goes on with it: forward secrecy only begins again with the next full handshake.
///
/// A client gets it from [`Dtls::session`](crate::Dtls::session) and gives it to
/// [`Dtls::resume`](crate::Dtls::resume). A server has it in its [`SessionStore`]. Those of a client and of a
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
    /// Whether a connection of this session has failed
    pub has_failed: AtomicBool,
}

/// Who the other end is.
pub(crate) enum Peer {
    /// The identity of the key that both have, and what tells this key from another
    Psk { identity: Vec<u8>, tag: [u8; 32] },
    /// A raw public key, or a certificate and those after it
    Shown { is_raw: bool, chain: Vec<Vec<u8>> },
    /// A client that was not asked
    Unknown,
}

impl Session {
    /// What the hellos call it. Anybody on the way can read it.
    pub fn id(&self) -> &[u8] {
        &self.0.id
    }

    /// When the full handshake was over that it began with, by the clock that the application gave then.
    pub fn started_at(&self) -> Instant {
        self.0.started_at
    }

    /// Whether the peer of the other session has proved to be the same: it has the same certificate, the same
    /// raw public key, or a pre-shared key with the same identity. Never for clients that were not asked who
    /// they are.
    pub fn has_peer_of(&self, other: &Session) -> bool {
        match (&self.0.peer, &other.0.peer) {
            (Peer::Psk { identity, .. }, Peer::Psk { identity: b, .. }) => identity == b,
            (Peer::Shown { chain, .. }, Peer::Shown { chain: b, .. }) => chain.first() == b.first(),
            _ => false,
        }
    }

    /// No connection begins with it any more, as one of it has failed (RFC 5246, section 7.2.2).
    pub(crate) fn fail(&self) {
        self.0.has_failed.store(true, Ordering::Release);
    }

    /// Whether another connection can begin with it at this time.
    pub(crate) fn is_alive(&self, now: Instant, lifetime: Duration) -> bool {
        let age = now.checked_duration_since(self.0.started_at);
        age.is_some_and(|age| age < lifetime) && !self.0.has_failed.load(Ordering::Acquire)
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
/// Only a client that has finished its handshake, and so has proved who it is, gets a session in here. What is
/// taken out again is as important:
///
/// - It has to have a limit. Each session has the certificates of its client in it.
/// - One client should not be able to take the place of all others. [`Session::has_peer_of`] says whether two
///   sessions are of the same one.
/// - A session that is taken out should be dropped, as only that wipes its secret.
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
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct MemorySessionStore {
    most: usize,
    /// The oldest comes first.
    sessions: std::sync::Mutex<std::collections::VecDeque<Session>>,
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

    fn sessions(&self) -> std::sync::MutexGuard<'_, std::collections::VecDeque<Session>> {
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
        // One that is newer can come from another thread.
        let is_over = |old: &Session| now.duration_since(old.started_at()) >= MAX_LIFETIME;
        sessions.retain(|old| !old.has_peer_of(&session) && !is_over(old));
        sessions.push_back(session);
        while sessions.len() > self.most {
            sessions.pop_front();
        }
    }

    fn get(&self, id: &[u8]) -> Option<Session> {
        let sessions = self.sessions();
        sessions.iter().find(|session| session.id() == id).cloned()
    }

    fn remove(&self, id: &[u8]) {
        self.sessions().retain(|session| session.id() != id);
    }
}
