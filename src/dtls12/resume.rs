//! What is kept of a full handshake, and whether another one can go on with it (RFC 5246, section 7.3).

use alloc::string::String;
use alloc::vec::Vec;

use subtle::ConstantTimeEq;

use crate::dtls12::engine::Engine;
use crate::dtls12::proof::{Claim, Master, Trusted};
use crate::dtls12::secrets::{KeyTag, PreSharedKey};
use crate::dtls12::step::Hs;
use crate::session::{Kept, Peer, Session};
use crate::types::MaxFragmentLength;
use crate::{Error, Instant};

/// What the hello of the client says that has to be as it was.
pub struct Asked<'a> {
    pub server_name: Option<&'a str>,
    pub max_fragment_length: Option<MaxFragmentLength>,
}

/// What a session keeps of a pre-shared key, if there will be one.
pub fn tag(key: &PreSharedKey, hs: &Hs, engine: &Engine) -> Result<Option<KeyTag>, Error> {
    if !hs.is_kept {
        return Ok(None);
    }
    Ok(Some(key.tag(engine.config())?))
}

/// What to keep of a full handshake, if anything.
pub fn keep(
    hs: &Hs,
    master: &Master,
    peer: Option<Peer>,
    server_name: Option<String>,
    engine: &Engine,
    now: Instant,
) -> Result<Option<Kept>, Error> {
    let Some(peer) = peer.filter(|_| hs.is_kept) else {
        return Ok(None);
    };
    let config = engine.config();
    let is_client = engine.is_client();
    let auth = engine.crypto_context().certificate_auth();
    let own = match (auth, &peer) {
        // A client only shows it if it is asked.
        (Some(auth), Peer::Shown { .. } | Peer::Unknown) if hs.has_signed || !is_client => {
            auth.own_digest(config)?
        }
        _ => None,
    };
    Ok(Some(Kept {
        id: hs.session_id,
        started_at: now,
        server_name,
        max_fragment_length: engine.max_fragment_length(),
        asked_max_fragment_length: config.max_fragment_length().filter(|_| is_client),
        own,
        ..Kept::new(is_client, hs.suite, master.copy()?, peer)
    }))
}

/// Whether this end can go on with the session now, and who the peer is then.
///
/// Whoever had the secret of the session once may not be welcome any more. So all that a full handshake would ask
/// is asked again. That there is nothing to go on with is no error: a full handshake follows.
pub fn claim(session: &Session, asked: &Asked, engine: &Engine, now: Instant) -> Option<Claim> {
    let kept = &*session.0;
    let config = engine.config();
    let crypto = engine.crypto_context();
    let is_client = engine.is_client();

    if kept.is_client != is_client || !session.is_alive(now, config.session_lifetime()) {
        return None;
    }
    if !engine.is_cipher_suite_allowed(kept.suite) || !crypto.is_cipher_suite_compatible(kept.suite)
    {
        return None;
    }
    // RFC 6066, section 3: with another name there is a full handshake. So there is without one, if there was one.
    if !is_same_name(kept.server_name.as_deref(), asked.server_name) {
        return None;
    }
    // RFC 6066, section 4: the size of the session stays. So a client that wants another needs a new session.
    let size = asked.max_fragment_length;
    let fits = match is_client {
        true => size == kept.asked_max_fragment_length,
        false => size.is_none() || size == kept.max_fragment_length,
    };
    if !fits {
        return None;
    }

    match &kept.peer {
        Peer::Psk { identity, tag } => {
            let resolver = config.psk_resolver()?;
            let key = match is_client {
                true => {
                    let own = config.psk_identity().filter(|own| own == identity)?;
                    resolver.resolve(own)
                }
                false => resolver.resolve_for_server(identity, asked.server_name),
            };
            let key = PreSharedKey::new(key?)?;
            let is_same: bool = key.tag(config).ok()?.ct_eq(tag).into();
            is_same.then(|| match is_client {
                true => Claim::SharedKey(None),
                false => Claim::Psk(identity.clone(), None),
            })
        }
        Peer::Shown { is_raw, chain } => {
            let auth = crypto.certificate_auth()?;
            // A server only has the sessions of clients that a verifier has accepted, and asks it again.
            if !is_client && !auth.has_verifier() {
                return None;
            }
            if !auth.has_own(kept.own.as_ref(), config) {
                return None;
            }
            let chain: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            Trusted::again(*is_raw, &chain, auth).map(Claim::Certificate)
        }
        Peer::Unknown => {
            let auth = crypto.certificate_auth()?;
            let is_enough = !config.require_client_certificate();
            let is_same = is_enough && auth.has_own(kept.own.as_ref(), config);
            is_same.then_some(Claim::NotAsked)
        }
    }
}

/// DNS names do not differ by upper and lower case (RFC 6066, section 3).
fn is_same_name(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (a, b) => a == b,
    }
}
