//! Session tickets of DTLS 1.2 (RFC 5077): the server seals what it would have to keep, and the client keeps it.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use arrayvec::ArrayVec;
use zeroize::{Zeroize, Zeroizing};

use crate::buffer::{Buf, Secret, TmpBuf};
use crate::crypto::{Aad, Cipher, CryptoProvider, Digest, Dtls12CipherSuite, HashAlgorithm};
use crate::crypto::{HmacProvider, Nonce, SupportedDtls12CipherSuite};
use crate::session::{Kept, Peer};
use crate::sync::Weak;
use crate::types::MaxFragmentLength;
use crate::{Arc, CryptoError, Instant};

/// For how long a key makes tickets, and then for how long it still opens them. A ticket is good for a day at most.
const KEY_TIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Each ticket has a key of its own, which is made of this many random bytes in front of it.
const SALT_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// The ID of our hello that has a ticket, and the cookie of a server of this crate.
const LATER_LEN: usize = 32 + 32;

/// The headers of a record and of a handshake message.
const HEADERS_LEN: usize = 13 + 12;

/// What a DTLS 1.2 server seals its session tickets with (RFC 5077). See
/// [`ConfigBuilder::session_ticket_keys`](crate::ConfigBuilder::session_ticket_keys).
///
/// It is random, and nobody gets to see it: whoever knew it could read all sessions whose tickets it made, and make
/// tickets for any client. It makes tickets for 24 hours, and opens them for another 24. After that it does nothing.
///
/// The application owns it. It is wiped as soon as the application has dropped it, with all its clones. A
/// [`Config`](crate::Config) does not keep it, and neither does a connection. So keep it for as long as it is of use,
/// and drop it when it is 48 hours old, as it has to be destroyed then (RFC 9325, section 3.4). This crate has no
/// clock to do that by.
#[derive(Clone)]
pub struct SessionTicketKey(Arc<Key>);

/// What a configuration has of a key, which is only there for as long as the application has it.
#[derive(Clone, Debug)]
pub(crate) struct WeakKey(Weak<Key>);

impl WeakKey {
    pub fn upgrade(&self) -> Option<SessionTicketKey> {
        self.0.upgrade().map(SessionTicketKey)
    }
}

struct Key {
    secret: Secret,
    made_at: Instant,
    /// The one with AES-256-GCM
    suite: &'static dyn SupportedDtls12CipherSuite,
    hmac: &'static dyn HmacProvider,
}

impl SessionTicketKey {
    /// A new key, of the random numbers of the provider. `now` is the time by the clock that the servers get.
    ///
    /// Fails if the provider has no AES-256-GCM, or no random numbers.
    pub fn new(provider: &CryptoProvider, now: impl Into<Instant>) -> Result<Self, CryptoError> {
        let wanted = Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384;
        let mut suites = provider.cipher_suites.iter().copied();
        let suite = suites.find(|suite| suite.suite() == wanted);
        Ok(SessionTicketKey(Arc::new(Key {
            secret: Secret::new(32, |secret| {
                secret.resize(32, 0);
                provider.secure_random.fill(secret)
            })?,
            made_at: now.into(),
            suite: suite.ok_or(CryptoError::UnsupportedCipherSuite(wanted))?,
            hmac: provider.hmac_provider,
        })))
    }

    pub(crate) fn downgrade(&self) -> WeakKey {
        WeakKey(Arc::downgrade(&self.0))
    }

    /// Whether it still makes tickets.
    pub(crate) fn can_seal(&self, now: Instant) -> bool {
        self.age(now).is_some_and(|age| age < KEY_TIME)
    }

    fn can_open(&self, now: Instant) -> bool {
        self.age(now).is_some_and(|age| age < 2 * KEY_TIME)
    }

    fn age(&self, now: Instant) -> Option<Duration> {
        now.checked_duration_since(self.0.made_at)
    }

    /// The cipher of one ticket. Its key is used once, so the nonce is always the same.
    fn cipher(&self, salt: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        let data = [b"dtls-rs session ticket", salt].concat();
        let key = Zeroizing::new(self.0.hmac.hmac_sha256(&self.0.secret, &data)?);
        self.0.suite.create_cipher(&key[..])
    }

    /// A ticket for this session of a server, if it has at most `most` bytes. The `salt` is random.
    pub(crate) fn seal(
        &self,
        kept: &Kept,
        salt: [u8; SALT_LEN],
        most: usize,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let Some(len) = most.checked_sub(SALT_LEN + TAG_LEN) else {
            return Ok(None);
        };
        // What is too long for it is an error, and it does not grow.
        let Ok(state) = Secret::new(len, |out| self.write(kept, out)) else {
            return Ok(None);
        };
        let mut sealed = Buf::new();
        sealed.reserve_exact(state.len() + TAG_LEN);
        sealed.extend_from_slice(&state);
        let sealing = self.cipher(&salt)?.encrypt(&mut sealed, no_aad(), NONCE);
        if sealing.is_err() {
            sealed.as_mut().zeroize();
        }
        sealing?;
        Ok(Some([&salt[..], &sealed].concat()))
    }

    /// The session of a ticket that this key has made.
    pub(crate) fn open(&self, ticket: &[u8], now: Instant) -> Option<Kept> {
        if !self.can_open(now) {
            return None;
        }
        let (salt, sealed) = ticket.split_at_checked(SALT_LEN)?;
        if sealed.len() < TAG_LEN {
            return None;
        }
        let mut state = Zeroizing::new(sealed.to_vec());
        let mut opened = TmpBuf::new(&mut state);
        let cipher = self.cipher(salt).ok();
        cipher?.decrypt(&mut opened, no_aad(), NONCE).ok()?;
        self.read(opened.as_ref())
    }

    fn write(&self, kept: &Kept, out: &mut Buf) -> Result<(), CryptoError> {
        let after = kept.started_at.duration_since(self.0.made_at);
        // It is less than a day.
        out.extend_from_slice(&(after.as_nanos() as u64).to_be_bytes());
        out.extend_from_slice(&kept.suite.as_u16().to_be_bytes());
        out.extend_from_slice(&kept.master);
        out.push(kept.max_fragment_length.map_or(0, |size| size.as_u8()));
        put(out, kept.server_name.as_deref().unwrap_or("").as_bytes())?;
        put(out, kept.own.as_ref().map_or(&[], |own| own.as_ref()))?;
        match &kept.peer {
            Peer::Unknown => out.push(0),
            Peer::Psk { identity, tag } => {
                out.push(1);
                out.extend_from_slice(tag);
                put(out, identity)?;
            }
            Peer::Shown { is_raw, chain } => {
                out.push(if *is_raw { 2 } else { 3 });
                chain.iter().try_for_each(|der| put(out, der))?;
            }
        }
        Ok(())
    }

    /// Only we have written it, so that it can be read is no question of who has sent it.
    fn read(&self, state: &[u8]) -> Option<Kept> {
        let mut rest = state;
        let after = Duration::from_nanos(u64::from_be_bytes(*take(&mut rest)?));
        let suite = Dtls12CipherSuite::from_u16(u16::from_be_bytes(*take(&mut rest)?));
        let master: &[u8; 48] = take(&mut rest)?;
        let master = Secret::new(master.len(), |out| {
            out.extend_from_slice(master);
            Ok(())
        });
        let [size] = *take(&mut rest)?;
        let server_name = core::str::from_utf8(get(&mut rest)?).ok()?;
        let own = Digest::new(HashAlgorithm::SHA256, get(&mut rest)?);
        let peer = match *take(&mut rest)? {
            [0] => Peer::Unknown,
            [1] => Peer::Psk {
                tag: *take(&mut rest)?,
                identity: get(&mut rest)?.to_vec(),
            },
            [kind] => {
                let mut chain = Vec::new();
                while !rest.is_empty() {
                    chain.push(get(&mut rest)?.to_vec());
                }
                let is_raw = kind == 2;
                Peer::Shown { is_raw, chain }
            }
        };
        Some(Kept {
            started_at: self.0.made_at.checked_add(after)?,
            max_fragment_length: MaxFragmentLength::from_u8(size),
            server_name: Some(server_name)
                .filter(|name| !name.is_empty())
                .map(str::to_string),
            own,
            ..Kept::new(false, suite, master.ok()?, peer)
        })
    }
}

impl fmt::Debug for SessionTicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTicketKey")
            .field("made_at", &self.0.made_at)
            .finish_non_exhaustive()
    }
}

/// How long a ticket can be for the next ClientHello to fit in one datagram, where this one has `hello_len` bytes
/// without its ID, its cookie and its ticket. A server with [`verify_client_hello`](crate::verify_client_hello)
/// takes no other.
pub(crate) fn room(mtu: usize, hello_len: usize) -> usize {
    mtu.saturating_sub(HEADERS_LEN + LATER_LEN + hello_len)
}

/// Whether the hello fits with its ID, its cookie and a ticket of this length.
pub(crate) fn fits(mtu: usize, hello_len: usize, ticket_len: usize) -> bool {
    HEADERS_LEN + LATER_LEN + hello_len + ticket_len <= mtu
}

const NONCE: Nonce = Nonce([0; 12]);

fn no_aad() -> Aad {
    Aad(ArrayVec::new())
}

/// Write something with its length.
fn put(out: &mut Buf, bytes: &[u8]) -> Result<(), CryptoError> {
    let len = u16::try_from(bytes.len()).map_err(|_| CryptoError::SecretTooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn get<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(u16::from_be_bytes(*take(rest)?));
    let (bytes, after) = rest.split_at_checked(len)?;
    *rest = after;
    Some(bytes)
}

fn take<'a, const N: usize>(rest: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (bytes, after) = rest.split_first_chunk()?;
    *rest = after;
    Some(bytes)
}

#[cfg(all(test, feature = "rcgen"))]
mod tests {
    use super::*;
    use crate::Config;

    /// RFC 9325, section 3.4. A session is not as old, so this cannot be seen from the outside.
    #[test]
    fn a_key_opens_its_tickets_for_two_days() {
        let start = Instant::from_nanos(0);
        let config = Config::builder().build().expect("a config");
        let key = SessionTicketKey::new(config.crypto_provider(), start).expect("a key");
        let master = Secret::new(48, |out| {
            out.extend_from_slice(&[1; 48]);
            Ok(())
        });
        let suite = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let kept = Kept::new(false, suite, master.unwrap(), Peer::Unknown);
        let ticket = key.seal(&kept, [2; 32], 1000).unwrap().expect("a ticket");
        let end = start + 2 * KEY_TIME;
        assert!(key.open(&ticket, end - Duration::from_nanos(1)).is_some());
        assert!(key.open(&ticket, end).is_none());
    }
}
