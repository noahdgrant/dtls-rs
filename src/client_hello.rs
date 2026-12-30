//! What a DTLS 1.2 server does with a ClientHello before it keeps anything for the client.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;

use crate::buffer::Buf;
use crate::crypto::{CryptoProvider, HmacProvider};
use crate::dtls12::message::{Body, ClientHello, Cookie, Dtls12CipherSuite, Handshake};
use crate::dtls12::message::{Header, HelloVerifyRequest, MessageType};
use crate::records::{first_plain, push_header};
use crate::types::{ContentType, ProtocolVersion, Sequence};
use crate::{CryptoError, CryptoOperation, Error};

/// How many HelloVerifyRequests a client can have had before a ClientHello that is taken. It gets
/// another when its cookie is too old, or was lost with a server that restarted, and it can answer one
/// with each timeout.
const MAX_VERIFY_REQUESTS: u16 = 16;

/// The alerts of RFC 5246, section 7.2.
const PROTOCOL_VERSION: u8 = 70;
pub const HANDSHAKE_FAILURE: u8 = 40;

/// What a DTLS 1.2 server does with a datagram that may begin a handshake: see
/// [`verify_client_hello`].
#[derive(Debug, Clone)]
pub enum HelloVerdict {
    /// Nothing. It is no ClientHello, or one that cannot be read or is in fragments.
    Ignore,
    /// Send this HelloVerifyRequest to the address. The client repeats its hello with the cookie in it.
    SendCookie(Vec<u8>),
    /// Send this alert to the address, as there can be no handshake with this client. It is
    /// `protocol_version` for one that does not have DTLS 1.2 (RFC 7925, section 18), and
    /// `handshake_failure` for one that has none of the cipher suites of the provider and of the `cbc`
    /// feature (RFC 5246, section 7.4.1.3). The latter is only for a client with a good cookie.
    Refuse(Vec<u8>),
    /// The client is at this address, and [`Dtls::handle_client_hello`](crate::Dtls::handle_client_hello)
    /// can start a session with it.
    Verified(VerifiedClientHello),
}

/// A ClientHello with a cookie that was sent to its address.
///
/// Only [`verify_client_hello`] makes one.
#[derive(Debug, Clone)]
pub struct VerifiedClientHello {
    random: [u8; 32],
    message_seq: u16,
    record: Vec<u8>,
}

impl VerifiedClientHello {
    /// The random that the client chose for this handshake.
    ///
    /// [`Dtls::client_random`](crate::Dtls::client_random) gives that of a session. If it is that of a
    /// client of this side, somebody has sent back this side's own hello.
    pub fn random(&self) -> [u8; 32] {
        self.random
    }

    pub(crate) fn message_seq(&self) -> u16 {
        self.message_seq
    }

    pub(crate) fn record(&self) -> &[u8] {
        &self.record
    }
}

/// Answer a datagram of a client that has no session, and keep nothing.
///
/// A DTLS 1.2 server that has this in front of its sessions only makes one for a client that has shown
/// that it is at its address (RFC 6347, section 4.2.1). No answer is longer than what it answers.
///
/// `address` is the client's, in any form that differs between addresses. A cookie is only good for the
/// address it was made for.
///
/// It is also only good with one of the `secrets`. Each is 32 bytes of a cryptographically secure random
/// source: whoever can guess one can make cookies for any address. The first makes new cookies. A cookie
/// can be used again for as long as its secret is there, so somebody could collect them at many addresses
/// and use them later (RFC 6347, section 4.2.1). Against that put a new secret in front often, such as
/// each minute, and leave only the last one behind it, for the clients that have a cookie already.
///
/// Only the first record of the datagram counts, and it has to have all of the ClientHello. A client
/// whose hello is in fragments gets no answer, as the first ones would have to be kept.
///
/// ```
/// # #[cfg(feature = "rust-crypto")]
/// # {
/// use dtls::crypto::rust_crypto::default_provider;
/// use dtls::{HelloVerdict, verify_client_hello};
///
/// let provider = default_provider();
/// // Now, and a minute ago.
/// let mut secrets = [[0; 32]; 2];
/// for secret in &mut secrets {
///     provider.secure_random.fill(secret)?;
/// }
/// let datagram = b"not DTLS";
/// match verify_client_hello(&provider, &secrets, b"192.0.2.1:5684", datagram) {
///     HelloVerdict::Ignore => {}
///     HelloVerdict::SendCookie(_answer) | HelloVerdict::Refuse(_answer) => { /* send it */ }
///     HelloVerdict::Verified(_hello) => { /* Dtls::handle_client_hello of a new server */ }
/// }
/// # }
/// # Ok::<(), dtls::CryptoError>(())
/// ```
pub fn verify_client_hello(
    provider: &CryptoProvider,
    secrets: &[[u8; 32]],
    address: &[u8],
    datagram: &[u8],
) -> HelloVerdict {
    let Some(Parsed {
        sequence,
        message_seq,
        hello,
        body,
        record,
    }) = parse(datagram)
    else {
        return HelloVerdict::Ignore;
    };
    if let Some(version) = hello.version_without_dtls12() {
        return HelloVerdict::Refuse(refuse_version(version, sequence));
    }
    let hmac = provider.hmac_provider;
    let is_good = |secret: &[u8; 32]| verify_cookie(hmac, secret, address, body, &hello.cookie);
    if secrets.iter().any(is_good) {
        // A client that has a cookie has had a HelloVerifyRequest for each message before this one.
        if !(1..=MAX_VERIFY_REQUESTS).contains(&message_seq) {
            return HelloVerdict::Ignore;
        }
        let is_known = |suite: Dtls12CipherSuite| {
            let mut suites = provider.cipher_suites.iter();
            suite.is_cbc() || suites.any(|known| known.suite() == suite)
        };
        if !hello.cipher_suites.iter().copied().any(is_known) {
            let alert = refuse(ProtocolVersion::DTLS1_2, sequence, HANDSHAKE_FAILURE);
            return HelloVerdict::Refuse(alert);
        }
        return HelloVerdict::Verified(VerifiedClientHello {
            random: hello.random.bytes,
            message_seq,
            record: record.to_vec(),
        });
    }
    if message_seq >= MAX_VERIFY_REQUESTS {
        return HelloVerdict::Ignore;
    }
    let cookie = secrets
        .first()
        .and_then(|secret| compute_cookie(hmac, secret, address, body).ok());
    match cookie {
        Some(cookie) => HelloVerdict::SendCookie(request_cookie(sequence, message_seq, cookie)),
        None => HelloVerdict::Ignore,
    }
}

/// The cookie of the ClientHello with this body. It is for the parameters that a client repeats as they
/// were (RFC 6347, section 4.2.1), also what we do not know of them.
pub fn compute_cookie(
    hmac: &dyn HmacProvider,
    secret: &[u8; 32],
    address: &[u8],
    body: &[u8],
) -> Result<Cookie, Error> {
    let failed = CryptoError::OperationFailed(CryptoOperation::ComputeCookie);
    let [before, after] = around_cookie(body).ok_or(failed.clone())?;
    let mut data = Buf::new();
    data.extend_from_slice(&(address.len() as u64).to_be_bytes());
    data.extend_from_slice(address);
    data.extend_from_slice(before);
    data.extend_from_slice(after);
    let tag = hmac
        .hmac_sha256(secret, &data)
        .map_err(Error::CryptoError)?;
    Cookie::try_new(&tag).map_err(|_| failed.into())
}

/// Whether this is the cookie that [`compute_cookie`] makes for the ClientHello with this body.
pub fn verify_cookie(
    hmac: &dyn HmacProvider,
    secret: &[u8; 32],
    address: &[u8],
    body: &[u8],
    cookie: &Cookie,
) -> bool {
    compute_cookie(hmac, secret, address, body).is_ok_and(|expected| {
        // Constant-time, against timing attacks. A cookie of another length is not equal.
        expected.as_ref().ct_eq(cookie.as_ref()).into()
    })
}

/// What a ClientHello has before its cookie, which is the version, the random and the session ID, and
/// behind it up to the extensions, which is the cipher suites and the compression methods. Each has its
/// length in front.
fn around_cookie(body: &[u8]) -> Option<[&[u8]; 2]> {
    const SESSION_ID: usize = 2 + 32;
    let behind = |at: usize| Some(at + 1 + usize::from(*body.get(at)?));
    let cookie = behind(SESSION_ID)?;
    let suites = behind(cookie)?;
    let length = body.get(suites..)?.first_chunk()?;
    let methods = suites + 2 + usize::from(u16::from_be_bytes(*length));
    Some([body.get(..cookie)?, body.get(suites..behind(methods)?)?])
}

/// A ClientHello, and the record that it came in.
struct Parsed<'a> {
    sequence: Sequence,
    message_seq: u16,
    hello: ClientHello,
    body: &'a [u8],
    record: &'a [u8],
}

/// Read the first record of a datagram, if it has all of a ClientHello and nothing else.
fn parse(datagram: &[u8]) -> Option<Parsed<'_>> {
    let (record, len) = first_plain(datagram, ProtocolVersion::DTLS1_2)?;
    if record.kind != ContentType::Handshake {
        return None;
    }
    let (body, header) = Handshake::parse_header(record.content).ok()?;
    let is_whole = header.fragment_offset == 0
        && header.fragment_length == header.length
        && body.len() == header.length as usize;
    if header.msg_type != MessageType::ClientHello || !is_whole {
        return None;
    }
    let (rest, hello) = ClientHello::parse(body, 0).ok()?;
    rest.is_empty().then_some(Parsed {
        sequence: Sequence {
            epoch: 0,
            sequence_number: record.number,
        },
        message_seq: header.message_seq,
        hello,
        body,
        record: &datagram[..len],
    })
}

/// The alert for a client that does not have DTLS 1.2, but this version.
pub fn refuse_version(version: ProtocolVersion, sequence: Sequence) -> Vec<u8> {
    // A client with nothing later may drop a record of a version that it does not have.
    let version = match version {
        ProtocolVersion::DTLS1_0 => ProtocolVersion::DTLS1_0,
        _ => ProtocolVersion::DTLS1_2,
    };
    refuse(version, sequence, PROTOCOL_VERSION)
}

fn refuse(version: ProtocolVersion, sequence: Sequence, alert: u8) -> Vec<u8> {
    const FATAL: u8 = 2;
    record(ContentType::Alert, version, sequence, &[FATAL, alert])
}

/// The HelloVerifyRequest for the ClientHello with this number. It has the same one (RFC 6347, section
/// 4.2.2).
pub fn verify_request(message_seq: u16, cookie: Cookie) -> Buf {
    let mut body = Buf::new();
    // The version is DTLS 1.0 whatever we support (RFC 6347, section 4.2.1).
    HelloVerifyRequest::new(ProtocolVersion::DTLS1_0, cookie).serialize(&mut body);
    let length = body.len() as u32;
    let handshake = Handshake {
        header: Header {
            msg_type: MessageType::HelloVerifyRequest,
            length,
            message_seq,
            fragment_offset: 0,
            fragment_length: length,
        },
        body: Body::Fragment(0..body.len()),
    };
    let mut fragment = Buf::new();
    handshake.serialize(&body, &mut fragment);
    fragment
}

fn request_cookie(sequence: Sequence, message_seq: u16, cookie: Cookie) -> Vec<u8> {
    // The record has the number of the one that it answers (the same section).
    record(
        ContentType::Handshake,
        ProtocolVersion::DTLS1_2,
        sequence,
        &verify_request(message_seq, cookie),
    )
}

fn record(
    content_type: ContentType,
    version: ProtocolVersion,
    sequence: Sequence,
    fragment: &[u8],
) -> Vec<u8> {
    let mut out = Buf::new();
    push_header(content_type, version, sequence, fragment.len(), &mut out);
    out.extend_from_slice(fragment);
    out.to_vec()
}
