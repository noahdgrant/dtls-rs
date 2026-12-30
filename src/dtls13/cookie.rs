//! The cookie of a HelloRetryRequest. It has all that the server would have to keep about the first
//! ClientHello (RFC 9147, section 5.1, and RFC 8446, section 4.2.2).

use arrayvec::ArrayVec;
use subtle::ConstantTimeEq;

use super::message::{
    CompressionMethod, Dtls13CipherSuite, Extension, ExtensionType, HRR_RANDOM,
    KeyShareHelloRetryRequest, NamedGroup, ProtocolVersion, Random, ServerHello, SessionId,
    SupportedVersionsServerHello,
};
use crate::CryptoError;
use crate::buffer::Buf;
use crate::crypto::{Digest, HmacProvider};

/// The length of an HMAC with SHA-256.
const TAG_LEN: usize = 32;

/// The suite, the group, the longest hash of a suite, and the tag.
const MAX_LEN: usize = 2 + 2 + 48 + TAG_LEN;

/// In place of a group if none is asked for. No group has this number.
const NO_GROUP: u16 = 0;

pub type Cookie = ArrayVec<u8, MAX_LEN>;

/// What a HelloRetryRequest is made of, but for its cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retry {
    pub suite: Dtls13CipherSuite,
    /// The group that a key share is asked for.
    pub group: Option<NamedGroup>,
}

impl Retry {
    /// The cookie for the client with this random, whose first ClientHello has this hash.
    pub fn cookie(
        &self,
        hello: &Digest,
        random: &Random,
        secret: &[u8; 32],
        hmac: &dyn HmacProvider,
    ) -> Result<Cookie, CryptoError> {
        let group = self.group.map_or(NO_GROUP, |group| group.as_u16());
        let mut cookie = Cookie::new();
        cookie.extend(self.suite.as_u16().to_be_bytes());
        cookie.extend(group.to_be_bytes());
        cookie.extend(hello.as_ref().iter().copied());
        cookie.extend(tag(&cookie, random, secret, hmac)?);
        Ok(cookie)
    }

    /// What is in a cookie, and the hash of the first ClientHello. `None` if [`Self::cookie`] has not made
    /// it with this secret for the client with this random.
    pub fn from_cookie(
        cookie: &[u8],
        random: &Random,
        secret: &[u8; 32],
        hmac: &dyn HmacProvider,
    ) -> Result<Option<(Self, Digest)>, CryptoError> {
        let Some((content, claimed)) = cookie.split_last_chunk::<TAG_LEN>() else {
            return Ok(None);
        };
        let expected = tag(content, random, secret, hmac)?;
        // Constant-time, against timing attacks
        if !bool::from(expected.ct_eq(claimed)) {
            return Ok(None);
        }
        let Some((&[s0, s1, g0, g1], hello)) = content.split_first_chunk() else {
            return Ok(None);
        };
        let suite = Dtls13CipherSuite::from_u16(u16::from_be_bytes([s0, s1]));
        let group = match u16::from_be_bytes([g0, g1]) {
            NO_GROUP => None,
            group => Some(NamedGroup::from_u16(group)),
        };
        let hello = Digest::new(suite.hash_algorithm(), hello);
        Ok(hello.map(|hello| (Retry { suite, group }, hello)))
    }

    /// The body of the HelloRetryRequest. It is the same each time, as the transcript has it too (RFC 8446,
    /// section 4.4.1).
    pub fn message(&self, cookie: Option<&[u8]>) -> Buf {
        let mut data = Buf::new();
        let mut extensions: ArrayVec<Extension, 5> = ArrayVec::new();
        let mut add = |extension_type, write: &dyn Fn(&mut Buf)| {
            let start = data.len();
            write(&mut data);
            extensions.push(Extension {
                extension_type,
                extension_data_range: start..data.len(),
            });
        };
        add(ExtensionType::SupportedVersions, &|data| {
            let selected_version = ProtocolVersion::DTLS1_3;
            SupportedVersionsServerHello { selected_version }.serialize(data);
        });
        if let Some(selected_group) = self.group {
            add(ExtensionType::KeyShare, &|data| {
                KeyShareHelloRetryRequest { selected_group }.serialize(data);
            });
        }
        if let Some(cookie) = cookie {
            add(ExtensionType::Cookie, &|data| {
                data.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
                data.extend_from_slice(cookie);
            });
        }
        let mut body = Buf::new();
        ServerHello::new(
            ProtocolVersion::DTLS1_2,
            Random { bytes: HRR_RANDOM },
            SessionId::empty(),
            self.suite,
            CompressionMethod::Null,
            Some(extensions),
        )
        .serialize(&data, &mut body);
        body
    }
}

/// The random stays the same in the second ClientHello (RFC 8446, section 4.1.2), so a cookie is only good
/// for the client that it was made for.
fn tag(
    content: &[u8],
    random: &Random,
    secret: &[u8; 32],
    hmac: &dyn HmacProvider,
) -> Result<[u8; TAG_LEN], CryptoError> {
    let mut data = Buf::new();
    data.extend_from_slice(&random.bytes);
    data.extend_from_slice(content);
    hmac.hmac_sha256(secret, &data)
}
