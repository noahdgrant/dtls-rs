//! How the certificates that we show are signed, and whether that is what the peer has listed (RFC 5246,
//! sections 7.4.2 and 7.4.6, and RFC 8446, section 4.4.2).

use alloc::vec::Vec;

use crate::chain::is_obsolete;
use crate::crypto::{NamedGroup, SignatureScheme, is_uncompressed};
use crate::{CertificateError, Config, CryptoError};

/// What a peer lists of the signatures that it can check, as it came.
pub type Listed<'a> = &'a [[u8; 2]];

/// Which of our certificates have to be signed with what the peer has listed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Each of them (RFC 5246, sections 7.4.2 and 7.4.6).
    Dtls12,
    /// Each that is not self-signed (RFC 8446, sections 4.4.2.2 and 4.4.2.3). RFC 9846, section 4.5.1.2, lets the
    /// client choose whether it goes on without one.
    Client13,
    /// Only those with SHA-1, or with what must not be used at all. For the others a server of DTLS 1.3 goes on
    /// with what it has (RFC 8446, section 4.4.2.2, and RFC 9846, section 4.5.1.2).
    Server13,
}

/// Whether the peer can get our certificate and its intermediates.
pub fn check(
    rule: Rule,
    certificate: &[u8],
    config: &Config,
    listed: Listed<'_>,
) -> Result<(), CertificateError> {
    if config.sends_chain_not_listed() {
        return Ok(());
    }
    let above = || config.intermediates().iter().map(|der| Shown::read(der));
    let chain = core::iter::once(Shown::read(certificate)).chain(above());
    for (position, shown) in chain.enumerate() {
        let shown = match shown {
            Ok(shown) => shown,
            Err(Unreadable(what)) => {
                warn!("Certificate {position} of our chain cannot be read: {what}");
                if rule == Rule::Server13 {
                    continue;
                }
                return Err(CertificateError::OwnCertificateNotRead(position));
            }
        };
        let is_exempt = match rule {
            Rule::Dtls12 => false,
            Rule::Client13 => shown.is_self_signed(),
            Rule::Server13 => shown.is_self_signed() || !shown.signature.is_deprecated(),
        };
        if is_exempt {
            continue;
        }
        let is_listed = |issuer: Option<Key>| {
            let mut schemes = shown.signature.schemes(rule, issuer).into_iter();
            schemes.any(|one| listed.contains(&one.to_be_bytes()))
        };
        // The issuer can be anywhere above, and an authority can have more than one key. Without any that makes such
        // a signature, the peer may know the issuer already.
        let mut keys = (1..)
            .zip(above())
            .filter(|(other, _)| *other != position)
            .filter_map(|(_, other)| other.ok())
            .filter(|other| other.subject == shown.issuer)
            .filter(|other| shown.signature.fits(other.key))
            .map(|other| other.key)
            .peekable();
        let is_listed = match keys.peek() {
            Some(_) => keys.any(|key| is_listed(Some(key))),
            None => is_listed(None),
        };
        if !is_listed {
            return Err(CertificateError::ChainNotListedByPeer(position));
        }
    }
    Ok(())
}

/// What a certificate of ours, and those after it, have to be for DTLS 1.2.
pub fn check_for_12(certificate: &[u8], config: &Config) -> Result<(), CertificateError> {
    check_key_usage(certificate)?;
    check_format(certificate, false)?;
    check_order(certificate, config)
}

/// Each certificate after the first is of who has issued the one before it, and all are of version 3 (RFC 5246, section
/// 7.4.2). One that cannot be read says nothing of it.
///
/// This only goes by the names, and not by the signatures.
fn check_order(certificate: &[u8], config: &Config) -> Result<(), CertificateError> {
    let above = config.intermediates().iter().map(Vec::as_slice);
    let mut issuer = None;
    for (position, der) in core::iter::once(certificate).chain(above).enumerate() {
        let shown = Shown::read(der).ok();
        if shown.as_ref().is_some_and(|shown| !shown.is_version_3) {
            return Err(CertificateError::OwnCertificateNotVersion3(position));
        }
        if let (Some(issuer), Some(shown)) = (issuer, &shown)
            && !can_be_same(issuer, shown.subject)
        {
            return Err(CertificateError::OwnChainNotInOrder(position));
        }
        issuer = shown.map(|shown| shown.issuer);
    }
    Ok(())
}

/// Whether two names can be the same one, which may be written in different ways (RFC 5280, section 7.1). In ASCII
/// neither the case, nor spaces beside others, nor the type of the string makes a difference. For other characters
/// that needs tables that are not here, so a value with any can be the same as each other one.
fn can_be_same(one: &[u8], other: &[u8]) -> bool {
    let (mut one, mut other) = (Der(one), Der(other));
    while !one.0.is_empty() && !other.0.is_empty() {
        let (Some(part), Some(other_part)) = (one.take_if(SET), other.take_if(SET)) else {
            return true;
        };
        let (Some(part), Some(other_part)) = (attributes(part), attributes(other_part)) else {
            return true;
        };
        let is_in_other = |one: &Attribute<'_>| other_part.iter().any(|other| one.can_be(other));
        if part.len() != other_part.len() || !part.iter().all(is_in_other) {
            return false;
        }
    }
    one.0.is_empty() && other.0.is_empty()
}

/// A part of a name, such as the country.
struct Attribute<'a> {
    kind: &'a [u8],
    tag: u8,
    value: &'a [u8],
}

/// `None` if they cannot be read.
fn attributes(part: &[u8]) -> Option<Vec<Attribute<'_>>> {
    let mut part = Der(part);
    let mut all = Vec::new();
    while !part.0.is_empty() {
        let mut attribute = Der(part.take_if(SEQUENCE)?);
        let kind = attribute.take_if(OBJECT_IDENTIFIER)?;
        let tag = *attribute.0.first()?;
        let value = attribute.take_if(tag)?;
        all.push(Attribute { kind, tag, value });
    }
    Some(all)
}

impl Attribute<'_> {
    fn can_be(&self, other: &Self) -> bool {
        if self.kind != other.kind {
            return false;
        }
        match (self.width(), other.width()) {
            (Some(_), Some(_)) => match (self.text(), other.text()) {
                (Some(one), Some(other)) => one == other,
                _ => true,
            },
            _ => (self.tag, self.value) == (other.tag, other.value),
        }
    }

    /// How many bytes a character has, if the value is a string (X.680, section 8.4).
    fn width(&self) -> Option<usize> {
        match self.tag {
            // UTF8String, NumericString, PrintableString, TeletexString, IA5String and VisibleString
            12 | 18 | 19 | 20 | 22 | 26 => Some(1),
            // UniversalString and BMPString
            28 => Some(4),
            30 => Some(2),
            _ => None,
        }
    }

    /// The string in small letters, with one space for several and none around it (RFC 4518, section 2). `None` if it
    /// has other characters than those of ASCII.
    fn text(&self) -> Option<Vec<u8>> {
        let mut text = Vec::with_capacity(self.value.len());
        for character in self.value.chunks(self.width()?) {
            let (last, before) = character.split_last()?;
            if !last.is_ascii() || before.iter().any(|byte| *byte != 0) {
                return None;
            }
            match last {
                b'\t'..=b'\r' | b' ' if matches!(text.last(), None | Some(b' ')) => {}
                b'\t'..=b'\r' | b' ' => text.push(b' '),
                last if last.is_ascii_control() => {}
                last => text.push(last.to_ascii_lowercase()),
            }
        }
        if text.last() == Some(&b' ') {
            text.pop();
        }
        Some(text)
    }
}

/// Our certificate has to allow its key to sign (RFC 5246, sections 7.4.2 and 7.4.6, and RFC 8446, section
/// 4.4.2.2). One that cannot be read says nothing of it.
pub fn check_key_usage(certificate: &[u8]) -> Result<(), CertificateError> {
    match Shown::read(certificate)
        .ok()
        .and_then(|shown| shown.can_sign())
    {
        Some(false) => Err(CertificateError::KeyUsageForbidsSigning),
        _ => Ok(()),
    }
}

/// The curve of the key in this certificate, if it is one that a client can list.
pub fn curve_of_certificate(certificate: &[u8]) -> Option<NamedGroup> {
    Shown::read(certificate).ok()?.key.curve()
}

/// The same for a raw public key, which is a SubjectPublicKeyInfo (RFC 7250, section 3).
pub fn curve_of_public_key(public_key: &[u8]) -> Option<NamedGroup> {
    let mut key = Der(Der(public_key).take_if(SEQUENCE)?);
    self::key(key.take_if(SEQUENCE)?).ok()?.curve()
}

/// For DTLS 1.2: the point in our certificate, or in our raw public key, has to be uncompressed (RFC 8422, sections
/// 5.1.2 and 5.6). One that cannot be read says nothing of it.
pub fn check_format(shown: &[u8], is_raw: bool) -> Result<(), CertificateError> {
    match Point::read(shown, is_raw) {
        Some(point) if !point.is_uncompressed => Err(CertificateError::CompressedPublicKey),
        _ => Ok(()),
    }
}

/// The same for the key of the peer, which has signed with it.
pub fn check_format_of_peer(shown: &[u8], is_raw: bool) -> Result<(), CryptoError> {
    match Point::read(shown, is_raw) {
        Some(point) if point.is_uncompressed => Ok(()),
        Some(Point {
            curve: Some(curve), ..
        }) => Err(CryptoError::InvalidPublicKey(curve)),
        _ => Err(CryptoError::InvalidSubjectPublicKey),
    }
}

/// How a public key is written.
struct Point {
    curve: Option<NamedGroup>,
    /// Also for a key that is no point.
    is_uncompressed: bool,
}

impl Point {
    /// That of a certificate, or of a raw public key. It reads no more of a certificate than it has to.
    fn read(shown: &[u8], is_raw: bool) -> Option<Self> {
        let mut key = Der(shown);
        if !is_raw {
            key = Der(Der(key.take_if(SEQUENCE)?).take_if(SEQUENCE)?);
            key.take_if(context(0));
            // serialNumber, and from the signature to the subject
            for tag in [INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
                key.take_if(tag)?;
            }
        }
        let mut key = Der(key.take_if(SEQUENCE)?);
        let kind = self::key(key.take_if(SEQUENCE)?).ok()?;
        // The number of bits that do not count comes first (RFC 5480, section 2.2).
        let (_, point) = key.take_if(BIT_STRING)?.split_first()?;
        Some(Point {
            curve: kind.curve(),
            is_uncompressed: !kind.is_ecc() || is_uncompressed(point),
        })
    }
}

/// What is wrong with the DER of a certificate.
#[derive(Debug, PartialEq, Eq)]
struct Unreadable(&'static str);

/// What a certificate says of its signature and of its key.
#[derive(Debug, PartialEq, Eq)]
struct Shown<'a> {
    is_version_3: bool,
    issuer: &'a [u8],
    subject: &'a [u8],
    signature: Signature,
    key: Key,
    serial: &'a [u8],
    /// What comes after the key: the extensions, if it has any.
    rest: &'a [u8],
}

/// With the number that DTLS 1.2 has for the hash (RFC 5246, section 7.4.1.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signature {
    Ecdsa(u8),
    RsaPkcs1(u8),
    RsaPss(u8),
    Ed25519,
    Ed448,
    /// With any hash
    Dsa,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    P256,
    P384,
    P521,
    OtherCurve,
    Rsa,
    RsaPss,
    Ed25519,
    Ed448,
    Dsa,
    Other,
}

impl Key {
    fn is_ecc(self) -> bool {
        matches!(self, Key::P256 | Key::P384 | Key::P521 | Key::OtherCurve)
    }

    fn curve(self) -> Option<NamedGroup> {
        match self {
            Key::P256 => Some(NamedGroup::Secp256r1),
            Key::P384 => Some(NamedGroup::Secp384r1),
            Key::P521 => Some(NamedGroup::Secp521r1),
            _ => None,
        }
    }
}

const MD5: u8 = 1;
const SHA1: u8 = 2;
const SHA224: u8 = 3;
const SHA256: u8 = 4;
const SHA384: u8 = 5;
const SHA512: u8 = 6;

/// No list can have it (RFC 8446, section 4.2.3: it is reserved).
const NONE: u16 = 0;

impl Signature {
    /// SHA-1 has to be listed for DTLS 1.3 (RFC 8446, section 4.4.2.2). MD5, SHA-224 and DSA must not be used
    /// (section 4.2.3), so no list has them.
    /// What counts is the hash of the signature, and not that of the mask of RSASSA-PSS.
    fn is_deprecated(self) -> bool {
        match self {
            Signature::Ecdsa(hash) | Signature::RsaPkcs1(hash) | Signature::RsaPss(hash) => {
                is_deprecated(hash)
            }
            Signature::Dsa => true,
            Signature::Ed25519 | Signature::Ed448 | Signature::Unknown => false,
        }
    }

    /// Whether a key of this type makes it.
    fn fits(self, key: Key) -> bool {
        use Key::*;
        match self {
            Signature::Ecdsa(_) => key.is_ecc(),
            Signature::RsaPkcs1(_) => key == Rsa,
            Signature::RsaPss(_) => matches!(key, Rsa | RsaPss),
            Signature::Ed25519 => key == Ed25519,
            Signature::Ed448 => key == Ed448,
            Signature::Dsa => key == Dsa,
            Signature::Unknown => false,
        }
    }

    /// The values of RFC 8446, section 4.2.3, that a list can have for this. Which one it is can depend on the
    /// key of the issuer, and that is not always in the chain.
    fn schemes(self, rule: Rule, issuer: Option<Key>) -> [u16; 2] {
        // One that must not be negotiated fits no list, whatever that has.
        let pair = |hash: u8, algorithm: u8| {
            let pair = u16::from_be_bytes([hash, algorithm]);
            match is_obsolete(&SignatureScheme::from_u16(pair)) {
                true => NONE,
                false => pair,
            }
        };
        match self {
            Signature::RsaPkcs1(hash) => [pair(hash, 1), NONE],
            // In DTLS 1.2 the value does not say which curve it is.
            Signature::Ecdsa(hash) if rule == Rule::Dtls12 => [pair(hash, 3), NONE],
            Signature::Ecdsa(hash) => match (hash, issuer) {
                (SHA1, _)
                | (SHA256, None | Some(Key::P256))
                | (SHA384, None | Some(Key::P384))
                | (SHA512, None | Some(Key::P521)) => [pair(hash, 3), NONE],
                _ => [NONE; 2],
            },
            // `rsa_pss_rsae_*` and `rsa_pss_pss_*`
            Signature::RsaPss(hash @ SHA256..=SHA512) => match issuer {
                None => [pair(8, hash), pair(8, hash + 5)],
                Some(Key::Rsa) => [pair(8, hash), NONE],
                Some(Key::RsaPss) => [pair(8, hash + 5), NONE],
                _ => [NONE; 2],
            },
            Signature::Ed25519 => [0x0807, NONE],
            Signature::Ed448 => [0x0808, NONE],
            Signature::RsaPss(_) | Signature::Dsa | Signature::Unknown => [NONE; 2],
        }
    }
}

fn is_deprecated(hash: u8) -> bool {
    matches!(hash, MD5 | SHA1 | SHA224)
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
/// An explicit tag with this number
const fn context(number: u8) -> u8 {
    0xA0 | number
}
/// An implicit tag with this number, for a value without parts
const fn implicit(number: u8) -> u8 {
    0x80 | number
}

impl<'a> Shown<'a> {
    /// RFC 5280, section 4.1
    fn read(der: &'a [u8]) -> Result<Self, Unreadable> {
        let mut outer = Der(der);
        let mut certificate = Der(outer.take(SEQUENCE, "Certificate")?);
        outer.end("something follows the certificate")?;
        let mut tbs = Der(certificate.take(SEQUENCE, "tbsCertificate")?);
        let algorithm = certificate.take(SEQUENCE, "signatureAlgorithm")?;
        certificate.take(BIT_STRING, "signatureValue")?;
        certificate.end("something follows the signature")?;

        // Version 3 has the number 2, and version 1 is left out.
        let is_version_3 = tbs
            .take_if(context(0))
            .is_some_and(|version| version == [INTEGER, 1, 2]);
        let serial = tbs.take(INTEGER, "serialNumber")?;
        if tbs.take(SEQUENCE, "signature")? != algorithm {
            return Err(Unreadable("it names two signature algorithms"));
        }
        let issuer = tbs.take(SEQUENCE, "issuer")?;
        tbs.take(SEQUENCE, "validity")?;
        let subject = tbs.take(SEQUENCE, "subject")?;
        let mut key = Der(tbs.take(SEQUENCE, "subjectPublicKeyInfo")?);
        Ok(Shown {
            is_version_3,
            issuer,
            subject,
            signature: signature(algorithm)?,
            key: self::key(key.take(SEQUENCE, "algorithm of the key")?)?,
            serial,
            rest: tbs.0,
        })
    }

    /// Whether it is signed with its own key. One with the same name for issuer and subject need not be: an
    /// authority signs its next key with the one before (RFC 5280, section 3.2: self-issued).
    ///
    /// This does not check the signature. So one without identifiers of the keys, that is signed with another
    /// key of the same type and under the same name, looks like one that is self-signed.
    fn is_self_signed(&self) -> bool {
        self.issuer == self.subject
            && self.signature.fits(self.key)
            && self.names_itself() == Some(true)
    }

    /// Whether the authorityKeyIdentifier, if there is one, is for this certificate itself (RFC 5280, sections
    /// 4.2.1.1 and 4.2.1.2). `None` if the extensions cannot be read.
    fn names_itself(&self) -> Option<bool> {
        let own = match self.extension(14)? {
            Some(mut value) => Some(value.take_if(OCTET_STRING)?),
            None => None,
        };
        let Some(mut authority) = self.extension(35)? else {
            return Some(true);
        };
        let mut authority = Der(authority.take_if(SEQUENCE)?);
        // It has the identifier of the key, or the issuer and the number of its certificate, or both.
        let key = authority.take_if(implicit(0));
        let issuer = authority.take_if(context(1));
        let serial = authority.take_if(implicit(2));
        if !authority.0.is_empty() {
            return None;
        }
        let is_our_certificate = match (issuer, serial) {
            (Some(names), Some(serial)) => self.is_issued_by(names)? && serial == self.serial,
            (None, None) => true,
            // One of them alone must not be there.
            _ => return None,
        };
        Some(is_our_certificate && key.is_none_or(|key| own == Some(key)))
    }

    /// Whether the key usage, if it is there, has digitalSignature, which is its first bit (RFC 5280, section
    /// 4.2.1.3). `None` if it cannot be read.
    fn can_sign(&self) -> Option<bool> {
        let Some(mut usage) = self.extension(15)? else {
            return Some(true);
        };
        // The number of bits that do not count comes first.
        let (_, bits) = usage.take_if(BIT_STRING)?.split_first()?;
        Some(bits.first().is_some_and(|first| first & 0x80 != 0))
    }

    /// The value of the extension with this number behind id-ce (RFC 5280, section 4.2.1), if it is there. `None`
    /// if the extensions cannot be read.
    fn extension(&self, number: u8) -> Option<Option<Der<'a>>> {
        let mut rest = Der(self.rest);
        // issuerUniqueID and subjectUniqueID
        rest.take_if(implicit(1));
        rest.take_if(implicit(2));
        if rest.0.is_empty() {
            return Some(None);
        }
        let mut extensions = Der(Der(rest.take_if(context(3))?).take_if(SEQUENCE)?);
        let mut found = None;
        while !extensions.0.is_empty() {
            let mut extension = Der(extensions.take_if(SEQUENCE)?);
            let name = extension.take_if(OBJECT_IDENTIFIER)?;
            extension.take_if(BOOLEAN);
            let value = Der(extension.take_if(OCTET_STRING)?);
            if *name == [0x55, 0x1D, number] {
                found = Some(value);
            }
        }
        Some(found)
    }

    /// Whether these GeneralNames have the name of our issuer (RFC 5280, section 4.2.1.6). Two names are the same
    /// here if all their bytes are.
    fn is_issued_by(&self, names: &[u8]) -> Option<bool> {
        let mut names = Der(names);
        while !names.0.is_empty() {
            // directoryName, and another kind of name
            if let Some(name) = names.take_if(context(4)) {
                if Der(name).take_if(SEQUENCE)? == self.issuer {
                    return Some(true);
                }
            } else {
                let tag = *names.0.first()?;
                names.take_if(tag)?;
            }
        }
        Some(false)
    }
}

/// The algorithm of a signature (RFC 5758, section 3, RFC 4055, section 5, RFC 8410, section 3, and RFC 3279,
/// section 2.2)
fn signature(algorithm: &[u8]) -> Result<Signature, Unreadable> {
    let mut algorithm = Der(algorithm);
    let name = algorithm.take(OBJECT_IDENTIFIER, "name of the signature algorithm")?;
    Ok(match *name {
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1] => Signature::Ecdsa(SHA1),
        // From SHA-224
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, hash @ 1..=4] => Signature::Ecdsa(hash + 2),
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, last] => match last {
            4 => Signature::RsaPkcs1(MD5),
            5 => Signature::RsaPkcs1(SHA1),
            10 => Signature::RsaPss(pss_hash(algorithm)?),
            11..=13 => Signature::RsaPkcs1(last - 7),
            14 => Signature::RsaPkcs1(SHA224),
            _ => Signature::Unknown,
        },
        [0x2B, 0x65, 0x70] => Signature::Ed25519,
        [0x2B, 0x65, 0x71] => Signature::Ed448,
        // With SHA-1, and with SHA-2 or SHA-3
        [0x2A, 0x86, 0x48, 0xCE, 0x38, 4, 3] => Signature::Dsa,
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 1..=8] => Signature::Dsa,
        _ => Signature::Unknown,
    })
}

/// The hash of RSASSA-PSS (RFC 4055, section 3.1). 0 if no value of a list goes with the parameters: the hash of
/// the mask has to be the same, and the salt as long as the hash (RFC 8446, section 4.2.3).
fn pss_hash(mut algorithm: Der<'_>) -> Result<u8, Unreadable> {
    let mut parameters = Der(algorithm.take(SEQUENCE, "parameters of RSASSA-PSS")?);
    let hash = match parameters.take_if(context(0)) {
        Some(hash) => hash_of(Der(hash).take(SEQUENCE, "hash of RSASSA-PSS")?)?,
        None => SHA1,
    };
    let mask = match parameters.take_if(context(1)) {
        Some(mask) => {
            let mut mask = Der(Der(mask).take(SEQUENCE, "mask of RSASSA-PSS")?);
            mask.take(OBJECT_IDENTIFIER, "name of the mask")?;
            hash_of(mask.take(SEQUENCE, "hash of the mask")?)?
        }
        None => SHA1,
    };
    let salt = match parameters.take_if(context(2)) {
        Some(salt) => Der(salt).take(INTEGER, "salt of RSASSA-PSS")?,
        None => &[20],
    };
    let len = match hash {
        SHA1 => 20,
        SHA256 => 32,
        SHA384 => 48,
        _ => 64,
    };
    // The server of DTLS 1.3 has to know such a hash, whatever the rest is.
    let is_right = is_deprecated(hash) || (mask, salt) == (hash, &[len]);
    Ok(if is_right { hash } else { 0 })
}

/// 0 for any other (RFC 4055, section 2.1, and RFC 3279, section 2.1).
fn hash_of(algorithm: &[u8]) -> Result<u8, Unreadable> {
    let name = Der(algorithm).take(OBJECT_IDENTIFIER, "name of a hash")?;
    Ok(match *name {
        [0x2B, 0x0E, 3, 2, 0x1A] => SHA1,
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 4] => SHA224,
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, hash @ 1..=3] => hash + 3,
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 2, 5] => MD5,
        _ => 0,
    })
}

/// RFC 5480, section 2.1.1, RFC 4055, section 1.2, RFC 8410, section 3, and RFC 3279, section 2.3.2
fn key(algorithm: &[u8]) -> Result<Key, Unreadable> {
    let mut algorithm = Der(algorithm);
    let name = algorithm.take(OBJECT_IDENTIFIER, "name of the key")?;
    Ok(match *name {
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1] => Key::Rsa,
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 10] => Key::RsaPss,
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1] => match algorithm.take_if(OBJECT_IDENTIFIER) {
            Some([0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]) => Key::P256,
            Some([0x2B, 0x81, 4, 0, 0x22]) => Key::P384,
            Some([0x2B, 0x81, 4, 0, 0x23]) => Key::P521,
            _ => Key::OtherCurve,
        },
        [0x2B, 0x65, 0x70] => Key::Ed25519,
        [0x2B, 0x65, 0x71] => Key::Ed448,
        [0x2A, 0x86, 0x48, 0xCE, 0x38, 4, 1] => Key::Dsa,
        _ => Key::Other,
    })
}

/// What is left to read of a value in DER
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The content of the next element, which has this tag.
    fn take(&mut self, tag: u8, what: &'static str) -> Result<&'a [u8], Unreadable> {
        self.take_if(tag).ok_or(Unreadable(what))
    }

    /// `None` if the next element has another tag, or is not whole.
    fn take_if(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&[found, first], rest) = self.0.split_first_chunk()?;
        if found != tag {
            return None;
        }
        // From 128 on, the length has a length of its own, and 128 itself is for a length that comes later.
        let (len, rest) = match first {
            0..=0x7F => (usize::from(first), rest),
            0x81..=0x83 => {
                let (len, rest) = rest.split_at_checked(usize::from(first & 0x7F))?;
                let len = len
                    .iter()
                    .fold(0, |sum, byte| sum << 8 | usize::from(*byte));
                (len, rest)
            }
            _ => return None,
        };
        let (content, rest) = rest.split_at_checked(len)?;
        self.0 = rest;
        Some(content)
    }

    fn end(&self, what: &'static str) -> Result<(), Unreadable> {
        match self.0 {
            [] => Ok(()),
            _ => Err(Unreadable(what)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECDSA_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1];
    const RSA: [u8; 8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1];
    const RSA_PSS: u8 = 10;
    const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7];
    const P384: &[u8] = &[0x2B, 0x81, 4, 0, 0x22];
    const P521: &[u8] = &[0x2B, 0x81, 4, 0, 0x23];
    const DSA_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x38, 4, 1];
    const DSA_WITH_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x38, 4, 3];
    const MD5_NAME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 2, 5];
    const SHA1_NAME: &[u8] = &[0x2B, 0x0E, 3, 2, 0x1A];

    fn element(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = content.len();
        let header = match len {
            0..=0x7F => vec![tag, len as u8],
            0x80..=0xFF => vec![tag, 0x81, len as u8],
            _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
        };
        [header, content.to_vec()].concat()
    }

    fn name(id: &[u8]) -> Vec<u8> {
        element(OBJECT_IDENTIFIER, id)
    }

    fn rsa(last: u8) -> Vec<u8> {
        name(&[&RSA[..], &[last]].concat())
    }

    fn ecdsa_with(last: u8) -> Vec<u8> {
        name(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, last])
    }

    /// With SHA-2 up to 4, and with SHA-3 up to 8
    fn dsa_with(last: u8) -> Vec<u8> {
        name(&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, last])
    }

    fn sha2(last: u8) -> Vec<u8> {
        name(&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last])
    }

    /// RSASSA-PSS with what is not left out: the hash, that of the mask, and the length of the salt.
    fn pss(hash: Option<&[u8]>, mask: Option<&[u8]>, salt: Option<u8>) -> Vec<u8> {
        let mut parameters = Vec::new();
        if let Some(hash) = hash {
            parameters.extend(element(context(0), &element(SEQUENCE, hash)));
        }
        if let Some(mask) = mask {
            let mask = [rsa(8), element(SEQUENCE, mask)].concat();
            parameters.extend(element(context(1), &element(SEQUENCE, &mask)));
        }
        if let Some(salt) = salt {
            parameters.extend(element(context(2), &element(INTEGER, &[salt])));
        }
        [rsa(RSA_PSS), element(SEQUENCE, &parameters)].concat()
    }

    fn ec_key(curve: &[u8]) -> Vec<u8> {
        [name(ECDSA_KEY), name(curve)].concat()
    }

    /// A certificate as RFC 5280, section 4.1, has it, with a signature that is none.
    fn certificate(issuer: &[u8], subject: &[u8], algorithm: &[u8], key: &[u8]) -> Vec<u8> {
        certificate_with(&[], issuer, subject, algorithm, key)
    }

    /// The same with this behind its key. The serial number is 1.
    fn certificate_with(
        rest: &[u8],
        issuer: &[u8],
        subject: &[u8],
        algorithm: &[u8],
        key: &[u8],
    ) -> Vec<u8> {
        let algorithm = element(SEQUENCE, algorithm);
        let key = [element(SEQUENCE, key), element(BIT_STRING, &[0; 65])].concat();
        let tbs = [
            element(context(0), &element(INTEGER, &[2])),
            element(INTEGER, &[1]),
            algorithm.clone(),
            element(SEQUENCE, issuer),
            element(SEQUENCE, b"validity"),
            element(SEQUENCE, subject),
            element(SEQUENCE, &key),
            rest.to_vec(),
        ];
        let tbs = element(SEQUENCE, &tbs.concat());
        let signature = element(BIT_STRING, &[0; 72]);
        element(SEQUENCE, &[tbs, algorithm, signature].concat())
    }

    /// What a list has to have for this signature. Without `issuer` its key is not known.
    fn wanted(rule: Rule, algorithm: &[u8], issuer: Option<Key>) -> Vec<u16> {
        let der = certificate(b"issuer", b"subject", algorithm, &ec_key(P256));
        let schemes = Shown::read(&der).expect("a certificate").signature;
        let schemes = schemes.schemes(rule, issuer).into_iter();
        schemes.filter(|one| *one != NONE).collect()
    }

    /// RFC 5246, section 7.4.1.4.1, and RFC 8446, section 4.2.3
    #[test]
    fn each_signature_has_its_value() {
        let sha1 = [name(SHA1_NAME), element(5, &[])].concat();
        let own = |hash: u8, len| pss(Some(&sha2(hash)), Some(&sha2(hash)), Some(len));
        for (algorithm, expected) in [
            (name(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1]), &[0x0203][..]),
            (ecdsa_with(2), &[0x0403]),
            (ecdsa_with(3), &[0x0503]),
            (ecdsa_with(4), &[0x0603]),
            (rsa(5), &[0x0201]),
            (rsa(11), &[0x0401]),
            (rsa(12), &[0x0501]),
            (rsa(13), &[0x0601]),
            (own(1, 32), &[0x0804, 0x0809]),
            (own(2, 48), &[0x0805, 0x080a]),
            (own(3, 64), &[0x0806, 0x080b]),
            (name(&[0x2B, 0x65, 0x70]), &[0x0807]),
            (name(&[0x2B, 0x65, 0x71]), &[0x0808]),
            // Those that no value is for: another salt, another hash of the mask, and SHA-1
            (own(1, 20), &[]),
            (pss(Some(&sha2(1)), Some(&sha2(2)), Some(32)), &[]),
            (pss(Some(&sha2(1)), None, Some(32)), &[]),
            (pss(Some(&sha2(1)), Some(&sha2(1)), None), &[]),
            (pss(None, None, None), &[]),
            (pss(Some(&sha1), Some(&sha1), Some(20)), &[]),
            // Those that must not be negotiated: MD5, SHA-224 and DSA
            (rsa(4), &[]),
            (rsa(14), &[]),
            (ecdsa_with(1), &[]),
            (pss(Some(&sha2(4)), Some(&sha2(4)), Some(28)), &[]),
            (name(DSA_WITH_SHA1), &[]),
            (dsa_with(2), &[]),
            (dsa_with(8), &[]),
            // Names that nobody has
            (ecdsa_with(5), &[]),
            (rsa(15), &[]),
            (name(&[1]), &[]),
        ] {
            assert_eq!(wanted(Rule::Dtls12, &algorithm, None), expected);
            assert_eq!(wanted(Rule::Client13, &algorithm, None), expected);
        }
    }

    /// RFC 8446, section 4.2.3: the value has the curve of the key that signed, or the kind of RSA key.
    #[test]
    fn in_dtls_13_the_value_goes_with_the_key_of_the_issuer() {
        let keys = [ec_key(P256), ec_key(P384), ec_key(P521), rsa(1), rsa(10)];
        let read = |key: &Vec<u8>| {
            let der = certificate(b"root", b"issuer", &ecdsa_with(2), key);
            Shown::read(&der).expect("a certificate").key
        };
        let keys = keys.each_ref().map(read);
        let all = [Key::P256, Key::P384, Key::P521, Key::Rsa, Key::RsaPss];
        assert_eq!(keys, all);
        for (i, hash) in [2, 3, 4].into_iter().enumerate() {
            let value = 0x0303 + ((i as u16 + 1) << 8);
            for (j, key) in keys.into_iter().enumerate() {
                let expected = if i == j { vec![value] } else { vec![] };
                let algorithm = ecdsa_with(hash);
                assert_eq!(wanted(Rule::Client13, &algorithm, Some(key)), expected);
                // It has only the hash there.
                assert_eq!(wanted(Rule::Dtls12, &algorithm, Some(key)), [value]);
            }
        }
        let algorithm = pss(Some(&sha2(1)), Some(&sha2(1)), Some(32));
        for (key, expected) in keys
            .into_iter()
            .zip([&[][..], &[], &[], &[0x0804], &[0x0809]])
        {
            assert_eq!(wanted(Rule::Client13, &algorithm, Some(key)), expected);
        }
    }

    /// RFC 8446, sections 4.2.3 and 4.4.2.2: whatever else is unusual about it.
    #[test]
    fn a_server_of_dtls_13_knows_each_signature_that_is_deprecated() {
        let sha1 = name(SHA1_NAME);
        let md5 = name(MD5_NAME);
        let dsa = name(DSA_KEY);
        for (algorithm, is_deprecated, key) in [
            (
                name(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1]),
                true,
                &ec_key(P256),
            ),
            (rsa(5), true, &rsa(1)),
            (pss(None, None, None), true, &rsa(1)),
            (pss(None, Some(&sha2(1)), Some(32)), true, &rsa(10)),
            (pss(Some(&sha1), None, None), true, &rsa(1)),
            (rsa(4), true, &rsa(1)),
            (rsa(14), true, &rsa(1)),
            (ecdsa_with(1), true, &ec_key(P384)),
            (pss(Some(&md5), Some(&md5), Some(16)), true, &rsa(1)),
            (pss(Some(&sha2(4)), Some(&sha2(4)), Some(28)), true, &rsa(1)),
            (name(DSA_WITH_SHA1), true, &dsa),
            (dsa_with(1), true, &dsa),
            (dsa_with(5), true, &dsa),
            (dsa_with(8), true, &dsa),
            (
                pss(Some(&sha2(1)), Some(&sha2(1)), Some(32)),
                false,
                &rsa(1),
            ),
            (ecdsa_with(2), false, &ec_key(P256)),
            (name(&[1]), false, &ec_key(P256)),
        ] {
            let der = certificate(b"issuer", b"subject", &algorithm, key);
            let config = Config::default();
            let refused = Err(CertificateError::ChainNotListedByPeer(0));
            let expected = if is_deprecated { refused } else { Ok(()) };
            assert_eq!(check(Rule::Server13, &der, &config, &[[4, 3]]), expected);
            // Self-signed
            let der = certificate(b"root", b"root", &algorithm, key);
            assert_eq!(check(Rule::Server13, &der, &config, &[[4, 3]]), Ok(()));
        }
    }

    /// RFC 8446, section 4.2.3: also if the peer lists them all the same.
    #[test]
    fn what_must_not_be_negotiated_fits_no_list() {
        let config = Config::default();
        let listed = [[1, 1], [3, 1], [3, 3], [2, 2], [4, 2]];
        for algorithm in [
            rsa(4),
            rsa(14),
            ecdsa_with(1),
            name(DSA_WITH_SHA1),
            dsa_with(2),
            dsa_with(8),
        ] {
            let der = certificate(b"issuer", b"subject", &algorithm, &ec_key(P256));
            for rule in [Rule::Dtls12, Rule::Client13, Rule::Server13] {
                let result = check(rule, &der, &config, &listed);
                assert_eq!(result, Err(CertificateError::ChainNotListedByPeer(0)));
            }
        }
    }

    fn extension(last: u8, value: &[u8]) -> Vec<u8> {
        let value = element(OCTET_STRING, value);
        element(SEQUENCE, &[name(&[0x55, 0x1D, last]), value].concat())
    }

    fn extensions(all: &[Vec<u8>]) -> Vec<u8> {
        element(context(3), &element(SEQUENCE, &all.concat()))
    }

    /// RFC 5280, section 3.2: a self-issued certificate has one name twice, and a self-signed one is signed with
    /// its own key too.
    #[test]
    fn a_self_signed_certificate_has_its_own_name_and_its_own_key() {
        let is_self_signed = |der: &[u8]| Shown::read(der).expect("readable").is_self_signed();
        let keys = [
            (name(ECDSA_KEY), &[0][..]),
            (ec_key(P256), &[0]),
            (ec_key(P384), &[0]),
            (ec_key(P521), &[0]),
            (rsa(1), &[1, 2]),
            (rsa(10), &[2]),
            (name(&[0x2B, 0x65, 0x70]), &[3]),
            (name(&[0x2B, 0x65, 0x71]), &[4]),
            (name(DSA_KEY), &[5]),
            (name(&[1]), &[]),
        ];
        let signatures = [
            ecdsa_with(2),
            rsa(11),
            pss(Some(&sha2(1)), Some(&sha2(1)), Some(32)),
            name(&[0x2B, 0x65, 0x70]),
            name(&[0x2B, 0x65, 0x71]),
            dsa_with(2),
            name(&[1]),
        ];
        for (key, fitting) in &keys {
            for (i, algorithm) in signatures.iter().enumerate() {
                let own = certificate(b"root", b"root", algorithm, key);
                assert_eq!(is_self_signed(&own), fitting.contains(&i), "{key:x?}, {i}");
                let other = certificate(b"root", b"other", algorithm, key);
                assert!(!is_self_signed(&other));
            }
        }
    }

    /// RFC 5280, section 4.2.1.1: authorityKeyIdentifier says which key has signed, by an identifier of the key,
    /// or by the name and the number of its certificate.
    #[test]
    fn a_certificate_that_names_another_key_is_not_self_signed() {
        let own = extension(14, &element(OCTET_STRING, b"own key"));
        let authority = |parts: &[Vec<u8>]| extension(35, &element(SEQUENCE, &parts.concat()));
        let by_key = |id: &[u8]| element(implicit(0), id);
        let directory = |name: &[u8]| element(context(4), &element(SEQUENCE, name));
        let names = |all: &[Vec<u8>]| element(context(1), &all.concat());
        let issuer = names(&[directory(b"root")]);
        let [first, second] = [1, 2].map(|number| element(implicit(2), &[number]));
        let by_number = |issuer: &[u8]| extensions(&[authority(&[issuer.to_vec(), first.clone()])]);
        // rfc822Name, which has no parts
        let mail = element(implicit(1), b"root");
        let critical = [
            name(&[0x55, 0x1D, 19]),
            element(BOOLEAN, &[0xFF]),
            element(OCTET_STRING, &element(SEQUENCE, &[])),
        ];
        let critical = element(SEQUENCE, &critical.concat());
        let unique = [element(implicit(1), &[0, 1]), element(implicit(2), &[0, 1])].concat();
        for (rest, expected) in [
            (vec![], true),
            (unique.clone(), true),
            (extensions(&[]), true),
            (extensions(&[critical.clone(), own.clone()]), true),
            (extensions(&[own.clone(), authority(&[])]), true),
            (
                extensions(&[own.clone(), authority(&[by_key(b"own key")])]),
                true,
            ),
            (
                extensions(&[authority(&[by_key(b"own key")]), own.clone()]),
                true,
            ),
            (
                extensions(&[own.clone(), authority(&[by_key(b"another")])]),
                false,
            ),
            (
                extensions(&[critical, own.clone(), authority(&[by_key(b"another")])]),
                false,
            ),
            (
                [
                    unique,
                    extensions(&[own.clone(), authority(&[by_key(b"another")])]),
                ]
                .concat(),
                false,
            ),
            // It has no identifier of its own that could be the same.
            (extensions(&[authority(&[by_key(b"own key")])]), false),
            (
                extensions(&[authority(&[issuer.clone(), first.clone()])]),
                true,
            ),
            (
                extensions(&[authority(&[issuer.clone(), second.clone()])]),
                false,
            ),
            (
                extensions(&[
                    own.clone(),
                    authority(&[by_key(b"own key"), issuer.clone(), second]),
                ]),
                false,
            ),
            // The same number is another certificate if that has another issuer.
            (by_number(&names(&[directory(b"other")])), false),
            (by_number(&names(std::slice::from_ref(&mail))), false),
            (by_number(&names(&[])), false),
            (
                by_number(&names(&[mail, directory(b"other"), directory(b"root")])),
                true,
            ),
            // The two are there together or not at all.
            (extensions(&[authority(&[issuer])]), false),
            (
                extensions(&[authority(std::slice::from_ref(&first))]),
                false,
            ),
            // Those that cannot be read say nothing.
            (vec![7], false),
            (element(context(3), &[]), false),
            (extensions(&[vec![7]]), false),
            (extensions(&[own.clone(), extension(35, &[])]), false),
            (extensions(&[own, authority(&[vec![7]])]), false),
            (by_number(&names(&[vec![7]])), false),
            (by_number(&names(&[element(context(4), &[7])])), false),
        ] {
            let der = certificate_with(&rest, b"root", b"root", &ecdsa_with(2), &ec_key(P256));
            let shown = Shown::read(&der).expect("readable");
            assert_eq!(shown.is_self_signed(), expected, "{rest:x?}");
        }
    }

    /// The certificate behind another is only that of its issuer if it has the name.
    #[test]
    fn a_certificate_of_somebody_else_says_nothing_of_the_issuer() {
        let own = certificate(b"issuer", b"subject", &ecdsa_with(2), &ec_key(P256));
        for (subject, expected) in [
            (
                &b"issuer"[..],
                Err(CertificateError::ChainNotListedByPeer(0)),
            ),
            (b"another", Ok(())),
        ] {
            let next = certificate(subject, subject, &ecdsa_with(3), &ec_key(P384));
            let config = Config::builder().intermediates([next]).build();
            let result = check(Rule::Client13, &own, &config.expect("config"), &[[4, 3]]);
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn a_certificate_is_only_read_if_it_is_whole() {
        let parameters = pss(Some(&sha2(1)), Some(&sha2(1)), Some(32));
        let long_name = [b'n'; 300];
        let der = certificate(&long_name, &long_name, &parameters, &ec_key(P256));
        let expected = Shown {
            is_version_3: true,
            issuer: &long_name,
            subject: &long_name,
            signature: Signature::RsaPss(SHA256),
            key: Key::P256,
            serial: &[1],
            rest: &[],
        };
        assert_eq!(Shown::read(&der), Ok(expected));
        for len in 0..der.len() {
            assert!(Shown::read(&der[..len]).is_err(), "{len}");
        }
        let longer = [&der[..], &[0]].concat();
        let error = Unreadable("something follows the certificate");
        assert_eq!(Shown::read(&longer), Err(error));
    }

    /// The outer header has the length of the whole, so nothing else fits there.
    #[test]
    fn a_changed_byte_does_no_harm() {
        let parameters = pss(Some(&sha2(1)), Some(&sha2(1)), Some(32));
        let der = certificate(b"issuer", b"subject", &parameters, &ec_key(P256));
        for at in 0..der.len() {
            for change in 1..=0xFF {
                let mut changed = der.clone();
                changed[at] ^= change;
                let read = Shown::read(&changed);
                assert!(read.is_err() || at >= 3, "{at}");
            }
        }
    }

    #[test]
    fn a_certificate_with_two_algorithms_is_not_read() {
        let der = certificate(b"issuer", b"subject", &ecdsa_with(2), &ec_key(P256));
        let algorithm = element(SEQUENCE, &ecdsa_with(2));
        let is_here = |at: &usize| der[*at..].starts_with(&algorithm);
        let places: Vec<_> = (0..der.len()).filter(is_here).collect();
        assert_eq!(places.len(), 2);
        for place in places {
            let mut changed = der.clone();
            changed[place + algorithm.len() - 1] = 3;
            let error = Unreadable("it names two signature algorithms");
            assert_eq!(Shown::read(&changed), Err(error));
        }
    }

    /// DER has one form for each length, and a certificate is not longer than the message.
    #[test]
    fn a_length_has_up_to_three_bytes() {
        for (header, expected) in [
            (&[SEQUENCE, 2][..], true),
            (&[SEQUENCE, 0x81, 2], true),
            (&[SEQUENCE, 0x83, 0, 0, 2], true),
            (&[SEQUENCE, 0x80], false),
            (&[SEQUENCE, 0x84, 0, 0, 0, 2], false),
            (&[SEQUENCE, 0xFF], false),
            (&[SEQUENCE, 3], false),
            (&[SEQUENCE], false),
            (&[], false),
            (&[INTEGER, 2], false),
        ] {
            let bytes = [header, if header.len() > 1 { &[7, 8] } else { &[] }].concat();
            let read = Der(&bytes).take_if(SEQUENCE);
            assert_eq!(read, expected.then_some(&[7, 8][..]), "{header:x?}");
        }
    }
}
