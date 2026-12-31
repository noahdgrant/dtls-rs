//! How the certificates that we show are signed, and whether that is what the peer has listed (RFC 5246,
//! sections 7.4.2 and 7.4.6, and RFC 8446, section 4.4.2).

use crate::{CertificateError, Config};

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
    /// Only those with SHA-1. For the others a server of DTLS 1.3 goes on with what it has (RFC 8446, section
    /// 4.4.2.2, and RFC 9846, section 4.5.1.2).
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
    let mut chain = core::iter::once(certificate)
        .chain(config.intermediates().iter().map(|der| &der[..]))
        .map(Shown::read)
        .enumerate()
        .peekable();
    while let Some((position, shown)) = chain.next() {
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
            Rule::Server13 => shown.is_self_signed() || !shown.signature.has_sha1(),
        };
        // The next one is that of the issuer, if the chain is in order. The peer may know the issuer already.
        let issuer = chain.peek().and_then(|(_, next)| next.as_ref().ok());
        let issuer = issuer.filter(|next| next.subject == shown.issuer);
        let schemes = shown.signature.schemes(rule, issuer.map(|next| next.key));
        let is_listed = |one: &u16| listed.contains(&one.to_be_bytes());
        if !is_exempt && !schemes.iter().any(is_listed) {
            return Err(CertificateError::ChainNotListedByPeer(position));
        }
    }
    Ok(())
}

/// What is wrong with the DER of a certificate.
#[derive(Debug, PartialEq, Eq)]
struct Unreadable(&'static str);

/// What a certificate says of its signature and of its key.
#[derive(Debug, PartialEq, Eq)]
struct Shown<'a> {
    issuer: &'a [u8],
    subject: &'a [u8],
    signature: Signature,
    key: Key,
}

/// With the number that DTLS 1.2 has for the hash (RFC 5246, section 7.4.1.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signature {
    Ecdsa(u8),
    RsaPkcs1(u8),
    RsaPss(u8),
    Ed25519,
    Ed448,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    P256,
    P384,
    P521,
    Rsa,
    RsaPss,
    Other,
}

const SHA1: u8 = 2;
const SHA256: u8 = 4;
const SHA384: u8 = 5;
const SHA512: u8 = 6;

/// No list can have it (RFC 8446, section 4.2.3: it is reserved).
const NONE: u16 = 0;

impl Signature {
    fn has_sha1(self) -> bool {
        matches!(
            self,
            Signature::Ecdsa(SHA1) | Signature::RsaPkcs1(SHA1) | Signature::RsaPss(SHA1)
        )
    }

    /// The values of RFC 8446, section 4.2.3, that a list can have for this. Which one it is can depend on the
    /// key of the issuer, and that is not always in the chain.
    fn schemes(self, rule: Rule, issuer: Option<Key>) -> [u16; 2] {
        let pair = |hash: u8, algorithm: u8| u16::from_be_bytes([hash, algorithm]);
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
            Signature::RsaPss(_) | Signature::Unknown => [NONE; 2],
        }
    }
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OBJECT_IDENTIFIER: u8 = 0x06;
/// An explicit tag with this number
const fn context(number: u8) -> u8 {
    0xA0 | number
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

        tbs.take_if(context(0));
        tbs.take(INTEGER, "serialNumber")?;
        if tbs.take(SEQUENCE, "signature")? != algorithm {
            return Err(Unreadable("it names two signature algorithms"));
        }
        let issuer = tbs.take(SEQUENCE, "issuer")?;
        tbs.take(SEQUENCE, "validity")?;
        let subject = tbs.take(SEQUENCE, "subject")?;
        let mut key = Der(tbs.take(SEQUENCE, "subjectPublicKeyInfo")?);
        Ok(Shown {
            issuer,
            subject,
            signature: signature(algorithm)?,
            key: self::key(key.take(SEQUENCE, "algorithm of the key")?)?,
        })
    }

    fn is_self_signed(&self) -> bool {
        self.issuer == self.subject
    }
}

/// The algorithm of a signature (RFC 5758, section 3.2, RFC 4055, section 5, and RFC 8410, section 3)
fn signature(algorithm: &[u8]) -> Result<Signature, Unreadable> {
    let mut algorithm = Der(algorithm);
    let name = algorithm.take(OBJECT_IDENTIFIER, "name of the signature algorithm")?;
    Ok(match *name {
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1] => Signature::Ecdsa(SHA1),
        // From SHA-224
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, hash @ 1..=4] => Signature::Ecdsa(hash + 2),
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, last] => match last {
            4 => Signature::RsaPkcs1(1),
            5 => Signature::RsaPkcs1(SHA1),
            10 => Signature::RsaPss(pss_hash(algorithm)?),
            11..=13 => Signature::RsaPkcs1(last - 7),
            14 => Signature::RsaPkcs1(3),
            _ => Signature::Unknown,
        },
        [0x2B, 0x65, 0x70] => Signature::Ed25519,
        [0x2B, 0x65, 0x71] => Signature::Ed448,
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
    // With SHA-1 the server of DTLS 1.3 has to know it, whatever the rest is.
    let is_right = hash == SHA1 || (mask, salt) == (hash, &[len]);
    Ok(if is_right { hash } else { 0 })
}

/// 0 for any other (RFC 4055, section 2.1).
fn hash_of(algorithm: &[u8]) -> Result<u8, Unreadable> {
    let name = Der(algorithm).take(OBJECT_IDENTIFIER, "name of a hash")?;
    Ok(match *name {
        [0x2B, 0x0E, 3, 2, 0x1A] => SHA1,
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, hash @ 1..=3] => hash + 3,
        _ => 0,
    })
}

/// RFC 5480, section 2.1.1, and RFC 4055, section 1.2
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
            _ => Key::Other,
        },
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

    fn ecdsa_sha2(last: u8) -> Vec<u8> {
        name(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, last])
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
            (ecdsa_sha2(1), &[0x0303]),
            (ecdsa_sha2(2), &[0x0403]),
            (ecdsa_sha2(3), &[0x0503]),
            (ecdsa_sha2(4), &[0x0603]),
            (rsa(4), &[0x0101]),
            (rsa(5), &[0x0201]),
            (rsa(14), &[0x0301]),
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
            // SHA-224, and names that nobody has
            (pss(Some(&sha2(4)), Some(&sha2(4)), Some(28)), &[]),
            (ecdsa_sha2(5), &[]),
            (rsa(15), &[]),
            (name(&[1]), &[]),
        ] {
            assert_eq!(wanted(Rule::Dtls12, &algorithm, None), expected);
            // SHA-224 has a value in DTLS 1.2 alone.
            let expected = if expected == [0x0303] { &[] } else { expected };
            assert_eq!(wanted(Rule::Client13, &algorithm, None), expected);
        }
    }

    /// RFC 8446, section 4.2.3: the value has the curve of the key that signed, or the kind of RSA key.
    #[test]
    fn in_dtls_13_the_value_goes_with_the_key_of_the_issuer() {
        let keys = [ec_key(P256), ec_key(P384), ec_key(P521), rsa(1), rsa(10)];
        let read = |key: &Vec<u8>| {
            let der = certificate(b"root", b"issuer", &ecdsa_sha2(2), key);
            Shown::read(&der).expect("a certificate").key
        };
        let keys = keys.each_ref().map(read);
        let all = [Key::P256, Key::P384, Key::P521, Key::Rsa, Key::RsaPss];
        assert_eq!(keys, all);
        for (i, hash) in [2, 3, 4].into_iter().enumerate() {
            let value = 0x0303 + ((i as u16 + 1) << 8);
            for (j, key) in keys.into_iter().enumerate() {
                let expected = if i == j { vec![value] } else { vec![] };
                let algorithm = ecdsa_sha2(hash);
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

    /// RFC 8446, section 4.4.2.2: whatever else is unusual about it.
    #[test]
    fn a_server_of_dtls_13_knows_each_signature_with_sha1() {
        let sha1 = name(SHA1_NAME);
        for (algorithm, has_sha1) in [
            (name(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1]), true),
            (rsa(5), true),
            (pss(None, None, None), true),
            (pss(None, Some(&sha2(1)), Some(32)), true),
            (pss(Some(&sha1), None, None), true),
            (pss(Some(&sha2(1)), Some(&sha2(1)), Some(32)), false),
            (rsa(4), false),
            (ecdsa_sha2(2), false),
            (name(&[1]), false),
        ] {
            let der = certificate(b"issuer", b"subject", &algorithm, &ec_key(P256));
            let config = Config::default();
            let result = check(Rule::Server13, &der, &config, &[[4, 3]]);
            let refused = Err(CertificateError::ChainNotListedByPeer(0));
            assert_eq!(result, if has_sha1 { refused } else { Ok(()) });
            // Self-signed
            let der = certificate(b"root", b"root", &algorithm, &ec_key(P256));
            assert_eq!(check(Rule::Server13, &der, &config, &[[4, 3]]), Ok(()));
        }
    }

    /// The certificate behind another is only that of its issuer if it has the name.
    #[test]
    fn a_certificate_of_somebody_else_says_nothing_of_the_issuer() {
        let own = certificate(b"issuer", b"subject", &ecdsa_sha2(2), &ec_key(P256));
        for (subject, expected) in [
            (
                &b"issuer"[..],
                Err(CertificateError::ChainNotListedByPeer(0)),
            ),
            (b"another", Ok(())),
        ] {
            let next = certificate(subject, subject, &ecdsa_sha2(3), &ec_key(P384));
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
            issuer: &long_name,
            subject: &long_name,
            signature: Signature::RsaPss(SHA256),
            key: Key::P256,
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
        let der = certificate(b"issuer", b"subject", &ecdsa_sha2(2), &ec_key(P256));
        let algorithm = element(SEQUENCE, &ecdsa_sha2(2));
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
