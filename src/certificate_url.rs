//! Where a server can get the certificate of a client, in place of the certificate (RFC 6066, section 5).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::ConfigError;
use crate::buffer::Buf;

/// The most that a URL can have, so that the message stays shorter than the certificates.
const MAX_URL_LEN: usize = 255;
/// As many as a chain can have.
const MAX_URLS: usize = 32;

/// The values of CertChainType.
const INDIVIDUAL_CERTS: u8 = 0;
const PKI_PATH: u8 = 1;
/// The value of `padding`.
const PADDING: u8 = 1;

/// Where a server can get the certificate of a client and those that lead from it to an authority.
///
/// See [`ConfigBuilder::client_certificate_url`](crate::ConfigBuilder::client_certificate_url).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificateUrl {
    chain_type: u8,
    /// Each URL with the SHA-1 hash of what is there
    places: Vec<(String, [u8; 20])>,
}

impl ClientCertificateUrl {
    /// One URL for each certificate, in the order of a chain: that of the client comes first. The hash is the SHA-1
    /// hash of the certificate in DER.
    ///
    /// A server takes each as `application/pkix-cert`.
    pub fn certificates(places: &[(&str, [u8; 20])]) -> Self {
        let places = places.iter().map(|(url, sha1)| (String::from(*url), *sha1));
        ClientCertificateUrl {
            chain_type: INDIVIDUAL_CERTS,
            places: places.collect(),
        }
    }

    /// One URL for the whole chain, as a PkiPath in DER (RFC 6066, section 10.1). The certificate of the client is the
    /// **last** one in it. The hash is the SHA-1 hash of all of it.
    ///
    /// A server takes it as `application/pkix-pkipath`.
    pub fn pki_path(url: &str, sha1: [u8; 20]) -> Self {
        ClientCertificateUrl {
            chain_type: PKI_PATH,
            places: vec![(url.into(), sha1)],
        }
    }

    /// Check what an application gives.
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        let is_right = (1..=MAX_URLS).contains(&self.places.len())
            && self.places.iter().all(|(url, _)| is_url(url));
        is_right
            .then_some(())
            .ok_or(ConfigError::InvalidClientCertificateUrl)
    }

    /// The body of a CertificateURL message.
    pub(crate) fn serialize(&self, out: &mut Buf) {
        let len: usize = self.places.iter().map(|(url, _)| 2 + url.len() + 21).sum();
        out.push(self.chain_type);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        for (url, sha1) in &self.places {
            out.extend_from_slice(&(url.len() as u16).to_be_bytes());
            out.extend_from_slice(url.as_bytes());
            out.push(PADDING);
            out.extend_from_slice(sha1);
        }
    }
}

/// Whether this is an absolute URL that a server can use at once: one of HTTP or HTTPS with a host, and only with the
/// characters of RFC 3986. It has no user, which would go in plaintext, and no fragment, which no server gets.
fn is_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let mut bytes = rest.bytes();
    let mut has_right_bytes = true;
    while let Some(byte) = bytes.next() {
        has_right_bytes &= match byte {
            b'%' => (0..2).all(|_| bytes.next().is_some_and(|hex| hex.is_ascii_hexdigit())),
            byte => byte.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=".contains(&byte),
        };
    }
    ["http", "https"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
        && url.len() <= MAX_URL_LEN
        && has_right_bytes
        && !host.is_empty()
        && !host.starts_with(':')
        && !host.contains('@')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_is_absolute_and_of_http() {
        let longest = format!("http://a/{}", "b".repeat(MAX_URL_LEN - 9));
        for url in [
            "http://example.com",
            "HTTPS://example.com:8443/a/b?c=d&e=%2F",
            "http://192.0.2.1/@",
            "https://[2001:db8::1]:80/~a",
            &longest,
        ] {
            assert!(is_url(url), "{url}");
        }
        let too_long = format!("{longest}b");
        for url in [
            "",
            "http://",
            "http:///a",
            "http://?a",
            "http://:80/a",
            "http:/example.com",
            "//example.com/a",
            "/a",
            "example.com/a",
            "ftp://example.com/a",
            "coap://example.com/a",
            " http://example.com",
            "http://example.com/a b",
            "http://example.com/a#b",
            "http://example.com/a\\b",
            "http://example.com/\u{e4}",
            "http://example.com/\0",
            "http://example.com/%2",
            "http://example.com/%2g",
            "http://me:secret@example.com/",
            &too_long,
        ] {
            assert!(!is_url(url), "{url}");
        }
    }

    #[test]
    fn a_chain_has_from_1_to_32_urls() {
        let check = |count| {
            let places = vec![("http://a/b", [0; 20]); count];
            ClientCertificateUrl::certificates(&places).check().is_ok()
        };
        assert_eq!([0, 1, 32, 33].map(check), [false, true, true, false]);
        assert!(
            ClientCertificateUrl::pki_path("http://a/b", [0; 20])
                .check()
                .is_ok()
        );
        assert!(
            ClientCertificateUrl::pki_path("a/b", [0; 20])
                .check()
                .is_err()
        );
        let one_wrong = [("http://a/b", [0; 20]), ("a/b", [0; 20])];
        assert!(
            ClientCertificateUrl::certificates(&one_wrong)
                .check()
                .is_err()
        );
    }
}
