use alloc::vec::Vec;

use super::Asn1Cert;
use crate::buffer::Buf;
use arrayvec::ArrayVec;
use core::ops::Range;
use nom::bytes::complete::take;
use nom::{IResult, number::complete::be_u8, number::complete::be_u24};

/// The Certificate message of a server that has answered `cached_info` (RFC 7924, section 4.1).
#[derive(Debug, PartialEq, Eq)]
pub struct CachedCertificateMessage {
    /// Where the fingerprint is
    pub hash: Range<usize>,
}

impl CachedCertificateMessage {
    pub fn parse(input: &[u8]) -> IResult<&[u8], CachedCertificateMessage> {
        let (rest, len) = be_u8(input)?;
        let (rest, hash) = take(len)(rest)?;
        let hash = 1..1 + hash.len();
        Ok((rest, CachedCertificateMessage { hash }))
    }

    /// A fingerprint is shorter than 256 bytes.
    pub fn serialize(hash: &[u8], output: &mut Buf) {
        output.push(hash.len() as u8);
        output.extend_from_slice(hash);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Certificate {
    pub certificate_list: ArrayVec<Asn1Cert, 32>,
    /// The peer sent more certificates than are in the list.
    pub is_too_long: bool,
}

impl Certificate {
    pub fn new(certificate_list: ArrayVec<Asn1Cert, 32>) -> Self {
        Certificate {
            certificate_list,
            is_too_long: false,
        }
    }

    pub fn parse(input: &[u8], base_offset: usize) -> IResult<&[u8], Certificate> {
        let original_input = input;
        let (input, total_len) = be_u24(input)?;
        let (input, certs_data) = take(total_len)(input)?;

        // Calculate base offset for certs_data within the root buffer
        let certs_base_offset =
            base_offset + (certs_data.as_ptr() as usize - original_input.as_ptr() as usize);

        // Parse certificates manually with dynamic base_offset
        let mut certificate_list = ArrayVec::new();
        let mut is_too_long = false;
        let mut rest = certs_data;
        while !rest.is_empty() {
            let offset =
                certs_base_offset + (rest.as_ptr() as usize - certs_data.as_ptr() as usize);
            let (new_rest, cert) = Asn1Cert::parse(rest, offset)?;
            is_too_long |= certificate_list.try_push(cert).is_err();
            rest = new_rest;
        }

        Ok((
            input,
            Certificate {
                certificate_list,
                is_too_long,
            },
        ))
    }

    /// Parse the body with a raw public key, which has a length and no list (RFC 7250, section 3).
    ///
    /// A length of zero becomes an empty list: a client without a suitable key sends that.
    pub fn parse_raw_public_key(input: &[u8], base_offset: usize) -> IResult<&[u8], Certificate> {
        let (input, public_key) = Asn1Cert::parse(input, base_offset)?;
        let certificate_list = Some(public_key)
            .filter(|key| !key.0.is_empty())
            .into_iter()
            .collect();
        Ok((input, Certificate::new(certificate_list)))
    }

    #[cfg(test)]
    pub fn serialize(&self, buf: &[u8], output: &mut Buf) {
        self.serialize_with_intermediates(buf, &[], output);
    }

    pub fn serialize_with_intermediates(
        &self,
        buf: &[u8],
        intermediates: &[Vec<u8>],
        output: &mut Buf,
    ) {
        let certs = self
            .certificate_list
            .iter()
            .map(|cert| cert.as_slice(buf))
            .chain(intermediates.iter().map(Vec::as_slice));
        let total_len: usize = certs.clone().map(|der| 3 + der.len()).sum();
        output.extend_from_slice(&(total_len as u32).to_be_bytes()[1..]);

        for cert_data in certs {
            output.extend_from_slice(&(cert_data.len() as u32).to_be_bytes()[1..]);
            output.extend_from_slice(cert_data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::Buf;

    const MESSAGE: &[u8] = &[
        0x00, 0x00, 0x0C, // Total length
        0x00, 0x00, 0x04, // Certificate 1 length
        0x01, 0x02, 0x03, 0x04, // Certificate 1 data
        0x00, 0x00, 0x02, // Certificate 2 length
        0x05, 0x06, // Certificate 2 data
    ];

    #[test]
    fn roundtrip() {
        // Parse the message with base_offset 0
        let (rest, parsed) = Certificate::parse(MESSAGE, 0).unwrap();
        assert!(rest.is_empty());

        // Serialize and compare to MESSAGE
        let mut serialized = Buf::new();
        parsed.serialize(MESSAGE, &mut serialized);
        assert_eq!(&*serialized, MESSAGE);
    }

    #[test]
    fn raw_public_key_is_not_in_a_list() {
        let (rest, parsed) =
            Certificate::parse_raw_public_key(&[0, 0, 2, 5, 6], 0).expect("a public key");
        assert!(rest.is_empty());
        assert_eq!(parsed.certificate_list[..], [Asn1Cert(3..5)]);

        let (_, parsed) = Certificate::parse_raw_public_key(&[0, 0, 0], 0).expect("no key");
        assert!(parsed.certificate_list.is_empty());
        assert!(Certificate::parse_raw_public_key(&[0, 0, 3, 5, 6], 0).is_err());
    }

    #[test]
    fn a_chain_that_is_too_long_is_read_and_marked() {
        for count in [32u32, 33, 40] {
            let mut message = (count * 4).to_be_bytes()[1..].to_vec();
            message.extend([0, 0, 1, 0xAA].repeat(count as usize));
            let (rest, parsed) = Certificate::parse(&message, 0).unwrap();
            assert!(rest.is_empty());
            assert_eq!(parsed.certificate_list.len(), 32);
            assert_eq!(parsed.is_too_long, count > 32);
        }
    }
}
