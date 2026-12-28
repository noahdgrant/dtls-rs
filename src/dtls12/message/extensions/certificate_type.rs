//! The extensions client_certificate_type and server_certificate_type of RFC 7250, section 3.

use nom::bytes::complete::take;
use nom::error::{Error, ErrorKind};
use nom::number::complete::be_u8;
use nom::{Err, IResult};

use crate::credentials::{CertificateType, CertificateTypes, distinct};

/// The types in a ClientHello that we know, in its order. `None` if it has no such extension.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OfferedTypes {
    pub client: Option<CertificateTypes>,
    pub server: Option<CertificateTypes>,
}

/// The types in a ServerHello, as numbers: it can have one that we do not know.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectedTypes {
    pub client: Option<u8>,
    pub server: Option<u8>,
}

/// What a client offers: a list of at least one type.
pub fn parse_offered(input: &[u8]) -> IResult<&[u8], CertificateTypes> {
    let (input, length) = be_u8(input)?;
    let (rest, types) = take(length)(input)?;
    if types.is_empty() || !rest.is_empty() {
        return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
    }
    let known = types
        .iter()
        .filter_map(|value| CertificateType::from_u8(*value));
    Ok((rest, distinct(known)))
}

/// What a server selected: a single type.
pub fn parse_selected(input: &[u8]) -> IResult<&[u8], u8> {
    let (rest, value) = be_u8(input)?;
    if !rest.is_empty() {
        return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
    }
    Ok((rest, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offer_keeps_the_known_types_in_order() {
        use CertificateType::{RawPublicKey, X509};

        let (_, types) = parse_offered(&[5, 2, 1, 0, 2, 255]).expect("a list");
        assert_eq!(types[..], [RawPublicKey, X509]);
        let (_, types) = parse_offered(&[1, 1]).expect("a list of an unknown type");
        assert!(types.is_empty());
    }

    #[test]
    fn malformed_lists_and_values_are_refused() {
        for data in [&[][..], &[0], &[2, 0], &[1, 0, 0]] {
            assert!(parse_offered(data).is_err(), "{data:?}");
        }
        for data in [&[][..], &[0, 0], &[1, 2]] {
            assert!(parse_selected(data).is_err(), "{data:?}");
        }
        assert_eq!(parse_selected(&[2]), Ok((&[][..], 2)));
    }
}
