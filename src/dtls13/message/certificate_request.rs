use core::ops::Range;

use nom::bytes::complete::take;
use nom::error::{Error, ErrorKind};
use nom::number::complete::{be_u8, be_u16};
use nom::{Err, IResult};

use super::{DistinguishedName, Extension, ExtensionType, SignatureAlgorithmsExtension};
#[cfg(test)]
use crate::buffer::Buf;
use crate::own_chain::Listed;

/// Parsed CertificateRequest framing. Context and serialized bytes stay in the input buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    body: Range<usize>,
    context: Range<usize>,
    /// Where the list of `signature_algorithms` is, without its length.
    schemes: Option<Range<usize>>,
    /// The same of `signature_algorithms_cert`.
    schemes_for_chain: Option<Range<usize>>,
    misplaced: Option<ExtensionType>,
}

impl CertificateRequest {
    pub fn parse(input: &[u8], base_offset: usize) -> IResult<&[u8], Self> {
        let original = input;
        let (input, context_len) = be_u8(input)?;
        let (input, _) = take(context_len)(input)?;
        let context = base_offset + 1..base_offset + 1 + context_len as usize;
        let (input, extensions_len) = be_u16(input)?;
        if extensions_len < 2 {
            return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
        }
        let (rest, mut extensions) = take(extensions_len)(input)?;
        if !rest.is_empty() {
            return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
        }
        let mut schemes = None;
        let mut schemes_for_chain = None;
        let mut misplaced = None;
        let mut seen_authorities = false;
        while !extensions.is_empty() {
            let offset = base_offset + original.len() - extensions.len();
            let (remaining, extension) = Extension::parse(extensions, offset)?;
            let range = &extension.extension_data_range;
            let data = &original[range.start - base_offset..range.end - base_offset];
            match extension.extension_type {
                kind @ (ExtensionType::SignatureAlgorithms
                | ExtensionType::SignatureAlgorithmsCert) => {
                    let listed = match kind == ExtensionType::SignatureAlgorithms {
                        true => &mut schemes,
                        false => &mut schemes_for_chain,
                    };
                    if listed.is_some() {
                        return Err(Err::Failure(Error::new(data, ErrorKind::LengthValue)));
                    }
                    SignatureAlgorithmsExtension::parse(data)?;
                    *listed = Some(range.start + 2..range.end);
                }
                ExtensionType::CertificateAuthorities => {
                    if seen_authorities {
                        return Err(Err::Failure(Error::new(data, ErrorKind::LengthValue)));
                    }
                    seen_authorities = true;
                    let (names, length) = be_u16(data)?;
                    if length == 0 || names.len() != length as usize {
                        return Err(Err::Failure(Error::new(names, ErrorKind::LengthValue)));
                    }
                    let mut names = names;
                    while !names.is_empty() {
                        let offset = range.end - names.len();
                        names = DistinguishedName::parse(names, offset)?.0;
                    }
                }
                kind if kind.is_supported() => {
                    misplaced = misplaced.or(Some(kind));
                }
                _ => {}
            }
            extensions = remaining;
        }
        Ok((
            rest,
            Self {
                body: base_offset..base_offset + original.len(),
                context,
                schemes,
                schemes_for_chain,
                misplaced,
            },
        ))
    }

    pub fn context<'a>(&self, buffer: &'a [u8]) -> &'a [u8] {
        &buffer[self.context.clone()]
    }

    /// The first extension that this message must not have (RFC 8446, section 4.2).
    pub fn misplaced(&self) -> Option<ExtensionType> {
        self.misplaced
    }

    /// The signatures that the server takes, if it says so.
    pub fn schemes<'a>(&self, buffer: &'a [u8]) -> Option<&'a [[u8; 2]]> {
        Some(buffer[self.schemes.clone()?].as_chunks().0)
    }

    /// Those that the server takes in a chain (RFC 8446, section 4.2.3).
    pub fn schemes_for_chain<'a>(&self, buffer: &'a [u8]) -> Option<Listed<'a>> {
        let listed = self.schemes_for_chain.clone();
        Some(buffer[listed.or(self.schemes.clone())?].as_chunks().0)
    }

    #[cfg(test)]
    pub fn serialize(&self, buffer: &[u8], output: &mut Buf) {
        output.extend_from_slice(&buffer[self.body.clone()]);
    }
}
