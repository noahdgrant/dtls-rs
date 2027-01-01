use super::{Extension, ExtensionType, SrtpProfileId, UseSrtpExtension};
#[cfg(test)]
use crate::buffer::Buf;
use arrayvec::ArrayVec;
use nom::Err;
use nom::bytes::complete::take;
use nom::combinator::all_consuming;
use nom::error::{Error, ErrorKind};
use nom::number::complete::{be_u8, be_u16};
use nom::{IResult, Parser};

/// EncryptedExtensions message (RFC 8446 Section 4.3.1).
#[derive(Debug, PartialEq, Eq)]
pub struct EncryptedExtensions {
    pub extensions: ArrayVec<Extension, 5>,
    // Receive-side values; outbound serialization uses the raw extensions above.
    srtp_profile: Option<Option<SrtpProfileId>>,
    max_fragment_length: Option<u8>,
    misplaced: Option<ExtensionType>,
}

impl EncryptedExtensions {
    pub fn parse(input: &[u8], base_offset: usize) -> IResult<&[u8], EncryptedExtensions> {
        let original_input = input;
        let mut srtp_profile = None;
        let mut max_fragment_length = None;
        let mut misplaced = None;
        let (input, extensions_len) = be_u16(input)?;
        let (input, extensions_data) = take(extensions_len)(input)?;

        let data_base_offset =
            base_offset + (extensions_data.as_ptr() as usize - original_input.as_ptr() as usize);

        let mut extensions = ArrayVec::new();
        let mut rest = extensions_data;
        let mut current_offset = data_base_offset;
        while !rest.is_empty() {
            let before_len = rest.len();
            let (new_rest, ext) = Extension::parse(rest, current_offset)?;
            let parsed_len = before_len - new_rest.len();
            current_offset += parsed_len;

            if !matches!(
                ext.extension_type,
                ExtensionType::SupportedGroups
                    | ExtensionType::UseSrtp
                    | ExtensionType::ServerName
                    | ExtensionType::MaxFragmentLength
                    | ExtensionType::ApplicationLayerProtocolNegotiation
            ) {
                misplaced.get_or_insert(ext.extension_type);
            }
            if ext.extension_type.is_supported() {
                if extensions
                    .iter()
                    .any(|existing: &Extension| existing.extension_type == ext.extension_type)
                {
                    return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
                }
                if ext.extension_type == ExtensionType::UseSrtp {
                    let range = &ext.extension_data_range;
                    let data = &original_input[range.start - base_offset..range.end - base_offset];
                    let (_, listed) = UseSrtpExtension::parse(data)?;
                    let is_one = data.starts_with(&[0, 2]);
                    srtp_profile = Some(listed.profiles.first().copied().filter(|_| is_one));
                }
                // RFC 6066, section 4: it has one byte.
                if ext.extension_type == ExtensionType::MaxFragmentLength {
                    let range = &ext.extension_data_range;
                    let data = &original_input[range.start - base_offset..range.end - base_offset];
                    max_fragment_length = Some(all_consuming(be_u8).parse(data)?.1);
                }
                // RFC 6066, section 3: it says that the server has used the name, and no more.
                if ext.extension_type == ExtensionType::ServerName
                    && !ext.extension_data_range.is_empty()
                {
                    return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
                }
                extensions
                    .try_push(ext)
                    .map_err(|_| Err::Failure(Error::new(rest, ErrorKind::LengthValue)))?;
            }
            rest = new_rest;
        }

        Ok((
            input,
            EncryptedExtensions {
                extensions,
                srtp_profile,
                max_fragment_length,
                misplaced,
            },
        ))
    }

    #[cfg(test)]
    pub fn new(extensions: ArrayVec<Extension, 5>) -> Self {
        Self {
            extensions,
            srtp_profile: None,
            max_fragment_length: None,
            misplaced: None,
        }
    }

    /// The profile in `use_srtp`, if there is that extension. `Some(None)` if it does not have exactly one
    /// profile, or has one that we do not know (RFC 5764, section 4.1.1).
    pub fn srtp_profile(&self) -> Option<Option<SrtpProfileId>> {
        self.srtp_profile
    }

    /// The value of max_fragment_length, which can be another than the client sent (RFC 6066, section 4).
    pub fn max_fragment_length(&self) -> Option<u8> {
        self.max_fragment_length
    }

    /// Whether the server says that it has used the name that the client gave it.
    pub fn has_server_name(&self) -> bool {
        let mut extensions = self.extensions.iter();
        extensions.any(|ext| ext.extension_type == ExtensionType::ServerName)
    }

    /// The first extension that this message must not have (RFC 8446, sections 4.2 and 4.3.1).
    pub fn misplaced(&self) -> Option<ExtensionType> {
        self.misplaced
    }

    #[cfg(test)]
    pub fn serialize(&self, buf: &[u8], output: &mut Buf) {
        let mut extensions_len = 0usize;
        for ext in &self.extensions {
            let ext_data = ext.extension_data(buf);
            extensions_len += 4 + ext_data.len();
        }

        output.extend_from_slice(&(extensions_len as u16).to_be_bytes());

        for ext in &self.extensions {
            ext.serialize(buf, output);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::ExtensionType;
    use super::*;
    use crate::buffer::Buf;

    const MESSAGE: &[u8] = &[
        0x00, 0x0C, // Extensions length (12)
        0x00, 0x0A, // ExtensionType::SupportedGroups
        0x00, 0x08, // Extension data length
        0x00, 0x06, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, // Extension data
    ];

    #[test]
    fn roundtrip() {
        let (rest, parsed) = EncryptedExtensions::parse(MESSAGE, 0).unwrap();
        assert!(rest.is_empty());

        let mut serialized = Buf::new();
        parsed.serialize(MESSAGE, &mut serialized);
        assert_eq!(&*serialized, MESSAGE);
    }

    #[test]
    fn duplicate_supported_extensions_are_rejected() {
        let mut message = Vec::new();
        let count = 2;
        message.extend_from_slice(&(count as u16 * 4).to_be_bytes());
        for _ in 0..count {
            message.extend_from_slice(&ExtensionType::Cookie.as_u16().to_be_bytes());
            message.extend_from_slice(&0u16.to_be_bytes());
        }

        let result = EncryptedExtensions::parse(&message, 0);
        assert!(
            matches!(
                result,
                Err(nom::Err::Failure(error))
                    if error.code == nom::error::ErrorKind::LengthValue
            ),
            "duplicate supported extensions should fail with LengthValue"
        );
    }

    #[test]
    fn too_many_distinct_supported_extensions_are_rejected() {
        let mut extensions = Vec::new();
        for extension_type in ExtensionType::supported() {
            let data: &[u8] = match *extension_type {
                ExtensionType::SupportedVersions => &[0xfe, 0xfc],
                ExtensionType::KeyShare => &[0, 23, 0, 1, 7],
                ExtensionType::SupportedGroups => &[0, 2, 0, 23],
                ExtensionType::SignatureAlgorithms => &[0, 2, 4, 3],
                ExtensionType::SignatureAlgorithmsCert => &[0, 2, 4, 1],
                ExtensionType::UseSrtp => &[0, 2, 0, 1, 0],
                ExtensionType::Cookie => &[0, 1, 7],
                ExtensionType::ServerName => &[],
                ExtensionType::MaxFragmentLength => &[1],
                ExtensionType::ApplicationLayerProtocolNegotiation => b"\0\x02\x01a",
                _ => unreachable!(),
            };
            extensions.extend_from_slice(&extension_type.as_u16().to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(data);
        }
        let mut message = Vec::new();
        message.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        message.extend_from_slice(&extensions);

        let result = EncryptedExtensions::parse(&message, 0);
        assert!(
            matches!(
                result,
                Err(nom::Err::Failure(error))
                    if error.code == nom::error::ErrorKind::LengthValue
            ),
            "too many distinct supported extensions should fail with LengthValue"
        );
    }
}
