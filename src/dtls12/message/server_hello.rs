use super::extension::{ExtensionVec, parse_max_fragment_length};
use super::extensions::certificate_type::{SelectedTypes, parse_selected};
use super::extensions::ec_point_formats::{UNCOMPRESSED_ONLY, parse_has_uncompressed};
use super::extensions::use_srtp::{SrtpProfileId, UseSrtpExtension};
use super::{CompressionMethod, Dtls12CipherSuite, Extension, ExtensionType};
use super::{ProtocolVersion, Random, SessionId};
use crate::MaxFragmentLength;
use crate::buffer::Buf;
use crate::cached_info;
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::ops::Range;
use nom::Err;
use nom::error::{Error, ErrorKind};
use nom::{IResult, bytes::complete::take, number::complete::be_u16};

/// What our ServerHello answers to the extensions of the client. Each is only there if the client has sent its own.
pub struct Answer {
    pub certificate_types: SelectedTypes,
    /// RFC 7366: for a suite with CBC
    pub encrypt_then_mac: bool,
    /// Empty, as this is a first handshake (RFC 5746, section 3.6)
    pub renegotiation_info: bool,
    /// For a suite with a curve (RFC 8422, section 5.2)
    pub point_formats: bool,
    /// Empty, as the name of the client is in use (RFC 6066, section 3)
    pub server_name: bool,
    /// The value that the client has sent (RFC 6066, section 4)
    pub max_fragment_length: Option<MaxFragmentLength>,
    /// The data of the extension with the protocol that we have chosen (RFC 7301)
    pub protocol: Option<Vec<u8>>,
    /// Our Certificate message has only its fingerprint (RFC 7924, section 4.1)
    pub cached_info: bool,
    /// A ticket comes before our ChangeCipherSpec (RFC 5077, section 3.2)
    pub session_ticket: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub server_version: ProtocolVersion,
    pub random: Random,
    pub session_id: SessionId,
    pub cipher_suite: Dtls12CipherSuite,
    pub compression_method: CompressionMethod,
    pub extensions: Option<ExtensionVec>,
    // Receive-side values; outbound serialization uses the raw extensions above.
    srtp_profile: Option<Option<SrtpProfileId>>,
    /// Whether use_srtp has an MKI
    has_srtp_mki: bool,
    certificate_types: SelectedTypes,
    max_fragment_length: Option<u8>,
    /// Whether the uncompressed point format is in ec_point_formats, if the server sends that
    has_uncompressed: Option<bool>,
    /// Where all the extensions are, with those that we do not know
    extension_block: Range<usize>,
}

impl ServerHello {
    pub fn new(
        server_version: ProtocolVersion,
        random: Random,
        session_id: SessionId,
        cipher_suite: Dtls12CipherSuite,
        compression_method: CompressionMethod,
        extensions: Option<ExtensionVec>,
    ) -> Self {
        ServerHello {
            server_version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            extensions,
            srtp_profile: None,
            has_srtp_mki: false,
            certificate_types: SelectedTypes::default(),
            max_fragment_length: None,
            has_uncompressed: None,
            extension_block: 0..0,
        }
    }

    /// Add extensions to ServerHello using a builder-style API, mirroring ClientHello::with_extensions
    ///
    /// - Uses the provided buffer to stage extension bytes and then stores Range references
    /// - Includes UseSRTP if a profile is provided
    /// - Includes Extended Master Secret if the flag is set
    /// - Includes what `answer` has
    pub fn with_extensions(
        mut self,
        buf: &mut Buf,
        srtp_profile: Option<SrtpProfileId>,
        answer: &Answer,
    ) -> Self {
        // Clear the buffer and collect extension byte ranges
        buf.clear();

        let mut ranges: ArrayVec<
            (ExtensionType, usize, usize),
            { ExtensionType::supported().len() },
        > = ArrayVec::new();

        // UseSRTP (if negotiated)
        if let Some(pid) = srtp_profile {
            let start = buf.len();
            let ext = UseSrtpExtension::new([pid], []);
            ext.serialize(buf);
            ranges.push((ExtensionType::UseSrtp, start, buf.len()));
        }

        // Extended Master Secret (mandatory)
        let start = buf.len();
        ranges.push((ExtensionType::ExtendedMasterSecret, start, start));

        if answer.encrypt_then_mac {
            let start = buf.len();
            ranges.push((ExtensionType::EncryptThenMac, start, start));
        }

        if answer.renegotiation_info {
            let start = buf.len();
            buf.push(0); // renegotiated_connection length = 0
            ranges.push((ExtensionType::RenegotiationInfo, start, buf.len()));
        }

        if answer.point_formats {
            let start = buf.len();
            buf.extend_from_slice(&UNCOMPRESSED_ONLY);
            ranges.push((ExtensionType::EcPointFormats, start, buf.len()));
        }

        if answer.server_name {
            let start = buf.len();
            ranges.push((ExtensionType::ServerName, start, start));
        }

        if let Some(size) = answer.max_fragment_length {
            let start = buf.len();
            buf.push(size.as_u8());
            ranges.push((ExtensionType::MaxFragmentLength, start, buf.len()));
        }

        if let Some(data) = &answer.protocol {
            let start = buf.len();
            buf.extend_from_slice(data);
            let kind = ExtensionType::ApplicationLayerProtocolNegotiation;
            ranges.push((kind, start, buf.len()));
        }

        if answer.cached_info {
            let start = buf.len();
            buf.extend_from_slice(&cached_info::ANSWER);
            ranges.push((ExtensionType::CachedInfo, start, buf.len()));
        }

        if answer.session_ticket {
            let start = buf.len();
            ranges.push((ExtensionType::SessionTicket, start, start));
        }

        for (extension_type, value) in [
            (
                ExtensionType::ClientCertificateType,
                answer.certificate_types.client,
            ),
            (
                ExtensionType::ServerCertificateType,
                answer.certificate_types.server,
            ),
        ] {
            if let Some(value) = value {
                let start = buf.len();
                buf.push(value);
                ranges.push((extension_type, start, buf.len()));
            }
        }

        let mut extensions = ExtensionVec::new();
        for (t, s, e) in ranges {
            extensions.push(Extension {
                extension_type: t,
                extension_data_range: s..e,
            });
        }
        self.extensions = Some(extensions);

        self
    }

    pub fn parse(input: &[u8], base_offset: usize) -> IResult<&[u8], ServerHello> {
        let original_input = input;
        let mut srtp_profile = None;
        let mut has_srtp_mki = false;
        let mut certificate_types = SelectedTypes::default();
        let mut max_fragment_length = None;
        let mut has_uncompressed = None;
        let mut extension_block = 0..0;
        let (input, server_version) = ProtocolVersion::parse(input)?;
        let (input, random) = Random::parse(input)?;
        let (input, session_id) = SessionId::parse(input)?;
        let (input, cipher_suite) = Dtls12CipherSuite::parse(input)?;
        let (input, compression_method) = CompressionMethod::parse(input)?;

        // Parse extensions if there are any bytes left
        let (input, extensions) = if !input.is_empty() {
            // Check if we have enough bytes to read the extensions length (2 bytes)
            if input.len() < 2 {
                return Err(Err::Failure(Error::new(input, ErrorKind::Eof)));
            }
            let (input, extensions_len) = be_u16(input)?;

            // Check if we have enough bytes to read the extensions data
            if input.len() < extensions_len as usize {
                return Err(Err::Failure(Error::new(input, ErrorKind::Eof)));
            }

            if extensions_len > 0 {
                let (rest, input_ext) = take(extensions_len)(input)?;
                if !rest.is_empty() {
                    return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
                }
                let consumed_to_ext_data =
                    input_ext.as_ptr() as usize - original_input.as_ptr() as usize;
                let ext_base_offset = base_offset + consumed_to_ext_data;
                extension_block = ext_base_offset..ext_base_offset + input_ext.len();

                // Parse extensions manually to pass base_offset, filtering unknown types
                let mut extensions_vec = ExtensionVec::new();
                let mut current_input = input_ext;
                let mut current_offset = ext_base_offset;
                while !current_input.is_empty() {
                    let before_len = current_input.len();
                    let (new_rest, ext) = Extension::parse(current_input, current_offset)?;
                    let parsed_len = before_len - new_rest.len();
                    current_offset += parsed_len;
                    // Only keep supported extension types
                    if ext.extension_type.is_supported() {
                        if extensions_vec
                            .iter()
                            .any(|existing| existing.extension_type == ext.extension_type)
                        {
                            return Err(Err::Failure(Error::new(
                                current_input,
                                ErrorKind::LengthValue,
                            )));
                        }
                        let range = &ext.extension_data_range;
                        let data =
                            &original_input[range.start - base_offset..range.end - base_offset];
                        match ext.extension_type {
                            ExtensionType::UseSrtp => {
                                let (_, listed) = UseSrtpExtension::parse(data)?;
                                let is_one = data.starts_with(&[0, 2]);
                                srtp_profile =
                                    Some(listed.profiles.first().copied().filter(|_| is_one));
                                has_srtp_mki = !listed.mki.is_empty();
                            }
                            ExtensionType::EcPointFormats => {
                                has_uncompressed = Some(parse_has_uncompressed(data)?.1);
                            }
                            ExtensionType::ClientCertificateType => {
                                certificate_types.client = Some(parse_selected(data)?.1);
                            }
                            ExtensionType::ServerCertificateType => {
                                certificate_types.server = Some(parse_selected(data)?.1);
                            }
                            ExtensionType::MaxFragmentLength => {
                                max_fragment_length = Some(parse_max_fragment_length(data)?.1);
                            }
                            // As in a ClientHello: it is empty (RFC 7366, section 2).
                            ExtensionType::EncryptThenMac
                                if cfg!(feature = "cbc") && !data.is_empty() =>
                            {
                                return Err(Err::Failure(Error::new(data, ErrorKind::LengthValue)));
                            }
                            // RFC 7627, section 5.1: it is empty.
                            ExtensionType::ExtendedMasterSecret if !data.is_empty() => {
                                return Err(Err::Failure(Error::new(data, ErrorKind::LengthValue)));
                            }
                            _ => {}
                        }
                        extensions_vec.try_push(ext).map_err(|_| {
                            Err::Failure(Error::new(current_input, ErrorKind::LengthValue))
                        })?;
                    }
                    current_input = new_rest;
                }
                (rest, Some(extensions_vec))
            } else {
                (input, None)
            }
        } else {
            (input, None)
        };

        Ok((
            input,
            ServerHello {
                server_version,
                random,
                session_id,
                cipher_suite,
                compression_method,
                extensions,
                srtp_profile,
                has_srtp_mki,
                certificate_types,
                max_fragment_length,
                has_uncompressed,
                extension_block,
            },
        ))
    }

    /// The profile in `use_srtp`, if there is that extension. `Some(None)` if it does not have exactly one
    /// profile, or has one that we do not know (RFC 5764, section 4.1.1).
    pub fn srtp_profile(&self) -> Option<Option<SrtpProfileId>> {
        self.srtp_profile
    }

    /// Whether `use_srtp` has an MKI (RFC 5764, section 4.1.3).
    pub fn has_srtp_mki(&self) -> bool {
        self.has_srtp_mki
    }

    /// Whether the server leaves the uncompressed format out of its ec_point_formats, where it has to be (RFC
    /// 8422, section 5.2).
    pub fn lacks_uncompressed_points(&self) -> bool {
        self.has_uncompressed == Some(false)
    }

    /// The first extension that is not in `asked`, the types that the ClientHello had. `body` is what this
    /// hello was read from.
    pub fn unasked_extension(&self, body: &[u8], asked: &[ExtensionType]) -> Option<ExtensionType> {
        let mut rest = &body[self.extension_block.clone()];
        while let Ok((next, extension)) = Extension::parse(rest, 0) {
            if !asked.contains(&extension.extension_type) {
                return Some(extension.extension_type);
            }
            rest = next;
        }
        None
    }

    /// The value of max_fragment_length, which can be another than the client sent (RFC 6066, section 4).
    pub fn max_fragment_length(&self) -> Option<u8> {
        self.max_fragment_length
    }

    /// The certificate types of RFC 7250 that the server selected.
    pub fn certificate_types(&self) -> SelectedTypes {
        self.certificate_types
    }

    pub fn serialize(&self, source_buf: &[u8], output: &mut Buf) {
        output.extend_from_slice(&self.server_version.as_u16().to_be_bytes());
        self.random.serialize(output);
        output.push(self.session_id.len() as u8);
        output.extend_from_slice(&self.session_id);
        output.extend_from_slice(&self.cipher_suite.as_u16().to_be_bytes());
        output.push(self.compression_method.as_u8());
        if let Some(extensions) = &self.extensions {
            // Calculate total extensions length according to spec:
            // For each extension: type (2) + length (2) + data
            let mut extensions_len = 0;
            for ext in extensions.iter() {
                let ext_data = ext.extension_data(source_buf);
                extensions_len += 2 + 2 + ext_data.len();
            }

            // Write extensions length
            output.extend_from_slice(&(extensions_len as u16).to_be_bytes());

            // Write each extension
            for ext in extensions {
                ext.serialize(source_buf, output);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::buffer::Buf;

    const MESSAGE: &[u8] = &[
        0xFE, 0xFD, // ProtocolVersion::DTLS1_2
        // Random
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, //
        0x01, // SessionId length
        0xAA, // SessionId
        0xC0, 0x2B, // Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
        0x00, // CompressionMethod::Null
        0x00, 0x0C, // Extensions length (12 bytes total: 2 type + 2 length + 8 data)
        0x00, 0x0A, // ExtensionType::SupportedGroups
        0x00, 0x08, // Extension data length (8 bytes)
        0x00, 0x06, // Extension data
        0x00, 0x17, // NamedGroup::Secp256r1
        0x00, 0x18, // NamedGroup::Secp384r1
        0x00, 0x19, // NamedGroup::Secp521r1
    ];

    #[test]
    fn roundtrip() {
        // Parse the message first to get the Extension with proper ranges
        let (rest, parsed) = ServerHello::parse(MESSAGE, 0).unwrap();
        assert!(rest.is_empty());

        // Serialize and compare to MESSAGE
        let mut serialized = Buf::new();
        parsed.serialize(MESSAGE, &mut serialized);
        assert_eq!(&*serialized, MESSAGE);
    }

    #[test]
    fn session_id_too_long() {
        let mut message = MESSAGE.to_vec();
        message[34] = 0x21; // SessionId length (33, which is too long)

        let result = ServerHello::parse(&message, 0);
        assert!(result.is_err());
    }

    #[test]
    fn duplicate_supported_extensions_are_rejected() {
        for count in [2, 9] {
            let mut message = MESSAGE[..39].to_vec();
            message.extend_from_slice(&(count as u16 * 4).to_be_bytes());
            for _ in 0..count {
                message
                    .extend_from_slice(&ExtensionType::ExtendedMasterSecret.as_u16().to_be_bytes());
                message.extend_from_slice(&0u16.to_be_bytes());
            }

            let result = ServerHello::parse(&message, 0);
            assert!(
                matches!(
                    result,
                    Err(nom::Err::Failure(error))
                        if error.code == nom::error::ErrorKind::LengthValue
                ),
                "duplicate supported extensions should fail with LengthValue"
            );
        }
    }
}
