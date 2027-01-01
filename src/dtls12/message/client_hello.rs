use alloc::vec::Vec;

use super::SignatureAlgorithmsExtension;
use super::{CipherSuiteVec, CompressionMethod, CompressionMethodVec, Dtls12CipherSuite};
use super::{Cookie, Extension, ExtensionType, ProtocolVersion, Random, SessionId};
use super::{
    NamedGroupVec, SignatureAndHashAlgorithm, SignatureAndHashAlgorithmVec, SrtpProfileVec,
};
use super::{SupportedGroupsExtension, UseSrtpExtension};
use arrayvec::ArrayVec;
use nom::bytes::complete::take;
use nom::error::{Error, ErrorKind};
use nom::number::complete::{be_u8, be_u16};
use nom::{Err, IResult};

use super::OfferedTypes;
use super::extension::{
    ExtensionVec, has_renegotiation_info, has_repeated_type, parse_max_fragment_length,
};
use super::extensions::certificate_type::parse_offered;
use super::extensions::ec_point_formats::{UNCOMPRESSED_ONLY, parse_has_uncompressed};
use super::extensions::server_name::serialize_host_name;
use crate::alpn;
use crate::buffer::Buf;
use crate::own_chain::Listed;
use crate::util::many0;
use crate::{Config, SecurityError};

/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746, section 3.3).
const RENEGOTIATION_SCSV: [u8; 2] = [0x00, 0xff];

#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub client_version: ProtocolVersion,
    pub random: Random,
    pub session_id: SessionId,
    pub cookie: Cookie,
    pub cipher_suites: CipherSuiteVec,
    pub compression_methods: CompressionMethodVec,
    pub extensions: ExtensionVec,
    /// Whether TLS_EMPTY_RENEGOTIATION_INFO_SCSV is among the cipher suites (RFC 5746, section 3.3).
    has_renegotiation_scsv: bool,
    // Receive-side values; outbound serialization uses the raw extensions above.
    parsed_extensions: ParsedExtensions,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedExtensions {
    supported_groups: Option<NamedGroupVec>,
    /// Whether one of the groups is a curve of RFC 8422, also one that we do not have
    has_curve: bool,
    /// Whether the uncompressed point format is in ec_point_formats, if the client sends that
    has_uncompressed: Option<bool>,
    signature_algorithms: Option<SignatureAndHashAlgorithmVec>,
    srtp_profiles: Option<SrtpProfileVec>,
    certificate_types: OfferedTypes,
    max_fragment_length: Option<u8>,
    /// What supported_versions has in place of DTLS 1.2, if it leaves that out
    other_version: Option<ProtocolVersion>,
}

impl ClientHello {
    pub fn new(
        client_version: ProtocolVersion,
        random: Random,
        session_id: SessionId,
        cookie: Cookie,
        cipher_suites: CipherSuiteVec,
        compression_methods: CompressionMethodVec,
    ) -> Self {
        ClientHello {
            client_version,
            random,
            session_id,
            cookie,
            cipher_suites,
            compression_methods,
            extensions: ArrayVec::new(),
            has_renegotiation_scsv: false,
            parsed_extensions: ParsedExtensions::default(),
        }
    }

    /// Add all required extensions for DTLS handshake, and the `extra` ones. `ticket` is there for a client that
    /// takes session tickets.
    pub fn with_extensions(
        mut self,
        buf: &mut Buf,
        config: &Config,
        extra: &[(ExtensionType, Vec<u8>)],
        ticket: Option<&[u8]>,
    ) -> Self {
        // Clear the extension data buffer
        buf.clear();

        // First write all extension data
        let mut ranges =
            ArrayVec::<(ExtensionType, usize, usize), { ExtensionType::supported().len() }>::new();

        // The groups and the point formats only go with a suite that has a use for them (RFC 8422, section 4)
        if self.cipher_suites.iter().any(|suite| suite.has_ecc()) {
            // Add supported groups extension from config
            let mut groups = super::NamedGroupVec::new();
            for kx_group in config.kx_groups().filter(|g| g.name().is_supported()) {
                groups.push(kx_group.name());
            }
            let supported_groups = SupportedGroupsExtension { groups };
            let start_pos = buf.len();
            supported_groups.serialize(buf);
            ranges.push((ExtensionType::SupportedGroups, start_pos, buf.len()));

            let start_pos = buf.len();
            buf.extend_from_slice(&UNCOMPRESSED_ONLY);
            ranges.push((ExtensionType::EcPointFormats, start_pos, buf.len()));
        }

        // Add signature algorithms extension (required for TLS 1.2+), unless there is another for the chain
        let is_listed = extra
            .iter()
            .any(|(kind, _)| *kind == ExtensionType::SignatureAlgorithms);
        if !is_listed {
            let signature_algorithms = SignatureAlgorithmsExtension {
                supported_signature_algorithms: SignatureAndHashAlgorithm::supported_by(
                    config.crypto_provider(),
                ),
            };
            let start_pos = buf.len();
            signature_algorithms.serialize(buf);
            ranges.push((ExtensionType::SignatureAlgorithms, start_pos, buf.len()));
        }

        // Add use_srtp extension for DTLS-SRTP support
        let srtp_profiles = config.srtp_profiles();
        // It goes with certificates (RFC 5764, section 4.1).
        let has_certificates = self.cipher_suites.iter().any(|suite| !suite.is_psk());
        if !srtp_profiles.is_empty() && has_certificates {
            let use_srtp = UseSrtpExtension::new(srtp_profiles.iter().copied(), []);
            let start_pos = buf.len();
            use_srtp.serialize(buf);
            ranges.push((ExtensionType::UseSrtp, start_pos, buf.len()));
        }

        // It is empty if there is none to go on with (RFC 5077, section 3.2).
        if let Some(ticket) = ticket {
            let start_pos = buf.len();
            buf.extend_from_slice(ticket);
            ranges.push((ExtensionType::SessionTicket, start_pos, buf.len()));
        }

        let need_etm = self
            .cipher_suites
            .iter()
            .any(|suite| suite.need_encrypt_then_mac());
        if need_etm {
            // Add encrypt_then_mac extension, which is empty (RFC 7366, section 2)
            let start_pos = buf.len();
            ranges.push((ExtensionType::EncryptThenMac, start_pos, start_pos));
        }

        let start_pos = buf.len();
        ranges.push((
            ExtensionType::ExtendedMasterSecret,
            start_pos,
            start_pos, // No data at all
        ));

        // There was no handshake before this one (RFC 5746, section 3.4).
        let start_pos = buf.len();
        buf.push(0); // the length of renegotiated_connection
        ranges.push((ExtensionType::RenegotiationInfo, start_pos, buf.len()));

        for (extension_type, data) in extra {
            let start_pos = buf.len();
            buf.extend_from_slice(data);
            ranges.push((*extension_type, start_pos, buf.len()));
        }

        // One name at most (RFC 6066, section 3). That of the credentials comes first.
        let is_named = ranges
            .iter()
            .any(|(kind, ..)| *kind == ExtensionType::ServerName);
        if let Some(name) = config.server_name().filter(|_| !is_named) {
            let start_pos = buf.len();
            buf.extend_from_slice(&serialize_host_name(name));
            ranges.push((ExtensionType::ServerName, start_pos, buf.len()));
        }

        if let Some(size) = config.max_fragment_length() {
            let start_pos = buf.len();
            buf.push(size.as_u8());
            ranges.push((ExtensionType::MaxFragmentLength, start_pos, buf.len()));
        }

        let protocols = config.alpn_protocols();
        if !protocols.is_empty() {
            let start_pos = buf.len();
            let names = protocols.iter().map(Vec::as_slice);
            buf.extend_from_slice(&alpn::serialize(names));
            let kind = ExtensionType::ApplicationLayerProtocolNegotiation;
            ranges.push((kind, start_pos, buf.len()));
        }

        // Now create all extensions using ranges
        for (extension_type, start, end) in ranges {
            self.extensions.push(Extension {
                extension_type,
                extension_data_range: start..end,
            });
        }

        self
    }

    pub fn parse(input: &[u8], base_offset: usize) -> IResult<&[u8], ClientHello> {
        let original_input = input;
        let (input, client_version) = ProtocolVersion::parse(input)?;
        let (input, random) = Random::parse(input)?;
        let (input, session_id) = SessionId::parse(input)?;
        let (input, cookie) = Cookie::parse(input)?;
        let (input, cipher_suites_len) = be_u16(input)?;
        let (input, input_cipher) = take(cipher_suites_len)(input)?;
        if input_cipher.is_empty() {
            return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
        }
        // A client that has none of ours is not malformed: the server says why it refuses it.
        let (rest, cipher_suites) =
            many0(Dtls12CipherSuite::parse, Dtls12CipherSuite::is_supported)(input_cipher)?;
        if !rest.is_empty() {
            return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
        }
        let has_renegotiation_scsv = input_cipher.as_chunks().0.contains(&RENEGOTIATION_SCSV);
        let (input, compression_methods_len) = be_u8(input)?;
        let (input, input_compression) = take(compression_methods_len)(input)?;
        if input_compression.is_empty() {
            return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
        }
        // One without ours is not malformed either.
        let (rest, compression_methods) =
            many0(CompressionMethod::parse, CompressionMethod::is_supported)(input_compression)?;
        if !rest.is_empty() {
            return Err(Err::Failure(Error::new(rest, ErrorKind::LengthValue)));
        }

        // Calculate base_offset for extensions parsing
        let consumed = input.as_ptr() as usize - original_input.as_ptr() as usize;
        let extensions_base_offset = base_offset + consumed;

        // Parse extensions if there are any left
        let mut parsed_extensions = ParsedExtensions::default();
        let (remaining_input, extensions) =
            Self::parse_extensions(input, extensions_base_offset, &mut parsed_extensions)?;

        Ok((
            remaining_input,
            ClientHello {
                client_version,
                random,
                session_id,
                cookie,
                cipher_suites,
                compression_methods,
                extensions,
                has_renegotiation_scsv,
                parsed_extensions,
            },
        ))
    }

    /// Parse extensions from the input, filtering to only known extension types
    fn parse_extensions<'a>(
        input: &'a [u8],
        base_offset: usize,
        parsed: &mut ParsedExtensions,
    ) -> IResult<&'a [u8], ExtensionVec> {
        let mut extensions = ArrayVec::new();

        // Early return if input is empty
        if input.is_empty() {
            return Ok((input, extensions));
        }

        let original_input = input;

        // Parse extensions length
        let (remaining, extensions_len) = be_u16(input)?;

        // Early return if extensions length is 0
        if extensions_len == 0 {
            return Ok((remaining, extensions));
        }

        // Take the extensions data
        let (remaining, extensions_data) = take(extensions_len)(remaining)?;

        // Calculate base_offset for extension data
        let consumed = extensions_data.as_ptr() as usize - original_input.as_ptr() as usize;
        let data_base_offset = base_offset + consumed;

        // RFC 5246, section 7.4.1.4. Here it is also about those that we do not know.
        if has_repeated_type(extensions_data) {
            return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
        }

        // Parse individual extensions, filtering to only known types
        let mut extensions_rest = extensions_data;
        let mut current_offset = data_base_offset;
        while !extensions_rest.is_empty() {
            let before_len = extensions_rest.len();
            let (rest, extension) = Extension::parse(extensions_rest, current_offset)?;
            let parsed_len = before_len - rest.len();
            current_offset += parsed_len;

            // Only keep supported extension types
            if extension.extension_type.is_supported() {
                // Parse payloads once, retaining the values used by the server.
                // Ranges are absolute, while this input starts at base_offset.
                let range = &extension.extension_data_range;
                let data = &original_input[range.start - base_offset..range.end - base_offset];
                match extension.extension_type {
                    ExtensionType::SupportedVersions => {
                        parsed.other_version = other_version(data);
                    }
                    ExtensionType::SupportedGroups => {
                        parsed.supported_groups =
                            Some(SupportedGroupsExtension::parse(data)?.1.groups);
                        parsed.has_curve = data[2..].as_chunks().0.iter().any(is_curve);
                    }
                    ExtensionType::SignatureAlgorithms => {
                        parsed.signature_algorithms = Some(
                            SignatureAlgorithmsExtension::parse(data)?
                                .1
                                .supported_signature_algorithms,
                        );
                    }
                    ExtensionType::SignatureAlgorithmsCert => {
                        SignatureAlgorithmsExtension::parse(data)?;
                    }
                    ExtensionType::UseSrtp => {
                        parsed.srtp_profiles = Some(UseSrtpExtension::parse(data)?.1.profiles);
                    }
                    ExtensionType::EcPointFormats => {
                        parsed.has_uncompressed = Some(parse_has_uncompressed(data)?.1);
                    }
                    ExtensionType::ClientCertificateType => {
                        parsed.certificate_types.client = Some(parse_offered(data)?.1);
                    }
                    ExtensionType::ServerCertificateType => {
                        parsed.certificate_types.server = Some(parse_offered(data)?.1);
                    }
                    ExtensionType::MaxFragmentLength => {
                        parsed.max_fragment_length = Some(parse_max_fragment_length(data)?.1);
                    }
                    // RFC 7366, section 2: it is empty. If it is not, going on without it would
                    // be the weaker choice for a suite with CBC.
                    ExtensionType::EncryptThenMac if cfg!(feature = "cbc") && !data.is_empty() => {
                        return Err(Err::Failure(Error::new(data, ErrorKind::LengthValue)));
                    }
                    // RFC 7627, section 5.1: it is empty.
                    ExtensionType::ExtendedMasterSecret if !data.is_empty() => {
                        return Err(Err::Failure(Error::new(data, ErrorKind::LengthValue)));
                    }
                    _ => {}
                }
                extensions.try_push(extension).map_err(|_| {
                    Err::Failure(Error::new(extensions_rest, ErrorKind::LengthValue))
                })?;
            }
            extensions_rest = rest;
        }

        Ok((remaining, extensions))
    }

    /// Whether the ServerHello has to have `renegotiation_info`. `body` is what this hello was read from.
    pub fn asks_for_renegotiation_info(&self, body: &[u8]) -> Result<bool, crate::Error> {
        // The value alone is as good as an empty extension (RFC 5746, section 3.6).
        Ok(has_renegotiation_info(&self.extensions, body)? || self.has_renegotiation_scsv)
    }

    pub fn supported_groups(&self) -> Option<&NamedGroupVec> {
        self.parsed_extensions.supported_groups.as_ref()
    }

    /// Whether the client has sent ec_point_formats.
    pub fn has_point_formats(&self) -> bool {
        self.parsed_extensions.has_uncompressed.is_some()
    }

    /// Whether the client names a curve and leaves out the point format that every curve has. The handshake
    /// then has to end, whatever the cipher suite (RFC 8422, section 5.1.2).
    pub fn lacks_uncompressed_points(&self) -> bool {
        let parsed = &self.parsed_extensions;
        parsed.has_curve && parsed.has_uncompressed == Some(false)
    }

    /// Whether the client can read the points of our curves. One without ec_point_formats says nothing of it, and
    /// takes any (RFC 8422, sections 4 and 5.1).
    pub fn takes_uncompressed_points(&self) -> bool {
        self.parsed_extensions.has_uncompressed != Some(false)
    }

    pub fn signature_algorithms(&self) -> Option<&SignatureAndHashAlgorithmVec> {
        self.parsed_extensions.signature_algorithms.as_ref()
    }

    /// What the client takes in a chain, as it came (RFC 8446, section 4.2.3). `body` is what this hello was
    /// read from.
    pub fn listed_for_chain<'a>(&self, body: &'a [u8]) -> Option<Listed<'a>> {
        let find = |kind| {
            self.extensions
                .iter()
                .find(|ext| ext.extension_type == kind)
        };
        let listed = find(ExtensionType::SignatureAlgorithmsCert);
        let listed = listed.or_else(|| find(ExtensionType::SignatureAlgorithms))?;
        // Behind the length of the list
        Some(listed.extension_data(body)[2..].as_chunks().0)
    }

    pub fn srtp_profiles(&self) -> Option<&SrtpProfileVec> {
        self.parsed_extensions.srtp_profiles.as_ref()
    }

    /// The value of max_fragment_length, which can be one that there is not (RFC 6066, section 4).
    pub fn max_fragment_length(&self) -> Option<u8> {
        self.parsed_extensions.max_fragment_length
    }

    /// The certificate types of RFC 7250 that the client offers.
    pub fn certificate_types(&self) -> &OfferedTypes {
        &self.parsed_extensions.certificate_types
    }

    /// Why no server of DTLS 1.2 can take this, whatever it is set to.
    pub fn refusal(&self) -> Option<SecurityError> {
        if let Some(version) = self.version_without_dtls12() {
            return Some(SecurityError::UnsupportedClientVersion(version));
        }
        // The list must have it (RFC 5246, section 7.4.1.2). That names no alert, so `illegal_parameter` is
        // our choice.
        let has_null = self.compression_methods.contains(&CompressionMethod::Null);
        (!has_null).then_some(SecurityError::UnsupportedClientCompression)
    }

    /// The version that the client offers if it does not have DTLS 1.2. One that offers a higher version
    /// takes 1.2 too (RFC 5246, appendix E.1). One with DTLS 1.3 has its versions in an extension, where
    /// 1.2 may be missing (RFC 9147, section 5.3).
    fn version_without_dtls12(&self) -> Option<ProtocolVersion> {
        // The numbers go down.
        if self.client_version.as_u16() > ProtocolVersion::DTLS1_2.as_u16() {
            return Some(self.client_version);
        }
        self.parsed_extensions.other_version
    }

    pub fn serialize(&self, source_buf: &[u8], output: &mut Buf) {
        output.extend_from_slice(&self.client_version.as_u16().to_be_bytes());
        self.random.serialize(output);
        output.push(self.session_id.len() as u8);
        output.extend_from_slice(&self.session_id);
        output.push(self.cookie.len() as u8);
        output.extend_from_slice(&self.cookie);
        output.extend_from_slice(&(self.cipher_suites.len() as u16 * 2).to_be_bytes());
        for suite in &self.cipher_suites {
            output.extend_from_slice(&suite.as_u16().to_be_bytes());
        }
        output.push(self.compression_methods.len() as u8);
        for method in &self.compression_methods {
            output.push(method.as_u8());
        }

        // Add extensions if any
        if !self.extensions.is_empty() {
            // First calculate total extensions length
            let mut extensions_len = 0;
            for ext in &self.extensions {
                // Extension type (2) + Extension length (2) + Extension data
                let ext_data = ext.extension_data(source_buf);
                extensions_len += 4 + ext_data.len();
            }

            // Write extensions length
            output.extend_from_slice(&(extensions_len as u16).to_be_bytes());

            // Write each extension
            for ext in &self.extensions {
                ext.serialize(source_buf, output);
            }
        }
    }
}

/// Whether this group is one of the curves of RFC 8422, section 5.1.1.
fn is_curve(group: &[u8; 2]) -> bool {
    matches!(u16::from_be_bytes(*group), 23..=25 | 29 | 30)
}

/// The version that this supported_versions extension has (RFC 8446, section 4.2.1) if DTLS 1.2 is not
/// in it: the first that we know, as the client likes that best, and 0 if it has none at all. `None`
/// also if it is malformed. Like the others of DTLS 1.3 it is then ignored.
fn other_version(data: &[u8]) -> Option<ProtocolVersion> {
    let (length, versions) = data.split_first()?;
    let versions = versions.get(..usize::from(*length))?;
    let (versions, _) = versions.as_chunks();
    let mut versions = versions
        .iter()
        .map(|version| ProtocolVersion::from_u16(u16::from_be_bytes(*version)));
    let first = versions.clone().next();
    if versions
        .clone()
        .any(|version| version == ProtocolVersion::DTLS1_2)
    {
        return None;
    }
    versions
        .find(|version| !version.is_unknown())
        .or(first)
        .or(Some(ProtocolVersion::from_u16(0)))
}

#[cfg(test)]
mod tests {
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
        0x01, // Cookie length
        0xBB, // Cookie
        0x00, 0x04, // Dtls12CipherSuites length
        0xC0, 0x2B, // Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
        0xC0, 0x2C, // Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384
        0x01, // CompressionMethods length
        0x00, // CompressionMethod::Null
    ];

    #[test]
    fn roundtrip() {
        let random = Random::parse(&MESSAGE[2..34]).unwrap().1;
        let session_id = SessionId::try_new(&[0xAA]).unwrap();
        let cookie = Cookie::try_new(&[0xBB]).unwrap();
        let mut cipher_suites = ArrayVec::new();
        cipher_suites.push(Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256);
        cipher_suites.push(Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384);
        let mut compression_methods = ArrayVec::new();
        compression_methods.push(CompressionMethod::Null);

        let client_hello = ClientHello::new(
            ProtocolVersion::DTLS1_2,
            random,
            session_id,
            cookie,
            cipher_suites,
            compression_methods,
        );

        // Serialize and compare to MESSAGE
        let mut serialized = Buf::new();
        client_hello.serialize(&[], &mut serialized);
        assert_eq!(&*serialized, MESSAGE);

        // Parse and compare with original
        let (rest, parsed) = ClientHello::parse(&serialized, 0).unwrap();
        assert_eq!(parsed, client_hello);

        assert!(rest.is_empty());
    }

    #[test]
    fn session_id_too_long() {
        let mut message = MESSAGE.to_vec();
        message[34] = 0x21; // SessionId length (33, which is too long)

        let result = ClientHello::parse(&message, 0);
        assert!(result.is_err());
    }

    #[test]
    fn cookie_too_long() {
        let mut message = MESSAGE.to_vec();
        message[36] = 0xFF; // Cookie length (255, which is too long)

        let result = ClientHello::parse(&message, 0);
        assert!(result.is_err());
    }

    #[test]
    fn duplicate_supported_extensions_are_rejected() {
        for count in [2, ExtensionType::supported().len() + 1] {
            let mut message = MESSAGE.to_vec();
            message.extend_from_slice(&(count as u16 * 4).to_be_bytes());
            for _ in 0..count {
                message
                    .extend_from_slice(&ExtensionType::ExtendedMasterSecret.as_u16().to_be_bytes());
                message.extend_from_slice(&0u16.to_be_bytes());
            }

            let result = ClientHello::parse(&message, 0);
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
