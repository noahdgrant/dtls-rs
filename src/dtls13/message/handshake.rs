use core::fmt;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{Certificate, CertificateRequest, CertificateVerify, ClientHello, Dtls13CipherSuite};
use super::{EncryptedExtensions, Finished, ServerHello};
use crate::buffer::Buf;
use arrayvec::ArrayVec;
use nom::Err;
use nom::IResult;
use nom::bytes::complete::take;
use nom::error::{Error, ErrorKind};
use nom::number::complete::be_u8;
use nom::number::complete::{be_u16, be_u24};

// Defensive stack cap over flattened handshake fragments selected for one
// defragmentation attempt. This intentionally does not mirror the receive
// queue's record-count cap; exceeding 50 fragments for one handshake implies
// pathologically tiny records and is treated as invalid input.
const MAX_DEFRAGMENT_HANDSHAKES: usize = 50;

#[derive(Debug, PartialEq, Eq, Default, Clone, Copy)]
pub struct Header {
    pub msg_type: MessageType,
    pub length: u32,
    pub message_seq: u16,
    pub fragment_offset: u32,
    pub fragment_length: u32,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Handshake {
    pub header: Header,
    pub body: Body,
}

impl Handshake {
    #[cfg(test)]
    pub fn new(
        msg_type: MessageType,
        length: u32,
        message_seq: u16,
        fragment_offset: u32,
        fragment_length: u32,
        body: Body,
    ) -> Self {
        Handshake {
            header: Header {
                msg_type,
                length,
                message_seq,
                fragment_offset,
                fragment_length,
            },
            body,
        }
    }

    pub fn parse_header(input: &[u8]) -> IResult<&[u8], Header> {
        let (input, msg_type) = MessageType::parse(input)?;
        let (input, length) = be_u24(input)?;
        let (input, message_seq) = be_u16(input)?;
        let (input, fragment_offset) = be_u24(input)?;
        let (input, fragment_length) = be_u24(input)?;

        Ok((
            input,
            Header {
                msg_type,
                length,
                message_seq,
                fragment_offset,
                fragment_length,
            },
        ))
    }

    #[cfg(test)]
    pub fn parse(
        input: &[u8],
        base_offset: usize,
        c: Option<Dtls13CipherSuite>,
    ) -> IResult<&[u8], Handshake> {
        let original_input = input;
        let (input, header) = Self::parse_header(input)?;

        let is_fragment = header.fragment_offset > 0 || header.fragment_length < header.length;
        if is_fragment {
            return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
        }

        let (input, body_bytes) = take(header.length as usize)(input)?;
        // Calculate base_offset for body parsing
        let consumed = body_bytes.as_ptr() as usize - original_input.as_ptr() as usize;
        let body_base_offset = base_offset + consumed;
        let (_, body) = Body::parse(body_bytes, body_base_offset, header.msg_type, c)?;

        Ok((input, Handshake { header, body }))
    }

    pub fn serialize(&self, source_buf: &[u8], output: &mut Buf) {
        output.push(self.header.msg_type.as_u8());
        output.extend_from_slice(&self.header.length.to_be_bytes()[1..]);
        output.extend_from_slice(&self.header.message_seq.to_be_bytes());
        output.extend_from_slice(&self.header.fragment_offset.to_be_bytes()[1..]);
        output.extend_from_slice(&self.header.fragment_length.to_be_bytes()[1..]);
        self.body.serialize(source_buf, output);
    }

    #[allow(private_interfaces)]
    pub fn defragment<'b>(
        iter: impl Iterator<Item = (&'b HandshakeFragment, &'b [u8])>,
        buffer: &mut Buf,
        cipher_suite: Option<Dtls13CipherSuite>,
        transcript: Option<&mut Buf>,
    ) -> Result<Handshake, crate::InternalError> {
        Self::defragment_with_options(iter, buffer, cipher_suite, transcript, false)
    }

    pub(crate) fn defragment_allow_unknown_client_hello_suites<'b>(
        iter: impl Iterator<Item = (&'b HandshakeFragment, &'b [u8])>,
        buffer: &mut Buf,
        cipher_suite: Option<Dtls13CipherSuite>,
        transcript: Option<&mut Buf>,
    ) -> Result<Handshake, crate::InternalError> {
        Self::defragment_with_options(iter, buffer, cipher_suite, transcript, true)
    }

    fn defragment_with_options<'b>(
        mut iter: impl Iterator<Item = (&'b HandshakeFragment, &'b [u8])>,
        buffer: &mut Buf,
        cipher_suite: Option<Dtls13CipherSuite>,
        transcript: Option<&mut Buf>,
        allow_unknown_client_hello_suites: bool,
    ) -> Result<Handshake, crate::InternalError> {
        buffer.clear();

        // Invariant is upheld by the caller.
        let (first_handshake, first_buffer) = iter.next().unwrap();

        let mut handled = ArrayVec::<&HandshakeFragment, MAX_DEFRAGMENT_HANDSHAKES>::new();
        handled
            .try_push(first_handshake)
            .map_err(|_| crate::InternalError::too_many_records())?;
        // The caller has seen that all of the message is there, so its length is
        // not just a claim.
        buffer.reserve_exact(first_handshake.header.length as usize);
        buffer.extend_from_slice(first_handshake.body(first_buffer));

        let mut assembled_end =
            first_handshake.header.fragment_offset + first_handshake.header.fragment_length;

        for (handshake, source_buf) in iter {
            if handshake.header.msg_type != first_handshake.header.msg_type
                || handshake.header.message_seq != first_handshake.header.message_seq
            {
                break;
            }

            handled
                .try_push(handshake)
                .map_err(|_| crate::InternalError::too_many_records())?;

            // Handle overlapping fragment data: skip bytes already assembled
            let frag_start = handshake.header.fragment_offset as usize;
            let frag_len = handshake.header.fragment_length as usize;
            let skip = (assembled_end as usize).saturating_sub(frag_start);
            if skip < frag_len {
                buffer.extend_from_slice(&handshake.body(source_buf)[skip..]);
            }
            let end = handshake.header.fragment_offset + handshake.header.fragment_length;
            if end > assembled_end {
                assembled_end = end;
            }
        }

        if buffer.len() != first_handshake.header.length as usize {
            debug!("Defragmentation failed. Fragment length mismatch");
            return Err(crate::InternalError::parse_incomplete());
        }

        let handshake = Self::from_body(
            first_handshake.header.msg_type,
            first_handshake.header.message_seq,
            buffer,
            cipher_suite,
            allow_unknown_client_hello_suites,
        );
        let handshake = match handshake {
            Ok(handshake) => handshake,
            Err(error) => {
                mark_handled(handled);
                return Err(error);
            }
        };

        mark_handled(handled);

        // If transcript is provided, write the TLS 1.3-style header + body after parsing succeeds.
        // Per RFC 9147 Section 5.2, the transcript uses msg_type(1) + length(3)
        // WITHOUT the DTLS-specific message_seq, fragment_offset, fragment_length.
        if let Some(transcript) = transcript {
            transcript.reserve_exact(4 + buffer.len());
            transcript.push(first_handshake.header.msg_type.as_u8());
            transcript.extend_from_slice(&first_handshake.header.length.to_be_bytes()[1..]);
            transcript.extend_from_slice(&buffer[..first_handshake.header.length as usize]);
        }

        Ok(handshake)
    }

    /// A whole message of the peer, from its type, number and body. What it has is a range in `body`.
    ///
    /// All that can be wrong with the form of a message shows here, also in its extensions. So one that
    /// this refuses can be dropped as if it never came: no state and no transcript knows of it. What a
    /// message says is for the states.
    ///
    /// `any_cipher_suites` takes a ClientHello also if we have none of its cipher suites.
    #[allow(private_interfaces)]
    pub fn from_body(
        msg_type: MessageType,
        message_seq: u16,
        body: &[u8],
        cipher_suite: Option<Dtls13CipherSuite>,
        any_cipher_suites: bool,
    ) -> Result<Handshake, crate::InternalError> {
        let (rest, parsed) =
            Body::parse_with_options(body, 0, msg_type, cipher_suite, any_cipher_suites)?;
        if !rest.is_empty() && msg_type.rejects_trailing_body_bytes() {
            debug!("{msg_type:?} with {} bytes after its end", rest.len());
            return Err(crate::InternalError::parse_incomplete());
        }
        Ok(Handshake {
            header: Header {
                msg_type,
                length: body.len() as u32,
                message_seq,
                fragment_offset: 0,
                fragment_length: body.len() as u32,
            },
            body: parsed,
        })
    }
}

/// A received piece of a handshake message, before reassembly.
///
/// Received pieces wait in the queue, where anyone can put them before the
/// handshake has keys. So this has no room for a parsed [`Body`], which takes
/// hundreds of bytes: the piece itself stays in the buffer of its record.
#[derive(Debug)]
pub struct HandshakeFragment {
    pub header: Header,
    /// Where the piece starts in the buffer of its record.
    start: u32,
    handled: AtomicBool,
}

impl HandshakeFragment {
    #[cfg(test)]
    pub fn new(
        msg_type: MessageType,
        length: u32,
        message_seq: u16,
        fragment_offset: u32,
        fragment_length: u32,
        start: usize,
    ) -> Self {
        HandshakeFragment {
            header: Header {
                msg_type,
                length,
                message_seq,
                fragment_offset,
                fragment_length,
            },
            start: start as u32,
            handled: AtomicBool::new(false),
        }
    }

    /// Parse the next piece in a record, where `base_offset` is the position
    /// of `input` in the buffer of the record.
    pub fn parse(input: &[u8], base_offset: usize) -> IResult<&[u8], HandshakeFragment> {
        let original_input = input;
        let (input, header) = Handshake::parse_header(input)?;

        let fragment_end = header.fragment_offset + header.fragment_length;
        let fragment_out_of_bounds = fragment_end > header.length;
        let empty_client_hello_fragment =
            header.msg_type == MessageType::ClientHello && header.fragment_length == 0;

        if fragment_out_of_bounds || empty_client_hello_fragment {
            return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
        }

        let start = base_offset + (original_input.len() - input.len());
        let (input, _) = take(header.fragment_length as usize)(input)?;

        Ok((
            input,
            HandshakeFragment {
                header,
                // A record is at most 64 KiB, so this fits.
                start: start as u32,
                handled: AtomicBool::new(false),
            },
        ))
    }

    /// The piece of the message, where `source_buf` is the buffer of the record.
    pub fn body<'a>(&self, source_buf: &'a [u8]) -> &'a [u8] {
        let start = self.start as usize;
        &source_buf[start..start + self.header.fragment_length as usize]
    }

    // These handshakes trigger a resend of the entire flight when detected as
    // duplicates.
    pub fn dupe_triggers_resend(&self) -> Option<u16> {
        // Only trigger on the first fragment of a handshake message to avoid
        // multiple resends caused by fragmented duplicates of the same message.
        if self.header.fragment_offset != 0 {
            return None;
        }

        let qualifies = matches!(
            self.header.msg_type,
            MessageType::ClientHello // flight 1
                | MessageType::Finished // client final flight
        );

        qualifies.then_some(self.header.message_seq)
    }

    pub fn is_handled(&self) -> bool {
        self.handled.load(Ordering::Relaxed)
    }

    pub fn set_handled(&self) {
        self.handled.store(true, Ordering::Relaxed);
    }
}

fn mark_handled(handled: ArrayVec<&HandshakeFragment, MAX_DEFRAGMENT_HANDSHAKES>) {
    for handshake in handled {
        handshake.set_handled();
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct MessageType(u8);

#[allow(non_upper_case_globals)]
impl MessageType {
    pub const ClientHello: Self = Self(1);
    pub const ServerHello: Self = Self(2);
    pub const NewSessionTicket: Self = Self(4);
    pub const EncryptedExtensions: Self = Self(8);
    pub const Certificate: Self = Self(11);
    pub const CertificateRequest: Self = Self(13);
    pub const CertificateVerify: Self = Self(15);
    pub const Finished: Self = Self(20);
    pub const KeyUpdate: Self = Self(24);

    pub const fn from_u8(value: u8) -> Self {
        Self(value)
    }

    pub const fn as_u8(&self) -> u8 {
        self.0
    }

    const fn is_unknown(&self) -> bool {
        !matches!(*self, Self(1..=2 | 4 | 8 | 11 | 13 | 15 | 20 | 24))
    }

    const fn rejects_trailing_body_bytes(&self) -> bool {
        // Tickets are opaque because session resumption is not supported.
        !self.is_unknown() && !matches!(*self, Self::NewSessionTicket)
    }

    pub fn parse(input: &[u8]) -> IResult<&[u8], MessageType> {
        let (input, byte) = be_u8(input)?;
        Ok((input, Self::from_u8(byte)))
    }
}

impl fmt::Debug for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_unknown() {
            return f.debug_tuple("Unknown").field(&self.0).finish();
        }

        let name = match *self {
            MessageType::ClientHello => "ClientHello",
            MessageType::ServerHello => "ServerHello",
            MessageType::NewSessionTicket => "NewSessionTicket",
            MessageType::EncryptedExtensions => "EncryptedExtensions",
            MessageType::Certificate => "Certificate",
            MessageType::CertificateRequest => "CertificateRequest",
            MessageType::CertificateVerify => "CertificateVerify",
            MessageType::Finished => "Finished",
            MessageType::KeyUpdate => "KeyUpdate",
            _ => unreachable!("known DTLS 1.3 handshake message type missing Debug label"),
        };

        f.write_str(name)
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    EncryptedExtensions(EncryptedExtensions),
    Certificate(Certificate),
    CertificateRequest(CertificateRequest),
    CertificateVerify(CertificateVerify),
    Finished(Finished),
    KeyUpdate(KeyUpdateRequest),
    Unknown(u8),
    Fragment(Range<usize>),
}

/// RFC 8446 Section 4.6.3 KeyUpdate request type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUpdateRequest {
    /// Peer does not need to respond with its own KeyUpdate.
    UpdateNotRequested = 0,
    /// Peer MUST respond with its own KeyUpdate (update_not_requested).
    UpdateRequested = 1,
}

impl KeyUpdateRequest {
    /// Parse from a single byte.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(KeyUpdateRequest::UpdateNotRequested),
            1 => Some(KeyUpdateRequest::UpdateRequested),
            _ => None,
        }
    }

    /// Serialize to a single byte.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::Unknown(0)
    }
}

impl Body {
    #[cfg(test)]
    pub fn parse(
        input: &[u8],
        base_offset: usize,
        m: MessageType,
        c: Option<Dtls13CipherSuite>,
    ) -> IResult<&[u8], Body> {
        Self::parse_with_options(input, base_offset, m, c, false)
    }

    fn parse_with_options(
        input: &[u8],
        base_offset: usize,
        m: MessageType,
        c: Option<Dtls13CipherSuite>,
        allow_unknown_client_hello_suites: bool,
    ) -> IResult<&[u8], Body> {
        match m {
            MessageType::ClientHello => {
                let (input, client_hello) = if allow_unknown_client_hello_suites {
                    ClientHello::parse_allow_unknown_suites(input, base_offset)?
                } else {
                    ClientHello::parse(input, base_offset)?
                };
                Ok((input, Body::ClientHello(client_hello)))
            }
            MessageType::ServerHello => {
                let (input, server_hello) = ServerHello::parse(input, base_offset)?;
                Ok((input, Body::ServerHello(server_hello)))
            }
            MessageType::EncryptedExtensions => {
                let (input, ee) = EncryptedExtensions::parse(input, base_offset)?;
                Ok((input, Body::EncryptedExtensions(ee)))
            }
            MessageType::Certificate => {
                let (input, certificate) = Certificate::parse(input, base_offset)?;
                Ok((input, Body::Certificate(certificate)))
            }
            MessageType::CertificateRequest => {
                let (input, request) = CertificateRequest::parse(input, base_offset)?;
                Ok((input, Body::CertificateRequest(request)))
            }
            MessageType::CertificateVerify => {
                let (input, cv) = CertificateVerify::parse(input, base_offset)?;
                Ok((input, Body::CertificateVerify(cv)))
            }
            MessageType::Finished => {
                let cipher_suite =
                    c.ok_or_else(|| Err::Failure(Error::new(input, ErrorKind::Fail)))?;
                let (input, finished) = Finished::parse(input, cipher_suite)?;
                Ok((input, Body::Finished(finished)))
            }
            MessageType::KeyUpdate => {
                let (input, byte) = be_u8(input)?;
                if !input.is_empty() {
                    return Err(Err::Failure(Error::new(input, ErrorKind::LengthValue)));
                }
                let request = KeyUpdateRequest::from_u8(byte)
                    .ok_or_else(|| Err::Failure(Error::new(input, ErrorKind::Fail)))?;
                Ok((input, Body::KeyUpdate(request)))
            }
            _ => Ok((input, Body::Unknown(m.as_u8()))),
        }
    }

    pub fn serialize(&self, source_buf: &[u8], output: &mut Buf) {
        match self {
            Body::ClientHello(client_hello) => {
                client_hello.serialize(source_buf, output);
            }
            Body::ServerHello(server_hello) => {
                server_hello.serialize(source_buf, output);
            }
            Body::EncryptedExtensions(ee) => {
                ee.serialize(source_buf, output);
            }
            Body::Certificate(certificate) => {
                certificate.serialize(source_buf, output);
            }
            Body::CertificateRequest(request) => request.serialize(source_buf, output),
            Body::CertificateVerify(cv) => {
                cv.serialize(source_buf, output);
            }
            Body::Finished(finished) => {
                finished.serialize(source_buf, output);
            }
            Body::KeyUpdate(request) => {
                output.push(request.as_u8());
            }
            Body::Unknown(value) => {
                output.push(*value);
            }
            Body::Fragment(range) => {
                output.extend_from_slice(&source_buf[range.clone()]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use arrayvec::ArrayVec;

    use super::*;

    use crate::buffer::Buf;
    use crate::dtls13::message::{CompressionMethod, Cookie, Dtls13CipherSuite};
    use crate::dtls13::message::{ProtocolVersion, Random, SessionId};

    const MESSAGE: &[u8] = &[
        0x01, // MessageType::ClientHello
        0x00, 0x00, 0x2E, // length
        0x00, 0x00, // message_seq
        0x00, 0x00, 0x00, // fragment_offset
        0x00, 0x00, 0x2E, // fragment_length
        // ClientHello
        0xFE, 0xFD, // ProtocolVersion::DTLS1_2 (legacy)
        // Random
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, //
        0x01, // SessionId length
        0xAA, // SessionId
        0x01, // Cookie length
        0xBB, // Cookie
        0x00, 0x04, // CipherSuites length
        0x13, 0x01, // AES_128_GCM_SHA256
        0x13, 0x02, // AES_256_GCM_SHA384
        0x01, // CompressionMethods length
        0x00, // Null
    ];

    fn check_body(kind: MessageType, body: &[u8], accepted: bool) {
        let mut source = vec![0; 7];
        source.extend_from_slice(body);
        let parsed = Body::parse(&source[7..], 7, kind, None);
        assert_eq!(parsed.is_ok(), accepted, "{kind:?}: {body:02x?}");
        if let Ok((rest, parsed)) = parsed {
            assert!(rest.is_empty());
            let mut serialized = Buf::new();
            parsed.serialize(&source, &mut serialized);
            assert_eq!(&*serialized, body);
        }
        if accepted {
            match Body::parse(&source[7..], 7, kind, None)
                .expect("valid body")
                .1
            {
                Body::CertificateRequest(request) => {
                    assert_eq!(request.context(&source), &body[1..1 + body[0] as usize]);
                }
                Body::ServerHello(hello) => {
                    if let Some(share) = hello.key_share() {
                        assert_eq!(share.entry.key_exchange(&source), &[7]);
                    }
                }
                _ => {}
            }
        }
        let whole = Handshake::from_body(kind, 0, body, None, false);
        assert_eq!(whole.is_ok(), accepted, "{kind:?}: {body:02x?}");
    }

    #[test]
    fn empty_groups_are_refused_with_the_body() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 10, &[0, 0]);
        check_body(MessageType::ClientHello, &body, false);
    }

    #[test]
    fn empty_srtp_are_refused_with_the_body() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 14, &[0, 0, 0]);
        check_body(MessageType::ClientHello, &body, false);
    }

    #[test]
    fn an_empty_key_exchange_is_refused_with_the_body() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 51, &[0, 4, 0, 29, 0, 0]);
        check_body(MessageType::ClientHello, &body, false);
    }

    #[test]
    fn an_empty_server_key_exchange_is_refused_with_the_body() {
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0x13, 1, 0]);
        append_extension(&mut body, 51, &[0, 29, 0, 0]);
        check_body(MessageType::ServerHello, &body, false);
    }

    #[test]
    fn nonempty_unknown_extension_vectors_remain_structurally_valid() {
        for (kind, payload) in [(10, &[0, 2, 0xff, 0xff][..]), (14, &[0, 2, 0xff, 0xff, 0])] {
            let mut body = MESSAGE[12..].to_vec();
            append_extension(&mut body, kind, payload);
            check_body(MessageType::ClientHello, &body, true);
        }
    }

    #[test]
    fn empty_client_shares_remains_structurally_valid() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 51, &[0, 0]);
        check_body(MessageType::ClientHello, &body, true);
    }

    fn append_extension(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        body.extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        body.extend_from_slice(payload);
    }

    #[test]
    fn server_extensions_are_read_with_the_body() {
        let hrr_random = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
            0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
            0xC8, 0xA8, 0x33, 0x9C,
        ];
        let cases: &[(bool, u16, &[u8])] = &[
            (false, 43, &[0xfe, 0xfc]),
            (false, 51, &[0, 23, 0, 1, 7]),
            (true, 43, &[0xfe, 0xfc]),
            (true, 51, &[0, 23]),
            (true, 44, &[0, 1, 7]),
        ];
        for &(retry, extension, payload) in cases {
            for len in 0..=payload.len() {
                let mut hello = vec![0xfe, 0xfd];
                hello.extend_from_slice(if retry { &hrr_random } else { &[0; 32] });
                hello.extend_from_slice(&[0, 0x13, 1, 0]);
                append_extension(&mut hello, extension, &payload[..len]);
                check_body(MessageType::ServerHello, &hello, len == payload.len());
            }
        }
        let srtp = [0, 2, 0, 1, 0];
        for len in 0..=srtp.len() {
            let mut body = Vec::new();
            append_extension(&mut body, 14, &srtp[..len]);
            check_body(MessageType::EncryptedExtensions, &body, len == srtp.len());
        }
    }

    #[test]
    fn a_certificate_request_is_read_with_the_body() {
        for body in [&[0, 0, 0][..], &[0, 0, 1, 0], &[0, 0, 4, 0, 13, 0, 1]] {
            check_body(MessageType::CertificateRequest, body, false);
        }
        for (extension, payload) in [
            (13, &[0, 1, 4][..]),
            (47, &[0, 2, 0, 0]),
            (47, &[0, 3, 0, 2, 7]),
        ] {
            let mut body = vec![0];
            append_extension(&mut body, extension, payload);
            check_body(MessageType::CertificateRequest, &body, false);
        }
        let cases: &[(u16, &[u8])] = &[(13, &[0, 2, 4, 3]), (47, &[0, 3, 0, 1, 7]), (0xffff, &[7])];
        for &(extension, payload) in cases {
            let mut body = vec![2, 0xaa, 0xbb];
            append_extension(&mut body, extension, payload);
            check_body(MessageType::CertificateRequest, &body, true);
            for len in 0..body.len() {
                check_body(MessageType::CertificateRequest, &body[..len], false);
            }
            body.push(0);
            check_body(MessageType::CertificateRequest, &body, false);
            if extension != 0xffff {
                let mut malformed = vec![0];
                let mut payload = payload.to_vec();
                payload[0] = 0xff;
                append_extension(&mut malformed, extension, &payload);
                check_body(MessageType::CertificateRequest, &malformed, false);
            }
        }
    }

    #[test]
    fn queued_fragment_is_about_as_large_as_its_header() {
        // The header takes 12 bytes on the wire.
        assert!(std::mem::size_of::<HandshakeFragment>() <= 24);
    }

    #[test]
    fn message_type_newtype_shape() {
        assert_eq!(std::mem::size_of::<MessageType>(), 1);
        assert_eq!(MessageType::default().as_u8(), 0);
        assert!(MessageType::default().is_unknown());
    }

    #[test]
    fn message_type_wire_roundtrip() {
        for message_type in [
            MessageType::ClientHello,
            MessageType::ServerHello,
            MessageType::EncryptedExtensions,
            MessageType::Certificate,
            MessageType::CertificateRequest,
            MessageType::CertificateVerify,
            MessageType::Finished,
            MessageType::KeyUpdate,
        ] {
            assert_eq!(MessageType::from_u8(message_type.as_u8()), message_type);
            assert!(!message_type.is_unknown());
        }

        let unknown = MessageType::from_u8(0xFF);
        assert_eq!(unknown.as_u8(), 0xFF);
        assert!(unknown.is_unknown());
    }

    #[test]
    fn message_type_debug_stays_enum_like() {
        assert_eq!(format!("{:?}", MessageType::ClientHello), "ClientHello");
        assert_eq!(format!("{:?}", MessageType::from_u8(0xFF)), "Unknown(255)");
    }

    #[test]
    fn handshake_size() {
        let h = Handshake::new(
            MessageType::EncryptedExtensions,
            2,
            0,
            0,
            2,
            Body::EncryptedExtensions(EncryptedExtensions::new(ArrayVec::new())),
        );

        let mut v = Buf::new();
        h.serialize(&[], &mut v);

        // 12 bytes header + 2 bytes (empty extensions length)
        assert_eq!(v.len(), 14);
    }

    #[test]
    fn roundtrip() {
        let mut serialized = Buf::new();

        let random = Random::parse(&MESSAGE[14..46]).unwrap().1;
        let session_id = SessionId::try_new(&[0xAA]).unwrap();
        let cookie = Cookie::try_new(&[0xBB]).unwrap();
        let mut cipher_suites = ArrayVec::new();
        cipher_suites.push(Dtls13CipherSuite::AES_128_GCM_SHA256);
        cipher_suites.push(Dtls13CipherSuite::AES_256_GCM_SHA384);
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

        let handshake = Handshake::new(
            MessageType::ClientHello,
            0x2E,
            0,
            0,
            0x2E,
            Body::ClientHello(client_hello),
        );

        // Serialize and compare to MESSAGE
        handshake.serialize(&[], &mut serialized);
        assert_eq!(&*serialized, MESSAGE);

        // Parse and compare with original
        let (rest, parsed) = Handshake::parse(&serialized, 0, None).unwrap();
        assert_eq!(parsed, handshake);

        assert!(rest.is_empty());
    }

    #[test]
    fn a_body_ends_with_its_last_field() {
        let finished = &[7; 32][..];
        for (kind, body, may_have_more) in [
            (MessageType::KeyUpdate, &[1][..], false),
            (MessageType::EncryptedExtensions, &[0, 0], false),
            (MessageType::Finished, finished, false),
            // Nothing in a ticket is read.
            (MessageType::NewSessionTicket, &[1], true),
        ] {
            let read = |body: &[u8]| {
                let suite = Some(Dtls13CipherSuite::AES_128_GCM_SHA256);
                Handshake::from_body(kind, 0, body, suite, false).is_ok()
            };
            assert!(read(body), "{kind:?}");
            assert_eq!(read(&[body, &[0]].concat()), may_have_more, "{kind:?}");
        }
    }

    #[test]
    fn extensions_of_a_client_hello_are_read_with_the_body() {
        let cases: &[(u16, &[u8])] = &[
            (10, &[0, 2, 0, 23]),          // supported_groups
            (13, &[0, 2, 4, 3]),           // signature_algorithms
            (14, &[0, 2, 0, 1, 0]),        // use_srtp
            (43, &[2, 0xfe, 0xfc]),        // supported_versions
            (51, &[0, 5, 0, 23, 0, 1, 7]), // key_share
            (44, &[0, 1, 7]),              // cookie
            (0xffff, &[0xff]),             // unknown extensions remain opaque
        ];
        for &(kind, valid) in cases {
            for malformed in [false, true] {
                let mut payload = valid.to_vec();
                if malformed {
                    payload[0] = 0xff; // Internal length exceeds the extension envelope.
                }
                let mut body = MESSAGE[12..].to_vec();
                body.extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
                body.extend_from_slice(&kind.to_be_bytes());
                body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                body.extend_from_slice(&payload);
                // The parse path must also work with a nonzero root-buffer offset.
                let mut source = vec![0; 7];
                source.extend_from_slice(&body);
                let accepted = !malformed || kind == 0xffff;
                assert_eq!(
                    Body::parse(&source[7..], 7, MessageType::ClientHello, None).is_ok(),
                    accepted,
                    "extension {kind}, malformed={malformed}"
                );
                if accepted && kind == 51 {
                    let (_, Body::ClientHello(hello)) =
                        Body::parse(&source[7..], 7, MessageType::ClientHello, None)
                            .expect("valid key share")
                    else {
                        panic!("expected ClientHello");
                    };
                    let share = &hello.key_share().expect("retained key share").entries[0];
                    assert_eq!(share.key_exchange(&source), &[7]);
                }
                let whole = Handshake::from_body(MessageType::ClientHello, 0, &body, None, false);
                assert_eq!(whole.is_ok(), accepted, "extension {kind}");
            }
        }
    }

    #[test]
    fn defragment_stops_at_cross_sequence_fragment() {
        let body = &MESSAGE[12..];
        let mut source = body.to_vec();
        source.push(0);

        let handshake = HandshakeFragment::new(
            MessageType::ClientHello,
            body.len() as u32,
            0,
            0,
            body.len() as u32,
            0,
        );
        let decoy = HandshakeFragment::new(
            MessageType::ClientHello,
            body.len() as u32 + 1,
            1,
            body.len() as u32,
            1,
            body.len(),
        );

        let mut defragmented_buffer = Buf::new();
        let defragmented_handshake = Handshake::defragment(
            [(&handshake, source.as_slice()), (&decoy, source.as_slice())].into_iter(),
            &mut defragmented_buffer,
            None,
            None,
        )
        .unwrap();

        assert_eq!(defragmented_handshake.header.message_seq, 0);
        assert_eq!(&defragmented_buffer[..body.len()], body);
        assert!(handshake.is_handled());
        assert!(!decoy.is_handled());
    }

    #[test]
    fn parse_rejects_invalid_client_hello_fragments() {
        for (length, offset, fragment_length, valid) in [
            (4u32, 3u32, 2u32, false), // extends past the message
            (4, 0, 0, false),          // empty fragment
            (0, 0, 0, false),          // empty ClientHello
            (4, 2, 2, true),           // later fragment can arrive first
            (1, 0, 1, true),           // body validity is decided after reassembly
        ] {
            let mut packet = vec![MessageType::ClientHello.as_u8()];
            packet.extend_from_slice(&length.to_be_bytes()[1..]);
            packet.extend_from_slice(&0u16.to_be_bytes());
            packet.extend_from_slice(&offset.to_be_bytes()[1..]);
            packet.extend_from_slice(&fragment_length.to_be_bytes()[1..]);
            packet.resize(packet.len() + fragment_length as usize, 0);
            assert_eq!(
                HandshakeFragment::parse(&packet, 0).is_ok(),
                valid,
                "length={length}, offset={offset}, fragment_length={fragment_length}"
            );
        }
    }
}
