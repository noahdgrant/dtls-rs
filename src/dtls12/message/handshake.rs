use core::fmt;

use nom::IResult;
use nom::bytes::complete::take;
use nom::error::{Error, ErrorKind};
use nom::number::complete::{be_u8, be_u16, be_u24, be_u32};

use super::KeyExchangeAlgorithm;
use super::{Certificate, CertificateRequest, CertificateVerify, ClientHello, ClientKeyExchange};
use super::{Dtls12CipherSuite, Finished, ServerHello, ServerKeyExchange};

/// In front of each fragment of a handshake message (RFC 6347, section 4.2.2).
#[derive(Debug, PartialEq, Eq, Default, Clone, Copy)]
pub struct Header {
    pub msg_type: MessageType,
    pub length: u32,
    pub message_seq: u16,
    pub fragment_offset: u32,
    pub fragment_length: u32,
}

impl Header {
    /// Type, length, message_seq, fragment_offset and fragment_length.
    pub const LEN: usize = 12;

    /// That of a message in one fragment.
    pub fn of_whole(msg_type: MessageType, message_seq: u16, length: usize) -> Self {
        Header {
            msg_type,
            length: length as u32,
            message_seq,
            fragment_offset: 0,
            fragment_length: length as u32,
        }
    }

    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let [_, length @ ..] = self.length.to_be_bytes();
        let [_, offset @ ..] = self.fragment_offset.to_be_bytes();
        let [_, fragment @ ..] = self.fragment_length.to_be_bytes();
        let mut out = [0; Self::LEN];
        out[0] = self.msg_type.as_u8();
        out[1..4].copy_from_slice(&length);
        out[4..6].copy_from_slice(&self.message_seq.to_be_bytes());
        out[6..9].copy_from_slice(&offset);
        out[9..].copy_from_slice(&fragment);
        out
    }

    pub fn parse(input: &[u8]) -> IResult<&[u8], Header> {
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
}

#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct MessageType(u8);

#[allow(non_upper_case_globals)]
impl MessageType {
    pub const HelloRequest: Self = Self(0);
    pub const ClientHello: Self = Self(1);
    pub const ServerHello: Self = Self(2);
    pub const HelloVerifyRequest: Self = Self(3);
    pub const NewSessionTicket: Self = Self(4);
    pub const Certificate: Self = Self(11);
    pub const ServerKeyExchange: Self = Self(12);
    pub const CertificateRequest: Self = Self(13);
    pub const ServerHelloDone: Self = Self(14);
    pub const CertificateVerify: Self = Self(15);
    pub const ClientKeyExchange: Self = Self(16);
    pub const Finished: Self = Self(20);

    pub const fn from_u8(value: u8) -> Self {
        Self(value)
    }

    pub const fn as_u8(&self) -> u8 {
        self.0
    }

    const fn is_unknown(&self) -> bool {
        !matches!(*self, Self(0..=4 | 11..=16 | 20))
    }

    pub fn parse(input: &[u8]) -> IResult<&[u8], MessageType> {
        let (input, byte) = be_u8(input)?;
        Ok((input, Self::from_u8(byte)))
    }

    pub fn epoch(&self) -> u16 {
        if matches!(*self, MessageType::NewSessionTicket | MessageType::Finished) {
            1
        } else {
            0
        }
    }
}

impl fmt::Debug for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_unknown() {
            return f.debug_tuple("Unknown").field(&self.0).finish();
        }

        let name = match *self {
            MessageType::HelloRequest => "HelloRequest",
            MessageType::ClientHello => "ClientHello",
            MessageType::HelloVerifyRequest => "HelloVerifyRequest",
            MessageType::ServerHello => "ServerHello",
            MessageType::Certificate => "Certificate",
            MessageType::ServerKeyExchange => "ServerKeyExchange",
            MessageType::CertificateRequest => "CertificateRequest",
            MessageType::ServerHelloDone => "ServerHelloDone",
            MessageType::CertificateVerify => "CertificateVerify",
            MessageType::ClientKeyExchange => "ClientKeyExchange",
            MessageType::NewSessionTicket => "NewSessionTicket",
            MessageType::Finished => "Finished",
            _ => unreachable!("known DTLS 1.2 handshake message type missing Debug label"),
        };

        f.write_str(name)
    }
}

/// What the hellos have settled about the form of the messages after them.
#[derive(Debug, Default, Clone, Copy)]
pub struct Form {
    pub cipher_suite: Option<Dtls12CipherSuite>,
    /// Whether the Certificate message of the peer has a raw public key, and no certificates
    pub has_raw_public_key: bool,
}

impl Form {
    fn key_exchange(self, input: &[u8]) -> Result<KeyExchangeAlgorithm, nom::Err<Error<&[u8]>>> {
        Ok(self.suite(input)?.as_key_exchange_algorithm())
    }

    fn suite(self, input: &[u8]) -> Result<Dtls12CipherSuite, nom::Err<Error<&[u8]>>> {
        let failure = || nom::Err::Failure(Error::new(input, ErrorKind::Fail));
        self.cipher_suite.ok_or_else(failure)
    }
}

/// A handshake message that a state can wait for.
pub trait Message: Sized {
    const TYPE: MessageType;

    /// Read it from the start of `body`. What it has is a range in `body`.
    fn read(body: &[u8], form: Form) -> IResult<&[u8], Self>;

    /// Read a whole message of the peer.
    ///
    /// All that can be wrong with the form of a message shows here, also in its extensions. So one that
    /// this refuses can be dropped as if it never came: no state and no transcript knows of it. What a
    /// message says is for the states.
    fn read_whole(body: &[u8], form: Form) -> Result<Self, crate::InternalError> {
        let (rest, message) = Self::read(body, form)?;
        if !rest.is_empty() {
            debug!("{:?} with {} bytes after its end", Self::TYPE, rest.len());
            return Err(crate::InternalError::parse_incomplete());
        }
        Ok(message)
    }
}

impl Message for ClientHello {
    const TYPE: MessageType = MessageType::ClientHello;

    fn read(body: &[u8], _: Form) -> IResult<&[u8], Self> {
        ClientHello::parse(body, 0)
    }
}

impl Message for ServerHello {
    const TYPE: MessageType = MessageType::ServerHello;

    fn read(body: &[u8], _: Form) -> IResult<&[u8], Self> {
        ServerHello::parse(body, 0)
    }
}

impl Message for Certificate {
    const TYPE: MessageType = MessageType::Certificate;

    fn read(body: &[u8], form: Form) -> IResult<&[u8], Self> {
        match form.has_raw_public_key {
            true => Certificate::parse_raw_public_key(body, 0),
            false => Certificate::parse(body, 0),
        }
    }
}

impl Message for ServerKeyExchange {
    const TYPE: MessageType = MessageType::ServerKeyExchange;

    fn read(body: &[u8], form: Form) -> IResult<&[u8], Self> {
        ServerKeyExchange::parse(body, 0, form.key_exchange(body)?)
    }
}

impl Message for CertificateRequest {
    const TYPE: MessageType = MessageType::CertificateRequest;

    fn read(body: &[u8], _: Form) -> IResult<&[u8], Self> {
        CertificateRequest::parse(body, 0)
    }
}

/// It has no body.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerHelloDone;

impl Message for ServerHelloDone {
    const TYPE: MessageType = MessageType::ServerHelloDone;

    fn read(body: &[u8], _: Form) -> IResult<&[u8], Self> {
        Ok((body, ServerHelloDone))
    }
}

impl Message for CertificateVerify {
    const TYPE: MessageType = MessageType::CertificateVerify;

    fn read(body: &[u8], _: Form) -> IResult<&[u8], Self> {
        CertificateVerify::parse(body, 0)
    }
}

impl Message for ClientKeyExchange {
    const TYPE: MessageType = MessageType::ClientKeyExchange;

    fn read(body: &[u8], form: Form) -> IResult<&[u8], Self> {
        ClientKeyExchange::parse(body, 0, form.key_exchange(body)?)
    }
}

/// We do not use the ticket (RFC 5077, section 3.3).
#[derive(Debug, PartialEq, Eq)]
pub struct NewSessionTicket;

impl Message for NewSessionTicket {
    const TYPE: MessageType = MessageType::NewSessionTicket;

    fn read(body: &[u8], _: Form) -> IResult<&[u8], Self> {
        let (rest, _lifetime_hint) = be_u32(body)?;
        let (rest, ticket_len) = be_u16(rest)?;
        let (rest, _ticket) = take(ticket_len)(rest)?;
        Ok((rest, NewSessionTicket))
    }
}

impl Message for Finished {
    const TYPE: MessageType = MessageType::Finished;

    fn read(body: &[u8], form: Form) -> IResult<&[u8], Self> {
        Finished::parse(body, form.suite(body)?)
    }
}

#[cfg(test)]
mod tests {
    use arrayvec::ArrayVec;

    use super::*;

    use crate::buffer::Buf;
    use crate::dtls12::message::CompressionMethod;
    use crate::dtls12::message::Cookie;
    use crate::dtls12::message::Dtls12CipherSuite;
    use crate::dtls12::message::ProtocolVersion;
    use crate::dtls12::message::Random;
    use crate::dtls12::message::SessionId;

    const MESSAGE: &[u8] = &[
        0x01, // MessageType::ClientHello
        0x00, 0x00, 0x2E, // length
        0x00, 0x00, // message_seq
        0x00, 0x00, 0x00, // fragment_offset
        0x00, 0x00, 0x2E, // fragment_length
        // ClientHello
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

    fn is_read<M: Message>(body: &[u8]) -> bool {
        M::read_whole(body, Form::default()).is_ok()
    }

    #[test]
    fn empty_groups_are_refused_with_the_body() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 10, &[0, 0]);
        assert!(!is_read::<ClientHello>(&body));
    }

    #[test]
    fn empty_srtp_are_refused_with_the_body() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 14, &[0, 0, 0]);
        assert!(!is_read::<ClientHello>(&body));
    }

    #[test]
    fn empty_point_formats_are_refused_with_the_body() {
        let mut body = MESSAGE[12..].to_vec();
        append_extension(&mut body, 11, &[0]);
        assert!(!is_read::<ClientHello>(&body));
    }

    #[test]
    fn nonempty_unknown_extension_vectors_remain_structurally_valid() {
        for (kind, payload) in [(10, &[0, 2, 0xff, 0xff][..]), (14, &[0, 2, 0xff, 0xff, 0])] {
            let mut body = MESSAGE[12..].to_vec();
            append_extension(&mut body, kind, payload);
            assert!(is_read::<ClientHello>(&body));
        }
    }

    fn append_extension(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        body.extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        body.extend_from_slice(payload);
    }

    #[test]
    fn server_hello_and_ticket_are_refused_with_the_body() {
        let valid_srtp = [0, 2, 0, 1, 0];
        for len in 0..=valid_srtp.len() {
            let mut hello = vec![0xfe, 0xfd];
            hello.extend_from_slice(&[0; 32]);
            hello.extend_from_slice(&[0, 0xc0, 0x2b, 0]);
            append_extension(&mut hello, 14, &valid_srtp[..len]);
            let is_whole = len == valid_srtp.len();
            assert_eq!(is_read::<ServerHello>(&hello), is_whole, "{len} bytes");
        }
        let ticket = [0, 0, 0, 1, 0, 1, 7];
        for len in 0..=ticket.len() {
            let is_whole = len == ticket.len();
            assert_eq!(is_read::<NewSessionTicket>(&ticket[..len]), is_whole);
        }
        let mut trailing = ticket.to_vec();
        trailing.push(0);
        assert!(!is_read::<NewSessionTicket>(&trailing));
        assert!(is_read::<NewSessionTicket>(&[0; 6]));
    }

    #[test]
    fn message_type_newtype_shape() {
        assert_eq!(std::mem::size_of::<MessageType>(), 1);
        assert_eq!(MessageType::default().as_u8(), 0);
        assert_eq!(MessageType::default(), MessageType::HelloRequest);
    }

    #[test]
    fn message_type_wire_roundtrip() {
        for message_type in [
            MessageType::HelloRequest,
            MessageType::ClientHello,
            MessageType::ServerHello,
            MessageType::HelloVerifyRequest,
            MessageType::NewSessionTicket,
            MessageType::Certificate,
            MessageType::ServerKeyExchange,
            MessageType::CertificateRequest,
            MessageType::ServerHelloDone,
            MessageType::CertificateVerify,
            MessageType::ClientKeyExchange,
            MessageType::Finished,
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
    fn roundtrip() {
        let random = Random::parse(&MESSAGE[14..46]).unwrap().1;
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

        let mut body = Buf::new();
        client_hello.serialize(&[], &mut body);
        let header = Header::of_whole(MessageType::ClientHello, 0, body.len());
        assert_eq!([&header.to_bytes()[..], &body].concat(), MESSAGE);

        let (rest, parsed) = Header::parse(MESSAGE).expect("a header");
        assert_eq!(parsed, header);
        let parsed = ClientHello::read_whole(rest, Form::default()).expect("a body");
        assert_eq!(parsed, client_hello);
    }

    #[test]
    fn client_hello_extensions_are_refused_with_the_body() {
        let cases: &[(u16, &[u8])] = &[
            (10, &[0, 2, 0, 23]),   // supported_groups
            (13, &[0, 2, 4, 3]),    // signature_algorithms
            (14, &[0, 2, 0, 1, 0]), // use_srtp
            (11, &[1, 0]),          // ec_point_formats
            (0xffff, &[0xff]),      // unknown extensions remain opaque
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
                let accepted = !malformed || kind == 0xffff;
                assert_eq!(
                    is_read::<ClientHello>(&body),
                    accepted,
                    "extension {kind}, malformed={malformed}"
                );
            }
        }
    }

    #[test]
    fn a_body_has_nothing_behind_its_end() {
        assert!(is_read::<ServerHelloDone>(&[]));
        assert!(!is_read::<ServerHelloDone>(&[0]));
        assert!(is_read::<ClientHello>(&MESSAGE[12..]));
        assert!(!is_read::<ClientHello>(&[&MESSAGE[12..], &[0]].concat()));
    }

    /// Only the cipher suite says what is in these.
    #[test]
    fn what_depends_on_the_suite_is_not_read_without_one() {
        assert!(!is_read::<ServerKeyExchange>(&[0, 0]));
        assert!(!is_read::<ClientKeyExchange>(&[0, 0]));
        assert!(!is_read::<Finished>(&[0; 12]));
        let form = Form {
            cipher_suite: Some(Dtls12CipherSuite::PSK_AES128_CCM_8),
            has_raw_public_key: false,
        };
        assert!(ServerKeyExchange::read_whole(&[0, 0], form).is_ok());
        assert!(ClientKeyExchange::read_whole(&[0, 0], form).is_ok());
        assert!(Finished::read_whole(&[0; 12], form).is_ok());
        assert!(Finished::read_whole(&[0; 13], form).is_err());
    }
}
