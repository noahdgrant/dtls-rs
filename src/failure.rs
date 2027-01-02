//! Which alert tells the peer why a session ends (RFC 8446, section 6.2, and RFC 5246, section 7.2.2).

use crate::ProtocolVersion;
use crate::{CertificateError, CryptoError, Error, SecurityError, UnexpectedMessageError};

const UNEXPECTED_MESSAGE: u8 = 10;
const BAD_RECORD_MAC: u8 = 20;
const RECORD_OVERFLOW: u8 = 22;
pub const HANDSHAKE_FAILURE: u8 = 40;
const BAD_CERTIFICATE: u8 = 42;
const UNSUPPORTED_CERTIFICATE: u8 = 43;
pub const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;
const PROTOCOL_VERSION: u8 = 70;
pub const INTERNAL_ERROR: u8 = 80;
const MISSING_EXTENSION: u8 = 109;
const UNSUPPORTED_EXTENSION: u8 = 110;
const CERTIFICATE_REQUIRED: u8 = 116;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// The alert for an error. `None` if there is nothing to tell, as the peer has ended the session itself or
/// is silent, or if nothing can go any more.
///
/// It goes by the error alone. Where one stands for two causes, the place that finds it ends the session
/// itself, with the alert for that cause. No `match` here has a default, so that a new error needs an
/// alert before it compiles.
pub fn alert(error: &Error, version: ProtocolVersion) -> Option<u8> {
    let is_12 = version == ProtocolVersion::DTLS1_2;
    let alert = match error {
        Error::UnexpectedMessage(error) => of_message(error),
        Error::CryptoError(error) => of_crypto(error),
        Error::CertificateError(error) => of_certificate(error),
        Error::SecurityError(error) => return of_security(error),
        Error::Timeout(_) => return None,
        // It has no extended master secret then (RFC 7627, section 5.2).
        Error::IncompleteServerHello if is_12 => HANDSHAKE_FAILURE,
        // The server is one of DTLS 1.2 (RFC 8446, appendix D.1).
        Error::IncompleteServerHello => PROTOCOL_VERSION,
        // RFC 8446, section 4.1.2, and RFC 5246, section 7.2.2
        Error::RenegotiationAttempt => UNEXPECTED_MESSAGE,
        Error::InvalidState(_)
        | Error::PskError(_)
        | Error::TransmitQueueFull
        | Error::RecordTooLarge
        | Error::AlertNotToSend(_)
        | Error::ConfigError(_)
        | Error::ConnectionClosed
        | Error::TooManyClientHelloFragments
        | Error::Dtls12Fallback => INTERNAL_ERROR,
    };
    Some(alert)
}

fn of_message(error: &UnexpectedMessageError) -> u8 {
    use UnexpectedMessageError::*;
    match error {
        HandshakeOutOfOrder | EmptyRecord | UnknownRecordType(_) => UNEXPECTED_MESSAGE,
        MalformedHandshake
        | CertificateRequestContextTruncated
        | CertificateRequestExtensionsTruncated => DECODE_ERROR,
        ContradictingFragments => ILLEGAL_PARAMETER,
        // It is our limit, and the message can be right.
        MessageTooLarge => INTERNAL_ERROR,
        // Only of DTLS 1.2
        ServerKeyExchangeWithoutSignature
        | PskServerKeyExchangeInEcdhePath
        | EcdheServerKeyExchangeInPskPath
        | PskClientKeyExchangeInEcdhePath
        | EcdheClientKeyExchangeInPskPath
        | ServerKeyExchangeNotEcdhePsk
        | ClientKeyExchangeNotEcdhePsk => UNEXPECTED_MESSAGE,
    }
}

fn of_crypto(error: &CryptoError) -> u8 {
    use CryptoError::*;
    match error {
        // RFC 8446, section 4.4.3
        SignatureVerificationFailed { .. } | InvalidSignatureFormat => DECRYPT_ERROR,
        // The certificate of the peer is damaged.
        CertificateParseFailed
        | MissingEcCurveParameter
        | InvalidEcCurveParameter
        | InvalidSubjectPublicKey
        | InvalidPublicKey(_) => BAD_CERTIFICATE,
        UnsupportedPublicKeyAlgorithm | UnsupportedEcCurve => UNSUPPORTED_CERTIFICATE,
        // The peer signed in a way that we did not offer (RFC 8446, section 4.4.3).
        UnsupportedSignatureVerification { .. }
        | SignatureAlgorithmNotOfferedByClient
        | SignatureAlgorithmNotRequested
        | SignatureAlgorithmMismatch { .. }
        // Or a server of DTLS 1.2 took a group that we did not offer.
        | UnsupportedEcdheNamedGroup(_) => ILLEGAL_PARAMETER,
        // Our own faults
        KeyExchangeGroupNotFound(_)
        | NoSupportedKeyExchangeGroups
        | NoDtls12KeyExchangeGroupsConfigured
        | SendSequenceNumberExhausted { .. }
        | NoEpochLeft
        | SendKeysNotAvailable { .. }
        | UnsupportedKeyExchangeGroup(_)
        | UnsupportedCipherSuite(_)
        | UnsupportedHash(_)
        | UnsupportedHmacHash(_)
        | UnsupportedSignatureAlgorithm(_)
        | UnsupportedSignaturePair { .. }
        | InvalidPrivateKey
        | SigningKeyHashMismatch { .. }
        | UnsupportedSigningKeyScheme(_)
        | SigningKeyUnsupportedHash { .. }
        | InvalidAesGcmKeySize { .. }
        | InvalidChacha20Poly1305KeySize { .. }
        | InvalidAes128Ccm8KeySize { .. }
        | InvalidNonce
        | CiphertextTooShort { .. }
        | HkdfOutputTooLong
        | HkdfLabelTooLong
        | HkdfContextTooLong
        | HkdfOutputLengthTooLarge
        | SecretTooLong
        | UnsupportedDtls12RecordIvLen { .. }
        | NoPrivateKeyConfigured
        | ExporterMasterSecretNotDerived
        | OperationFailed(_) => INTERNAL_ERROR,
    }
}

fn of_certificate(error: &CertificateError) -> u8 {
    use CertificateError::*;
    match error {
        // RFC 8446, section 4.4.2.4
        NoServerCertificateReceived => DECODE_ERROR,
        NoClientCertificateReceived => CERTIFICATE_REQUIRED,
        // It can be read, and its value is wrong (RFC 8446, sections 4.4.2 and 6).
        ServerCertificateContextMustBeEmpty | ClientCertificateContextMustBeEmpty => {
            ILLEGAL_PARAMETER
        }
        ParseFailed
        | ChainTooLong
        | MissingEcCurveParameter
        | InvalidEcCurveParameter
        | InvalidSubjectPublicKey => BAD_CERTIFICATE,
        // RFC 7250, section 4.2
        UnsupportedEcCurve | NoCommonCertificateType => UNSUPPORTED_CERTIFICATE,
        CertificateTypeNotOffered => ILLEGAL_PARAMETER,
        PeerRejected(rejected) => rejected.alert(),
        // RFC 5246, section 7.4.1.3, and RFC 8446, section 4.4.2.2
        ChainNotListedByPeer(_) | OwnCertificateNotRead(_) => HANDSHAKE_FAILURE,
        // RFC 8422, section 5.3
        CurveNotListedByPeer => HANDSHAKE_FAILURE,
        NoClientCertificateForVerification
        | NoServerCertificateForVerification
        | NoCredentials
        | KeyUsageForbidsSigning
        | CompressedPublicKey
        | OwnChainNotInOrder(_)
        | OwnCertificateNotVersion3(_)
        | PrivateKeyMismatch => INTERNAL_ERROR,
    }
}

pub fn of_security(error: &SecurityError) -> Option<u8> {
    use SecurityError::*;
    let alert = match error {
        // RFC 8446, section 6.2: nothing follows the alert of the peer.
        FatalAlert { .. } => return None,
        UnexpectedSecondHelloRetryRequest => UNEXPECTED_MESSAGE, // RFC 8446, section 4.1.4
        AuthenticationFailureLimit => BAD_RECORD_MAC,            // RFC 9147, section 4.5.3
        RecordOverflow => RECORD_OVERFLOW,                       // RFC 6066, section 4, and RFC 8446, section 5.2
        // RFC 8446, section 4.1.1
        NoMutuallyAcceptableCipherSuite
        | NoCommonCipherSuite
        | NoCommonSignatureAlgorithm
        | NoCommonKeyExchangeGroup
        | UnsupportedKeyExchangeAlgorithm
        | ExtendedMasterSecretNotNegotiated
        | SrtpWithoutCertificates
        // RFC 5746, sections 3.4 and 3.6
        | RenegotiationInfoNotAcknowledged
        | RenegotiationInfoNotEmpty => HANDSHAKE_FAILURE,
        UncompressedPointFormatMissing => ILLEGAL_PARAMETER, // RFC 8422, section 5.1.2
        WrongMaxFragmentLength(_) => ILLEGAL_PARAMETER,      // RFC 6066, section 4
        NoCommonProtocol => NO_APPLICATION_PROTOCOL,         // RFC 7301, section 3.2
        ProtocolNotOffered => ILLEGAL_PARAMETER,             // RFC 9325, section 3.8, names none
        WrongCachedInfo => ILLEGAL_PARAMETER,                // RFC 7924 names none
        // RFC 8446, sections 4.1.2 to 4.1.4, 4.2, 4.2.8 and 4.4.3, RFC 9147, sections 5.1 and 5.3, and RFC 5764,
        // sections 4.1.1 and 4.1.3
        Downgrade
        | UnsupportedServerCompression(_)
        | UnsupportedClientCompression
        | ServerSelectedUnknownCipherSuite
        | ServerSelectedIncompatibleCipherSuite(_)
        | ServerSelectedDisallowedCipherSuite(_)
        | ServerSelectedDisallowedDtls13CipherSuite(_)
        | ServerSelectedDisallowedSrtpProfile(_)
        | ClientHelloMustOfferNullCompression
        | ServerMustSelectOneSrtpProfile
        | ServerSelectedUnofferedSrtpMki
        | KeyShareOfUnlistedGroup(_)
        | RepeatedKeyShare(_)
        | InvalidCookieInClientHello
        | InvalidLegacyCookieInClientHello
        | CannotSendSecondHelloRetryRequest
        | HrrSelectedDisallowedCipherSuite
        | HrrChangesNothing
        | ClientHelloTooLong
        | HrrSelectedWrongGroup(_)
        | CipherSuiteChangedAfterRetry(_)
        | ServerHelloCompressionMustBeNull
        | ServerHelloSessionIdNotEchoed
        | ExtensionInWrongMessage(_)
        | ServerKeyShareGroupMismatch { .. }
        | SignatureSchemeNotOffered(_)
        | SignatureAlgorithmMismatch { .. }
        | SignatureSchemeCertificateCurveMismatch { .. } => ILLEGAL_PARAMETER,
        // RFC 8446, section 6: whether it can be read
        MalformedServerName | MalformedProtocolNames | MalformedCachedInfo => DECODE_ERROR,
        ServerNameNotPermitted => ILLEGAL_PARAMETER,
        // RFC 8446, sections 4.4.3 and 4.4.4. None of ours is too large to be right.
        ServerFinishedVerificationFailed | ClientFinishedVerificationFailed | SignatureTooLarge => {
            DECRYPT_ERROR
        }
        // RFC 8446, appendix D, and RFC 9846, sections 4.2.2 to 4.2.4
        UnsupportedServerVersion(_)
        | UnsupportedClientVersion(_)
        | WrongLegacyVersion(_)
        | ClientHelloMissingDtls13SupportedVersions
        | HrrDidNotSelectDtls13
        | ServerDidNotNegotiateDtls13 => PROTOCOL_VERSION,
        // RFC 8446, section 9.2
        ServerMissingKeyShare
        | ClientHelloMissingExtension(_)
        | CertificateRequestMissingSignatureAlgorithms => MISSING_EXTENSION,
        // RFC 5246, section 7.4.1.4, and RFC 8446, section 4.2
        UnexpectedUseSrtpExtension | UnaskedExtension(_) => UNSUPPORTED_EXTENSION,
        // We offer the schemes that we can check, and look at that before.
        UnsupportedSignatureScheme(_) | EncryptionLimit => INTERNAL_ERROR,
    };
    Some(alert)
}
