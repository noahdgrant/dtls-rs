//! Extensions of a ServerHello that the ClientHello did not have (RFC 5246, section 7.4.1.4), and a
//! NewSessionTicket.

use dtls::UnexpectedMessageError::MalformedHandshake;

use super::*;

const UNEXPECTED_MESSAGE: u8 = 10;
const DECODE_ERROR: u8 = 50;
const UNSUPPORTED_EXTENSION: u8 = 110;

const SERVER_CERTIFICATE_TYPE: u16 = 20;
const KEY_SHARE: u16 = 51;
/// It is for private use.
const UNKNOWN: u16 = 0xff77;

/// With one extension more in its hello.
fn with(mut peer: Peer, extension: u16, data: &[u8]) -> Peer {
    peer.more_extensions = vec![(extension, data.to_vec())];
    peer
}

/// A client that takes both versions.
fn auto() -> Subject {
    let now = Instant::now();
    let certificate = generate_self_signed_certificate().expect("certificate");
    let dtls = Dtls::new_auto(
        Arc::new(config().build().expect("config")),
        certificate,
        now,
    )
    .expect("a certificate");
    Subject::new(dtls, true, now)
}

#[track_caller]
fn assert_unasked(mut session: Session, extension: u16) {
    let error = SecurityError::UnaskedExtension(extension);
    assert_refused_with(&mut session, error, UNSUPPORTED_EXTENSION);
}

#[test]
fn a_client_refuses_an_extension_that_it_did_not_ask_for() {
    for (extension, data) in [
        (SERVER_NAME, &[][..]),
        (MAX_FRAGMENT_LENGTH, &[1]),
        (APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &[0, 2, 1, b'x']),
        (SERVER_CERTIFICATE_TYPE, &[0]),
        (SESSION_TICKET, &[]),
        (UNKNOWN, &[1, 2, 3]),
    ] {
        for suite in suites() {
            let peer = with(honest_with(suite), extension, data);
            assert_unasked(client(peer), extension);
        }
        assert_unasked(
            Session::accept(with(honest(), extension, data), auto()),
            extension,
        );
    }
}

/// RFC 5246, section 7.4.1.4.1, and RFC 8446, section 4.2: what a client takes is no question to the server,
/// whether the client has sent it or not.
#[test]
fn a_client_refuses_the_algorithms_of_a_server() {
    use dtls::crypto::SignatureScheme;

    let rsa = [SignatureScheme::RSA_PKCS1_SHA256];
    for config in [config(), config().with_chain_signature_algorithms(&rsa)] {
        let config = Arc::new(config.build().expect("config"));
        for extension in [SIGNATURE_ALGORITHMS, SIGNATURE_ALGORITHMS_CERT] {
            for new in [Dtls::new_12, Dtls::new_auto] {
                let now = Instant::now();
                let certificate = generate_self_signed_certificate().expect("certificate");
                let client = Subject::new(
                    new(config.clone(), certificate, now).expect("a certificate"),
                    true,
                    now,
                );
                let peer = with(honest(), extension, &[0, 2, 4, 3]);
                assert_unasked(Session::accept(peer, client), extension);
            }
        }
    }
}

/// The same extension is right in one session and wrong in the next.
#[test]
fn it_depends_on_what_this_client_has_sent() {
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        let start = |config: ConfigBuilder, extension, data: &[u8]| {
            let mut peer = with(honest_with(suite), extension, data);
            // The peer has it in its hello of its own accord.
            peer.without_extensions = vec![extension];
            let suites = [Dtls12CipherSuite::from_u16(suite)];
            let subject = with_psk(config.dtls12_cipher_suites(&suites), true);
            Session::accept(peer, subject)
        };
        let named = || config().with_server_name("server.example");
        assert_connected(&mut start(named(), SERVER_NAME, &[]));
        // RFC 6066, section 3: the answer is empty.
        let session = &mut start(named(), SERVER_NAME, &[0]);
        let error = Error::UnexpectedMessage(MalformedHandshake);
        assert_refused_with(session, error, DECODE_ERROR);
        assert_unasked(start(config(), SERVER_NAME, &[]), SERVER_NAME);

        let mut session = start(config(), EC_POINT_FORMATS, &[1, 0]);
        // The only suite here without a curve.
        match suite == PSK_AES128_CCM_8 {
            true => assert_unasked(session, EC_POINT_FORMATS),
            false => assert_connected(&mut session),
        }
    }
}

/// With the cookie, a client of both versions offers DTLS 1.2 alone, so its hello has other extensions. The
/// ServerHello answers that one.
#[test]
fn the_newest_hello_of_a_client_of_both_versions_counts() {
    for has_cookie in [false, true] {
        for extension in [EC_POINT_FORMATS, KEY_SHARE] {
            let mut client = auto();
            client.take();
            let number = u16::from(has_cookie);
            if has_cookie {
                let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 1, 7]);
                client.give(&record(HANDSHAKE, 0, 0, &request));
                assert_eq!(client.take().len(), 1, "the ClientHello with the cookie");
            }

            let mut hello = DTLS_1_2.to_be_bytes().to_vec();
            hello.extend([7; 32]);
            hello.push(0); // no session ID
            hello.extend(ECDHE_ECDSA_AES128_GCM_SHA256.to_be_bytes());
            hello.push(0); // no compression
            let mut extensions = Vec::new();
            for (kind, data) in [
                (EXTENDED_MASTER_SECRET, &[][..]),
                (RENEGOTIATION_INFO, &[0]),
                (extension, &[1, 0]),
            ] {
                extensions.extend(kind.to_be_bytes());
                extensions.extend(with_len::<2>(data));
            }
            hello.extend(with_len::<2>(&extensions));
            let hello = message(SERVER_HELLO, number, &hello);
            client.give(&record(HANDSHAKE, 0, u64::from(number), &hello));

            let is_asked = extension == EC_POINT_FORMATS || !has_cookie;
            let error = (!is_asked).then_some(SecurityError::UnaskedExtension(extension));
            assert_eq!(client.error, error.map(Into::into), "{extension}");
        }
    }
}

/// RFC 5077, section 3.3: a server sends it only if both have the extension for it in their hellos. This
/// client does not ask for one. One in plaintext can be of somebody else, and is forgotten.
#[test]
fn a_client_refuses_a_session_ticket() {
    for suite in suites() {
        // After ServerHello and ServerHelloDone, with ServerKeyExchange or Certificate too in most suites
        let number = match suite {
            PSK_AES128_CCM_8 => 2,
            ECDHE_PSK_CHACHA20_POLY1305_SHA256 => 3,
            _ => 4,
        };
        let ticket = message(NEW_SESSION_TICKET, number, &[0, 0, 0, 1, 0, 1, 7]);

        let mut peer = honest_with(suite);
        peer.without_messages = vec![FINISHED];
        let mut session = client(peer);
        assert_eq!(session.subject.error, None);
        session.give(HANDSHAKE, 1, &ticket);
        assert_refused_for(&session, Error::UnexpectedMessage(HandshakeOutOfOrder));
        assert_eq!(session.alerts(), [(1, vec![2, UNEXPECTED_MESSAGE])]);
        assert!(session.subject.dtls.is_closed());

        let mut peer = honest_with(suite);
        let forged = record(HANDSHAKE, 0, 50, &ticket);
        peer.forged = vec![(Part::ChangeCipherSpec, forged)];
        assert_connected(&mut client(peer));
    }
}

/// RFC 5246, section 7.4.1.4, and RFC 9846, section 9.3. No standard gives a meaning to these values (RFC 8701).
#[test]
fn a_server_passes_over_what_it_does_not_know() {
    const NOBODY_KNOWS: u16 = 0xfafa;
    for mut peer in [honest(), honest_psk()] {
        peer.more_extensions = vec![(NOBODY_KNOWS, vec![7; 9]), (0x0a0a, vec![])];
        peer.listed = vec![NOBODY_KNOWS, ECDSA_SECP256R1_SHA256, 0x0a0a];
        let groups = [NOBODY_KNOWS, SECP256R1, SECP384R1].map(u16::to_be_bytes);
        peer.without_extensions = vec![SUPPORTED_GROUPS];
        peer.more_extensions
            .push((SUPPORTED_GROUPS, with_len::<2>(&groups.concat())));
        let mut session = server(peer);
        assert_connected(&mut session);
        assert_eq!(session.extension_of_hello(NOBODY_KNOWS), None);
    }
}
