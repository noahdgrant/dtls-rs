//! `client_certificate_url` (RFC 6066, section 5): a client sends the URL of its certificate in place of the
//! certificate, to a server that takes that.

use dtls::SecurityError::UnaskedExtension;
use dtls::UnexpectedMessageError::MalformedHandshake;
use dtls::{CertificateType, ClientCertificateUrl, ReceivedAlert};

use super::*;

const DECODE_ERROR: u8 = 50;
const UNSUPPORTED_EXTENSION: u8 = 110;
const WARNING: u8 = 1;
const FATAL: u8 = 2;

const URL: &str = "http://example.com/client.p7";

fn with_url() -> ConfigBuilder {
    config().client_certificate_url(ClientCertificateUrl::pki_path(URL, [7; 20]))
}

/// A server that asks for a certificate, and gets this one from the URL.
fn fetching(suite: u16, certificate: &[u8]) -> Peer {
    Peer {
        requested: vec![ECDSA_SECP256R1_SHA256],
        fetched: Some(certificate.to_vec()),
        ..honest_with(suite)
    }
}

/// Our client with this configuration, and a server that takes its URL unless `change` changes that.
fn connect(config: ConfigBuilder, suite: u16, change: impl FnOnce(&mut Peer)) -> Session {
    let identity = Identity::new();
    let mut peer = fetching(suite, &identity.certificate);
    change(&mut peer);
    Session::accept(peer, with_identity(config, identity, true))
}

const GCM: u16 = ECDHE_ECDSA_AES128_GCM_SHA256;

/// The types of the handshake messages that a client has sent in plaintext.
fn sent(session: &Session) -> Vec<u8> {
    let records = session.received.iter();
    let plain = records.filter(|record| record[0] == HANDSHAKE && record[4] == 0);
    plain.map(|record| record[RECORD_HEADER]).collect()
}

/// The server checks CertificateVerify with the certificate that it got from the URL.
#[test]
fn a_client_sends_its_url_in_place_of_its_certificate() {
    let place = |url: &str, sha1: u8| {
        let url = with_len::<2>(url.as_bytes());
        [&url[..], &[1], &[sha1; 20]].concat()
    };
    let (a, b) = ("http://example.com/a.cer", "https://example.com/b.cer");
    let chain = ClientCertificateUrl::certificates(&[(a, [1; 20]), (b, [2; 20])]);
    let chain_body = [
        &[0],
        &with_len::<2>(&[place(a, 1), place(b, 2)].concat())[..],
    ]
    .concat();
    let path_body = [&[1], &with_len::<2>(&place(URL, 7))[..]].concat();
    for suite in suites().filter(|suite| !PSK_SUITES.contains(suite)) {
        for (config, body) in [
            (with_url(), &path_body),
            (config().client_certificate_url(chain.clone()), &chain_body),
        ] {
            let mut session = connect(config, suite, |_| {});
            assert_connected(&mut session);
            assert_eq!(
                session.extension_of_hello(CLIENT_CERTIFICATE_URL),
                Some(vec![])
            );
            assert_eq!(session.certificate_url.as_ref(), Some(body));
            let messages = [
                CLIENT_HELLO,
                CERTIFICATE_URL,
                CLIENT_KEY_EXCHANGE,
                CERTIFICATE_VERIFY,
            ];
            assert_eq!(sent(&session), messages);
        }
    }
}

/// Its signature covers the message with the URL as all others (RFC 5246, section 7.4.8).
#[test]
fn a_client_signs_for_the_certificate_at_the_url() {
    let result = std::panic::catch_unwind(|| {
        let other = Identity::new().certificate;
        connect(with_url(), GCM, |peer| peer.fetched = Some(other))
    });
    assert!(result.is_err(), "the signature is not that of another key");
}

#[test]
fn a_client_sends_its_certificate_to_a_server_that_takes_no_url() {
    for config in [with_url(), config()] {
        let mut session = connect(config, GCM, |peer| {
            peer.without_extensions.push(CLIENT_CERTIFICATE_URL);
        });
        assert_connected(&mut session);
        assert_eq!(session.certificate_url, None);
        assert!(sent(&session).contains(&CERTIFICATE));
    }
    // A server that asks for no certificate gets neither.
    let mut session = connect(with_url(), GCM, |peer| peer.requested.clear());
    assert_connected(&mut session);
    assert_eq!(sent(&session), [CLIENT_HELLO, CLIENT_KEY_EXCHANGE]);
}

/// It is an empty list, as without a URL (RFC 5246, section 7.4.6).
#[test]
fn a_client_with_nothing_that_fits_sends_an_empty_certificate() {
    const ED25519: u16 = 0x0807;
    let mut session = connect(with_url(), GCM, |peer| peer.requested = vec![ED25519]);
    assert_connected(&mut session);
    assert_eq!(session.certificate_url, None);
    assert_eq!(
        sent(&session),
        [CLIENT_HELLO, CERTIFICATE, CLIENT_KEY_EXCHANGE]
    );
}

struct Everybody;

impl PeerVerifier for Everybody {
    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// A client with a raw public key, and with a certificate too if it `has_both`.
fn with_raw_public_key(has_both: bool) -> Subject {
    let now = Instant::now();
    let own = Identity::new();
    let credentials = Credentials::new(Arc::new(Everybody)).accept(&[CertificateType::X509]);
    let credentials = credentials.with_raw_public_key(own.public_key(), own.private_key);
    let credentials = match has_both {
        true => credentials.with_certificate(generate_self_signed_certificate().expect("one")),
        false => credentials,
    };
    let config = Arc::new(with_url().build().expect("config"));
    let dtls = Dtls::new_12_with_credentials(config, credentials, now).expect("credentials");
    Subject::new(dtls, true, now)
}

#[test]
fn only_a_client_with_a_certificate_asks_for_it() {
    let asks = |peer, client| {
        let session = Session::accept(peer, client);
        session.extension_of_hello(CLIENT_CERTIFICATE_URL).is_some()
    };
    assert!(asks(honest(), with_certificate(with_url(), true)));
    assert!(asks(honest(), with_raw_public_key(true)));
    assert!(!asks(honest(), with_raw_public_key(false)));
    assert!(!asks(honest(), with_certificate(config(), true)));
    assert!(!asks(honest_psk(), with_psk(with_url(), true)));
    // Nor does a client of both versions.
    let now = Instant::now();
    let config = Arc::new(with_url().build().expect("config"));
    let certificate = generate_self_signed_certificate().expect("certificate");
    let client = Subject::new(
        Dtls::new_auto(config, certificate, now).expect("a certificate"),
        true,
        now,
    );
    assert!(!asks(honest(), client));
}

/// The two have agreed on a raw public key (RFC 7250), so it is that which goes.
#[test]
fn a_client_sends_no_url_for_a_raw_public_key() {
    const CLIENT_CERTIFICATE_TYPE: u16 = 19;
    let client = with_raw_public_key(true);
    let mut peer = fetching(GCM, &[]);
    peer.more_extensions
        .push((CLIENT_CERTIFICATE_TYPE, vec![2]));
    let mut session = Session::accept(peer, client);
    assert_connected(&mut session);
    assert!(sent(&session).contains(&CERTIFICATE));
    assert_eq!(session.certificate_url, None);
}

/// RFC 6066, section 5, and RFC 5246, section 7.4.1.4.
#[test]
fn a_client_refuses_an_answer_that_is_not_empty() {
    let answer = |config, data: &[u8]| {
        connect(config, GCM, |peer| {
            peer.fetched = None;
            peer.more_extensions
                .push((CLIENT_CERTIFICATE_URL, data.to_vec()));
        })
    };
    assert_connected(&mut connect(with_url(), GCM, |_| {}));
    for data in [&[0][..], &[0, 0]] {
        let mut session = answer(with_url(), data);
        let error = Error::UnexpectedMessage(MalformedHandshake);
        assert_refused_with(&mut session, error, DECODE_ERROR);
    }
    let mut session = answer(config(), &[]);
    let error = UnaskedExtension(CLIENT_CERTIFICATE_URL);
    assert_refused_with(&mut session, error, UNSUPPORTED_EXTENSION);
}

/// RFC 6066, section 5: the client goes on after a warning, and the application can log it.
#[test]
fn a_client_goes_on_when_the_server_did_not_get_the_certificate() {
    let alert = |level, description| {
        let record = record(ALERT, 0, 100, &[level, description]);
        move |peer: &mut Peer| peer.forged = vec![(Part::ChangeCipherSpec, record)]
    };
    let unobtainable = ReceivedAlert::CERTIFICATE_UNOBTAINABLE;
    let wrong_hash = ReceivedAlert::BAD_CERTIFICATE_HASH_VALUE;
    let strict = || with_url().ignore_unprotected_alerts(false);
    for config in [with_url(), strict()] {
        let mut session = connect(config, GCM, alert(WARNING, unobtainable));
        let got = session.subject.dtls.poll_alert().expect("an alert");
        assert_eq!((got.level(), got.description()), (WARNING, 111));
        assert_connected(&mut session);
    }
    for (description, name) in [
        (unobtainable, "certificate_unobtainable"),
        (wrong_hash, "bad_certificate_hash_value"),
    ] {
        let session = connect(strict(), GCM, alert(FATAL, description));
        assert_refused_for(&session, FatalAlert { description });
        assert!(session.subject.error.unwrap().to_string().contains(name));
    }
}

/// A server of ours has no way to get a certificate from a URL, so it does not say that it takes one.
#[test]
fn a_server_takes_no_url() {
    let mut peer = honest();
    peer.more_extensions.push((CLIENT_CERTIFICATE_URL, vec![]));
    let mut session = server(peer);
    assert_connected(&mut session);
    assert_eq!(session.extension_of_hello(CLIENT_CERTIFICATE_URL), None);
}

/// RFC 6066, section 5: the server can get the certificate at once.
#[test]
fn a_configuration_has_only_urls_that_a_server_can_use() {
    let build = |url| {
        let url = ClientCertificateUrl::pki_path(url, [0; 20]);
        config().client_certificate_url(url).build().err()
    };
    let error = dtls::ConfigError::InvalidClientCertificateUrl;
    assert_eq!(build(URL), None);
    assert_eq!(build("/client.p7"), Some(Error::ConfigError(error)));
}
