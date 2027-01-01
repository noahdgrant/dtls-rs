//! The profile that a server selects, and the keys for it (RFC 5764).

use dtls::SecurityError::UnexpectedUseSrtpExtension;
use dtls::SecurityError::{ServerMustSelectOneSrtpProfile, ServerSelectedDisallowedSrtpProfile};
use dtls::SecurityError::{ServerSelectedUnofferedSrtpMki, SrtpWithoutCertificates};

use super::*;
use crate::srtp::{AES_128_GCM, ERROR, provider_without_srtp_keys};

const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;
const INTERNAL_ERROR: u8 = 80;
const UNSUPPORTED_EXTENSION: u8 = 110;

/// `SRTP_AES128_CM_HMAC_SHA1_80`
const AES_128_CM: u16 = 1;
const UNKNOWN: u16 = 0xfafa;

/// An application that has RTP asks for it.
fn config() -> ConfigBuilder {
    super::config().srtp_profiles(SrtpProfile::ALL)
}

/// The suites with which both sides can show a certificate.
fn suites_with_certificates() -> impl Iterator<Item = u16> {
    suites().filter(|suite| !PSK_SUITES.contains(suite))
}

/// A server that asks the client for its certificate, as is due with SRTP.
pub(super) fn asking(mut peer: Peer) -> Peer {
    peer.requested = vec![ECDSA_SECP256R1_SHA256];
    peer
}

fn client(peer: Peer) -> Session {
    let subject = new(&peer, config(), true);
    Session::accept(peer, subject)
}

fn server(peer: Peer) -> Session {
    let subject = new(&peer, config(), false);
    Session::connect(peer, subject)
}

/// Section 4.1: it is only used for RTP and RTCP, which the application knows of, and with certificates.
#[test]
fn nobody_has_srtp_who_does_not_ask_for_it() {
    for suite in suites() {
        for profiles in [None, Some(&[][..]), Some(SrtpProfile::ALL)] {
            let config = |is_client| {
                let peer = match is_client {
                    true => honest_with(suite),
                    false => with_profiles(honest_with(suite), &[AES_128_GCM]),
                };
                let config = super::config();
                let config = match profiles {
                    Some(profiles) => config.srtp_profiles(profiles),
                    None => config,
                };
                (new(&peer, config, is_client), peer)
            };
            let is_asked_for = profiles.is_some_and(|profiles| !profiles.is_empty())
                && !PSK_SUITES.contains(&suite);
            let (subject, peer) = config(true);
            let mut session = Session::accept(peer, subject);
            let offered = session.extension_of_hello(USE_SRTP);
            assert_eq!(offered.is_some(), is_asked_for);
            assert_connected(&mut session);
            let (subject, peer) = config(false);
            let mut session = Session::connect(peer, subject);
            let answer = session.extension_of_hello(USE_SRTP);
            assert_eq!(answer.is_some(), is_asked_for);
            assert_connected(&mut session);
        }
    }
}

/// The peer has these profiles in its hello, and no MKI.
pub(super) fn with_profiles(mut peer: Peer, profiles: &[u16]) -> Peer {
    let profiles: Vec<u8> = profiles.iter().flat_map(|one| one.to_be_bytes()).collect();
    let data = [with_len::<2>(&profiles), vec![0]].concat();
    peer.more_extensions = vec![(USE_SRTP, data)];
    peer
}

/// Section 4.1.1: the client may list many profiles, but the server selects one of them.
#[test]
fn a_client_takes_exactly_one_srtp_profile() {
    for suite in suites_with_certificates() {
        let select = |profiles| client(asking(with_profiles(honest_with(suite), profiles)));
        assert_connected(&mut select(&[AES_128_GCM]));
        for profiles in [
            &[AES_128_GCM, AES_128_CM][..],
            &[AES_128_GCM, AES_128_GCM],
            &[AES_128_GCM, UNKNOWN],
            &[UNKNOWN, AES_128_GCM],
            &[UNKNOWN],
        ] {
            let mut session = select(profiles);
            assert_refused_with(
                &mut session,
                ServerMustSelectOneSrtpProfile,
                ILLEGAL_PARAMETER,
            );
        }
    }
    let config = config().srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80]);
    let peer = with_profiles(honest(), &[AES_128_GCM]);
    let mut session = Session::accept(peer, with_certificate(config, true));
    let error = ServerSelectedDisallowedSrtpProfile(SrtpProfile::AEAD_AES_128_GCM);
    assert_refused_with(&mut session, error, ILLEGAL_PARAMETER);
}

/// Section 4.1.3: no MKI in the answer says that the server does not use that of the client.
#[test]
fn a_server_answers_an_mki_with_an_empty_one() {
    for mki in [&[][..], &[7], &[7; 255]] {
        let mut peer = honest();
        let profiles = with_len::<2>(&AES_128_GCM.to_be_bytes());
        peer.more_extensions = vec![(USE_SRTP, [profiles.clone(), with_len::<1>(mki)].concat())];
        let mut session = server(peer);
        let answer = [profiles, vec![0]].concat();
        assert_eq!(session.extension_of_hello(USE_SRTP), Some(answer));
        assert_connected(&mut session);
    }
}

/// Section 4.1.3: an MKI in the answer has to be that of the client, which has none.
#[test]
fn a_client_refuses_an_mki_that_it_did_not_offer() {
    for suite in suites_with_certificates() {
        for mki in [&[0][..], &[7], &[7; 255]] {
            let mut peer = honest_with(suite);
            let profiles = with_len::<2>(&AES_128_GCM.to_be_bytes());
            peer.more_extensions = vec![(USE_SRTP, [profiles, with_len::<1>(mki)].concat())];
            let mut session = client(peer);
            assert_refused_with(
                &mut session,
                ServerSelectedUnofferedSrtpMki,
                ILLEGAL_PARAMETER,
            );
        }
    }
}

/// Section 4.2: SRTP has no other keys, so the session is not complete without them.
#[test]
fn neither_side_connects_without_the_keys_for_srtp() {
    for is_client in [true, false] {
        for has_srtp in [true, false] {
            let config = config().with_crypto_provider(provider_without_srtp_keys());
            let subject = with_certificate(config, is_client);
            let peer = match has_srtp {
                true => with_profiles(honest(), &[AES_128_GCM]),
                false => honest(),
            };
            let mut session = match is_client {
                true => Session::accept(asking(peer), subject),
                false => Session::connect(peer, subject),
            };
            if has_srtp {
                assert_refused_for(&session, ERROR);
                // The Finished of the server is still in its queue then, and does not go.
                let epoch = u16::from(is_client);
                assert_eq!(session.alerts(), [(epoch, vec![2, INTERNAL_ERROR])]);
                assert!(session.subject.dtls.is_closed());
            } else {
                assert_connected(&mut session);
            }
        }
    }
}

/// Section 4.1: both sides show a certificate. A server that asks for none does not agree to SRTP, and a client does not
/// go on with one that does.
#[test]
fn srtp_goes_with_certificates_of_both_sides() {
    for suite in suites_with_certificates() {
        let offer = || with_profiles(honest_with(suite), &[AES_128_GCM]);
        for asks in [true, false] {
            let config = config().require_client_certificate(asks);
            let mut session = Session::connect(offer(), with_certificate(config, false));
            assert_eq!(session.extension_of_hello(USE_SRTP).is_some(), asks);
            assert_connected(&mut session);
            assert_eq!(session.subject.srtp.is_some(), asks);
        }

        // The last one asks only for what the client cannot sign.
        for requested in [vec![], vec![0x0401]] {
            let mut peer = offer();
            peer.requested = requested;
            let mut session = client(peer);
            assert_refused_with(&mut session, SrtpWithoutCertificates, HANDSHAKE_FAILURE);
            assert!(session.subject.srtp.is_none());
        }
    }
}

/// Section 4.1: a client with a pre-shared key has not offered it, also if the application wants it.
#[test]
fn a_client_refuses_srtp_with_a_key() {
    for suite in suites().filter(|suite| PSK_SUITES.contains(suite)) {
        let mut session = client(with_profiles(honest_with(suite), &[AES_128_GCM]));
        let error = UnexpectedUseSrtpExtension;
        assert_refused_with(&mut session, error, UNSUPPORTED_EXTENSION);
    }
}
