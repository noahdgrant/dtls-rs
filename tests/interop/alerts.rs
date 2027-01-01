//! What a peer of DTLS 1.2 says when dtls-rs ends the handshake with an alert (RFC 5246, section 7.2.2).

use std::time::Duration;

use dtls::crypto::{CryptoProvider, HashAlgorithm, HmacProvider};
use dtls::CryptoError;

use super::dtls_rs_endpoint::{DtlsRs, builder};
use super::scenarios::{STALLED, TRIES};
use super::{Auth, Endpoint, HANDSHAKE, RECORD_HEADER, Setup, Side};

const CERTIFICATE_VERIFY: u8 = 15;
const SERVER_KEY_EXCHANGE: u8 = 12;

/// HMAC as in the provider of these tests, but the Finished of this side is another one (RFC 5246, sections 5 and
/// 7.4.9).
#[derive(Debug)]
struct WrongFinished {
    default: &'static dyn HmacProvider,
    side: Side,
}

impl HmacProvider for WrongFinished {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let len = self.default.hmac(hash, key, data, out)?;
        let label: &[u8] = match self.side {
            Side::Client => b"client finished",
            Side::Server => b"server finished",
        };
        if data.windows(label.len()).any(|bytes| bytes == label) {
            out[0] ^= 1;
        }
        Ok(len)
    }
}

/// The peer signs, and the signature arrives with a wrong byte. Then the Finished of the peer is not what
/// dtls-rs expects. The peer says `alert` for both.
pub fn peer_is_told(new_peer: fn(&Setup) -> Box<dyn Endpoint>, alert: &str) {
    for dtls_rs_is in Side::BOTH {
        let peer_is = dtls_rs_is.other();
        let signed = match peer_is {
            Side::Client => CERTIFICATE_VERIFY,
            Side::Server => SERVER_KEY_EXCHANGE,
        };
        let setup = |side| Setup {
            side,
            auth: Auth::Certificate,
            // Each message has a record of its own.
            mtu: 4000,
            seed: 0,
        };
        let peer = || new_peer(&setup(peer_is));
        let error = error_of_peer(|| {
            let dtls_rs = DtlsRs::new(&setup(dtls_rs_is));
            handshake(dtls_rs, peer(), |datagram| damage(datagram, signed))
        });
        assert!(error.contains(alert), "{dtls_rs_is:?}, signature: {error}");

        let config = builder().build().expect("config");
        let mut provider: CryptoProvider = config.crypto_provider().clone();
        provider.hmac_provider = Box::leak(Box::new(WrongFinished {
            default: provider.hmac_provider,
            side: peer_is,
        }));
        let error = error_of_peer(|| {
            let dtls_rs = DtlsRs::with_provider(provider.clone(), &setup(dtls_rs_is));
            handshake(dtls_rs, peer(), |_| {})
        });
        assert!(error.contains(alert), "{dtls_rs_is:?}, Finished: {error}");
    }
}

/// Damage the end of the message of this type, where a datagram has it.
fn damage(datagram: &mut [u8], kind: u8) {
    let mut at = 0;
    while at < datagram.len() {
        let len = u16::from_be_bytes([datagram[at + 11], datagram[at + 12]]);
        let end = at + RECORD_HEADER + usize::from(len);
        let is_plain = datagram[at + 3..at + 5] == [0, 0];
        if datagram[at] == HANDSHAKE && is_plain && datagram[at + RECORD_HEADER] == kind {
            datagram[end - 1] ^= 1;
        }
        at = end;
    }
}

/// It is done again where the machine stalled, as that has an error of its own.
fn error_of_peer(handshake: impl Fn() -> String) -> String {
    let mut errors = (0..TRIES).map(|_| handshake());
    let error = errors.find(|error| error != STALLED);
    error.expect("a machine that does not stall")
}

/// The error of the peer.
fn handshake(
    mut dtls_rs: DtlsRs,
    mut peer: Box<dyn Endpoint>,
    change: impl Fn(&mut [u8]),
) -> String {
    let now = Duration::ZERO;
    let mut error = None;
    dtls_rs.handle_timeout(now).expect("dtls-rs starts");
    peer.handle_timeout(now).expect("the peer starts");
    for _ in 0..20 {
        while let Some(mut datagram) = peer.poll_datagram() {
            change(&mut datagram);
            if let Err(e) = dtls_rs.handle_datagram(now, &datagram) {
                error.get_or_insert(e);
            }
        }
        while let Some(datagram) = dtls_rs.poll_datagram() {
            if let Err(e) = peer.handle_datagram(now, &datagram) {
                assert!(error.is_some() || e == STALLED, "dtls-rs has no error: {e}");
                assert!(!dtls_rs.is_connected());
                return e;
            }
        }
    }
    panic!("the peer got no alert, {error:?}");
}
