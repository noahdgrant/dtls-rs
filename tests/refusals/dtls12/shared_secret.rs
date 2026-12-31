//! What a key exchange of a provider may give (RFC 8422, section 5.10).

use dtls::crypto::{ActiveKeyExchange, Buf, SupportedKxGroup};

use super::*;

const INTERNAL_ERROR: u8 = 80;

/// The longest secret is that of secp521r1.
const MOST: usize = 66;

type Change = fn(&mut Buf);

/// Changes the secret that the default provider gives.
#[derive(Debug)]
struct Changing<T>(T, Change);

impl SupportedKxGroup for Changing<&'static dyn SupportedKxGroup> {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let exchange = self.0.start_exchange(buf)?;
        Ok(Box::new(Changing(exchange, self.1)))
    }
}

impl ActiveKeyExchange for Changing<Box<dyn ActiveKeyExchange>> {
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        self.0.complete(peer_pub, out)?;
        (self.1)(out);
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

fn session(suite: u16, is_client: bool, change: Change) -> Session {
    let provider = Config::default().crypto_provider().clone();
    // DTLS 1.2 does not have the other one.
    let is_ecdhe = |group: &&&dyn SupportedKxGroup| group.name() != NamedGroup::X25519MLKEM768;
    let groups = provider.kx_groups.iter().filter(is_ecdhe);
    let groups = groups.map(|group| {
        let group: &dyn SupportedKxGroup = Box::leak(Box::new(Changing(*group, change)));
        group
    });
    let kx_groups = Vec::leak(groups.collect());
    let config = config().with_crypto_provider(CryptoProvider {
        kx_groups,
        ..provider
    });
    let peer = honest_with(suite);
    let subject = new(&peer, config, is_client);
    match is_client {
        true => Session::accept(peer, subject),
        false => Session::connect(peer, subject),
    }
}

#[test]
fn a_secret_that_is_too_long_ends_the_handshake() {
    let changes: [Change; 4] = [
        |out| out.resize(MOST + 1, 0),
        |out| out.extend_from_slice(&[0; MOST]),
        |out| (0..MOST).for_each(|_| out.push(0)),
        // In another place, which is not wiped
        |out| {
            *out = Buf::new();
            out.resize(MOST + 1, 0);
        },
    ];
    // PSK with ECDHE has the secret too (RFC 5489, section 2).
    for suite in [
        ECDHE_ECDSA_AES128_GCM_SHA256,
        ECDHE_PSK_CHACHA20_POLY1305_SHA256,
    ] {
        for is_client in [true, false] {
            assert_connected(&mut session(suite, is_client, |_| {}));
            for change in changes {
                let mut session = session(suite, is_client, change);
                assert_refused_for(&session, CryptoError::SecretTooLong);
                assert_eq!(session.alerts(), [(0, vec![2, INTERNAL_ERROR])]);
            }
        }
    }
}
