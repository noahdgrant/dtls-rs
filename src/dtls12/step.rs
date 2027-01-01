//! What the states of a client and of a server have in common. A step takes its state by value and gives the
//! next one, so a handshake that has failed has no state to go on with.

use crate::crypto::SrtpProfile;
use crate::dtls12::message::{Dtls12CipherSuite, Random, SessionId};
use crate::failure::ILLEGAL_PARAMETER;
use crate::{CryptoError, Error};

/// What comes of a step.
pub enum Step<S> {
    /// The next state may have something to do at once.
    Ready(S),
    /// Nothing more happens before something else has come.
    Waiting(S),
}

/// Why the handshake ends.
pub struct Failure {
    pub error: Error,
    /// The alert for the peer, where the place that fails knows it better than the table of errors
    pub alert: Option<u8>,
}

/// What the hellos have settled.
pub struct Hs {
    pub suite: Dtls12CipherSuite,
    pub client_random: Random,
    pub server_random: Random,
    pub srtp_profile: Option<SrtpProfile>,
    /// Whether we keep the session for other connections, if it gets a name
    pub is_kept: bool,
    /// Whether we have signed the handshake, if we are the client
    pub has_signed: bool,
    /// What the ServerHello calls the session, if it does
    pub session_id: SessionId,
    /// How long the ticket may be that the server sends before its ChangeCipherSpec. `None` if it sends none
    pub ticket_room: Option<usize>,
}

impl<E: Into<Error>> From<E> for Failure {
    fn from(error: E) -> Self {
        Failure {
            error: error.into(),
            alert: None,
        }
    }
}

impl Failure {
    pub fn with_alert(alert: u8, error: impl Into<Error>) -> Self {
        Failure {
            error: error.into(),
            alert: Some(alert),
        }
    }

    /// The key exchange cannot go on. A share that is no key is the fault of the peer (RFC 8422, section
    /// 5.11), and the same error is of its certificate elsewhere.
    pub fn of_key_share(error: CryptoError) -> Self {
        match error {
            CryptoError::InvalidPublicKey(_) => Self::with_alert(ILLEGAL_PARAMETER, error),
            _ => error.into(),
        }
    }
}
