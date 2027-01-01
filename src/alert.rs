use core::ops::RangeInclusive;

use arrayvec::ArrayVec;

use crate::{Error, ProtocolVersion};

/// How many alerts are kept until the application takes them.
const MAX_ALERTS: usize = 8;

/// The descriptions of RFC 6066, section 9, which are about its extensions.
pub const OF_EXTENSIONS: RangeInclusive<u8> = 111..=114;

/// An alert that the peer sent (RFC 5246, section 7.2).
///
/// [`Dtls::poll_alert`](crate::Dtls::poll_alert) and
/// [`PskClient::poll_alert`](crate::PskClient::poll_alert) give these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedAlert {
    level: u8,
    description: u8,
    is_protected: bool,
}

impl ReceivedAlert {
    /// The description `certificate_unobtainable`: the server did not get the certificate from the URL of the client
    /// (RFC 6066, section 5). As a warning it ends nothing.
    pub const CERTIFICATE_UNOBTAINABLE: u8 = 111;
    /// The description `bad_certificate_hash_value`: what the server got from the URL of the client does not have the
    /// hash that the client sent (RFC 6066, section 5). It is always fatal.
    pub const BAD_CERTIFICATE_HASH_VALUE: u8 = 114;

    pub(crate) fn new(level: u8, description: u8, is_protected: bool) -> Self {
        ReceivedAlert {
            level,
            description,
            is_protected,
        }
    }

    /// The level as it was sent: 1 is a warning and 2 is fatal.
    ///
    /// DTLS 1.3 ignores it (RFC 8446, section 6).
    pub fn level(&self) -> u8 {
        self.level
    }

    /// The description as it was sent, such as 0 for close_notify.
    pub fn description(&self) -> u8 {
        self.description
    }

    /// Whether the keys of this connection protected it, so that the peer sent it.
    ///
    /// Anyone who can send to this endpoint can forge one that is not protected.
    pub fn is_protected(&self) -> bool {
        self.is_protected
    }
}

/// Whether an application can end a session with this fatal alert.
pub fn check_own(description: u8, version: ProtocolVersion) -> Result<(), Error> {
    let is_fatal = match description {
        // They must not be sent (RFC 5246, section 7.2.2).
        21 | 41 | 60 => false,
        // There is no compression that could fail.
        30 => false,
        // user_canceled and no_renegotiation are warnings. In DTLS 1.3 the first ends nothing (RFC 8446, section 6.1).
        90 | 100 => false,
        // RFC 8446, appendix B.2
        ReceivedAlert::CERTIFICATE_UNOBTAINABLE | ReceivedAlert::BAD_CERTIFICATE_HASH_VALUE => {
            version != ProtocolVersion::DTLS1_3
        }
        _ => true,
    };
    is_fatal
        .then_some(())
        .ok_or(Error::AlertNotToSend(description))
}

/// The last alerts, oldest first.
#[derive(Debug, Default)]
pub struct AlertQueue {
    alerts: ArrayVec<ReceivedAlert, MAX_ALERTS>,
}

impl AlertQueue {
    /// Add an alert. If there is no room, the oldest makes way.
    ///
    /// Forged alerts never push out a protected one.
    pub fn push(&mut self, alert: ReceivedAlert) {
        if self.alerts.is_full() {
            let unprotected = self.alerts.iter().position(|queued| !queued.is_protected);
            if unprotected.is_none() && !alert.is_protected {
                return;
            }
            self.alerts.remove(unprotected.unwrap_or(0));
        }
        self.alerts.push(alert);
    }

    pub fn pop(&mut self) -> Option<ReceivedAlert> {
        self.alerts.pop_at(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue_of(alerts: impl IntoIterator<Item = (u8, bool)>) -> Vec<u8> {
        let mut queue = AlertQueue::default();
        for (description, is_protected) in alerts {
            queue.push(ReceivedAlert::new(1, description, is_protected));
        }
        std::iter::from_fn(|| queue.pop())
            .map(|alert| alert.description())
            .collect()
    }

    #[test]
    fn full_queue_gives_up_the_oldest() {
        let last: Vec<u8> = (92..100).collect();
        assert_eq!(queue_of((0..100).map(|n| (n, false))), last);
        assert_eq!(queue_of((0..100).map(|n| (n, true))), last);
    }

    #[test]
    fn unprotected_alerts_do_not_push_out_protected_ones() {
        let alerts = (0..100).map(|n| (n, n == 1 || n == 50));
        assert_eq!(queue_of(alerts), [1, 50, 94, 95, 96, 97, 98, 99]);

        let protected_first = (0..100).map(|n| (n, n < 8));
        assert_eq!(queue_of(protected_first), [0, 1, 2, 3, 4, 5, 6, 7]);
    }
}
