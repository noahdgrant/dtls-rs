//! A client of both versions whose first ClientHello does not fit in a datagram, so that it goes in
//! fragments (RFC 6347, section 4.2.3, and RFC 9147, section 5.5).

use std::time::Duration;

use super::dtls_rs_endpoint::DtlsRs;
use super::{Auth, Endpoint, Faults, Link, Setup, Side};

/// A handshake and data with this server, with datagrams of at most `mtu` bytes from the client. The hello
/// has to take this many of them. Each gets lost once, and they arrive in another order.
pub fn completes(server: fn(&Setup) -> Box<dyn Endpoint>, auth: Auth, mtu: u16, count: usize) {
    let late = |number| {
        (
            Side::Client,
            number,
            Duration::from_millis(100 - number as u64),
        )
    };
    let mut all = vec![
        ("nothing", Faults::default()),
        (
            "the last fragment comes first",
            Faults {
                late: (0..count).map(late).collect(),
                ..Faults::default()
            },
        ),
    ];
    all.extend((0..count).map(|number| {
        let faults = Faults {
            lost: vec![(Side::Client, number)],
            ..Faults::default()
        };
        ("a fragment is lost", faults)
    }));
    for (what, faults) in all {
        let setup = |side, mtu| Setup {
            side,
            auth,
            mtu,
            seed: 0,
        };
        let client = DtlsRs::of_both_versions(&setup(Side::Client, mtu));
        let server = server(&setup(Side::Server, 600));
        let why = format!("{auth:?}, {mtu} bytes, {what}: {faults:?}");
        let mut link = Link::new(Box::new(client), server, faults);
        let done = link.handshake().and_then(|()| link.exchange_data());
        done.unwrap_or_else(|e| panic!("{why}: {e}"));
        assert_eq!(link.seen.parts(Side::Client, 0), count, "{why}");
        let retries = usize::from(auth == Auth::Certificate13Retry);
        assert_eq!(link.seen.retries, retries, "{why}");
    }
}
