//! `max_fragment_length`, in both hellos and in the records after them (RFC 6066, section 4).

use dtls::MaxFragmentLength::{self, Bytes512, Bytes1024, Bytes2048, Bytes4096};

use super::*;

const RECORD_OVERFLOW: u8 = 22;
const ILLEGAL_PARAMETER: u8 = 47;

/// Each size, with its value in the extension.
const SIZES: [(MaxFragmentLength, u8, usize); 4] = [
    (Bytes512, 1, 1 << 9),
    (Bytes1024, 2, 1 << 10),
    (Bytes2048, 3, 1 << 11),
    (Bytes4096, 4, 1 << 12),
];

/// With this in the `max_fragment_length` of its hello. It keeps to the smallest size itself.
fn with_size(mut peer: Peer, data: &[u8]) -> Peer {
    peer.more_extensions
        .push((MAX_FRAGMENT_LENGTH, data.to_vec()));
    peer.most_in_part = Some(500);
    peer
}

/// A client that asks for this size, with a server that has this in its hello.
fn client_asking(config: ConfigBuilder, size: MaxFragmentLength, peer: Peer) -> Session {
    let subject = new(&peer, config.max_fragment_length(size), true);
    Session::accept(peer, subject)
}

#[test]
fn the_sizes_are_those_of_the_rfc() {
    for (size, _, bytes) in SIZES {
        assert_eq!(size.bytes(), bytes);
    }
}

#[test]
fn a_client_asks_for_its_size() {
    let now = Instant::now();
    for new in [Dtls::new_12, Dtls::new_auto] {
        for (size, value, _) in SIZES {
            let config = config().max_fragment_length(size);
            let config = Arc::new(config.build().expect("config"));
            let certificate = generate_self_signed_certificate().expect("certificate");
            let client = Subject::new(
                new(config, certificate, now).expect("a certificate"),
                true,
                now,
            );
            assert_eq!(client.dtls.max_fragment_length(), None);
            let session = Session::accept(honest(), client);
            let sent = session.extension_of_hello(MAX_FRAGMENT_LENGTH);
            assert_eq!(sent, Some(vec![value]));
            // This server has not agreed.
            assert!(session.subject.connected, "{:?}", session.subject.error);
            assert_eq!(session.subject.dtls.max_fragment_length(), None);
        }
    }
    let session = client(honest());
    assert_eq!(session.extension_of_hello(MAX_FRAGMENT_LENGTH), None);
}

#[test]
fn a_server_agrees_to_each_size() {
    for suite in suites() {
        for (size, value, _) in SIZES {
            let mut session = server(with_size(honest_with(suite), &[value]));
            assert_connected(&mut session);
            let answer = session.extension_of_hello(MAX_FRAGMENT_LENGTH);
            assert_eq!(answer, Some(vec![value]));
            assert_eq!(session.subject.dtls.max_fragment_length(), Some(size));
        }
        let mut session = server(honest_with(suite));
        assert_connected(&mut session);
        assert_eq!(session.extension_of_hello(MAX_FRAGMENT_LENGTH), None);
        assert_eq!(session.subject.dtls.max_fragment_length(), None);
    }
}

#[test]
fn a_server_refuses_a_size_that_there_is_not() {
    for suite in suites() {
        for value in [0, 5, 14, 255] {
            let mut session = server(with_size(honest_with(suite), &[value]));
            let error = SecurityError::WrongMaxFragmentLength(value);
            assert_refused_with(&mut session, error, ILLEGAL_PARAMETER);
        }
    }
}

#[test]
fn a_client_refuses_another_size() {
    for suite in suites() {
        for (size, asked, _) in SIZES {
            for value in [0, 1, 2, 3, 4, 5, 255] {
                let peer = with_size(honest_with(suite), &[value]);
                let mut session = client_asking(config(), size, peer);
                if value == asked {
                    assert_connected(&mut session);
                    assert_eq!(session.subject.dtls.max_fragment_length(), Some(size));
                    continue;
                }
                let error = SecurityError::WrongMaxFragmentLength(value);
                assert_refused_with(&mut session, error, ILLEGAL_PARAMETER);
            }
        }
    }
}

/// Either waits for another hello then, as with each that it cannot read.
#[test]
fn the_extension_has_one_byte() {
    for (data, connects) in [(&[1][..], true), (&[], false), (&[1, 1], false)] {
        let session = client_asking(config(), Bytes512, with_size(honest(), data));
        assert_eq!(session.subject.connected, connects);
        let session = server(with_size(honest(), data));
        assert_eq!(session.subject.connected, connects);
    }
}

/// A chain that needs more than one record of each size, and datagrams with room for it.
fn long_chain() -> ConfigBuilder {
    any_chain().mtu(20_000).intermediates(vec![vec![7; 9000]])
}

/// How much content the records of dtls-rs with handshake messages have, but for those with a ClientHello.
fn sizes_of_messages(session: &mut Session) -> Vec<usize> {
    session.opened();
    let plain = session.received.iter();
    let plain = plain.filter(|record| {
        record[0] == HANDSHAKE && record[4] == 0 && record[RECORD_HEADER] != CLIENT_HELLO
    });
    plain.map(|record| record.len() - RECORD_HEADER).collect()
}

#[test]
fn both_cut_their_messages() {
    for (size, value, bytes) in SIZES {
        let mut peer = with_size(honest(), &[value]);
        peer.requested = vec![ECDSA_SECP256R1_SHA256];
        let mut client = client_asking(long_chain(), size, peer);
        let peer = with_size(honest(), &[value]);
        let subject = with_certificate(long_chain(), false);
        let mut server = Session::connect(peer, subject);
        for session in [&mut client, &mut server] {
            assert_connected(session);
            let sizes = sizes_of_messages(session);
            assert_eq!(sizes.iter().max(), Some(&bytes), "{sizes:?}");
        }
    }
}

#[test]
fn data_fits_in_a_record_of_that_size() {
    for suite in suites() {
        for (size, value, bytes) in SIZES {
            let most = vec![b'x'; bytes];
            let more = vec![b'x'; bytes + 1];
            let peer = || with_size(honest_with(suite), &[value]);
            for mut session in [client_asking(config(), size, peer()), server(peer())] {
                session.give(APPLICATION_DATA, 1, &most);
                assert_eq!(session.subject.data, [&most[..]]);

                let sent = session.subject.dtls.send_application_data(&more);
                assert_eq!(sent, Err(Error::RecordTooLarge));
                session.subject.send(&most);
                assert_eq!(session.opened().last(), Some(&most));
                assert_eq!(session.subject.error, None);

                // Nobody is told of a longer one that does not authenticate.
                let mut forged = session.record(APPLICATION_DATA, 1, &more);
                damage(&mut forged);
                session.subject.give(&forged);
                assert_eq!((session.alerts(), &session.subject.error), (vec![], &None));
                session.give(APPLICATION_DATA, 1, &more);
                assert_eq!(session.subject.data, [&most[..]]);
                assert_eq!(session.subject.error, Some(RecordOverflow.into()));
                assert_eq!(session.alerts(), [(1, vec![2, RECORD_OVERFLOW])]);
            }
        }
    }
}

/// A client does not know at first whether the server will agree. It keeps to its size in any case.
#[test]
fn a_client_sends_no_more_than_it_asks_for() {
    let size = || config().max_fragment_length(Bytes512);
    let mut client = with_psk(size(), true);
    let sent = client.dtls.send_application_data(&[b'x'; 513]);
    assert_eq!(sent, Err(Error::RecordTooLarge));

    let mut session = client_asking(config(), Bytes512, honest());
    let sent = session.subject.dtls.send_application_data(&[b'x'; 513]);
    assert_eq!(sent, Err(Error::RecordTooLarge));
    // The server has not agreed, so it can send more.
    session.give(APPLICATION_DATA, 1, &[b'x'; 513]);
    assert_eq!(session.subject.data, [[b'x'; 513]]);
}

/// It does not know the size before the hello of the client.
#[test]
fn a_server_leaves_out_early_data_that_is_too_large() {
    let mut subject = with_certificate(config(), false);
    for len in [512, 513, 3] {
        let data = vec![b'x'; len];
        let sent = subject.dtls.send_application_data(&data);
        assert_eq!(sent, Ok(len));
    }
    let mut session = Session::connect(with_size(honest(), &[1]), subject);
    assert_eq!(session.subject.error, None);
    let opened = session.opened();
    let data: Vec<usize> = opened[opened.len() - 2..].iter().map(Vec::len).collect();
    assert_eq!(data, [512, 3]);
    assert_connected(&mut session);
}
