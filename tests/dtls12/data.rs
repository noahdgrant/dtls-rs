//! DTLS 1.2 application data tests.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::Dtls;

use crate::common::*;

#[test]
fn dtls12_application_data_exchange() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls12_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_12(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_12(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    let client_data = b"hello";
    let server_data = b"world";

    let mut client_connected = false;
    let mut server_connected = false;
    let mut client_received: Vec<u8> = Vec::new();
    let mut server_received: Vec<u8> = Vec::new();
    let mut client_sent = false;
    let mut server_sent = false;

    for _ in 0..50 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        // Collect received app data
        for data in &client_out.app_data {
            client_received.extend_from_slice(data);
        }
        for data in &server_out.app_data {
            server_received.extend_from_slice(data);
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        // Send data once connected
        if client_connected && !client_sent {
            client
                .send_application_data(client_data)
                .expect("client send");
            client_sent = true;
        }
        if server_connected && !server_sent {
            server
                .send_application_data(server_data)
                .expect("server send");
            server_sent = true;
        }

        if !client_received.is_empty() && !server_received.is_empty() {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected");
    assert!(server_connected, "Server should be connected");
    assert_eq!(
        server_received, client_data,
        "Server should receive client's data"
    );
    assert_eq!(
        client_received, server_data,
        "Client should receive server's data"
    );
}

#[test]
fn dtls12_multiple_application_data_messages() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls12_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_12(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_12(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // First complete handshake
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..50 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected");
    assert!(server_connected, "Server should be connected");

    // Now send 5 distinct messages
    let messages = vec![
        b"Message 1".to_vec(),
        b"Message 2".to_vec(),
        b"Message 3 is a bit longer".to_vec(),
        b"Message 4".to_vec(),
        b"Message 5 - the final one".to_vec(),
    ];

    for msg in &messages {
        client.send_application_data(msg).expect("client send");
    }

    let mut server_received: Vec<Vec<u8>> = Vec::new();

    for _ in 0..20 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        deliver_packets(&client_out.packets, &mut server);

        let server_out = drain_outputs(&mut server);
        for data in server_out.app_data {
            server_received.push(data);
        }

        if server_received.len() >= messages.len() {
            break;
        }

        now += Duration::from_millis(10);
    }

    // Flatten and compare to verify all messages received in order
    let expected: Vec<u8> = messages.iter().flatten().copied().collect();
    let received: Vec<u8> = server_received.iter().flatten().copied().collect();

    assert_eq!(
        received, expected,
        "All 5 messages should be received in order"
    );
}

#[test]
fn dtls12_bidirectional_data_exchange() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls12_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_12(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_12(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..50 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected");
    assert!(server_connected, "Server should be connected");

    // Exchange data in both directions simultaneously for 10 rounds
    let rounds = 10;
    let mut client_received_count = 0;
    let mut server_received_count = 0;

    for i in 0..rounds {
        let client_msg = format!("Client message {}", i);
        let server_msg = format!("Server message {}", i);

        client
            .send_application_data(client_msg.as_bytes())
            .expect("client send");
        server
            .send_application_data(server_msg.as_bytes())
            .expect("server send");

        for _ in 0..10 {
            client.handle_timeout(now).expect("client timeout");
            server.handle_timeout(now).expect("server timeout");

            let client_out = drain_outputs(&mut client);
            let server_out = drain_outputs(&mut server);

            client_received_count += client_out.app_data.len();
            server_received_count += server_out.app_data.len();

            deliver_packets(&client_out.packets, &mut server);
            deliver_packets(&server_out.packets, &mut client);

            now += Duration::from_millis(5);
        }
    }

    assert_eq!(
        client_received_count, rounds,
        "Client should receive all {} server messages",
        rounds
    );
    assert_eq!(
        server_received_count, rounds,
        "Server should receive all {} client messages",
        rounds
    );
}

#[test]
fn dtls12_many_small_messages() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls12_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_12(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_12(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..50 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected");
    assert!(server_connected, "Server should be connected");

    // Send 100 small messages from client to server.
    // Drain and deliver after each send to respect the Sans-IO poll-to-timeout
    // contract and the transmit queue capacity.
    let message_count = 100usize;
    let mut received_count = 0usize;

    for i in 0..message_count {
        let msg = format!("M{}", i);
        client.send_application_data(msg.as_bytes()).expect("send");

        let client_pkts = collect_packets(&mut client);
        deliver_packets(&client_pkts, &mut server);

        let server_out = drain_outputs(&mut server);
        for data in &server_out.app_data {
            assert_eq!(data, msg.as_bytes(), "message {} should match", i);
            received_count += 1;
        }
    }

    assert_eq!(
        received_count, message_count,
        "All 100 small messages should be received"
    );
}

#[test]
fn dtls12_large_application_data() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls12_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_12(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_12(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..50 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected");
    assert!(server_connected, "Server should be connected");

    // Send data larger than default MTU (1150 bytes)
    let large_data: Vec<u8> = (0..2000).map(|i| (i % 256) as u8).collect();

    client
        .send_application_data(&large_data)
        .expect("client send large data");

    let mut server_received: Vec<u8> = Vec::new();

    for _ in 0..50 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        deliver_packets(&client_out.packets, &mut server);

        let server_out = drain_outputs(&mut server);
        for data in server_out.app_data {
            server_received.extend_from_slice(&data);
        }

        if server_received.len() >= large_data.len() {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert_eq!(
        server_received, large_data,
        "Server should receive the full 2000-byte payload intact"
    );
}

/// The peer only reads data once it has our Finished (RFC 6347, section 4.2.4).
#[test]
fn data_that_waited_goes_after_our_finished() {
    let certificate =
        || dtls::certificate::generate_self_signed_certificate().expect("certificate");
    let now = Instant::now();
    let mut client = Dtls::new_12(dtls12_config(), certificate(), now).expect("a certificate");
    client.set_active(true);
    let mut server = Dtls::new_12(dtls12_config(), certificate(), now).expect("a certificate");
    server.set_active(false);
    server.send_application_data(b"early").expect("wait");

    let mut protected = Vec::new();
    for _ in 0..8 {
        client.handle_timeout(now).expect("client");
        deliver_packets(&collect_packets(&mut client), &mut server);
        server.handle_timeout(now).expect("server");
        let packets = collect_packets(&mut server);
        let records = collect_headers(&packets).into_iter();
        protected.extend(records.filter(|r| r.epoch == 1).map(|r| (r.ctype, r.seq)));
        deliver_packets(&packets, &mut client);
    }
    assert_eq!(protected, [(22, 0), (23, 1)]);
}

/// RFC 6347, section 4.1: each side has the Finished of the other before it sends data. The records come one
/// by one, so that each side is there with keys and without that Finished.
#[test]
fn no_data_goes_before_the_handshake_is_complete() {
    const DATA: u8 = 23;
    let now = Instant::now();
    let mut ends = [(); 2].map(|_| {
        let certificate = dtls::certificate::generate_self_signed_certificate();
        Dtls::new_12(dtls12_config(), certificate.expect("certificate"), now)
            .expect("a certificate")
    });
    ends[0].set_active(true);

    let mut is_connected = [false; 2];
    let mut came = [0; 2];
    let mut on_the_way = VecDeque::from([(1, Vec::new()), (0, Vec::new())]);
    while came.contains(&0) {
        let (end, record) = on_the_way.pop_front().expect("they go on");
        ends[end].handle_packet(&record).expect("take");
        ends[end].handle_timeout(now).expect("go on");
        ends[end].send_application_data(b"data").expect("wait");
        let sent = drain_outputs(&mut ends[end]);
        is_connected[end] |= sent.connected;
        came[end] += sent.app_data.len();
        for packet in &sent.packets {
            let mut rest = &packet[..];
            while !rest.is_empty() {
                let len = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
                let (record, others) = rest.split_at(13 + len);
                assert!(is_connected[end] || record[0] != DATA, "end {end}");
                on_the_way.push_back((1 - end, record.to_vec()));
                rest = others;
            }
        }
    }
    assert_eq!(is_connected, [true; 2]);
}

/// What an application sends before the end of the handshake goes in its order, also if the queue has no
/// room for all of it at once. So does what it sends after that, and the end.
#[test]
fn dtls12_data_from_before_the_handshake_waits_for_room() {
    use dtls::certificate::generate_self_signed_certificate;
    use dtls::{Config, Error, NamedGroup};

    const EARLY: u8 = 7;
    // It may go on at once, or once the other end has all of the data from before, or only close.
    for (sender, waits, all) in [0, 1]
        .into_iter()
        .flat_map(|end| [(end, false, 10), (end, true, 10), (end, false, EARLY)])
    {
        let mut now = Instant::now();
        let mut ends = [(); 2].map(|_| {
            let config = Config::builder()
                .max_queue_tx(2)
                .kx_groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                .build();
            let certificate = generate_self_signed_certificate().expect("certificate");
            Dtls::new_12(Arc::new(config.expect("build config")), certificate, now)
                .expect("a certificate")
        });
        ends[0].set_active(true);
        let data = |number| vec![number; 1000];
        let mut next = 0;
        while next < EARLY {
            let taken = ends[sender].send_application_data(&data(next));
            taken.expect("data to keep");
            next += 1;
        }

        let mut is_connected = false;
        let mut has_closed = false;
        let mut came = Vec::new();
        let mut close_came = false;
        for step in 0..400 {
            let from = step % 2;
            let sent = drain_outputs(&mut ends[from]);
            is_connected |= from == sender && sent.connected;
            if from != sender {
                came.extend(sent.app_data);
                close_came |= sent.close_notify;
            }
            for packet in sent.packets {
                let taken = ends[1 - from].handle_packet(&packet);
                taken.expect("no error");
            }
            let goes_on = is_connected && (!waits || came.len() >= usize::from(EARLY));
            if from == sender && goes_on && !has_closed {
                // It has more to send, and then no more.
                let result = if next < all {
                    let result = ends[from].send_application_data(&data(next));
                    next += u8::from(result.is_ok());
                    result.map(drop)
                } else {
                    let result = ends[from].close();
                    has_closed = result.is_ok();
                    result
                };
                assert!(matches!(result, Ok(()) | Err(Error::TransmitQueueFull)));
            }
            if sent.timeout.is_some_and(|when| when <= now) {
                ends[from].handle_timeout(now).expect("no error");
            }
            now += Duration::from_millis(1);
        }
        assert_eq!(came, (0..all).map(data).collect::<Vec<_>>());
        assert!(close_came);
    }
}

/// RFC 5764, section 4.1: a datagram has one record of application data at most, once a profile for SRTP is
/// agreed on. This also goes for data that waited for the end of the handshake.
#[test]
fn with_srtp_each_record_of_data_has_its_own_datagram() {
    use dtls::certificate::generate_self_signed_certificate;
    use dtls::{Config, SrtpProfile};

    const DATA: u8 = 23;
    for (profiles, at_most) in [(SrtpProfile::ALL, 1), (&[], 3)] {
        // Only with a profile of both sides is one agreed on.
        let mut ends = [SrtpProfile::ALL, profiles].map(|profiles| {
            let config = Config::builder().srtp_profiles(profiles).build();
            let certificate = generate_self_signed_certificate().expect("certificate");
            let config = Arc::new(config.expect("config"));
            Dtls::new_12(config, certificate, Instant::now()).expect("a certificate")
        });
        ends[0].set_active(true);
        let mut now = Instant::now();
        let send = |end: &mut Dtls| {
            for number in 0..3 {
                end.send_application_data(&[number; 20]).expect("send");
            }
        };
        ends.iter_mut().for_each(send);
        let mut is_connected = [false; 2];
        let mut came = [Vec::new(), Vec::new()];
        let mut most = [0; 2];
        for step in 0..60 {
            let from = step % 2;
            ends[from].handle_timeout(now).expect("go on");
            let sent = drain_outputs(&mut ends[from]);
            if sent.connected {
                is_connected[from] = true;
                send(&mut ends[from]);
            }
            came[from].extend(sent.app_data);
            for packet in &sent.packets {
                let records = parse_records(packet);
                let count = records.iter().filter(|one| one.ctype == DATA).count();
                most[from] = count.max(most[from]);
                ends[1 - from].handle_packet(packet).expect("take");
            }
            now += Duration::from_millis(1);
        }
        assert_eq!(is_connected, [true; 2]);
        let all: Vec<_> = [0, 1, 2, 0, 1, 2].map(|number| vec![number; 20]).into();
        assert_eq!(came, [all.clone(), all]);
        assert_eq!(most, [at_most; 2]);
    }
}
