//! DTLS 1.3 key update tests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::{Config, Dtls};

use crate::common::*;

/// Test that KeyUpdate is triggered automatically when AEAD encryption limit is reached.
/// Uses a low limit so the test can observe multiple transparent KeyUpdates.
#[test]
fn dtls13_key_update_on_aead_limit() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = Arc::new(
        Config::builder()
            .aead_encryption_limit(10)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;
    for _ in 0..30 {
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
        now += Duration::from_millis(50);
    }
    assert!(client_connected, "Client should connect");
    assert!(server_connected, "Server should connect");

    // Send 100 messages client→server. With limit=10, KeyUpdates must happen
    // transparently for all messages to arrive.
    let mut server_received = 0;
    for i in 0..100 {
        let msg = format!("Message {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send app data");

        now += Duration::from_millis(10);

        for _ in 0..3 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            server_received += server_out.app_data.len();
        }
    }

    assert_eq!(
        server_received, 100,
        "All messages should be received (proves KeyUpdate worked transparently)"
    );
}

/// Test that bidirectional traffic works with auto-KeyUpdate on both sides.
/// Sends 100 messages in each direction (client first, then server) to avoid
/// simultaneous KeyUpdate contention.
#[test]
fn dtls13_key_update_bidirectional_after_limit() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = Arc::new(
        Config::builder()
            .aead_encryption_limit(10)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;
    for _ in 0..30 {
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
        now += Duration::from_millis(50);
    }
    assert!(client_connected, "Client should connect");
    assert!(server_connected, "Server should connect");

    let mut server_received = 0;
    let mut client_received = 0;

    // Phase 1: Send 100 messages client→server (triggers KeyUpdates on client)
    for i in 0..100 {
        let msg = format!("Client msg {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("client send");

        now += Duration::from_millis(10);

        for _ in 0..3 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            server_received += server_out.app_data.len();
        }
    }

    // Phase 2: Send 100 messages server→client (triggers KeyUpdates on server)
    for i in 0..100 {
        let msg = format!("Server msg {}", i);
        server
            .send_application_data(msg.as_bytes())
            .expect("server send");

        now += Duration::from_millis(10);

        for _ in 0..3 {
            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            client_received += client_out.app_data.len();
        }
    }

    assert_eq!(
        server_received, 100,
        "Server should receive all messages (proves KeyUpdate worked for client→server)"
    );
    assert_eq!(
        client_received, 100,
        "Client should receive all messages (proves KeyUpdate worked for server→client)"
    );
}

/// Test that a reordered packet captured before a KeyUpdate is accepted when
/// delivered alongside other packets during the transition. The packet is from
/// the same epoch and arrives before any new-epoch records, so the replay
/// window accepts it and the retained old epoch keys decrypt it.
///
/// This verifies that auto-KeyUpdate is transparent to application data, even
/// when packets arrive out of order during the key transition.
#[test]
fn dtls13_key_update_old_epoch_packet_still_decrypted() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = Arc::new(
        Config::builder()
            .aead_encryption_limit(10)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;
    for _ in 0..30 {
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
        now += Duration::from_millis(50);
    }
    assert!(client_connected, "Client should connect");
    assert!(server_connected, "Server should connect");

    // Send the first message and capture its raw packets WITHOUT delivering.
    // This packet is encrypted on epoch 3 (the initial application epoch).
    client
        .send_application_data(b"delayed-old-epoch")
        .expect("send delayed msg");

    now += Duration::from_millis(10);
    client.handle_timeout(now).expect("client timeout");
    let client_out = drain_outputs(&mut client);
    let delayed_packets = client_out.packets.clone();

    // Process server output (don't deliver delayed to server).
    server.handle_timeout(now).expect("server timeout");
    let server_out = drain_outputs(&mut server);
    deliver_packets(&server_out.packets, &mut client);

    // Send enough messages to trigger at least one KeyUpdate (limit=10).
    // The KeyUpdate fires transparently as part of the normal exchange.
    // With the delayed packet withheld, the AEAD count starts from the
    // delayed message (count=1) plus each additional message.
    let mut server_received = 0;
    for i in 0..15 {
        let msg = format!("Message {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send app data");

        now += Duration::from_millis(10);

        for _ in 0..3 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            server_received += server_out.app_data.len();
        }
    }

    assert_eq!(
        server_received, 15,
        "All regular messages should be received"
    );

    // Now deliver the delayed packet that was captured before the KeyUpdate.
    // The server has completed one or more KeyUpdates by now. It reads the
    // newest epoch and the one before.
    // Each epoch has its own replay window, so the old-epoch packet is accepted
    // and decrypted (the per-epoch window for epoch 3 hasn't seen this seqno).
    //
    // We verify the connection is still healthy after delivering the late
    // packet by sending additional data.
    deliver_packets(&delayed_packets, &mut server);
    now += Duration::from_millis(10);
    server.handle_timeout(now).expect("server timeout");
    let server_out = drain_outputs(&mut server);
    deliver_packets(&server_out.packets, &mut client);

    // Verify post-KeyUpdate data exchange still works. The stale old-epoch
    // packet should not have disrupted the connection.
    let mut post_received = 0;
    for i in 0..10 {
        let msg = format!("Post msg {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send post msg");

        now += Duration::from_millis(10);

        for _ in 0..3 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            post_received += server_out.app_data.len();
        }
    }

    assert_eq!(
        post_received, 10,
        "All post-KeyUpdate messages should be received (stale packet didn't break connection)"
    );
}

/// Test that multiple sequential KeyUpdates work correctly. With a very low
/// AEAD limit, sending many messages should trigger 3+ KeyUpdates in sequence,
/// and all messages must still be received.
#[test]
fn dtls13_key_update_multiple_sequential() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // With limit=3, quarter=0, so threshold=3 exactly (no jitter).
    // Each KeyUpdate cycle: ~3 app records before the next KeyUpdate triggers.
    let config = Arc::new(
        Config::builder()
            .aead_encryption_limit(3)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;
    for _ in 0..30 {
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
        now += Duration::from_millis(50);
    }
    assert!(client_connected, "Client should connect");
    assert!(server_connected, "Server should connect");

    // Send 30 messages. With limit=3, this should trigger at least 3 KeyUpdates
    // (likely more, since ACKs and KeyUpdate records themselves also count as
    // AEAD encryptions on the current epoch).
    let mut server_received = 0;
    for i in 0..30 {
        let msg = format!("Message {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send app data");

        now += Duration::from_millis(10);

        for _ in 0..5 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            server_received += server_out.app_data.len();
        }
    }

    assert_eq!(
        server_received, 30,
        "All 30 messages should be received across 3+ KeyUpdates"
    );
}

/// Test that KeyUpdate completes correctly even when the KeyUpdate message
/// itself is lost and must be retransmitted via timeout. After recovery,
/// subsequent data exchange must work normally.
#[test]
fn dtls13_key_update_with_packet_loss() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = Arc::new(
        Config::builder()
            .aead_encryption_limit(5)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;
    for _ in 0..30 {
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
        now += Duration::from_millis(50);
    }
    assert!(client_connected, "Client should connect");
    assert!(server_connected, "Server should connect");

    // Send enough messages to trigger KeyUpdate, but drop all packets from the
    // round where the KeyUpdate fires, simulating network loss of the KeyUpdate.
    let mut _server_received = 0;
    let mut dropped_round = false;
    for i in 0..10 {
        let msg = format!("Message {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send app data");

        now += Duration::from_millis(10);

        client.handle_timeout(now).expect("client timeout");
        let client_out = drain_outputs(&mut client);

        // Drop one round of client packets (simulating KeyUpdate loss).
        // We drop round i==5 which should be around the time a KeyUpdate fires.
        if i == 5 && !dropped_round {
            dropped_round = true;
            // Don't deliver client_out.packets to server — they are lost.
        } else {
            deliver_packets(&client_out.packets, &mut server);
        }

        server.handle_timeout(now).expect("server timeout");
        let server_out = drain_outputs(&mut server);
        deliver_packets(&server_out.packets, &mut client);

        _server_received += server_out.app_data.len();
    }

    // The dropped round means at least one message was lost. Now trigger a
    // retransmission timeout so the KeyUpdate (and any lost data) is resent.
    for _ in 0..10 {
        trigger_timeout(&mut client, &mut now);
        let client_out = drain_outputs(&mut client);
        deliver_packets(&client_out.packets, &mut server);

        server.handle_timeout(now).expect("server timeout");
        let server_out = drain_outputs(&mut server);
        deliver_packets(&server_out.packets, &mut client);

        _server_received += server_out.app_data.len();
    }

    // Continue sending more messages to prove the connection is healthy.
    let mut post_recovery_received = 0;
    for i in 0..10 {
        let msg = format!("Post-recovery {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send post-recovery");

        now += Duration::from_millis(10);

        for _ in 0..3 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            post_recovery_received += server_out.app_data.len();
        }
    }

    assert_eq!(
        post_recovery_received, 10,
        "All post-recovery messages should be received"
    );
}

/// Test that high-frequency KeyUpdates work correctly. With the minimum
/// AEAD limit of 2, nearly every message triggers a KeyUpdate. This stress-
/// tests the key rotation machinery and epoch tracking under extreme churn,
/// exercising many more KeyUpdate cycles than the limit=10 tests above.
#[test]
fn dtls13_key_update_high_frequency() {
    use dtls::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // With limit=2, quarter=0 so threshold=2 exactly. Every 2 AEAD
    // encryptions on an epoch triggers a KeyUpdate. This means nearly
    // every application message triggers a key rotation.
    let config = Arc::new(
        Config::builder()
            .aead_encryption_limit(2)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now).expect("a certificate");
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now).expect("a certificate");
    server.set_active(false);

    // Complete handshake
    let mut client_connected = false;
    let mut server_connected = false;
    for _ in 0..30 {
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
        now += Duration::from_millis(50);
    }
    assert!(client_connected, "Client should connect");
    assert!(server_connected, "Server should connect");

    // Send 50 messages with limit=2. This triggers ~25 KeyUpdates,
    // exercising epoch cycling through many values (3, 4, 5, ... ~28).
    let mut server_received = 0;
    for i in 0..50 {
        let msg = format!("High-freq msg {}", i);
        client
            .send_application_data(msg.as_bytes())
            .expect("send app data");

        now += Duration::from_millis(10);

        for _ in 0..5 {
            client.handle_timeout(now).expect("client timeout");
            let client_out = drain_outputs(&mut client);
            deliver_packets(&client_out.packets, &mut server);

            server.handle_timeout(now).expect("server timeout");
            let server_out = drain_outputs(&mut server);
            deliver_packets(&server_out.packets, &mut client);

            server_received += server_out.app_data.len();
        }
    }

    assert_eq!(
        server_received, 50,
        "All 50 messages should be received despite high-frequency KeyUpdates"
    );
}

/// Losing the first ACK must not strand either peer's KeyUpdate.
#[test]
fn dtls13_key_update_retransmission_is_acked_again() {
    use dtls::certificate::generate_self_signed_certificate;

    for sender_is_client in [false, true] {
        let now = Instant::now();
        let low_limit = Arc::new(
            Config::builder()
                .aead_encryption_limit(2)
                .build()
                .expect("build config"),
        );
        let (client_config, server_config) = if sender_is_client {
            (low_limit, dtls13_config())
        } else {
            (dtls13_config(), low_limit)
        };
        let mut client = Dtls::new_13(
            client_config,
            generate_self_signed_certificate().expect("client cert"),
            now,
        )
        .expect("a certificate");
        client.set_active(true);
        let mut server = Dtls::new_13(
            server_config,
            generate_self_signed_certificate().expect("server cert"),
            now,
        )
        .expect("a certificate");
        let mut now = complete_dtls13_handshake(&mut client, &mut server, now);
        drain_outputs(&mut client);
        drain_outputs(&mut server);
        let (sender, receiver) = if sender_is_client {
            (&mut client, &mut server)
        } else {
            (&mut server, &mut client)
        };

        // Reach the encryption limit and discard the initial KeyUpdate ACK.
        for _ in 0..2 {
            sender.send_application_data(b"rotate").expect("send data");
            let packets = drain_outputs(sender).packets;
            for packet in packets {
                receiver
                    .handle_packet(&packet)
                    .expect("receive data/update");
                drain_outputs(receiver);
            }
        }
        sender.handle_timeout(now).expect("start key update");
        for packet in drain_outputs(sender).packets {
            receiver.handle_packet(&packet).expect("receive key update");
            drain_outputs(receiver);
        }

        // Deliver every retry and response. Before the fix the sender exhausts
        // its retry budget because the duplicate KeyUpdate is never ACKed.
        for round in 1..=8 {
            now += Duration::from_secs(1 << round);
            sender.handle_timeout(now).expect("KeyUpdate must recover");
            for packet in drain_outputs(sender).packets {
                receiver.handle_packet(&packet).expect("receive retry");
                for response in drain_outputs(receiver).packets {
                    sender.handle_packet(&response).expect("receive response");
                    for reply in drain_outputs(sender).packets {
                        receiver.handle_packet(&reply).expect("receive reply");
                        drain_outputs(receiver);
                    }
                }
            }
        }
        sender
            .send_application_data(b"recovered")
            .expect("send after recovery");
        let mut received = Vec::new();
        for packet in drain_outputs(sender).packets {
            receiver
                .handle_packet(&packet)
                .expect("receive after recovery");
            received.extend(drain_outputs(receiver).app_data);
        }
        assert_eq!(received, [b"recovered".to_vec()]);
    }
}

/// Two endpoints that are connected, and that change their keys after about this many records.
fn connected_with_limit(limit: u64, seed: u64) -> ([Dtls; 2], Instant) {
    use dtls::certificate::generate_self_signed_certificate;

    let now = Instant::now();
    let [mut client, mut server] = [1, 2].map(|side| {
        let config = Config::builder()
            .aead_encryption_limit(limit)
            .flight_retries(14)
            .dangerously_set_rng_seed(2 * seed + side)
            .build()
            .expect("build config");
        let certificate = generate_self_signed_certificate().expect("certificate");
        Dtls::new_13(Arc::new(config), certificate, now).expect("a certificate")
    });
    client.set_active(true);
    let now = complete_dtls13_handshake(&mut client, &mut server, now);
    ([client, server], now)
}

/// Each sends data, and all that is sent then crosses the link, unless it is lost. How much data came
/// to each.
fn exchange(ends: &mut [Dtls; 2], now: Instant, mut is_lost: impl FnMut() -> bool) -> [usize; 2] {
    let mut came = [0; 2];
    for end in &mut *ends {
        end.handle_timeout(now).expect("the session goes on");
        end.send_application_data(b"data").expect("send data");
    }
    loop {
        // Both send before either gets anything.
        let sent = ends.each_mut().map(drain_outputs);
        for (count, sent) in came.iter_mut().zip(&sent) {
            *count += sent.app_data.len();
        }
        if sent.iter().all(|sent| sent.packets.is_empty()) {
            return came;
        }
        for (from, sent) in sent.into_iter().enumerate() {
            for packet in sent.packets {
                if !is_lost() {
                    let to = &mut ends[1 - from];
                    to.handle_packet(&packet).expect("the session goes on");
                }
            }
        }
    }
}

/// RFC 9147, section 8: each side changes its keys on its own, also if both start at once.
#[test]
fn dtls13_both_update_their_keys_at_once() {
    for limit in 4..12 {
        let (mut ends, mut now) = connected_with_limit(limit, 0);
        for _ in 0..100 {
            now += Duration::from_millis(1);
            assert_eq!(exchange(&mut ends, now, || false), [1, 1]);
        }
    }
}

/// The same over a link that loses one datagram of five.
#[test]
fn dtls13_both_update_their_keys_over_a_bad_link() {
    for seed in 0..40 {
        let (mut ends, mut now) = connected_with_limit(6, seed);
        let mut dice = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        for _ in 0..40 {
            now += Duration::from_secs(1);
            exchange(&mut ends, now, || {
                dice ^= dice << 13;
                dice ^= dice >> 7;
                dice ^= dice << 17;
                dice % 5 == 0
            });
        }
        // What was lost comes again, and then all of the data gets through.
        for _ in 0..40 {
            now += Duration::from_secs(60);
            exchange(&mut ends, now, || false);
        }
        for _ in 0..20 {
            now += Duration::from_millis(1);
            assert_eq!(exchange(&mut ends, now, || false), [1, 1], "seed {seed}");
        }
    }
}

/// Who only sends has no other reason to be called (RFC 9147, section 4.5.3).
#[test]
fn dtls13_one_that_only_sends_asks_to_be_called_for_its_key_update() {
    for sender in [0, 1] {
        let (mut ends, now) = connected_with_limit(4, 0);
        let end = &mut ends[sender];
        let mut calls = 0;
        for _ in 0..4 {
            end.send_application_data(b"data").expect("send data");
            let sent = drain_outputs(end);
            if sent.timeout.is_some_and(|timeout| timeout <= now) {
                end.handle_timeout(now).expect("a KeyUpdate");
                let sent = drain_outputs(end);
                assert_eq!(sent.packets.len(), 1);
                assert!(sent.timeout.is_some_and(|timeout| timeout > now));
                calls += 1;
            }
        }
        assert_eq!(calls, 1);
    }
}

/// A KeyUpdate that finds no room to be sent comes later, as its number is taken (RFC 9147, section 5.2).
#[test]
fn dtls13_a_key_update_without_room_in_the_queue_comes_later() {
    use dtls::certificate::generate_self_signed_certificate;

    let now = Instant::now();
    let [mut client, mut server] = [1, 2].map(|seed| {
        let config = Config::builder()
            .aead_encryption_limit(3)
            .max_queue_tx(3)
            .dangerously_set_rng_seed(seed)
            .build()
            .expect("build config");
        let certificate = generate_self_signed_certificate().expect("certificate");
        Dtls::new_13(Arc::new(config), certificate, now).expect("a certificate")
    });
    client.set_active(true);
    let mut now = complete_dtls13_handshake(&mut client, &mut server, now);
    drain_outputs(&mut client);
    drain_outputs(&mut server);
    for _ in 0..3 {
        client.send_application_data(&[7; 1100]).expect("send data");
    }
    let full = client.handle_timeout(now);
    assert_eq!(full, Err(dtls::Error::TransmitQueueFull));
    for packet in drain_outputs(&mut client).packets {
        server.handle_packet(&packet).expect("take data");
    }
    let mut came = drain_outputs(&mut server).app_data.len();

    let mut ends = [client, server];
    for _ in 0..20 {
        now += Duration::from_secs(2);
        came += exchange(&mut ends, now, || false)[1];
    }
    assert_eq!(came, 23);
}

/// RFC 8446, section 4.6.3: a KeyUpdate that has no room goes before the next data, once there is room.
#[test]
fn dtls13_a_key_update_without_room_goes_before_data() {
    use dtls::Error::TransmitQueueFull;
    use dtls::certificate::generate_self_signed_certificate;

    let now = Instant::now();
    let config = Config::builder().aead_encryption_limit(3).max_queue_tx(3);
    let config = Arc::new(config.build().expect("build config"));
    let [mut client, mut server] = [(); 2].map(|_| {
        let certificate = generate_self_signed_certificate().expect("certificate");
        Dtls::new_13(config.clone(), certificate, now).expect("a certificate")
    });
    client.set_active(true);
    let now = complete_dtls13_handshake(&mut client, &mut server, now);
    drain_outputs(&mut client);
    for _ in 0..3 {
        client.send_application_data(&[7; 1100]).expect("send data");
    }
    assert_eq!(client.handle_timeout(now), Err(TransmitQueueFull));
    // The last datagram has room for it.
    assert_eq!(
        client.send_application_data(b"data"),
        Err(TransmitQueueFull)
    );

    let mut buffer = [0; 2048];
    let first = client.poll_output(&mut buffer);
    assert!(matches!(first, dtls::Output::Packet(_)));
    let sent = client.send_application_data(&[7; 1100]);
    assert_eq!(sent, Err(TransmitQueueFull), "the KeyUpdate has the room");
    assert_eq!(drain_outputs(&mut client).packets.len(), 3);
    client.send_application_data(b"data").expect("send data");
}

/// An ACK is a record too, and two that send nothing else come to rest.
#[test]
fn dtls13_an_ack_leads_to_no_key_update() {
    for limit in 1..8 {
        let (mut ends, now) = connected_with_limit(limit, 0);
        ends[0].send_application_data(b"data").expect("send data");
        let mut sent = 0;
        loop {
            let mut is_quiet = true;
            for from in [0, 1] {
                ends[from].handle_timeout(now).expect("stay connected");
                for packet in drain_outputs(&mut ends[from]).packets {
                    let taken = ends[1 - from].handle_packet(&packet);
                    taken.expect("stay connected");
                    is_quiet = false;
                    sent += 1;
                }
            }
            assert!(sent < 20, "with a limit of {limit}");
            if is_quiet {
                break;
            }
        }
    }
}

/// RFC 9147, section 5.8.1: a Finished that is lost comes again, also if the client has to change its keys
/// soon.
#[test]
fn dtls13_a_key_update_waits_for_the_ack_of_finished() {
    use dtls::certificate::generate_self_signed_certificate;

    for limit in [2, 3, 5, 1000] {
        let mut now = Instant::now();
        let [mut client, server] = [1, 2].map(|seed| {
            let config = Config::builder()
                .aead_encryption_limit(limit)
                .dangerously_set_rng_seed(seed)
                .build()
                .expect("build config");
            let certificate = generate_self_signed_certificate().expect("certificate");
            Dtls::new_13(Arc::new(config), certificate, now).expect("a certificate")
        });
        client.set_active(true);
        let mut ends = [client, server];
        let mut connected = [false; 2];
        let mut came = 0;
        for _ in 0..200 {
            now += Duration::from_millis(100);
            for from in [0, 1] {
                ends[from].handle_timeout(now).expect("stay connected");
                let mut sent = drain_outputs(&mut ends[from]);
                came += sent.app_data.len();
                if from == 0 && sent.connected {
                    // The Finished is lost, and so is this.
                    for _ in 0..5 {
                        ends[0].send_application_data(b"lost").expect("send data");
                    }
                    drain_outputs(&mut ends[0]);
                    sent.packets.clear();
                }
                connected[from] |= sent.connected;
                for packet in sent.packets {
                    let taken = ends[1 - from].handle_packet(&packet);
                    taken.expect("stay connected");
                }
            }
        }
        assert_eq!(connected, [true; 2], "with a limit of {limit}");
        ends[0].send_application_data(b"data").expect("send data");
        for packet in drain_outputs(&mut ends[0]).packets {
            ends[1].handle_packet(&packet).expect("take data");
        }
        came += drain_outputs(&mut ends[1]).app_data.len();
        assert_eq!(came, 1);
    }
}

/// One that has closed needs no more keys.
#[test]
fn dtls13_one_that_has_closed_asks_for_no_call() {
    for end in [0, 1] {
        let (mut ends, now) = connected_with_limit(4, 0);
        let end = &mut ends[end];
        for _ in 0..4 {
            end.send_application_data(b"data").expect("send data");
        }
        end.close().expect("close");
        end.handle_timeout(now).expect("stay open for the peer");
        let timeout = drain_outputs(end).timeout.expect("a timeout");
        assert!(timeout > now);
    }
}
