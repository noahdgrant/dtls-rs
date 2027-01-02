//! ACKs must stop retransmission even when they name an earlier transmission.

#![cfg(feature = "rcgen")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::certificate::generate_self_signed_certificate;
use dtls::{Config, Dtls, NamedGroup, ProtocolVersion};

use crate::common::drain_outputs;

fn handshake_with_held_final_ack(auto: bool) -> (Dtls, Dtls, Instant, Vec<Vec<u8>>) {
    let now = Instant::now();
    // Keep the separate overall-handshake deadline beyond the observation window.
    let config = Arc::new(
        Config::builder()
            .handshake_timeout(Duration::from_secs(300))
            .dangerously_set_rng_seed(172)
            .build()
            .expect("build config"),
    );
    let new = if auto { Dtls::new_auto } else { Dtls::new_13 };
    let mut client = new(
        config.clone(),
        generate_self_signed_certificate().expect("client certificate"),
        now,
    )
    .expect("a certificate");
    let mut server = new(
        config,
        generate_self_signed_certificate().expect("server certificate"),
        now,
    )
    .expect("a certificate");
    client.set_active(true);
    server.handle_timeout(now).expect("start server");
    assert!(drain_outputs(&mut server).packets.is_empty());
    client.handle_timeout(now).expect("start client");
    let mut to_server = drain_outputs(&mut client).packets;
    let mut client_connected = false;

    for _ in 0..10 {
        let mut to_client = Vec::new();
        for packet in std::mem::take(&mut to_server) {
            server.handle_packet(&packet).expect("server packet");
            let output = drain_outputs(&mut server);
            if output.connected {
                assert!(client_connected, "client must already be connected");
                assert_eq!(client.protocol_version(), Some(ProtocolVersion::DTLS1_3));
                assert_eq!(server.protocol_version(), Some(ProtocolVersion::DTLS1_3));
                assert!(!output.packets.is_empty(), "server must send its final ACK");
                client.handle_timeout(now).expect("arm final-flight timer");
                assert!(drain_outputs(&mut client).packets.is_empty());
                return (client, server, now, output.packets);
            }
            to_client.extend(output.packets);
        }
        for packet in to_client {
            client.handle_packet(&packet).expect("client packet");
            let output = drain_outputs(&mut client);
            client_connected |= output.connected;
            to_server.extend(output.packets);
        }
    }
    panic!("handshake did not complete");
}

fn accept_packets(endpoint: &mut Dtls, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    for packet in packets {
        endpoint.handle_packet(&packet).expect("accept packet");
        replies.extend(drain_outputs(endpoint).packets);
    }
    replies
}

fn assert_connection_survives(client: &mut Dtls, server: &mut Dtls, base: Instant) {
    for second in 8..=120 {
        let now = base + Duration::from_secs(second);
        client
            .handle_timeout(now)
            .expect("client must stay connected");
        assert!(
            drain_outputs(client).packets.is_empty(),
            "ACKed final flight must not be retransmitted at {second}s"
        );
        server
            .handle_timeout(now)
            .expect("server must stay connected");
        assert!(drain_outputs(server).packets.is_empty());
    }

    assert_application_data(client, server);
    assert_application_data(server, client);
}

fn retransmit_final_flight(client: &mut Dtls, now: Instant) -> Vec<Vec<u8>> {
    let mut retransmission = Vec::new();
    for second in [2, 7] {
        client
            .handle_timeout(now + Duration::from_secs(second))
            .expect("retransmit final flight");
        retransmission = drain_outputs(client).packets;
        assert!(
            !retransmission.is_empty(),
            "final flight must be retransmitted"
        );
    }
    retransmission
}

fn assert_application_data(sender: &mut Dtls, receiver: &mut Dtls) {
    sender
        .send_application_data(b"after ACK")
        .expect("send data");
    let packets = drain_outputs(sender).packets;
    let mut received = Vec::new();
    for packet in packets {
        receiver.handle_packet(&packet).expect("receive data");
        received.extend(drain_outputs(receiver).app_data);
    }
    assert_eq!(received, [b"after ACK".to_vec()]);
}

#[test]
fn final_flight_accepts_late_ack_for_original_transmission() {
    for auto in [false, true] {
        let (mut client, mut server, now, ack) = handshake_with_held_final_ack(auto);
        let _lost_retransmissions = retransmit_final_flight(&mut client, now);

        assert!(accept_packets(&mut client, ack).is_empty());
        // The original ACK is sufficient even if the retransmission is lost.
        assert_connection_survives(&mut client, &mut server, now);
    }
}

#[test]
fn final_flight_recovers_after_lost_ack() {
    for auto in [false, true] {
        let (mut client, mut server, now, _lost_ack) = handshake_with_held_final_ack(auto);
        let retransmission = retransmit_final_flight(&mut client, now);

        let ack = accept_packets(&mut server, retransmission);
        assert!(!ack.is_empty(), "server must retransmit its final ACK");
        assert!(accept_packets(&mut client, ack).is_empty());
        assert_connection_survives(&mut client, &mut server, now);
    }
}

/// RFC 9147, section 7.2: a record is acknowledged if it is in any ACK, however long the flight is and
/// however often it went. Here the first one comes late, and the others are lost.
#[test]
fn an_ack_counts_for_the_first_transmission_of_a_long_flight() {
    const RETRIES: usize = 4;
    let now = Instant::now();
    let certificate = || generate_self_signed_certificate().expect("certificate");
    let config = || Config::builder().mtu(220).max_queue_tx(200);
    let chain = (0..6).map(|_| certificate().certificate.to_vec());
    let client = config().flight_retries(RETRIES).intermediates(chain);
    let client = Arc::new(client.build().expect("config"));
    let server = Arc::new(config().build().expect("config"));
    let mut client = Dtls::new_13(client, certificate(), now).expect("a certificate");
    let mut server = Dtls::new_13(server, certificate(), now).expect("a certificate");
    client.set_active(true);
    server.handle_timeout(now).expect("start the server");
    client.handle_timeout(now).expect("start the client");

    let mut flight = drain_outputs(&mut client).packets;
    let first_ack = loop {
        let mut answer = Vec::new();
        for packet in &flight {
            server.handle_packet(packet).expect("accept a datagram");
            let sent = drain_outputs(&mut server);
            answer.extend(sent.packets);
            if sent.connected {
                break;
            }
        }
        assert!(!answer.is_empty(), "the handshake goes on");
        if flight.len() >= 14 {
            break answer;
        }
        flight = accept_packets(&mut client, answer);
    };
    let mut time = now;
    for _ in 0..RETRIES {
        time += Duration::from_secs(60);
        client.handle_timeout(time).expect("a resend");
        let again = drain_outputs(&mut client).packets;
        assert!(again.len() >= 14, "all of the flight");
        let lost = accept_packets(&mut server, again);
        assert!(!lost.is_empty(), "it is acknowledged each time");
    }
    accept_packets(&mut client, first_ack);
    let later = time + Duration::from_secs(600);
    client.handle_timeout(later).expect("the flight has ended");
    assert!(drain_outputs(&mut client).packets.is_empty());
    assert_application_data(&mut client, &mut server);
}

/// A client with a chain of certificates, and a server, over a link that loses the last datagram of the
/// last flight, which has the Finished, this many times. How many datagrams that flight has.
fn connect_with_lost_finished(chain: usize, times: usize) -> usize {
    let mut now = Instant::now();
    let certificate = || generate_self_signed_certificate().expect("certificate");
    let config = || Config::builder().mtu(220).max_queue_tx(200);
    let chain = (0..chain).map(|_| certificate().certificate.to_vec());
    let client = config().intermediates(chain).build();
    let server = config().build();
    let mut client =
        Dtls::new_13(Arc::new(client.expect("config")), certificate(), now).expect("a certificate");
    let mut server =
        Dtls::new_13(Arc::new(server.expect("config")), certificate(), now).expect("a certificate");
    client.set_active(true);

    let (mut client_connected, mut server_connected) = (false, false);
    let (mut lost, mut len) = (0, 0);
    for _ in 0..30 {
        server.handle_timeout(now).expect("the server goes on");
        client.handle_timeout(now).expect("the client goes on");
        loop {
            let mut flights = vec![drain_outputs(&mut client)];
            let to_client = drain_outputs(&mut server);
            server_connected |= to_client.connected;
            let is_quiet = flights[0].packets.is_empty() && to_client.packets.is_empty();
            for packet in to_client.packets {
                client.handle_packet(&packet).expect("accept a datagram");
                flights.push(drain_outputs(&mut client));
            }
            for mut flight in flights {
                client_connected |= flight.connected;
                if client_connected && !flight.packets.is_empty() && lost < times {
                    len = len.max(flight.packets.len());
                    flight.packets.pop();
                    lost += 1;
                }
                for packet in flight.packets {
                    server.handle_packet(&packet).expect("accept a datagram");
                }
            }
            if is_quiet {
                break;
            }
        }
        now += Duration::from_secs(2);
    }
    assert_eq!(lost, times);
    assert!(client_connected && server_connected);
    assert!(drain_outputs(&mut client).packets.is_empty());
    assert_application_data(&mut client, &mut server);
    len
}

/// RFC 9147, section 7.1: an ACK has room for the records that were not acknowledged yet, however often
/// others came again before them.
#[test]
fn the_last_flight_is_acknowledged_however_often_it_came() {
    let mut longest = 0;
    for chain in [1, 3, 4, 6] {
        for times in [2, 3] {
            longest = longest.max(connect_with_lost_finished(chain, times));
        }
    }
    assert!(longest >= 14);
}

/// RFC 9147, section 7: a flight with more records than an ACK has room for gets several, and each fits in
/// a datagram. They come without a wait. If some are lost, those for a later transmission do as well.
#[test]
fn a_flight_of_any_length_is_acknowledged() {
    const MTU: usize = 220;
    for loses_acks in [false, true] {
        let mut now = Instant::now();
        let certificate = || generate_self_signed_certificate().expect("certificate");
        let config = || Config::builder().mtu(MTU).max_queue_tx(200);
        let chain = (0..20).map(|_| certificate().certificate.to_vec());
        let client = config().intermediates(chain).build().expect("config");
        let server = config().build().expect("config");
        let mut client = Dtls::new_13(Arc::new(client), certificate(), now).expect("a certificate");
        let mut server = Dtls::new_13(Arc::new(server), certificate(), now).expect("a certificate");
        client.set_active(true);
        server.handle_timeout(now).expect("start the server");

        let (mut client_connected, mut server_connected) = (false, false);
        let (mut records, mut acks) = (0, 0);
        let mut first_answer = None;
        for round in 0..5 {
            client.handle_timeout(now).expect("the client goes on");
            let mut to_server = drain_outputs(&mut client);
            while !to_server.packets.is_empty() {
                client_connected |= to_server.connected;
                if client_connected {
                    records = records.max(to_server.packets.len());
                }
                let mut answer = Vec::new();
                for packet in to_server.packets {
                    server.handle_packet(&packet).expect("accept a datagram");
                    let sent = drain_outputs(&mut server);
                    server_connected |= sent.connected;
                    answer.extend(sent.packets);
                }
                assert!(answer.iter().all(|packet| packet.len() <= MTU));
                if client_connected {
                    first_answer.get_or_insert(answer.len());
                    answer.retain(|_| {
                        acks += 1;
                        !loses_acks || round > 1 || acks % 2 == 0
                    });
                }
                for packet in &answer {
                    client.handle_packet(packet).expect("accept a datagram");
                }
                to_server = drain_outputs(&mut client);
            }
            if !loses_acks {
                break;
            }
            now += Duration::from_secs(20);
        }
        assert!(client_connected && server_connected);
        assert!(records > 32, "{records} records");
        // An ACK of 220 bytes has less than 14 numbers. All were named at once.
        assert!(first_answer.is_some_and(|acks| acks > records / 14));
        now += Duration::from_secs(60);
        client.handle_timeout(now).expect("the flight has ended");
        assert!(drain_outputs(&mut client).packets.is_empty());
        assert_application_data(&mut client, &mut server);
    }
}

/// RFC 9147, sections 7.1 and 7.2: a client that lacks a part of a flight says after a while what it has, and an
/// ACK does not have room for the numbers of all. The server sends what is not in there once more. The client
/// drops what it has of that, and its next flight acknowledges the rest.
#[test]
fn a_long_flight_without_one_record_is_completed() {
    const STEP: Duration = Duration::from_millis(50);
    let start = Instant::now();
    let certificate = || generate_self_signed_certificate().expect("certificate");
    let chain: Vec<_> = (0..4).map(|_| certificate().certificate.to_vec()).collect();
    // An ACK has at most so many numbers in a datagram of this size.
    for (client_mtu, room) in [(90, 4), (1150, 32)] {
        // The first ones have the ServerHello.
        for lost in [0, 1, 4, 5, 20, 40, usize::MAX] {
            let why = format!("client with {client_mtu} bytes, lost {lost}");
            let endpoint = |mtu: usize, is_client: bool| {
                let config = Config::builder().mtu(mtu).max_queue_tx(200);
                let config = config
                    .kx_groups(&[NamedGroup::X25519])
                    .dangerously_set_rng_seed(172);
                let config = match is_client {
                    true => config,
                    false => config.intermediates(chain.clone()),
                };
                let config = Arc::new(config.build().expect("config"));
                let mut endpoint =
                    Dtls::new_13(config, certificate(), start).expect("a certificate");
                endpoint.set_active(is_client);
                endpoint.handle_timeout(start).expect("start");
                endpoint
            };
            let mut client = endpoint(client_mtu, true);
            let mut server = endpoint(64, false);
            // How many datagrams the server sends at a time, first for the cookie
            let mut sent = Vec::new();
            let mut in_epoch_2 = 0;
            let mut connected = (false, false);
            // For 10 seconds
            for step in 0..200 {
                let now = start + STEP * step;
                client.handle_timeout(now).expect("client timeout");
                server.handle_timeout(now).expect("server timeout");
                loop {
                    let of_client = drain_outputs(&mut client);
                    connected.0 |= of_client.connected;
                    accept_packets_of(&mut server, &of_client.packets);
                    let mut of_server = drain_outputs(&mut server);
                    connected.1 |= of_server.connected;
                    if of_client.packets.is_empty() && of_server.packets.is_empty() {
                        break;
                    }
                    sent.push(of_server.packets.len());
                    if sent.len() == 2 {
                        let is_plain = |packet: &&Vec<u8>| packet[0] == 22;
                        let plain = of_server.packets.iter().filter(is_plain).count();
                        in_epoch_2 = of_server.packets.len() - plain;
                        of_server.packets.remove(lost.min(sent[1] - 1));
                    }
                    accept_packets_of(&mut client, &of_server.packets);
                }
            }
            assert_eq!(connected, (true, true), "{why}");
            assert!(in_epoch_2 > 32, "{why}");
            let plain = sent[1] - in_epoch_2;
            let has_server_hello = lost >= plain;
            // Without the ServerHello the client cannot read the others.
            let again = match has_server_hello {
                true => in_epoch_2 - room,
                false => sent[1],
            };
            assert_eq!(sent[2], again, "{why}");
            // Then it has the last flight of the client, and acknowledges that. There is nothing after it.
            assert_eq!(sent.len(), 5, "{why}: {sent:?}");
            assert_application_data(&mut client, &mut server);
        }
    }
}

fn accept_packets_of(endpoint: &mut Dtls, packets: &[Vec<u8>]) {
    for packet in packets {
        endpoint.handle_packet(packet).expect("accept a datagram");
    }
}
