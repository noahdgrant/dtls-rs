//! Both ends on the chip. The memory is that of the client, and so is the time.

use alloc::{collections::VecDeque, vec::Vec};

use crate::{
    memory::{Usage, as_peer, ticks},
    say,
    session::Session,
};

pub fn run(usage: &mut Usage) {
    say!(
        "size of a session: {}",
        core::mem::size_of::<dimpl::PskClient>()
    );
    let mut spent = 0;
    let mut timed = |action: &mut dyn FnMut()| {
        let start = ticks();
        action();
        let took = ticks() - start;
        spent += took;
        took
    };

    let mut client = None;
    let took = timed(&mut || client = Some(Session::client()));
    let mut client = client.unwrap();
    usage.report("client made");
    say!("ticks to make it: {took}");
    let mut server = as_peer(|| Session::server());
    let mut to_server = VecDeque::<Vec<u8>>::new();
    let mut connected = false;
    // What the server does is not to be seen in the client's stack.
    usage.report("(server made)");
    let mut handshake = 0;
    handshake += timed(&mut || to_server.extend(client.poll().send));
    usage.report("ClientHello sent");
    while let Some(datagram) = to_server.pop_front() {
        let answers = as_peer(|| server.receive(&datagram).send);
        drop(datagram);
        usage.report("(server)");
        for answer in answers {
            say!("datagram of {} bytes for the client", answer.len());
            handshake += timed(&mut || {
                let happened = client.receive(&answer);
                connected |= happened.connected;
                to_server.extend(happened.send);
            });
            usage.report("client took it");
        }
    }
    assert!(connected, "the handshake is done");
    say!("ticks of the handshake for the client: {handshake}");

    for length in [64, 1024] {
        let data = &[7; 1024][..length];
        let mut sent = Vec::new();
        let took = timed(&mut || sent = client.send(data).send);
        usage.report("client sent data");
        say!("ticks to send {length} bytes: {took}");
        let answers = as_peer(|| {
            let received = server.receive(&sent[0]).received;
            assert_eq!(received[0], data);
            server.send(data).send
        });
        drop(sent);
        usage.report("(server)");
        let took = timed(&mut || assert_eq!(client.receive(&answers[0]).received[0], data));
        usage.report("client received data");
        say!("ticks to receive {length} bytes: {took}");
        as_peer(|| drop(answers));
    }
    usage.report("at the end");
}

/// Datagrams that anybody can send who knows the client's address and port, before the server's
/// answer: pieces of a message that is still to come. Nothing of them can be checked, so the client
/// keeps them, up to the limit it has.
#[cfg(feature = "forged")]
pub fn forged(usage: &mut Usage) {
    // How many records a datagram has, how many pieces a record, and how many bytes a piece.
    for (records, pieces, length) in [(1, 1, 1), (8, 1, 1), (8, 8, 1), (1, 1, 1200), (4, 2, 100)] {
        let mut client = Session::client();
        client.poll();
        say!("{records} records with {pieces} pieces of {length} bytes");
        usage.report("client that waits for the server");
        for number in 1..=100 {
            let datagram = datagram(number, records, pieces, length);
            client.receive(&datagram);
            let size = datagram.len();
            drop(datagram);
            if [1, 2, 6, 100].contains(&number) {
                say!("{number} forged, of {size} bytes");
                usage.report("client took them");
            }
        }
    }
}

/// Each datagram is of an earlier part of the message than the last, so that the client needs it
/// sooner.
#[cfg(feature = "forged")]
fn datagram(number: u32, records: u32, pieces: u32, length: u32) -> Vec<u8> {
    let mut offset = 0x00ff_0000 - number * records * pieces * length;
    let mut bytes = Vec::new();
    for record in 0..records {
        bytes.extend([22, 0xfe, 0xfd, 0, 0, 0, 0]);
        bytes.extend((number * records + record).to_be_bytes());
        bytes.extend(((pieces * (12 + length)) as u16).to_be_bytes());
        for _ in 0..pieces {
            // A ServerHello of nearly 16 MiB, whose number is 1.
            bytes.extend([2, 0xff, 0xff, 0xff, 0, 1]);
            bytes.extend(&offset.to_be_bytes()[1..]);
            bytes.extend(&length.to_be_bytes()[1..]);
            bytes.resize(bytes.len() + length as usize, 0);
            offset += length;
        }
    }
    bytes
}
