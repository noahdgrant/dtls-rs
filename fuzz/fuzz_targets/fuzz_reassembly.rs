#![no_main]

//! Any fragments, in any order. What comes out is in order, and the messages of the peer get through.

extern crate alloc;

use dtls::{Error, UnexpectedMessageError};
use libfuzzer_sys::fuzz_target;
use reassembly::{Fragment, Reassembly, Seen};

// The module is private, so this has it as its own.
#[allow(dead_code)]
#[path = "../../src/reassembly.rs"]
mod reassembly;

mod buffer {
    pub type Buf = Vec<u8>;
}

const MAX_BYTES: usize = 2000;

/// The messages of the peer, whose numbers are 0 to 9.
fn body(seq: u16) -> Vec<u8> {
    (0..u16::from(seq != 3) * (seq + 1) * 60)
        .map(|at| (at ^ seq) as u8)
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let [first, data @ ..] = data else { return };
    let mut epoch = u16::from(first % 2);
    let mut parts = Reassembly::new(MAX_BYTES);
    let mut awaited = 0;

    for &[action, seq, kind, total, offset, len, byte] in data.as_chunks().0 {
        let forged = vec![byte; len.into()];
        let real = body((seq % 10).into());
        let fragment = if action % 2 == 0 {
            let start = usize::from(offset) * 4 % (real.len() + 1);
            let end = real.len().min(start + usize::from(len));
            Fragment {
                kind: 11,
                seq: (seq % 10).into(),
                total: real.len(),
                offset: start,
                bytes: &real[start..end],
            }
        } else {
            Fragment {
                kind,
                seq: seq.into(),
                total: usize::from(total) * 10,
                offset: usize::from(offset) * 10,
                bytes: &forged,
            }
        };
        match parts.insert(epoch, &fragment) {
            Ok(Seen::Old) => assert!(fragment.seq < awaited),
            Ok(_) => {}
            // Only what comes under keys can be wrong, and that ends the session.
            Err(Error::UnexpectedMessage(
                UnexpectedMessageError::ContradictingFragments
                | UnexpectedMessageError::MessageTooLarge,
            )) => {
                assert_eq!(epoch, 1);
                return;
            }
            Err(error) => panic!("{error}"),
        }

        if let Some(message) = parts.peek() {
            assert_eq!(message.seq, awaited);
            match action / 2 % 8 {
                0 => parts.discard(),
                1..4 => {
                    assert_eq!(parts.accept().seq, awaited);
                    awaited += 1;
                }
                _ => {}
            }
        }
        if action >= 250 && epoch == 0 {
            epoch = 1;
            parts.raise(1);
            assert!(parts.peek().is_none());
        }
        assert!(parts.awaits(awaited));
    }

    // In epoch 0 the peer gets through whatever came before.
    if epoch == 0 {
        for seq in awaited..10 {
            let body = body(seq);
            let whole = Fragment {
                kind: 11,
                seq,
                total: body.len(),
                offset: 0,
                bytes: &body,
            };
            assert_eq!(parts.insert(0, &whole), Ok(Seen::Kept));
            let message = parts.accept();
            assert_eq!((message.kind, message.seq), (11, seq));
            assert_eq!(&*message.body, body);
        }
    }
});
