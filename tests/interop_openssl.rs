//! dtls-rs and OpenSSL, over a link that is good or bad. See `tests/interop`.
#![cfg(feature = "rust-crypto")]

mod interop;

use std::cell::Cell;
use std::collections::VecDeque;
use std::ffi::{c_int, c_long, c_uint, c_void};
use std::io::{self, Read, Write};
use std::time::Duration;

use foreign_types::ForeignTypeRef;
use openssl::pkey::PKey;
use openssl::ssl::{ErrorCode, Ssl, SslContext, SslContextBuilder, SslMethod};
use openssl::ssl::{SslOptions, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::X509;

use interop::scenarios::{Kind, Peer, STALLED};
use interop::{Auth, Endpoint, Faults, PSK, PSK_IDENTITY, Setup, Side};

/// How long OpenSSL waits by the clock of the computer, which it reads itself.
///
/// If the machine stalls for that long at the wrong moment, OpenSSL sends a flight again before the
/// link says that it is time. That is seen, and the handshake is done again.
const REAL_TIMEOUT_US: c_uint = 100_000;

// What the openssl crate has no functions for.
unsafe extern "C" {
    fn DTLS_set_timer_cb(ssl: *mut c_void, callback: extern "C" fn(*mut c_void, c_uint) -> c_uint);
    fn SSL_ctrl(ssl: *mut c_void, command: c_int, number: c_long, out: *mut c_void) -> c_long;
    fn SSL_CTX_set1_client_cert_type(ctx: *mut c_void, types: *const u8, len: usize) -> c_int;
    fn SSL_CTX_set1_server_cert_type(ctx: *mut c_void, types: *const u8, len: usize) -> c_int;
}

const SSL_CTRL_SET_MTU: c_int = 17;
const DTLS_CTRL_GET_TIMEOUT: c_int = 73;
const DTLS_CTRL_HANDLE_TIMEOUT: c_int = 74;

/// It takes no size of a datagram below 256, so the messages with a pre-shared key or a raw public key are
/// too short for it to cut, but for a Finished behind others. Other peers have those tests.
const PEER: Peer = Peer {
    new: new_peer,
    gives_up: &[],
};

thread_local! {
    /// Whether the link has said that it is time to send a flight again.
    static IS_DUE: Cell<bool> = const { Cell::new(false) };
    /// Whether OpenSSL has done so by itself.
    static HAS_STALLED: Cell<bool> = const { Cell::new(false) };
}

struct OpenSsl {
    stream: SslStream<Datagrams>,
    is_connected: bool,
    /// When OpenSSL would send its flight again if it had the time of the link.
    deadline: Option<Duration>,
    timeouts: u32,
    received: Vec<Vec<u8>>,
}

#[derive(Default)]
struct Datagrams {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}

impl Read for Datagrams {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let datagram = self.incoming.pop_front();
        let datagram = datagram.ok_or(io::ErrorKind::WouldBlock)?;
        let len = datagram.len().min(buffer.len());
        buffer[..len].copy_from_slice(&datagram[..len]);
        Ok(len)
    }
}

impl Write for Datagrams {
    fn write(&mut self, datagram: &[u8]) -> io::Result<usize> {
        self.outgoing.push_back(datagram.to_vec());
        Ok(datagram.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// OpenSSL calls this when it starts to wait, with 0, and when it sends a flight again, with the last
/// time.
extern "C" fn real_timeout(_ssl: *mut c_void, last: c_uint) -> c_uint {
    if last != 0 && !IS_DUE.get() {
        HAS_STALLED.set(true);
    }
    REAL_TIMEOUT_US
}

fn new_peer(setup: &Setup) -> Box<dyn Endpoint> {
    HAS_STALLED.set(false);
    let context = context(setup).expect("an OpenSSL context");
    let mut ssl = Ssl::new(&context).expect("an OpenSSL endpoint");
    match setup.side {
        Side::Client => ssl.set_connect_state(),
        Side::Server => ssl.set_accept_state(),
    }
    // SAFETY: the pointer is valid, and the callback has the type that OpenSSL wants.
    unsafe { DTLS_set_timer_cb(ssl.as_ptr().cast(), real_timeout) };
    let stream = SslStream::new(ssl, Datagrams::default()).expect("an OpenSSL stream");
    let mut peer = OpenSsl {
        stream,
        is_connected: false,
        deadline: None,
        timeouts: 0,
        received: Vec::new(),
    };
    peer.set_mtu(setup.mtu);
    Box::new(peer)
}

fn context(setup: &Setup) -> Result<SslContext, openssl::error::ErrorStack> {
    let own = setup.side.identity();
    let trusted = setup.side.other().identity();
    let mut context = SslContextBuilder::new(SslMethod::dtls())?;
    // Without NO_QUERY_MTU it asks for the size of a datagram, and does not take ours.
    context.set_options(SslOptions::NO_QUERY_MTU);
    if !setup.auth.is_13() {
        context.set_min_proto_version(Some(SslVersion::DTLS1_2))?;
        context.set_max_proto_version(Some(SslVersion::DTLS1_2))?;
    }

    if setup.auth == Auth::Psk {
        context.set_cipher_list("PSK-AES128-CCM8:@SECLEVEL=0")?;
        context.set_psk_client_callback(|_ssl, _hint, identity, psk| {
            identity[..PSK_IDENTITY.len()].copy_from_slice(PSK_IDENTITY.as_bytes());
            identity[PSK_IDENTITY.len()] = 0;
            psk[..PSK.len()].copy_from_slice(PSK);
            Ok(PSK.len())
        });
        context.set_psk_server_callback(|_ssl, identity, psk| {
            if identity != Some(PSK_IDENTITY.as_bytes()) {
                return Ok(0);
            }
            psk[..PSK.len()].copy_from_slice(PSK);
            Ok(PSK.len())
        });
        return Ok(context.build());
    }

    if !setup.auth.is_13() {
        context.set_cipher_list("ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0")?;
    }
    if setup.auth == Auth::Certificate13Retry {
        // The first hello of dtls-rs has a key for X25519 only.
        context.set_groups_list("P-256")?;
    }
    context.set_certificate(&*X509::from_der(own.certificate)?)?;
    context.set_private_key(&*PKey::private_key_from_pkcs8(own.private_key)?)?;
    let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
    if setup.auth == Auth::RawPublicKey {
        for set in [SSL_CTX_set1_client_cert_type, SSL_CTX_set1_server_cert_type] {
            let types = [2];
            // SAFETY: the context is valid, and OpenSSL copies the types.
            let done = unsafe { set(context.as_ptr().cast(), types.as_ptr(), types.len()) };
            assert_eq!(done, 1, "raw public keys");
        }
        // OpenSSL has no list of keys that it trusts.
        context.set_verify_callback(mode, |_is_trusted, _context| true);
    } else {
        context.set_verify(mode);
        let trusted = X509::from_der(trusted.certificate)?;
        context.cert_store_mut().add_cert(trusted)?;
    }
    Ok(context.build())
}

impl OpenSsl {
    fn control(&mut self, command: c_int, number: c_long, out: *mut c_void) -> c_long {
        // SAFETY: the pointer is valid, and `out` is what the command wants.
        unsafe { SSL_ctrl(self.stream.ssl().as_ptr().cast(), command, number, out) }
    }

    /// How long OpenSSL still waits by its own clock. None if it waits for nothing.
    fn real_timeout(&mut self) -> Option<Duration> {
        let mut left = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let runs = self.control(DTLS_CTRL_GET_TIMEOUT, 0, (&raw mut left).cast());
        let left =
            Duration::from_secs(left.tv_sec as u64) + Duration::from_micros(left.tv_usec as u64);
        (runs == 1).then_some(left)
    }

    fn go_on(&mut self, now: Duration) -> Result<(), String> {
        while !self.is_connected {
            match self.stream.do_handshake() {
                Ok(()) => self.is_connected = true,
                Err(e) if e.code() == ErrorCode::WANT_READ => {
                    if self.stream.get_ref().incoming.is_empty() {
                        break;
                    }
                }
                Err(e) => return Err(format!("OpenSSL: {e:?}")),
            }
        }
        while self.is_connected {
            let mut data = vec![0; 2048];
            match self.stream.ssl_read(&mut data) {
                Ok(len) => self.received.push(data[..len].to_vec()),
                Err(e) if e.code() == ErrorCode::WANT_READ => {
                    if self.stream.get_ref().incoming.is_empty() {
                        break;
                    }
                }
                Err(e) => return Err(format!("OpenSSL: {e:?}")),
            }
        }
        if HAS_STALLED.get() {
            return Err(STALLED.into());
        }
        // A second, and twice as long each time (RFC 6347, section 4.2.4.1).
        let timeout = Duration::from_secs(1 << self.timeouts.min(6));
        self.deadline = self.real_timeout().map(|_| now + timeout);
        Ok(())
    }
}

impl Endpoint for OpenSsl {
    fn handle_datagram(&mut self, now: Duration, datagram: &[u8]) -> Result<(), String> {
        self.stream.get_mut().incoming.push_back(datagram.to_vec());
        self.go_on(now)
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), String> {
        while let Some(left) = self.real_timeout() {
            if left.is_zero() {
                self.timeouts += 1;
                IS_DUE.set(true);
                let handled = self.control(DTLS_CTRL_HANDLE_TIMEOUT, 0, std::ptr::null_mut());
                IS_DUE.set(false);
                if handled < 0 {
                    return Err("OpenSSL gives up".into());
                }
                break;
            }
            std::thread::sleep(left);
        }
        self.go_on(now)
    }

    fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.stream.get_mut().outgoing.pop_front()
    }

    fn set_mtu(&mut self, mtu: u16) {
        let set = self.control(SSL_CTRL_SET_MTU, mtu.into(), std::ptr::null_mut());
        assert_eq!(set, c_long::from(mtu));
    }

    fn is_connected(&self) -> bool {
        self.is_connected
    }

    fn send(&mut self, _now: Duration, data: &[u8]) -> Result<(), String> {
        let sent = self.stream.ssl_write(data);
        sent.map(drop).map_err(|e| format!("OpenSSL: {e:?}"))
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.received)
    }
}

#[test]
fn a_pre_shared_key_works_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Psk);
}

#[test]
fn raw_public_keys_work_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::RawPublicKey);
}

#[test]
fn certificates_work_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Certificate);
}

/// Only on a good link: the server of OpenSSL takes no acknowledgement of a part of its flight while it
/// waits for that of the client, and ends the session. RFC 9147, section 7.1, lets a client send one.
#[test]
fn dtls_13_works_both_ways_round() {
    PEER.completes_on_a_good_link(Auth::Certificate13);
    PEER.completes_on_a_good_link(Auth::Certificate13SmallHello);
    PEER.completes_on_a_good_link(Auth::Certificate13Retry);
}

#[test]
fn a_client_with_a_pre_shared_key_gets_through_a_bad_link() {
    PEER.completes(Side::Client, Auth::Psk, Kind::BadLink, 5);
}

#[test]
fn a_server_with_a_pre_shared_key_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::Psk, Kind::BadLink, 5);
}

#[test]
fn a_server_with_a_raw_public_key_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::RawPublicKey, Kind::BadLink, 5);
}

#[test]
fn a_server_of_dtls_13_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::Certificate13, Kind::BadLink, 5);
}

#[test]
fn a_client_with_a_raw_public_key_on_a_bad_link() {
    PEER.completes_and(Side::Client, Auth::RawPublicKey, Kind::BadLink, 5, &[26]);
}

#[test]
fn a_client_with_a_certificate_on_a_bad_link() {
    PEER.completes_and(
        Side::Client,
        Auth::Certificate,
        Kind::BadLink,
        5,
        &[0, 5, 6],
    );
}

#[test]
fn a_client_with_a_certificate_and_other_fragments() {
    PEER.completes_and(
        Side::Client,
        Auth::Certificate,
        Kind::OtherFragments,
        5,
        &[0, 4, 5],
    );
}

#[test]
fn a_server_with_a_certificate_on_a_bad_link() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate,
        Kind::BadLink,
        5,
        &[21, 1002, 1070],
    );
}

#[test]
fn a_server_with_a_certificate_and_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate,
        Kind::OtherFragments,
        5,
        &[2, 15, 19],
    );
}

#[test]
fn a_server_of_dtls_13_and_other_fragments() {
    PEER.completes_and(
        Side::Server,
        Auth::Certificate13,
        Kind::OtherFragments,
        5,
        &[6, 23, 30],
    );
}

/// The flight takes one datagram, which comes late. Until then OpenSSL has sent it again with a datagram
/// for each message, and the first of those is lost. The fragments stay the same.
#[test]
fn messages_come_again_in_other_datagrams() {
    let faults = Faults {
        lost: vec![(Side::Server, 1)],
        late: vec![(Side::Server, 0, Duration::from_millis(2200))],
        ..Faults::default()
    };
    let seen = PEER.completes_with(Side::Client, Auth::RawPublicKey, 600, faults);
    assert!(!seen.is_cut_anew());
}

/// The first datagram of the flight has a part of the certificate, and the second is lost. When OpenSSL
/// sends a flight again, each message starts in a datagram of its own, so the certificate comes in other
/// fragments. The link loses what the client answers until it has all of the flight, as this server
/// takes no acknowledgement.
#[test]
fn a_client_of_dtls_13_gets_other_fragments() {
    let lost = |number| Faults {
        lost: vec![(Side::Server, number)],
        silent: Some((Side::Client, 1)),
        ..Faults::default()
    };
    let auth = Auth::Certificate13SmallHello;
    // Without the last datagram, which has only the Finished, nothing of the certificate is missing.
    PEER.completes_with(Side::Client, auth, 600, lost(3));

    PEER.completes_with(Side::Client, auth, 600, lost(1));
}

/// All of the first flight is lost, and of the next the middle of the certificate. Then the largest
/// datagram grows, so the certificate comes in larger parts, of which the first starts where one starts
/// that has arrived.
#[test]
fn a_client_of_dtls_13_gets_larger_fragments() {
    let mut faults = Faults {
        lost: (0..4)
            .chain([8])
            .map(|number| (Side::Server, number))
            .collect(),
        silent: Some((Side::Client, 1)),
        ..Faults::default()
    };
    let auth = Auth::Certificate13SmallHello;
    PEER.completes_with(Side::Client, auth, 500, faults.clone());

    // After the hello, the four datagrams of the first flight and the eight of the next.
    faults.mtu = Some((13, 600));
    PEER.completes_with(Side::Client, auth, 500, faults);
}

/// The Finished of the client is encrypted, and comes in two fragments. The second is lost. When OpenSSL
/// sends the flight again, the Finished starts in a datagram of its own and comes whole.
#[test]
fn a_finished_in_fragments_comes_again_whole() {
    let faults = Faults::default();
    PEER.completes_with(Side::Server, Auth::RawPublicKey, 340, faults);

    let faults = Faults {
        lost: vec![(Side::Client, 3)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Server, Auth::RawPublicKey, 340, faults);
}

/// The flight of the server has more records than an ACK in so small a datagram has room for.
#[test]
fn a_client_of_dtls_13_with_small_datagrams() {
    PEER.completes_with_small_datagrams(Side::Client, Auth::Certificate13SmallHello, 130);
}

#[test]
fn it_takes_the_first_hello_of_a_client_of_both_versions_in_fragments() {
    interop::first_hello::completes(new_peer, Auth::Certificate, 1150, 1);
    interop::first_hello::completes(new_peer, Auth::Certificate, 100, 3);
    interop::first_hello::completes(new_peer, Auth::Certificate13SmallHello, 160, 2);
    interop::first_hello::completes(new_peer, Auth::Certificate13Retry, 160, 2);
}

#[test]
fn it_is_told_why_the_handshake_ends() {
    // It names the alert.
    interop::alerts::peer_is_told(new_peer, "alert decrypt error");
}
