//! dtls-rs and OpenSSL, over a link that is good or bad. See `tests/interop`.
#![cfg(feature = "rust-crypto")]

mod interop;

use std::collections::VecDeque;
use std::ffi::{c_int, c_long, c_uint, c_void};
use std::io::{self, Read, Write};
use std::time::Duration;

use foreign_types::ForeignTypeRef;
use openssl::pkey::PKey;
use openssl::ssl::{ErrorCode, Ssl, SslContext, SslContextBuilder, SslMethod};
use openssl::ssl::{SslOptions, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::X509;

use interop::scenarios::{Kind, Peer};
use interop::{Auth, Endpoint, Faults, PSK, PSK_IDENTITY, Setup, Side};

/// How long OpenSSL waits by the clock of the computer, which it reads itself.
///
/// It takes a timer as due 15 ms before its end. A slow test may let it send a flight again too early,
/// which does no harm.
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

const PEER: Peer = Peer {
    new: new_peer,
    gives_up: &[],
};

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

extern "C" fn real_timeout(_ssl: *mut c_void, _last: c_uint) -> c_uint {
    REAL_TIMEOUT_US
}

fn new_peer(setup: &Setup) -> Box<dyn Endpoint> {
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
                if self.control(DTLS_CTRL_HANDLE_TIMEOUT, 0, std::ptr::null_mut()) < 0 {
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
}

#[test]
fn a_client_with_a_pre_shared_key_gets_through_a_bad_link() {
    for kind in Kind::BOTH {
        PEER.completes(Side::Client, Auth::Psk, kind, 5);
    }
}

#[test]
fn a_server_with_a_pre_shared_key_gets_through_a_bad_link() {
    for kind in Kind::BOTH {
        PEER.completes(Side::Server, Auth::Psk, kind, 5);
    }
}

#[test]
fn a_server_with_a_raw_public_key_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::RawPublicKey, Kind::BadLink, 5);
}

#[test]
fn known_failure_a_server_with_a_raw_public_key_and_other_fragments() {
    PEER.known_failure(
        Side::Server,
        Auth::RawPublicKey,
        Kind::OtherFragments,
        &[1001],
    );
}

#[test]
fn a_server_of_dtls_13_gets_through_a_bad_link() {
    PEER.completes(Side::Server, Auth::Certificate13, Kind::BadLink, 5);
}

#[test]
fn known_failure_a_client_with_a_raw_public_key_on_a_bad_link() {
    PEER.known_failure(Side::Client, Auth::RawPublicKey, Kind::BadLink, &[26]);
}

#[test]
fn known_failure_a_client_with_a_raw_public_key_and_other_fragments() {
    PEER.known_failure(
        Side::Client,
        Auth::RawPublicKey,
        Kind::OtherFragments,
        &[5, 26, 35],
    );
}

#[test]
fn known_failure_a_client_with_a_certificate_on_a_bad_link() {
    PEER.known_failure(Side::Client, Auth::Certificate, Kind::BadLink, &[0, 5, 6]);
}

#[test]
fn known_failure_a_client_with_a_certificate_and_other_fragments() {
    PEER.known_failure(
        Side::Client,
        Auth::Certificate,
        Kind::OtherFragments,
        &[0, 4, 5],
    );
}

#[test]
fn known_failure_a_server_with_a_certificate_on_a_bad_link() {
    PEER.known_failure(
        Side::Server,
        Auth::Certificate,
        Kind::BadLink,
        &[21, 1002, 1070],
    );
}

#[test]
fn known_failure_a_server_with_a_certificate_and_other_fragments() {
    PEER.known_failure(
        Side::Server,
        Auth::Certificate,
        Kind::OtherFragments,
        &[9, 12, 25],
    );
}

#[test]
fn known_failure_a_server_of_dtls_13_and_other_fragments() {
    PEER.known_failure(
        Side::Server,
        Auth::Certificate13,
        Kind::OtherFragments,
        &[6],
    );
}

/// The first hello of the client takes three datagrams. The second is lost, and all come again in
/// another size.
#[test]
fn known_failure_a_hello_of_dtls_13_comes_again_in_another_size() {
    let mut faults = Faults {
        lost: vec![(Side::Client, 1)],
        ..Faults::default()
    };
    PEER.completes_with(Side::Server, Auth::Certificate13, faults.clone());

    faults.mtu = Some((2, 850));
    PEER.known_failure_with(Side::Server, Auth::Certificate13, faults);
}

/// The flight takes one datagram, which comes late. Until then OpenSSL has sent it again with a datagram
/// for each message, and the first of those is lost. The fragments stay the same.
#[test]
fn known_failure_messages_come_again_in_other_datagrams() {
    let faults = Faults {
        lost: vec![(Side::Server, 1)],
        late: vec![(Side::Server, 0, Duration::from_millis(2200))],
        ..Faults::default()
    };
    PEER.known_failure_with(Side::Client, Auth::RawPublicKey, faults);
}
