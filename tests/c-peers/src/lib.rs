//! mbedTLS and wolfSSL endpoints, for the tests of dtls-rs only.
//!
//! They do no I/O. mbedTLS takes the time from the caller, and wolfSSL has no clock: it is told when
//! the time that it asked for has passed.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::{CString, c_char, c_int, c_void};
use std::ptr;
use std::slice;
use std::time::Duration;

/// How the endpoints know each other.
#[derive(Debug, Clone, Copy)]
pub enum Auth<'a> {
    /// The identity and the key.
    Psk(&'a str, &'a [u8]),
    /// SubjectPublicKeyInfos in DER, and our private key in PKCS #8.
    RawPublicKey(Keys<'a>),
    /// Certificates in DER, and our private key in PKCS #8.
    Certificate(Keys<'a>),
}

#[derive(Debug, Clone, Copy)]
pub struct Keys<'a> {
    pub own: &'a [u8],
    pub private_key: &'a [u8],
    pub trusted: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
pub struct Config<'a> {
    pub is_server: bool,
    /// DTLS 1.3 instead of 1.2. mbedTLS does not have it.
    pub is_13: bool,
    pub auth: Auth<'a>,
    /// The largest datagram.
    pub mtu: u16,
}

/// The number of the error, from mbedTLS or wolfSSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub c_int);

/// The datagrams that wait for the library, and those that it has sent.
#[derive(Default)]
struct Datagrams {
    incoming: RefCell<VecDeque<Vec<u8>>>,
    outgoing: RefCell<VecDeque<Vec<u8>>>,
}

pub struct Mbedtls {
    raw: *mut c_void,
    datagrams: Box<Datagrams>,
}

pub struct Wolfssl {
    raw: *mut c_void,
    datagrams: Box<Datagrams>,
}

#[repr(C)]
struct RawConfig {
    is_server: c_int,
    is_13: c_int,
    auth: c_int,
    own: *const u8,
    own_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    trusted: *const u8,
    trusted_len: usize,
    psk_identity: *const c_char,
    psk: *const u8,
    psk_len: usize,
    mtu: u16,
}

#[repr(C)]
struct Io {
    link: *const c_void,
    receive: unsafe extern "C" fn(*const c_void, *mut u8, usize) -> usize,
    send: unsafe extern "C" fn(*const c_void, *const u8, usize),
}

type New = unsafe extern "C" fn(*const RawConfig, Io, *mut c_int) -> *mut c_void;

unsafe extern "C" {
    fn mbedtls_peer_new(config: *const RawConfig, io: Io, error: *mut c_int) -> *mut c_void;
    fn mbedtls_peer_free(peer: *mut c_void);
    fn mbedtls_peer_handshake(peer: *mut c_void, now: u32) -> c_int;
    fn mbedtls_peer_read(peer: *mut c_void, now: u32, data: *mut u8, capacity: usize) -> c_int;
    fn mbedtls_peer_write(peer: *mut c_void, now: u32, data: *const u8, len: usize) -> c_int;
    fn mbedtls_peer_set_mtu(peer: *mut c_void, mtu: u16);
    fn mbedtls_peer_deadline(peer: *const c_void) -> u32;

    fn wolfssl_peer_new(config: *const RawConfig, io: Io, error: *mut c_int) -> *mut c_void;
    fn wolfssl_peer_free(peer: *mut c_void);
    fn wolfssl_peer_handshake(peer: *mut c_void) -> c_int;
    fn wolfssl_peer_timed_out(peer: *mut c_void) -> c_int;
    fn wolfssl_peer_read(peer: *mut c_void, data: *mut u8, capacity: usize) -> c_int;
    fn wolfssl_peer_write(peer: *mut c_void, data: *const u8, len: usize) -> c_int;
    fn wolfssl_peer_set_mtu(peer: *mut c_void, mtu: u16);
    fn wolfssl_peer_timeout(peer: *mut c_void) -> u32;
}

// SAFETY, for all of the calls below: `raw` is what `new` gave and lives until `drop`. `datagrams` is
// boxed, so what C has of it stays where it is, and is dropped after the peer.

impl Mbedtls {
    pub fn new(config: &Config) -> Result<Self, Error> {
        let (raw, datagrams) = create(config, mbedtls_peer_new)?;
        Ok(Self { raw, datagrams })
    }

    /// Give it a datagram. It is taken by the next call that has the time.
    pub fn receive(&mut self, datagram: &[u8]) {
        self.datagrams.push(datagram);
    }

    pub fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop()
    }

    /// Go on with the handshake. True once it is complete.
    pub fn handshake(&mut self, now: Duration) -> Result<bool, Error> {
        // SAFETY: see above.
        let ret = unsafe { mbedtls_peer_handshake(self.raw, millis(now)) };
        checked(ret).map(|ret| ret == 1)
    }

    /// The next data that the other side has sent.
    pub fn read(&mut self, now: Duration) -> Result<Option<Vec<u8>>, Error> {
        read(|data, capacity| {
            // SAFETY: see above, and there is room for as much as we say.
            unsafe { mbedtls_peer_read(self.raw, millis(now), data, capacity) }
        })
    }

    pub fn write(&mut self, now: Duration, data: &[u8]) -> Result<(), Error> {
        // SAFETY: see above.
        let ret = unsafe { mbedtls_peer_write(self.raw, millis(now), data.as_ptr(), data.len()) };
        checked(ret).map(drop)
    }

    pub fn set_mtu(&mut self, mtu: u16) {
        // SAFETY: see above.
        unsafe { mbedtls_peer_set_mtu(self.raw, mtu) }
    }

    /// When to call it next, if nothing arrives before.
    pub fn deadline(&self) -> Option<Duration> {
        // SAFETY: see above.
        let deadline = unsafe { mbedtls_peer_deadline(self.raw) };
        (deadline != 0).then(|| Duration::from_millis(deadline.into()))
    }
}

impl Wolfssl {
    pub fn new(config: &Config) -> Result<Self, Error> {
        let (raw, datagrams) = create(config, wolfssl_peer_new)?;
        Ok(Self { raw, datagrams })
    }

    /// Give it a datagram. It is taken by the next call of `handshake` or `read`.
    pub fn receive(&mut self, datagram: &[u8]) {
        self.datagrams.push(datagram);
    }

    pub fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop()
    }

    /// Go on with the handshake. True once it is complete.
    pub fn handshake(&mut self) -> Result<bool, Error> {
        // SAFETY: see above.
        checked(unsafe { wolfssl_peer_handshake(self.raw) }).map(|ret| ret == 1)
    }

    /// Say that the time of `timeout` has passed.
    pub fn timed_out(&mut self) -> Result<(), Error> {
        // SAFETY: see above.
        checked(unsafe { wolfssl_peer_timed_out(self.raw) }).map(drop)
    }

    /// The next data that the other side has sent.
    pub fn read(&mut self) -> Result<Option<Vec<u8>>, Error> {
        read(|data, capacity| {
            // SAFETY: see above, and there is room for as much as we say.
            unsafe { wolfssl_peer_read(self.raw, data, capacity) }
        })
    }

    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        // SAFETY: see above.
        checked(unsafe { wolfssl_peer_write(self.raw, data.as_ptr(), data.len()) }).map(drop)
    }

    pub fn set_mtu(&mut self, mtu: u16) {
        // SAFETY: see above.
        unsafe { wolfssl_peer_set_mtu(self.raw, mtu) }
    }

    /// How long to wait for the other side before `timed_out`. None if it waits for nothing.
    pub fn timeout(&self) -> Option<Duration> {
        // SAFETY: see above.
        let timeout = unsafe { wolfssl_peer_timeout(self.raw) };
        (timeout != 0).then(|| Duration::from_millis(timeout.into()))
    }
}

impl Drop for Mbedtls {
    fn drop(&mut self) {
        // SAFETY: see above.
        unsafe { mbedtls_peer_free(self.raw) }
    }
}

impl Drop for Wolfssl {
    fn drop(&mut self) {
        // SAFETY: see above.
        unsafe { wolfssl_peer_free(self.raw) }
    }
}

impl Datagrams {
    fn push(&self, datagram: &[u8]) {
        self.incoming.borrow_mut().push_back(datagram.to_vec());
    }

    fn pop(&self) -> Option<Vec<u8>> {
        self.outgoing.borrow_mut().pop_front()
    }
}

fn create(config: &Config, new: New) -> Result<(*mut c_void, Box<Datagrams>), Error> {
    let none = Keys {
        own: &[],
        private_key: &[],
        trusted: &[],
    };
    let (auth, identity, psk, keys) = match config.auth {
        Auth::Psk(identity, psk) => (0, identity, psk, none),
        Auth::RawPublicKey(keys) => (1, "", &[][..], keys),
        Auth::Certificate(keys) => (2, "", &[][..], keys),
    };
    let identity = CString::new(identity).expect("an identity without a zero");
    let raw_config = RawConfig {
        is_server: config.is_server.into(),
        is_13: config.is_13.into(),
        auth,
        own: keys.own.as_ptr(),
        own_len: keys.own.len(),
        private_key: keys.private_key.as_ptr(),
        private_key_len: keys.private_key.len(),
        trusted: keys.trusted.as_ptr(),
        trusted_len: keys.trusted.len(),
        psk_identity: identity.as_ptr(),
        psk: psk.as_ptr(),
        psk_len: psk.len(),
        mtu: config.mtu,
    };
    let datagrams = Box::<Datagrams>::default();
    let io = Io {
        link: (&raw const *datagrams).cast(),
        receive,
        send,
    };
    let mut error = 0;
    // SAFETY: C copies what the configuration points to.
    let raw = unsafe { new(&raw_config, io, &mut error) };
    if raw.is_null() {
        return Err(Error(error));
    }
    Ok((raw, datagrams))
}

unsafe extern "C" fn receive(link: *const c_void, data: *mut u8, capacity: usize) -> usize {
    // SAFETY: C gives back the pointer that `create` gave it.
    let Some(datagram) = unsafe { &*link.cast::<Datagrams>() }
        .incoming
        .borrow_mut()
        .pop_front()
    else {
        return 0;
    };
    let len = datagram.len().min(capacity);
    // SAFETY: C has room for `capacity` bytes.
    unsafe { ptr::copy_nonoverlapping(datagram.as_ptr(), data, len) };
    len
}

unsafe extern "C" fn send(link: *const c_void, data: *const u8, len: usize) {
    // SAFETY: C gives back the pointer that `create` gave it, and has `len` bytes.
    let (link, datagram) =
        unsafe { (&*link.cast::<Datagrams>(), slice::from_raw_parts(data, len)) };
    link.outgoing.borrow_mut().push_back(datagram.to_vec());
}

fn read(read: impl FnOnce(*mut u8, usize) -> c_int) -> Result<Option<Vec<u8>>, Error> {
    let mut data = vec![0; 2048];
    let len = checked(read(data.as_mut_ptr(), data.len()))?;
    data.truncate(len as usize);
    Ok((len > 0).then_some(data))
}

fn checked(ret: c_int) -> Result<c_int, Error> {
    if ret < 0 { Err(Error(ret)) } else { Ok(ret) }
}

fn millis(now: Duration) -> u32 {
    u32::try_from(now.as_millis()).expect("a time of less than 49 days")
}
