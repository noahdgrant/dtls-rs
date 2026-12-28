//! One end of a DTLS session, configured as the client of a small device.

use alloc::{boxed::Box, vec::Vec};
use core::time::Duration;

#[cfg(not(feature = "lwm2m"))]
use dtls_rs::Dtls;
use dtls_rs::{Arc, Config, ConfigBuilder, Error, Instant, Output, PskClient, PskResolver};

use crate::memory::now;

pub const IDENTITY: &[u8] = b"my-device";
pub const KEY: [u8; 16] = [0xAB; 16];

struct Key;

impl PskResolver for Key {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == IDENTITY).then(|| KEY.to_vec())
    }
}

#[derive(Default)]
pub struct Happened {
    pub send: Vec<Vec<u8>>,
    pub received: Vec<Vec<u8>>,
    pub connected: bool,
}

/// What each end needs of `dtls-rs`. Only with both ends on the chip is there a server in the program.
// Without a box for the larger one, as that would change what is measured.
#[allow(clippy::large_enum_variant)]
enum End {
    Client(PskClient),
    #[cfg(not(feature = "lwm2m"))]
    Server(Dtls),
}

/// Calls the same method of either end.
macro_rules! either {
    ($end:expr, $dtls:ident => $call:expr) => {
        match $end {
            End::Client($dtls) => $call,
            #[cfg(not(feature = "lwm2m"))]
            End::Server($dtls) => $call,
        }
    };
}

impl End {
    fn handle_packet(&mut self, datagram: &[u8]) -> Result<(), Error> {
        either!(self, dtls => dtls.handle_packet(datagram))
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        either!(self, dtls => dtls.handle_timeout(now))
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, Error> {
        either!(self, dtls => dtls.send_application_data(data))
    }

    fn poll_output<'a>(&mut self, buffer: &'a mut [u8]) -> Output<'a> {
        either!(self, dtls => dtls.poll_output(buffer))
    }
}

pub struct Session {
    dtls: Box<End>,
    timeout: Instant,
}

fn time() -> Instant {
    Instant::from_micros(now())
}

fn config() -> ConfigBuilder {
    #[cfg(feature = "psk-only")]
    let provider = crate::crypto::provider();
    #[cfg(not(feature = "psk-only"))]
    let provider = dtls_rs::crypto::rust_crypto::default_provider();
    Config::builder()
        .with_crypto_provider(provider)
        .dtls12_cipher_suites(&[dtls_rs::crypto::Dtls12CipherSuite::PSK_AES128_CCM_8])
        .handshake_timeout(Duration::from_secs(60))
        .flight_retries(5)
        .max_queue_rx(5)
        .max_queue_rx_bytes(4 * 1024)
        .max_queue_tx(5)
        .srtp_profiles(&[])
}

impl Session {
    pub fn client() -> Self {
        let config = config().with_psk_client(IDENTITY.to_vec(), Arc::new(Key));
        let config = config.build().expect("a valid configuration");
        Self::start(End::Client(PskClient::new(Arc::new(config), time())))
    }

    #[cfg(not(feature = "lwm2m"))]
    pub fn server() -> Self {
        let config = config().with_psk_server(None, Arc::new(Key));
        let config = config.build().expect("a valid configuration");
        Self::start(End::Server(Dtls::new_12_psk(Arc::new(config), time())))
    }

    fn start(end: End) -> Self {
        let mut dtls = Box::new(end);
        dtls.handle_timeout(time()).expect("it starts");
        let timeout = time();
        Self { dtls, timeout }
    }

    pub fn receive(&mut self, datagram: &[u8]) -> Happened {
        self.dtls.handle_timeout(time()).expect("in time");
        self.dtls.handle_packet(datagram).expect("a good datagram");
        self.output()
    }

    pub fn send(&mut self, data: &[u8]) -> Happened {
        self.dtls.handle_timeout(time()).expect("in time");
        self.dtls.send_application_data(data).expect("connected");
        self.output()
    }

    pub fn poll(&mut self) -> Happened {
        if time() < self.timeout {
            return Happened::default();
        }
        self.dtls.handle_timeout(time()).expect("in time");
        self.output()
    }

    fn output(&mut self) -> Happened {
        static mut BUFFER: [u8; 1280] = [0; 1280];
        // SAFETY: there is one thread, and this does not call itself.
        let buffer = unsafe { &mut *core::ptr::addr_of_mut!(BUFFER) };
        let mut happened = Happened::default();
        loop {
            match self.dtls.poll_output(buffer) {
                Output::Packet(datagram) => happened.send.push(datagram.to_vec()),
                Output::ApplicationData(data) => happened.received.push(data.to_vec()),
                Output::Connected => happened.connected = true,
                Output::BufferTooSmall { needed } => panic!("a datagram of {needed} bytes"),
                Output::Timeout(at) => {
                    self.timeout = at;
                    return happened;
                }
                _ => {}
            }
        }
    }
}
