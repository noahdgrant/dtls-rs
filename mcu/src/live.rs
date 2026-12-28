//! The LwM2M client with a real server, whose datagrams come through QEMU's serial port, each after
//! its length (bridge.py).

use alloc::boxed::Box;
#[cfg(not(feature = "dtls"))]
use alloc::vec::Vec;
use core::time::Duration;

use lwm2m_client::{
    Client, Config, Event,
    objects::{Device, Server},
};
use lwm2m_core::registration::Register;

use crate::{
    memory::{Usage, now},
    say,
};

/// The CMSDK UART of QEMU's mps2-an386.
mod uart {
    const BASE: usize = 0x4000_4000;

    fn register(offset: usize) -> *mut u32 {
        (BASE + offset) as *mut u32
    }

    pub fn start() {
        unsafe {
            register(0x10).write_volatile(16);
            register(0x08).write_volatile(3);
        }
    }

    pub fn write(byte: u8) {
        unsafe {
            while register(0x04).read_volatile() & 1 != 0 {}
            register(0).write_volatile(byte.into());
        }
    }

    pub fn read() -> Option<u8> {
        unsafe {
            (register(0x04).read_volatile() & 2 != 0).then(|| register(0).read_volatile() as u8)
        }
    }
}

fn send(datagram: &[u8]) {
    for byte in (datagram.len() as u16).to_be_bytes() {
        uart::write(byte);
    }
    datagram.iter().copied().for_each(uart::write);
}

struct Receiver {
    buffer: [u8; 1280],
    length: usize,
}

impl Receiver {
    fn datagram(&mut self) -> Option<&[u8]> {
        while let Some(byte) = uart::read() {
            self.buffer[self.length] = byte;
            self.length += 1;
            if self.length >= 2 {
                let whole = 2 + usize::from(u16::from_be_bytes([self.buffer[0], self.buffer[1]]));
                if self.length == whole {
                    self.length = 0;
                    return Some(&self.buffer[2..whole]);
                }
            }
        }
        None
    }
}

/// As `default_client_config` of lwm2m-embassy.
fn config() -> Config {
    let mut config = Config::default();
    config.transfers.max_response_body = 1024;
    config.transfers.max_request_body = 4 * 1024;
    config.transfers.max_transfers = 2;
    config.transfers.exchange.max_outstanding = 8;
    config.transfers.exchange.max_remembered = 8;
    config.max_attribute_paths = 16;
    config.max_values = 32;
    config.max_observations = 8;
    config.max_stored_notifications = 4;
    config
}

pub fn run(usage: &mut Usage) {
    uart::start();
    static mut RECEIVER: Receiver = Receiver {
        buffer: [0; 1280],
        length: 0,
    };
    // SAFETY: this runs once.
    let receiver = unsafe { &mut *core::ptr::addr_of_mut!(RECEIVER) };
    let time = || Duration::from_micros(now());

    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let mut objects = (Server::new(1, 300), device);
    let register = Register::new("my-device", 300);
    let client = Client::new(register, &mut objects, config(), crate::random::fill);
    let mut client = Box::new(client.expect("a valid registration"));
    usage.report("LwM2M client made");

    #[cfg(feature = "dtls")]
    let mut session = crate::session::Session::client();
    #[cfg(feature = "dtls")]
    usage.report("DTLS session made");
    #[cfg(feature = "dtls")]
    let mut connected = false;
    #[cfg(not(feature = "dtls"))]
    client.register(time());

    let mut requests = 0;
    let end = 25_000_000;
    while now() < end {
        let datagram = receiver.datagram();
        #[cfg(feature = "dtls")]
        let received = {
            let happened = match datagram {
                Some(datagram) => session.receive(datagram),
                None => session.poll(),
            };
            happened.send.iter().for_each(|datagram| send(datagram));
            if happened.connected {
                connected = true;
                drop(happened);
                usage.report("DTLS connected");
                say!("connected after {} ms", now() / 1000);
                client.register(time());
                continue;
            }
            happened.received
        };
        #[cfg(not(feature = "dtls"))]
        let received: Vec<Vec<u8>> = datagram.map(<[u8]>::to_vec).into_iter().collect();

        for datagram in received {
            requests += 1;
            client.receive(&datagram, &mut objects, time());
        }
        if client.poll_timeout().is_some_and(|at| at <= time()) {
            client.handle_timeout(&mut objects, time());
        }
        while let Some(datagram) = client.poll_transmit(time()) {
            #[cfg(feature = "dtls")]
            assert!(connected);
            #[cfg(feature = "dtls")]
            session
                .send(&datagram)
                .send
                .iter()
                .for_each(|datagram| send(datagram));
            #[cfg(not(feature = "dtls"))]
            send(&datagram);
        }
        while let Some(event) = client.poll_event() {
            if matches!(event, Event::Registered) {
                usage.report("registered");
            }
            say!("{event:?}");
        }
    }
    say!("{requests} messages from the server");
    usage.report("the server's requests done");
}
