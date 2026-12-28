//! Measures the heap, the stack and the time that DTLS 1.2 with a pre-shared key takes on a
//! Cortex-M4F. README.md says how to run it.

#![no_std]
#![no_main]

#[cfg(any(feature = "dtls", feature = "lwm2m"))]
extern crate alloc;

#[cfg(all(feature = "all-crypto", feature = "psk-only"))]
compile_error!("choose one of all-crypto and psk-only");

#[cfg(feature = "psk-only")]
mod crypto;
#[cfg(feature = "lwm2m")]
mod live;
#[cfg(all(feature = "dtls", not(feature = "lwm2m")))]
mod loopback;
mod memory;
#[cfg_attr(not(any(feature = "dtls", feature = "lwm2m")), expect(dead_code))]
mod random;
#[cfg(feature = "dtls")]
mod session;

#[cfg(feature = "qemu")]
#[macro_export]
macro_rules! say {
    ($($text:tt)*) => { cortex_m_semihosting::hprintln!("{}", format_args!($($text)*)) };
}
#[cfg(feature = "nrf52833")]
#[macro_export]
macro_rules! say {
    ($($text:tt)*) => { rtt_target::rprintln!("{}", format_args!($($text)*)) };
}

fn stop(_good: bool) -> ! {
    #[cfg(feature = "qemu")]
    {
        use cortex_m_semihosting::debug::{EXIT_FAILURE, EXIT_SUCCESS, exit};
        exit(if _good { EXIT_SUCCESS } else { EXIT_FAILURE });
    }
    loop {
        cortex_m::asm::bkpt();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    say!("{info}");
    stop(false)
}

#[cortex_m_rt::entry]
fn main() -> ! {
    #[cfg(feature = "nrf52833")]
    rtt_target::rtt_init_print!();
    let mut core = cortex_m::Peripherals::take().unwrap();
    memory::start_clock(&mut core);
    let mut usage = memory::Usage::new();
    usage.report("start");
    #[cfg(feature = "lwm2m")]
    live::run(&mut usage);
    #[cfg(all(feature = "dtls", not(feature = "lwm2m")))]
    loopback::run(&mut usage);
    #[cfg(feature = "forged")]
    loopback::forged(&mut usage);
    say!("done");
    stop(true)
}
