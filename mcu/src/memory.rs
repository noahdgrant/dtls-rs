//! What is measured: a heap for each end, the stack, and the time.

use core::{
    alloc::{GlobalAlloc, Layout},
    mem::MaybeUninit,
    ptr::{addr_of, addr_of_mut},
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed},
};

use embedded_alloc::LlffHeap;

const HEAP: usize = kib(option_env!("HEAP_KIB"));
/// For the other end, when that is on the chip too.
const PEER_HEAP: usize = if cfg!(feature = "lwm2m") {
    16
} else {
    32 * 1024
};

const fn kib(text: Option<&str>) -> usize {
    let Some(text) = text else { return 64 * 1024 };
    let (digits, mut i, mut n) = (text.as_bytes(), 0, 0);
    while i < digits.len() {
        n = n * 10 + (digits[i] - b'0') as usize;
        i += 1;
    }
    n * 1024
}

struct Heaps {
    ours: LlffHeap,
    peer: LlffHeap,
    /// Whose heap new memory comes from.
    for_peer: AtomicBool,
    peak: AtomicUsize,
    largest: AtomicUsize,
}

#[global_allocator]
static HEAPS: Heaps = Heaps {
    ours: LlffHeap::empty(),
    peer: LlffHeap::empty(),
    for_peer: AtomicBool::new(false),
    peak: AtomicUsize::new(0),
    largest: AtomicUsize::new(0),
};

static mut MEMORY: [MaybeUninit<u8>; HEAP] = [MaybeUninit::uninit(); HEAP];
static mut PEER_MEMORY: [MaybeUninit<u8>; PEER_HEAP] = [MaybeUninit::uninit(); PEER_HEAP];

unsafe impl GlobalAlloc for Heaps {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.for_peer.load(Relaxed) {
            return unsafe { self.peer.alloc(layout) };
        }
        let memory = unsafe { self.ours.alloc(layout) };
        self.peak.fetch_max(self.ours.used(), Relaxed);
        self.largest.fetch_max(layout.size(), Relaxed);
        memory
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        let start = addr_of!(PEER_MEMORY) as usize;
        if (start..start + PEER_HEAP).contains(&(memory as usize)) {
            unsafe { self.peer.dealloc(memory, layout) }
        } else {
            unsafe { self.ours.dealloc(memory, layout) }
        }
    }
}

/// Runs what belongs to the other end, whose memory is not counted.
#[cfg(all(feature = "dtls", not(feature = "lwm2m")))]
pub fn as_peer<T>(action: impl FnOnce() -> T) -> T {
    HEAPS.for_peer.store(true, Relaxed);
    let result = action();
    HEAPS.for_peer.store(false, Relaxed);
    result
}

const PAINT: u32 = 0xA5A5_5A5A;

/// The most of the stack that is looked at, as QEMU has a lot of it, and marking that takes long.
const STACK: usize = 64 * 1024;

fn stack_pointer() -> usize {
    cortex_m::register::msp::read() as usize
}

fn stack_end(from: usize) -> *mut u32 {
    let end = cortex_m_rt::heap_start();
    end.max(((from - STACK) & !3) as *mut u32)
}

/// Marks the stack below here, to see later how much of it was used.
#[inline(never)]
fn paint() -> usize {
    let here = stack_pointer() - 64;
    let mut word = stack_end(here);
    while (word as usize) < here {
        // SAFETY: it is in RAM, between the statics and what is used of the stack.
        unsafe { word.write_volatile(PAINT) };
        word = word.wrapping_add(1);
    }
    here
}

/// The lowest address of the stack that was used since it was marked from `painted` down.
fn lowest(painted: usize) -> usize {
    let mut word = stack_end(painted);
    // SAFETY: as in `paint`, and what is used now is not marked, so that it stops there.
    while unsafe { word.read_volatile() } == PAINT {
        word = word.wrapping_add(1);
    }
    word as usize
}

/// What was used since the last report, or since it was made.
pub struct Usage {
    painted: usize,
}

impl Usage {
    /// Call it once, before anything is allocated.
    pub fn new() -> Self {
        unsafe {
            HEAPS.ours.init(addr_of_mut!(MEMORY) as usize, HEAP);
            HEAPS
                .peer
                .init(addr_of_mut!(PEER_MEMORY) as usize, PEER_HEAP);
        }
        Self { painted: paint() }
    }

    pub fn report(&mut self, what: &str) {
        let stack = self.painted.saturating_sub(lowest(self.painted));
        let (used, peak) = (HEAPS.ours.used(), HEAPS.peak.load(Relaxed));
        let largest = HEAPS.largest.load(Relaxed);
        crate::say!(
            "{:<34} heap {:>6} peak {:>6} largest {:>5} | stack {:>5}",
            what,
            used,
            peak,
            largest,
            stack
        );
        HEAPS.peak.store(HEAPS.ours.used(), Relaxed);
        HEAPS.largest.store(0, Relaxed);
        self.painted = paint();
    }
}

static MILLISECONDS: AtomicU32 = AtomicU32::new(0);
const HERTZ: u32 = if cfg!(feature = "qemu") {
    25_000_000
} else {
    64_000_000
};

pub fn start_clock(core: &mut cortex_m::Peripherals) {
    core.SYST
        .set_clock_source(cortex_m::peripheral::syst::SystClkSource::Core);
    core.SYST.set_reload(HERTZ / 1000 - 1);
    core.SYST.clear_current();
    core.SYST.enable_counter();
    core.SYST.enable_interrupt();
}

#[cortex_m_rt::exception]
fn SysTick() {
    MILLISECONDS.fetch_add(1, Relaxed);
}

/// Microseconds since the start.
#[cfg(any(feature = "dtls", feature = "lwm2m"))]
pub fn now() -> u64 {
    u64::from(MILLISECONDS.load(Relaxed)) * 1000
}

/// Ticks of the processor's clock since the start.
#[cfg(all(feature = "dtls", not(feature = "lwm2m")))]
pub fn ticks() -> u64 {
    loop {
        let before = MILLISECONDS.load(Relaxed);
        let left = cortex_m::peripheral::SYST::get_current();
        if before == MILLISECONDS.load(Relaxed) {
            let reload = HERTZ / 1000;
            return u64::from(before) * u64::from(reload) + u64::from(reload - 1 - left);
        }
    }
}
