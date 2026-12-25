#![no_std]
#![deny(unsafe_code)]

pub extern crate alloc;

mod arch;
pub use arch::ARCH;
pub mod heap;
pub mod ipc;
mod lock;
pub mod log;
pub mod mem;
pub use silica_shm::mmio;
pub mod random;
pub use silica_shm::ring;
pub use silica_shm::seqlock;
pub mod text;
pub mod thread;
pub mod time;

pub use libsys as sys;

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use sys::{Cap, Clock, MsgInfo};

pub mod slots {
    use libsys::Cap;

    pub const THREAD: Cap = Cap(1);
    pub const SPACE: Cap = Cap(2);
    pub const ASPACE: Cap = Cap(3);
    pub const UNTYPED: Cap = Cap(4);
    pub const IPC_BUFFER: Cap = Cap(5);
    pub const PARENT: Cap = Cap(6);
    pub const DEBUG: Cap = Cap(7);
    pub const LOG: Cap = Cap(8);
    pub const LOG_WAKE: Cap = Cap(9);
    pub const EVENTS: Cap = Cap(10);
    pub const KEEP: Cap = Cap(11);
    pub const KEEP_BITS: u8 = 12;
    pub const TIME: Cap = Cap(12);
    pub const SCHED: Cap = Cap(13);
    pub const SERVING: Cap = Cap(14);
    pub const FIRST_GRANT: u64 = 15;
}

pub const PROCESS_MAGIC: u64 = 0x4F46_4E49_434F_5250;

pub const EXIT_LABEL: u64 = 1;

pub const AGAIN_LABEL: u64 = 4;

pub const END: u64 = 1 << 31;

pub const UP: u64 = 1 << 30;

pub const UNTYPED_EXTRA_MAX: u64 = 64;

pub const SCHED_EXTRA_MAX: u64 = 64;

#[repr(C)]
pub struct ProcessInfo {
    pub magic: u64,
    pub ipc_buffer: u64,
    pub capspace_slots: u64,
    pub first_free_slot: u64,
    pub untyped_bits: u64,
    pub grants: u64,
    pub cpus: u64,
    pub clock: [u64; 3],
    pub args: [u64; 8],
    pub says_serving: u64,
    pub untyped_more: u64,
    pub untyped_extra: u64,
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    pub interp_base: u64,
    pub entry: u64,
    pub pid: u64,
    pub stack_base: u64,
    pub stack_size: u64,
    pub sched_more: u64,
    pub sched_extra: u64,
    pub cpu_features: [u64; 4],
}

pub const OPTIONS_OFFSET: usize = 2560;
pub const OPTIONS_MAX: usize = 4096 - OPTIONS_OFFSET - 2;

static INFO_PAGE: AtomicU64 = AtomicU64::new(0);

pub fn options() -> &'static str {
    let at = INFO_PAGE.load(Ordering::Relaxed) as usize;
    if at == 0 {
        return "";
    }
    #[allow(unsafe_code)]
    let bytes = unsafe {
        let p = core::ptr::with_exposed_provenance::<u8>(at + OPTIONS_OFFSET);
        let len = (u16::from_le_bytes([*p, *p.add(1)]) as usize).min(OPTIONS_MAX);
        core::slice::from_raw_parts(p.add(2), len)
    };
    core::str::from_utf8(bytes).unwrap_or("")
}

pub fn option(key: &str) -> Option<&'static str> {
    options().split_ascii_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
}

static CLOCK: [AtomicU64; 3] = [const { AtomicU64::new(1) }; 3];
static DEBUG: AtomicU64 = AtomicU64::new(0);

pub fn start_root(debug: Cap, clock: [u64; 3], ipc_buffer: u64, first_free: u64, slots: u64, seed: &[u8; 32]) {
    init(debug, clock);
    random::seed(seed);
    ipc::init(ipc_buffer, first_free, slots);
}

fn init(debug: Cap, clock: [u64; 3]) {
    DEBUG.store(debug.0, Ordering::Relaxed);
    for (c, v) in CLOCK.iter().zip(clock) {
        c.store(v, Ordering::Relaxed);
    }
}

pub fn clock() -> Clock {
    Clock::new([CLOCK[0].load(Ordering::Relaxed), CLOCK[1].load(Ordering::Relaxed), CLOCK[2].load(Ordering::Relaxed)])
}

pub struct Debug;

impl fmt::Write for Debug {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if log::write(s.as_bytes()) {
            return Ok(());
        }
        let console = Cap(DEBUG.load(Ordering::Relaxed));
        if console.0 != 0 {
            let _ = sys::console_write(console, s.as_bytes());
        }
        Ok(())
    }
}

pub struct Line {
    buf: [u8; 224],
    len: usize,
}

impl Line {
    pub const fn new() -> Line {
        Line { buf: [0; 224], len: 0 }
    }

    pub fn flush(&mut self) {
        if self.len != 0 {
            let _ = fmt::Write::write_str(&mut Debug, core::str::from_utf8(&self.buf[..self.len]).unwrap_or(""));
            self.len = 0;
        }
    }
}

impl Default for Line {
    fn default() -> Line {
        Line::new()
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.len + s.len() > self.buf.len() {
            self.flush();
            if s.len() > self.buf.len() {
                return Debug.write_str(s);
            }
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        self.flush();
    }
}

#[macro_export]
macro_rules! print {
    ($($a:tt)*) => {{ use core::fmt::Write as _; let mut l = $crate::Line::new(); let _ = write!(l, $($a)*); }};
}

#[macro_export]
macro_rules! println {
    ($($a:tt)*) => {{ use core::fmt::Write as _; let mut l = $crate::Line::new(); let _ = write!(l, $($a)*); let _ = l.write_str("\r\n"); }};
}

pub fn exit(status: i64) -> ! {
    let _ = sys::send(slots::PARENT, MsgInfo::new(EXIT_LABEL, 1), [status as u64, 0, 0, 0]);
    loop {
        let _ = sys::thread_suspend(slots::THREAD);
        sys::yield_now();
    }
}

pub fn exit_again() -> ! {
    let _ = sys::send(slots::PARENT, MsgInfo::new(AGAIN_LABEL, 0), [0; 4]);
    loop {
        let _ = sys::thread_suspend(slots::THREAD);
        sys::yield_now();
    }
}

static SAYS_SERVING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn serving() {
    if SAYS_SERVING.load(Ordering::Relaxed) && SAYS_SERVING.swap(false, Ordering::Relaxed) {
        let _ = sys::signal(slots::SERVING);
    }
}

pub fn init_process(info: &'static ProcessInfo) {
    if info.magic != PROCESS_MAGIC {
        exit(-1);
    }
    SAYS_SERVING.store(info.says_serving != 0, Ordering::Relaxed);
    INFO_PAGE.store(core::ptr::from_ref(info).expose_provenance() as u64, Ordering::Relaxed);
    #[allow(unsafe_code)]
    unsafe {
        silica_accel::init(&info.cpu_features);
    }
    init(slots::DEBUG, info.clock);
    let at = core::ptr::from_ref(info).expose_provenance() + random::SEED_OFFSET;
    #[allow(unsafe_code)]
    let mut seed = unsafe {
        let p = core::ptr::with_exposed_provenance_mut::<[u8; 32]>(at);
        let seed = core::ptr::read_volatile(p);
        core::ptr::write_volatile(p, [0; 32]);
        seed
    };
    random::seed(&seed);
    seed.fill(0);
    log::start();
    ipc::init(info.ipc_buffer, info.first_free_slot, info.capspace_slots);
    mem::add_source(slots::UNTYPED, info.untyped_bits as u8);
    if info.untyped_more != 0 {
        for slot in info.untyped_more..info.untyped_more + info.untyped_extra.min(UNTYPED_EXTRA_MAX) {
            if let Ok(Some(s)) = sys::inspect_slot(slots::SPACE, slot)
                && s.ty == sys::ObjectType::Untyped
            {
                mem::add_source(Cap(slot), s.bits);
            }
        }
    }
    if info.sched_more != 0 {
        thread::init_sched_pool(info);
    }
}

pub fn start(info: &'static ProcessInfo, main: fn(&'static ProcessInfo) -> i64) -> ! {
    init_process(info);
    exit(main(info))
}

#[macro_export]
macro_rules! main {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn silica_main(info: &'static $crate::ProcessInfo) -> ! {
            $crate::start(info, $main)
        }
    };
}

#[cfg(target_os = "silica")]
#[global_allocator]
static HEAP: heap::Heap = heap::Heap::new();

#[cfg(target_os = "silica")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    println!("PANIC: {}", info.message());
    if let Some(l) = info.location() {
        println!("  at {}:{}", l.file(), l.line());
    }
    exit(-2)
}
