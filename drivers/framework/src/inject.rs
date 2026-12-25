use core::sync::atomic::{AtomicU64, Ordering};
use silica_rt::sys::{self, Cap};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Fault {
    Garbage = 1,
    Stuck = 2,
    Spurious = 3,
    Missed = 4,
    Reset = 5,
    Broken = 6,
    AdminMissed = 7,
    Tiny = 8,
    Generation = 9,
    Short = 10,
    Unplugged = 11,
    SlowStart = 12,
    EndFaults = 13,
}

impl Fault {
    pub fn named(name: &[u8]) -> Option<Fault> {
        Some(match name {
            b"garbage" => Fault::Garbage,
            b"stuck" => Fault::Stuck,
            b"spurious" => Fault::Spurious,
            b"missed" => Fault::Missed,
            b"reset" => Fault::Reset,
            b"broken" => Fault::Broken,
            b"admin_missed" => Fault::AdminMissed,
            b"tiny" => Fault::Tiny,
            b"generation" => Fault::Generation,
            b"short" => Fault::Short,
            b"unplugged" => Fault::Unplugged,
            b"slow_start" => Fault::SlowStart,
            b"end_faults" => Fault::EndFaults,
            _ => return None,
        })
    }

    fn of(v: u64) -> Option<Fault> {
        Some(match v {
            1 => Fault::Garbage,
            2 => Fault::Stuck,
            3 => Fault::Spurious,
            4 => Fault::Missed,
            5 => Fault::Reset,
            6 => Fault::Broken,
            7 => Fault::AdminMissed,
            8 => Fault::Tiny,
            9 => Fault::Generation,
            10 => Fault::Short,
            11 => Fault::Unplugged,
            12 => Fault::SlowStart,
            13 => Fault::EndFaults,
            _ => return None,
        })
    }

    pub const fn plan(self, n: u32) -> u32 {
        (self as u32) << 24 | (n & 0xFF_FFFF)
    }
}

pub const ARMED_TIMEOUT_NS: u64 = 1_000_000_000;

static PLAN: AtomicU64 = AtomicU64::new(0);
static PENDING: AtomicU64 = AtomicU64::new(0);
static SPURIOUS: AtomicU64 = AtomicU64::new(0);
static ARMED: AtomicU64 = AtomicU64::new(0);

pub fn arm(plan: u32) {
    if let Some(f) = Fault::of((plan >> 24) as u64) {
        PLAN.store((f as u64) << 56 | (plan & 0xFF_FFFF).max(1) as u64, Ordering::Relaxed);
        ARMED.store(1, Ordering::Relaxed);
        silica_rt::println!("inject: {:?} at request {}", f, (plan & 0xFF_FFFF).max(1));
    }
}

pub fn planned() -> Option<Fault> {
    Fault::of(PLAN.load(Ordering::Relaxed) >> 56)
}

pub fn armed() -> bool {
    ARMED.load(Ordering::Relaxed) != 0
}

pub fn interrupts(sender: Cap) {
    SPURIOUS.store(sender.0, Ordering::Relaxed);
}

pub fn due() -> Option<Fault> {
    let p = PLAN.load(Ordering::Relaxed);
    if p == 0 {
        return None;
    }
    let left = p & ((1 << 56) - 1);
    if left > 1 {
        PLAN.store(p - 1, Ordering::Relaxed);
        return None;
    }
    PLAN.store(0, Ordering::Relaxed);
    let f = Fault::of(p >> 56)?;
    silica_rt::println!("inject: {f:?} now");
    if f == Fault::Spurious {
        let _ = sys::signal(Cap(SPURIOUS.load(Ordering::Relaxed)));
        silica_rt::println!("inject: {f:?} committed");
    } else {
        PENDING.store(f as u64, Ordering::Relaxed);
    }
    Some(f)
}

pub fn pending(f: Fault) -> bool {
    if PENDING.load(Ordering::Relaxed) != f as u64 {
        return false;
    }
    let now = PENDING.compare_exchange(f as u64, 0, Ordering::Relaxed, Ordering::Relaxed).is_ok();
    if now {
        silica_rt::println!("inject: {f:?} committed");
    }
    now
}
