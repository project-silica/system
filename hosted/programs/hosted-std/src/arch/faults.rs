//! Faults a program expects of its own code (`<silica/fault.h>`).

use std::arch::asm;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Fault {
    ip: usize,
    sp: usize,
    fp: usize,
    address: usize,
    kind: i32,
}

const PAGE: i32 = 1;
const INSTRUCTION: i32 = 2;

type Handler = extern "C" fn(*const Fault) -> usize;

unsafe extern "C" {
    fn silica_fault_handle(handler: Option<Handler>) -> i32;
}

/// Nothing is ever mapped here.
pub const NOWHERE: usize = 0x1_2340;

/// Where the code under test faults, and where it goes on.
static FAULTS_AT: AtomicUsize = AtomicUsize::new(0);
static GOES_ON_AT: AtomicUsize = AtomicUsize::new(0);
/// What the handler was told last.
static TOLD: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];
static ASKED: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static ASKED_HERE: Cell<u64> = const { Cell::new(0) };
}

extern "C" fn expects_one(fault: *const Fault) -> usize {
    // SAFETY: the C library's, for the length of the call.
    let f = unsafe { *fault };
    ASKED.fetch_add(1, Ordering::Relaxed);
    ASKED_HERE.set(ASKED_HERE.get() + 1);
    for (told, is) in TOLD.iter().zip([f.ip, f.sp, f.fp, f.address, f.kind as usize]) {
        told.store(is, Ordering::Relaxed);
    }
    if f.ip == FAULTS_AT.load(Ordering::Relaxed) { GOES_ON_AT.load(Ordering::Relaxed) } else { 0 }
}

extern "C" fn expects_none(_: *const Fault) -> usize {
    0
}

/// What a thread has in some of its registers, and its stack and frame.
#[cfg(target_arch = "x86_64")]
#[derive(Debug, PartialEq, Eq)]
struct Kept {
    recovered: bool,
    r12: u64,
    r13: u64,
    ymm7: [u64; 4],
    flags: u64,
}

/// Runs `$fault`, an instruction that faults, with `$address` in `rdi`.
#[cfg(target_arch = "x86_64")]
macro_rules! faulting {
    ($fault:literal, $arm:literal, $address:expr) => {{
        let (recovered, r12, r13, flags): (u64, u64, u64, u64);
        let (sp, fp): (usize, usize);
        let of = [1u64, 2, 3, 4].map(|i| i * 0x0101_0101_0101_0101);
        let mut ymm7 = [0u64; 4];
        // SAFETY: the instruction faults; the handler has the thread go on at
        // label 3, which the code here expects with its registers kept.
        unsafe {
            asm!(
                "lea {t}, [rip + 2f]",
                "mov [{faults_at}], {t}",
                "lea {t}, [rip + 3f]",
                "mov [{goes_on_at}], {t}",
                "mov r12, 0x1212",
                "mov r13, 0x1313",
                "vmovdqu ymm7, [{of}]",
                "mov {recovered}, 1",
                "mov {sp}, rsp",
                "mov {fp}, rbp",
                "stc",
                concat!("2: ", $fault),
                "mov {recovered}, 0",
                "3:",
                "pushfq",
                "pop {t}",
                "vmovdqu [{ymm7}], ymm7",
                t = out(reg) flags,
                faults_at = in(reg) FAULTS_AT.as_ptr(),
                goes_on_at = in(reg) GOES_ON_AT.as_ptr(),
                of = in(reg) of.as_ptr(),
                ymm7 = in(reg) ymm7.as_mut_ptr(),
                recovered = out(reg) recovered,
                sp = out(reg) sp,
                fp = out(reg) fp,
                inout("rdi") $address => _,
                out("rax") _,
                out("r12") r12,
                out("r13") r13,
                out("ymm7") _,
            );
        }
        let kept = Kept { recovered: recovered == 1, r12, r13, ymm7, flags: flags & 1 };
        (kept == Kept { recovered: true, r12: 0x1212, r13: 0x1313, ymm7: of, flags: 1 }, sp, fp)
    }};
}

#[cfg(target_arch = "aarch64")]
macro_rules! faulting {
    ($amd64:literal, $fault:literal, $address:expr) => {{
        let (sp, fp, flags, recovered, x12, x13): (usize, usize, u64, u64, u64, u64);
        let original = [0x1234_5678_90ab_cdefu64, 0xfedc_ba09_8765_4321];
        let mut vector = [0u64; 2];
        // SAFETY: both labels and the register snapshot live in this block.
        // The handler resumes at label 3 without touching the saved registers.
        unsafe {
            asm!(
                "adr x9, 2f",
                "str x9, [{faults_at}]",
                "adr x9, 3f",
                "str x9, [{goes_on_at}]",
                "mov x12, #0x1212",
                "mov x13, #0x1313",
                "ldr q7, [{original}]",
                "mov {recovered}, #1",
                "mov {sp}, sp",
                "mov {fp}, x29",
                "cmp x12, x12",
                concat!("2: ", $fault),
                "mov {recovered}, #0",
                "3:",
                "mrs {flags}, nzcv",
                "str q7, [{vector}]",
                faults_at = in(reg) FAULTS_AT.as_ptr(),
                goes_on_at = in(reg) GOES_ON_AT.as_ptr(),
                original = in(reg) original.as_ptr(),
                vector = in(reg) vector.as_mut_ptr(),
                recovered = out(reg) recovered,
                sp = out(reg) sp,
                fp = out(reg) fp,
                flags = out(reg) flags,
                in("x0") $address,
                out("x9") _,
                out("x12") x12,
                out("x13") x13,
                out("v7") _,
            );
        }
        let kept = recovered == 1 && x12 == 0x1212 && x13 == 0x1313 && flags >> 28 == 6 && vector == original;
        (kept, sp, fp)
    }};
}

fn told() -> [usize; 5] {
    [0, 1, 2, 3, 4].map(|i| TOLD[i].load(Ordering::Relaxed))
}

/// Faults that are expected: true, or what went wrong.
pub fn expected() -> Result<(), &'static str> {
    // SAFETY: a handler that keeps to its contract.
    if unsafe { silica_fault_handle(Some(expects_one)) } != 0 {
        return Err("no handler can be set");
    }
    for _ in 0..1000 {
        let (kept, sp, fp) = faulting!("mov al, [rdi]", "ldrb w9, [x0]", NOWHERE);
        if !kept {
            return Err("a thread went on with other registers than it had");
        }
        if told() != [FAULTS_AT.load(Ordering::Relaxed), sp, fp, NOWHERE, PAGE as usize] {
            return Err("the handler was told something else than what happened");
        }
    }
    let (kept, sp, fp) = faulting!("ud2", "udf #0", NOWHERE);
    let [ip, at_sp, at_fp, address, kind] = told();
    if address != 0 {
        return Err("undefined instruction disclosed a stale fault address");
    }
    if !kept || [ip, at_sp, at_fp, kind] != [FAULTS_AT.load(Ordering::Relaxed), sp, fp, INSTRUCTION as usize] {
        return Err("a refused instruction was not answered as a page fault is");
    }
    if ASKED.load(Ordering::Relaxed) != 1001 || ASKED_HERE.get() != 0 {
        return Err("the handler was not asked once a fault, on another thread");
    }
    // Another thread's handler is its own.
    let other = std::thread::spawn(|| {
        // SAFETY: as above.
        let set = unsafe { silica_fault_handle(Some(expects_one)) } == 0;
        set && faulting!("mov al, [rdi]", "ldrb w9, [x0]", NOWHERE).0
    });
    if !other.join().unwrap_or(false) {
        return Err("a thread made by one with a handler cannot have its own");
    }
    Ok(())
}

/// Memory another program took back is answered by whoever started this one,
/// also for a thread that has a handler. `lent` is the address of such.
pub fn lent_memory_taken_back(lent: usize) -> bool {
    let asked = ASKED.load(Ordering::Relaxed);
    // SAFETY: lent memory may be read at any time.
    let byte = unsafe { (lent as *const u8).read_volatile() };
    byte == 0 && ASKED.load(Ordering::Relaxed) == asked
}

/// No handler any more.
pub fn none() -> bool {
    // SAFETY: no handler.
    unsafe { silica_fault_handle(None) == 0 }
}

/// What `mode` asks for: a fault that whoever started the program is to see.
pub fn unexpected(mode: &str) {
    let touch = || {
        // SAFETY: the child deliberately faults on a single load. No Rust
        // pointer has to be valid for a read from the unmapped page.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!("mov al, [{}]", in(reg) NOWHERE, out("al") _, options(nostack));
            #[cfg(target_arch = "aarch64")]
            asm!("ldrb wzr, [{}]", in(reg) NOWHERE, options(nostack));
        }
    };
    // SAFETY: handlers that keep to their contract.
    unsafe {
        match mode {
            "declined" => {
                silica_fault_handle(Some(expects_none));
                touch();
            }
            "breakpoint" => {
                silica_fault_handle(Some(expects_none));
                #[cfg(target_arch = "x86_64")]
                asm!("int3");
                #[cfg(target_arch = "aarch64")]
                asm!("brk #0x51");
            }
            // Of a thread that has no handler, made by one that has.
            _ => {
                extern "C" fn wrongly_asked(_: *const Fault) -> usize {
                    std::process::exit(3)
                }
                silica_fault_handle(Some(wrongly_asked));
                let _ = std::thread::spawn(touch).join();
            }
        }
    }
}
