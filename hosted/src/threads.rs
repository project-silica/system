//! Threads, their thread-local data, futexes and sleeping.
//!
//! Each thread has a record (its thread block's runtime word): its number,
//! its last error, the notification it waits on, and what it was started
//! with. A futex wait is a wait on the thread's own notification, with the
//! futex's address in a list the wakers search; the kernel keeps nothing
//! for it. A thread that ends says so through a futex in its record, which
//! `join` waits on, and the joiner destroys it and frees its stack.

use crate::errno::*;
use crate::sync::Lock;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Wait, block};
use silica_rt::thread::Thread;

/// A thread's record.
pub struct Record {
    pub tid: u32,
    pub errno: AtomicI32,
    note: Object,
    woken: AtomicBool,
    /// Not 0 once the thread has ended (its futex).
    done: AtomicU32,
    entry: Option<extern "C" fn(usize)>,
    arg: usize,
    thread: Option<Thread>,
    /// The stack and thread-local data, from the heap.
    area: Option<(*mut u8, Layout)>,
}

// SAFETY: a record is shared between its thread and whoever joins it; the
// fields both touch are atomics, and the rest is written before the thread
// starts or after it has ended.
unsafe impl Send for Record {}
// SAFETY: as for `Send`.
unsafe impl Sync for Record {}

/// The calling thread's record.
pub fn me() -> &'static Record {
    // SAFETY: every thread's block holds its record from its start
    // (`start_main`, `spawn`) until it is joined, after it has ended.
    unsafe { &*(silica_rt::thread::runtime_word() as *const Record) }
}

/// Set the calling thread's error number.
pub fn set_errno(e: i32) {
    me().errno.store(e, Ordering::Relaxed);
}

struct Ptr(*const Record);
// SAFETY: records are `Sync`; the pointer is to one that lives as long as
// the entry does (a thread waits until it is out of the list).
unsafe impl Send for Ptr {}

/// The threads the program started, by number.
static THREADS: Lock<Vec<Ptr>> = Lock::new(Vec::new());
static NEXT_TID: AtomicU32 = AtomicU32::new(2);
/// Threads waiting on a futex: its address and the thread.
static WAITERS: Lock<Vec<(usize, Ptr)>> = Lock::new(Vec::new());

/// The program's thread-local data, from its image's TLS segment.
#[derive(Clone, Copy)]
struct Tls {
    image: usize,
    file: usize,
    mem: usize,
    align: usize,
}

fn tls() -> Tls {
    unsafe extern "C" {
        static __ehdr_start: u8;
    }
    // SAFETY: the linker puts the image's ELF header at `__ehdr_start`, in
    // the first loadable segment (which starts at file offset 0), so it
    // and the program headers after it are mapped; their fields are read
    // where the ELF format puts them.
    unsafe {
        let base = &raw const __ehdr_start;
        let phoff = (base.add(0x20) as *const u64).read_unaligned() as usize;
        let phentsize = (base.add(0x36) as *const u16).read_unaligned() as usize;
        let phnum = (base.add(0x38) as *const u16).read_unaligned() as usize;
        for i in 0..phnum {
            let ph = base.add(phoff + i * phentsize);
            if (ph as *const u32).read_unaligned() == 7 {
                let field = |at: usize| (ph.add(at) as *const u64).read_unaligned() as usize;
                return Tls { image: field(16), file: field(32), mem: field(40), align: field(48).max(1) };
            }
        }
    }
    Tls { image: 0, file: 0, mem: 0, align: 1 }
}

/// Lay out a thread's thread-local data and block at the end of `area`
/// (`stack` bytes of stack before them): the thread pointer.
fn lay_out(t: &Tls, area: *mut u8, stack: usize) -> usize {
    let align = t.align.max(16);
    let base = (area as usize + stack).next_multiple_of(align);
    let (tp, data) = crate::arch::tls_place(base, t.mem, t.align, align);
    // SAFETY: inside the area `area_layout` sized for these; the image is
    // the program's own, mapped read-only.
    unsafe {
        core::ptr::copy_nonoverlapping(t.image as *const u8, data as *mut u8, t.file);
        core::ptr::write_bytes((data + t.file) as *mut u8, 0, t.mem - t.file);
    }
    tp
}

fn area_layout(t: &Tls, stack: usize) -> Option<Layout> {
    let align = t.align.max(16);
    let bytes = stack + align + t.mem.next_multiple_of(t.align) + align + block::BLOCK_BELOW + block::BLOCK_ABOVE + 16;
    Layout::from_size_align(bytes, align).ok()
}

fn record(tid: u32, entry: Option<extern "C" fn(usize)>, arg: usize) -> Option<Box<Record>> {
    let note = Object::new(ObjectType::Notification, 0).ok()?;
    Some(Box::new(Record {
        tid,
        errno: AtomicI32::new(0),
        note,
        woken: AtomicBool::new(false),
        done: AtomicU32::new(0),
        entry,
        arg,
        thread: None,
        area: None,
    }))
}

/// Give the first thread its record and thread-local data.
pub fn start_main() {
    let t = tls();
    let rec = Box::into_raw(record(1, None, 0).unwrap_or_else(|| silica_rt::exit(-12)));
    let Some(layout) = area_layout(&t, 0) else { silica_rt::exit(-12) };
    // SAFETY: a layout of non-zero size.
    let area = unsafe { alloc::alloc::alloc(layout) };
    if area.is_null() {
        silica_rt::exit(-12);
    }
    let tp = lay_out(&t, area, 0);
    // SAFETY: the block is in the area just made for it, which the first
    // thread keeps for good; its IPC buffer is the one it has now.
    unsafe {
        block::init(tp, [block::word(block::IPC_BUFFER), rec as usize]);
        block::set(tp);
    }
}

extern "C" fn begin(rec: usize) -> ! {
    // SAFETY: the record `spawn` made for this thread; it lives until the
    // thread is joined, after it has ended.
    let r = unsafe { &*(rec as *const Record) };
    if let Some(f) = r.entry {
        f(r.arg);
    }
    r.done.store(1, Ordering::Release);
    futex_wake(&r.done as *const AtomicU32 as usize, i32::MAX);
    // Ended: the joiner destroys the thread. Nothing signals the record's
    // notification now but a late futex wake, after which it waits again.
    loop {
        let _ = sys::recv(r.note.cap(), Wait::Forever);
    }
}

/// Start a thread running `f(arg)` with `stack` bytes of stack: its number,
/// or 0 when it cannot be made.
pub fn spawn(f: extern "C" fn(usize), arg: usize, stack: usize) -> u32 {
    let t = tls();
    let stack = stack.clamp(64 << 10, 64 << 20).next_multiple_of(4096);
    let Some(layout) = area_layout(&t, stack) else { return 0 };
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
    let Some(mut rec) = record(tid, Some(f), arg) else { return 0 };
    // SAFETY: a layout of non-zero size.
    let area = unsafe { alloc::alloc::alloc(layout) };
    if area.is_null() {
        return 0;
    }
    rec.area = Some((area, layout));
    let tp = lay_out(&t, area, stack);
    let top = (area as usize + stack) & !15;
    let rec = Box::into_raw(rec);
    // SAFETY: the block and stack are in the area, which stays until the
    // thread is joined; `begin` never returns.
    let started = unsafe {
        block::init(tp, [0, rec as usize]);
        Thread::start(begin, rec as usize, top, tp)
    };
    match started {
        Ok(thread) => {
            // SAFETY: the record is this thread's until it is joined; the
            // field is not one the new thread reads.
            unsafe { (*rec).thread = Some(thread) };
            THREADS.lock().push(Ptr(rec));
            tid
        }
        Err(_) => {
            // SAFETY: the thread never ran: the record and area are ours.
            unsafe { free(Box::from_raw(rec)) };
            0
        }
    }
}

#[allow(clippy::boxed_local)]
fn free(mut rec: Box<Record>) {
    drop(rec.thread.take());
    if let Some((area, layout)) = rec.area.take() {
        // SAFETY: allocated with this layout; the thread that used it is
        // destroyed.
        unsafe { alloc::alloc::dealloc(area, layout) };
    }
    let Record { note, .. } = *rec;
    // SAFETY: the notification is nobody's once its thread is gone and the
    // record is out of every list.
    unsafe { note.destroy() };
}

/// Wait for thread `tid` to end, then destroy it.
pub fn join(tid: u32) -> i32 {
    let rec = {
        let threads = THREADS.lock();
        match threads.iter().find(|p| {
            // SAFETY: records in the list are alive.
            unsafe { (*p.0).tid == tid }
        }) {
            Some(p) => p.0,
            None => return -EINVAL,
        }
    };
    // SAFETY: alive until it is taken out of the list, below, by this join.
    let r = unsafe { &*rec };
    while r.done.load(Ordering::Acquire) == 0 {
        futex_wait(&r.done as *const AtomicU32 as usize, 0, None);
    }
    THREADS.lock().retain(|p| p.0 != rec);
    // SAFETY: ended, and out of the list: this join's alone.
    free(unsafe { Box::from_raw(rec as *mut Record) });
    0
}

/// The monotonic clock, in nanoseconds.
pub fn now() -> u64 {
    silica_rt::clock().now()
}

/// Wait while the 32-bit word at `addr` is `expected`, until woken or
/// `timeout` nanoseconds pass: 0, `-EAGAIN` (it was not), `-ETIMEDOUT`.
pub fn futex_wait(addr: usize, expected: u32, timeout: Option<u64>) -> i32 {
    let me = me();
    {
        let mut w = WAITERS.lock();
        // SAFETY: the caller's futex word, a valid aligned u32 for as long
        // as threads wait on it.
        if unsafe { (*(addr as *const AtomicU32)).load(Ordering::SeqCst) } != expected {
            return -EAGAIN;
        }
        me.woken.store(false, Ordering::Relaxed);
        w.push((addr, Ptr(me)));
    }
    let deadline = timeout.map(|t| now().saturating_add(t));
    loop {
        let r = sys::recv(me.note.cap(), deadline.map_or(Wait::Forever, |d| Wait::Until(d.max(2))));
        if me.woken.load(Ordering::Acquire) {
            return 0;
        }
        if matches!(r, Err(sys::Error::Timeout)) || deadline.is_some_and(|d| now() >= d) {
            let mut w = WAITERS.lock();
            if let Some(i) = w.iter().position(|e| core::ptr::eq(e.1.0, me)) {
                w.swap_remove(i);
                return -ETIMEDOUT;
            }
            // A waker took it out just now: woken.
            return 0;
        }
    }
}

/// Wake up to `count` threads waiting on the futex at `addr`: how many.
pub fn futex_wake(addr: usize, count: i32) -> i32 {
    let mut woke: Vec<Cap> = Vec::new();
    {
        let mut w = WAITERS.lock();
        let mut i = 0;
        while i < w.len() && (woke.len() as i32) < count.max(0) {
            if w[i].0 == addr {
                let (_, p) = w.swap_remove(i);
                // SAFETY: a waiting thread's record is alive while it waits.
                let r = unsafe { &*p.0 };
                r.woken.store(true, Ordering::Release);
                woke.push(r.note.cap());
            } else {
                i += 1;
            }
        }
    }
    for c in &woke {
        let _ = sys::signal(*c);
    }
    woke.len() as i32
}

/// Sleep `ns` nanoseconds.
pub fn sleep(ns: u64) {
    let until = now().saturating_add(ns);
    while now() < until {
        let _ = sys::recv(me().note.cap(), Wait::Until(until.max(2)));
    }
}
