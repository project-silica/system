use crate::errno::*;
use crate::sync::Lock;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Wait, block};
use silica_rt::thread::Thread;

pub struct Record {
    pub tid: u32,
    note: Object,
    woken: AtomicBool,
    done: AtomicU32,
    left: AtomicBool,
    entry: Option<extern "C" fn(usize)>,
    arg: usize,
    thread: Option<Thread>,
    area: Option<(*mut u8, Layout)>,
}

unsafe impl Send for Record {}
unsafe impl Sync for Record {}

pub fn me() -> &'static Record {
    unsafe { &*(silica_rt::thread::runtime_word() as *const Record) }
}

struct Ptr(*const Record);
unsafe impl Send for Ptr {}

static THREADS: Lock<Vec<Ptr>> = Lock::new(Vec::new());
static NEXT_TID: AtomicU32 = AtomicU32::new(2);
static WAITERS: Lock<Vec<(usize, Ptr)>> = Lock::new(Vec::new());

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

fn lay_out(t: &Tls, area: *mut u8, stack: usize) -> usize {
    let align = t.align.max(16);
    let base = (area as usize + stack).next_multiple_of(align);
    let (tp, data) = crate::arch::tls_place(base, t.mem, t.align, align);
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
        note,
        woken: AtomicBool::new(false),
        done: AtomicU32::new(0),
        left: AtomicBool::new(false),
        entry,
        arg,
        thread: None,
        area: None,
    }))
}

pub fn start_main() {
    let t = tls();
    let rec = Box::into_raw(record(1, None, 0).unwrap_or_else(|| silica_rt::exit(-12)));
    let Some(layout) = area_layout(&t, 0) else { silica_rt::exit(-12) };
    let area = unsafe { alloc::alloc::alloc(layout) };
    if area.is_null() {
        silica_rt::exit(-12);
    }
    let tp = lay_out(&t, area, 0);
    unsafe {
        block::init(tp, [block::word(block::IPC_BUFFER), rec as usize]);
        block::set(tp);
    }
}

extern "C" fn begin(rec: usize) -> ! {
    let r = unsafe { &*(rec as *const Record) };
    if let Some(f) = r.entry {
        f(r.arg);
    }
    r.done.store(1, Ordering::Release);
    futex_wake(&r.done as *const AtomicU32 as usize, i32::MAX);
    r.left.store(true, Ordering::Release);
    loop {
        let _ = sys::recv(r.note.cap(), Wait::Forever);
    }
}

pub fn spawn(f: extern "C" fn(usize), arg: usize, stack: usize) -> u32 {
    let t = tls();
    let stack = stack.clamp(64 << 10, 64 << 20).next_multiple_of(4096);
    let Some(layout) = area_layout(&t, stack) else { return 0 };
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
    let Some(mut rec) = record(tid, Some(f), arg) else { return 0 };
    let area = unsafe { alloc::alloc::alloc(layout) };
    if area.is_null() {
        return 0;
    }
    rec.area = Some((area, layout));
    let tp = lay_out(&t, area, stack);
    let top = (area as usize + stack) & !15;
    let rec = Box::into_raw(rec);
    let started = unsafe {
        block::init(tp, [0, rec as usize]);
        Thread::start(begin, rec as usize, top, tp)
    };
    match started {
        Ok(thread) => {
            unsafe { (*rec).thread = Some(thread) };
            THREADS.lock().push(Ptr(rec));
            tid
        }
        Err(_) => {
            unsafe { free(Box::from_raw(rec)) };
            0
        }
    }
}

#[allow(clippy::boxed_local)]
fn free(mut rec: Box<Record>) {
    drop(rec.thread.take());
    if let Some((area, layout)) = rec.area.take() {
        unsafe { alloc::alloc::dealloc(area, layout) };
    }
    let Record { note, .. } = *rec;
    unsafe { note.destroy() };
}

pub fn join(tid: u32) -> i32 {
    let rec = {
        let threads = THREADS.lock();
        match threads.iter().find(|p| unsafe { (*p.0).tid == tid }) {
            Some(p) => p.0,
            None => return -EINVAL,
        }
    };
    let r = unsafe { &*rec };
    while r.done.load(Ordering::Acquire) == 0 {
        futex_wait(&r.done as *const AtomicU32 as usize, 0, None);
    }
    while !r.left.load(Ordering::Acquire) {
        sys::yield_now();
    }
    THREADS.lock().retain(|p| p.0 != rec);
    free(unsafe { Box::from_raw(rec as *mut Record) });
    0
}

pub fn now() -> u64 {
    silica_rt::clock().now()
}

pub fn futex_wait(addr: usize, expected: u32, timeout: Option<u64>) -> i32 {
    let me = me();
    {
        let mut w = WAITERS.lock();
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
            return 0;
        }
    }
}

pub fn futex_wake(addr: usize, count: i32) -> i32 {
    let mut woke: Vec<Cap> = Vec::new();
    {
        let mut w = WAITERS.lock();
        let mut i = 0;
        while i < w.len() && (woke.len() as i32) < count.max(0) {
            if w[i].0 == addr {
                let (_, p) = w.swap_remove(i);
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

pub fn sleep(ns: u64) {
    let until = now().saturating_add(ns);
    while now() < until {
        let _ = sys::recv(me().note.cap(), Wait::Until(until.max(2)));
    }
}
