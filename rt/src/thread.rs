#![allow(unsafe_code)]

use crate::ipc::{free_slot, release_slot};
use crate::mem::{Memory, Object};
use crate::slots;
use crate::sys::{self, Cap, Error, IpcBuffer, ObjectType, block};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use silica_idl_rt::MAX_CAPS;

const SCHED_POOL_CAP: usize = (crate::SCHED_EXTRA_MAX as usize) + 1;
static SCHED_CAPS: [AtomicU64; SCHED_POOL_CAP] = [const { AtomicU64::new(0) }; SCHED_POOL_CAP];
static SCHED_COUNT: AtomicUsize = AtomicUsize::new(1);
static NEXT_SCHED: AtomicUsize = AtomicUsize::new(1);

#[cold]
#[inline(never)]
pub(crate) fn init_sched_pool(info: &crate::ProcessInfo) {
    SCHED_CAPS[0].store(slots::SCHED.0, Ordering::Relaxed);
    let mut n = 1usize;
    let extra = info.sched_extra.min(crate::SCHED_EXTRA_MAX);
    let mut i = 0u64;
    while i < extra && n < SCHED_POOL_CAP {
        let slot = info.sched_more + i;
        if let Ok(Some(s)) = sys::inspect_slot(slots::SPACE, slot)
            && s.ty == ObjectType::SchedContext
        {
            SCHED_CAPS[n].store(slot, Ordering::Relaxed);
            n += 1;
        }
        i += 1;
    }
    SCHED_COUNT.store(n, Ordering::Release);
}

pub fn sched_count() -> usize {
    SCHED_COUNT.load(Ordering::Acquire).max(1)
}

pub fn sched_cap(idx: usize) -> Option<Cap> {
    let n = sched_count();
    if idx >= n {
        return None;
    }
    let raw = SCHED_CAPS[idx].load(Ordering::Relaxed);
    if raw == 0 && idx == 0 {
        Some(slots::SCHED)
    } else if raw != 0 {
        Some(Cap(raw))
    } else {
        None
    }
}

fn next_sched() -> Cap {
    let n = sched_count();
    if n <= 1 {
        return slots::SCHED;
    }
    let idx = NEXT_SCHED.fetch_add(1, Ordering::Relaxed) % n;
    sched_cap(idx).unwrap_or(slots::SCHED)
}

#[repr(C, align(16))]
struct MainBlock([AtomicUsize; 4]);
static MAIN: MainBlock = MainBlock([const { AtomicUsize::new(0) }; 4]);

pub(crate) fn start_main(ipc_buffer: u64) {
    let base = MAIN.0.as_ptr().expose_provenance();
    let tp = base + block::BLOCK_BELOW;
    unsafe {
        block::init(tp, [ipc_buffer as usize, 0]);
        block::set(tp);
    }
}

pub fn ipc_buffer() -> IpcBuffer {
    unsafe { IpcBuffer::new(block::word(block::IPC_BUFFER)) }
}

pub fn runtime_word() -> usize {
    block::word(block::RUNTIME)
}

pub(crate) fn accept_all(buf: &IpcBuffer) {
    for i in 0..MAX_CAPS {
        if let Some(s) = free_slot() {
            buf.accept(i, s);
        } else {
            buf.accept(i, 0);
            crate::ipc::note_missing_recv_slot();
        }
    }
}

#[derive(Debug)]
pub struct Thread {
    object: Option<Object>,
    ipc: Option<Memory>,
}

impl Thread {
    pub unsafe fn start(entry: extern "C" fn(usize) -> !, arg: usize, stack_top: usize, tp: usize) -> Result<Thread, Error> {
        unsafe { Self::start_on(next_sched(), entry, arg, stack_top, tp) }
    }

    pub unsafe fn make(entry: extern "C" fn(usize) -> !, arg: usize, stack_top: usize, tp: usize) -> Result<Thread, Error> {
        unsafe { Self::make_on(next_sched(), entry, arg, stack_top, tp, false) }
    }

    pub fn run(&self) -> Result<(), Error> {
        sys::thread_resume(self.cap())
    }

    pub unsafe fn start_on(sched: Cap, entry: extern "C" fn(usize) -> !, arg: usize, stack_top: usize, tp: usize) -> Result<Thread, Error> {
        unsafe { Self::make_on(sched, entry, arg, stack_top, tp, true) }
    }

    unsafe fn make_on(
        sched: Cap,
        entry: extern "C" fn(usize) -> !,
        arg: usize,
        stack_top: usize,
        tp: usize,
        run: bool,
    ) -> Result<Thread, Error> {
        crate::lock::prepare()?;
        let object = Object::new(ObjectType::Thread, 0)?;
        let mut t = Thread { object: Some(object), ipc: None };
        let ipc = Memory::new(sys::IPC_BUFFER_BITS)?;
        let buf = unsafe { IpcBuffer::new(ipc.addr()) };
        accept_all(&buf);
        let (cap, frame, at) = (t.cap(), ipc.frame(), ipc.addr());
        t.ipc = Some(ipc);
        unsafe { (tp as *mut usize).byte_offset(block::WORD_AT[block::IPC_BUFFER]).write(at) };
        sys::thread_configure(cap, Cap::SAME, Cap::SAME, Cap::SAME, frame)?;
        sys::thread_bind(cap, sched)?;
        let record = (stack_top - 32) & !15;
        unsafe {
            let r = record as *mut usize;
            r.write(tp);
            r.add(1).write(entry as usize);
            r.add(2).write(arg);
            sys::thread_start(cap, block::thread_entry(), record, record as u64, run)?;
        }
        Ok(t)
    }

    pub fn cap(&self) -> Cap {
        self.object.as_ref().map_or(Cap::NONE, Object::cap)
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        if let Some(object) = self.object.take() {
            unsafe { object.destroy() };
        }
        if let Some(ipc) = self.ipc.take() {
            let buf = unsafe { IpcBuffer::new(ipc.addr()) };
            for i in 0..MAX_CAPS {
                let s = buf.accepted(i);
                if s != 0 {
                    let _ = unsafe { sys::cap_delete(Cap(s)) };
                    release_slot(s);
                } else {
                    crate::ipc::clear_missing_recv_slot();
                }
            }
            drop(ipc);
        }
    }
}
