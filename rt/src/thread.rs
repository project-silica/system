//! A program's threads.
//!
//! Every thread of a program has a thread block at its thread pointer
//! (`libsys::block`): the address of its own IPC buffer, which the
//! transport (`ipc`) reads for every message, and a word its runtime keeps.
//! The program's first thread gets one at start; a thread the program
//! starts ([`Thread::start`]) gets the one its starter laid out, with its
//! own IPC buffer filled in.
//!
//! A thread is the program's to pay for: the thread object and its IPC
//! buffer come from the program's memory ([`crate::mem`]), as its stack
//! and thread-local data do from whoever starts it. It runs on the
//! program's scheduling context ([`crate::slots::SCHED`]), so the
//! program's threads together take the one share its parent gave it, and
//! its faults go where the first thread's go (`Cap::SAME`): a fault in any
//! thread is the program's, reported to its parent under the program's
//! badge, through an endpoint the program does not hold.
#![allow(unsafe_code)]

use crate::ipc::{free_slot, release_slot};
use crate::mem::{Memory, Object};
use crate::slots;
use crate::sys::{self, Cap, Error, IpcBuffer, ObjectType, block};
use core::sync::atomic::AtomicUsize;
use silica_idl_rt::MAX_CAPS;

/// The first thread's block (and the reserved bytes the thread-local ABI
/// keeps beside it), for a program with no thread-local data.
#[repr(C, align(16))]
struct MainBlock([AtomicUsize; 4]);
static MAIN: MainBlock = MainBlock([const { AtomicUsize::new(0) }; 4]);

/// Give the first thread its block, with its IPC buffer at `ipc_buffer`.
pub(crate) fn start_main(ipc_buffer: u64) {
    let base = MAIN.0.as_ptr().expose_provenance();
    let tp = base + block::BLOCK_BELOW;
    // SAFETY: MAIN is this program's for good, 32 bytes, which is the
    // block's bytes on either side of `tp` (BLOCK_BELOW + BLOCK_ABOVE <=
    // 32); nothing else writes it.
    unsafe {
        block::init(tp, [ipc_buffer as usize, 0]);
        block::set(tp);
    }
}

/// The calling thread's IPC buffer.
pub fn ipc_buffer() -> IpcBuffer {
    // SAFETY: every thread's block names its own IPC buffer, mapped for as
    // long as the thread lives (`start_main`, `Thread::start`).
    unsafe { IpcBuffer::new(block::word(block::IPC_BUFFER)) }
}

/// The word the calling thread's runtime keeps in its block (0 until set).
pub fn runtime_word() -> usize {
    block::word(block::RUNTIME)
}

/// Register fresh slots of the CapSpace for the capabilities messages to
/// the thread whose buffer is `buf` carry.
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

/// A thread the program started, which it destroys by dropping this: the
/// thread stops wherever it is, and its object and IPC buffer return to
/// the program's memory. Its stack and thread-local data are its
/// starter's to free, once this is dropped.
#[derive(Debug)]
pub struct Thread {
    object: Option<Object>,
    ipc: Option<Memory>,
}

impl Thread {
    /// Start a thread that runs `entry(arg)` on the stack whose top is
    /// `stack_top`, with the thread pointer `tp`, whose block the caller
    /// laid out (`libsys::block::init`, with word [`block::RUNTIME`] as the
    /// caller wants it; the IPC buffer's word is filled in here).
    ///
    /// # Safety
    /// The stack and the memory around `tp` (the block and the thread's
    /// thread-local data) must stay the thread's until this is dropped,
    /// and `entry` must not return.
    pub unsafe fn start(entry: extern "C" fn(usize) -> !, arg: usize, stack_top: usize, tp: usize) -> Result<Thread, Error> {
        let object = Object::new(ObjectType::Thread, 0)?;
        let mut t = Thread { object: Some(object), ipc: None };
        let ipc = Memory::new(sys::IPC_BUFFER_BITS)?;
        // SAFETY: the buffer was just mapped, for this thread alone.
        let buf = unsafe { IpcBuffer::new(ipc.addr()) };
        accept_all(&buf);
        let (cap, frame, at) = (t.cap(), ipc.frame(), ipc.addr());
        t.ipc = Some(ipc);
        // SAFETY: the block's IPC buffer word, in memory the caller vouched
        // for; the thread has not started.
        unsafe { (tp as *mut usize).byte_offset(block::WORD_AT[block::IPC_BUFFER]).write(at) };
        sys::thread_configure(cap, Cap::SAME, Cap::SAME, Cap::SAME, frame)?;
        sys::thread_bind(cap, slots::SCHED)?;
        // The record the entry code reads: the pointer, the function, its
        // argument, at the stack's top (16-byte aligned).
        let record = (stack_top - 32) & !15;
        // SAFETY: the top of the stack the caller vouched for, which nothing
        // uses yet; the thread runs from the entry code `libsys` has for it,
        // which reads the record and calls `entry`, which does not return.
        unsafe {
            let r = record as *mut usize;
            r.write(tp);
            r.add(1).write(entry as usize);
            r.add(2).write(arg);
            sys::thread_start(cap, block::thread_entry(), record, record as u64, true)?;
        }
        Ok(t)
    }

    /// The thread's capability.
    pub fn cap(&self) -> Cap {
        self.object.as_ref().map_or(Cap::NONE, Object::cap)
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        if let Some(object) = self.object.take() {
            // SAFETY: the thread is destroyed with its object: nothing runs
            // on its stack or uses its buffer after this.
            unsafe { object.destroy() };
        }
        if let Some(ipc) = self.ipc.take() {
            // SAFETY: the thread that used it is gone.
            let buf = unsafe { IpcBuffer::new(ipc.addr()) };
            for i in 0..MAX_CAPS {
                let s = buf.accepted(i);
                if s != 0 {
                    // SAFETY: the thread is gone, so nothing else names this
                    // receive slot; delete any capability delivered into it
                    // before returning the slot to the allocator.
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
