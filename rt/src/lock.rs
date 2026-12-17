//! The lock on the runtime's own tables: the heap, the program's memory and
//! address space, the random generator, the message buffers.
//!
//! It is held for a few instructions, or for the system calls that make and
//! map a frame. A thread that finds it held looks again a few times, for a
//! holder on another processor, and then sleeps in the kernel until the
//! holder signals: a program with more threads than processors leaves them
//! to the holder rather than to those waiting for it.
//!
//! Each lock has a notification to sleep on. The locks guard what memory
//! for one is made from, so it cannot be made while waiting: `prepare` makes
//! them all before the program starts its second thread.

use crate::sys::{self, Cap, Error, ObjectType, Wait};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Nobody holds it.
const FREE: u32 = 0;
/// Held, and nobody sleeps.
const HELD: u32 = 1;
/// Held, and a thread may sleep: the holder signals when it lets go.
const WAITED: u32 = 2;

/// Looks at a held lock before sleeping: about what going to sleep and
/// being woken costs.
const LOOKS: u32 = 64;

/// A lock's state, apart from how a thread sleeps and is woken. `sleep`
/// returns after a `wake`, one made before it began included (it may also
/// return for none); one wake ends one sleep.
struct State(AtomicU32);

impl State {
    #[inline]
    fn lock(&self, sleep: impl Fn()) {
        if self.0.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).is_err() {
            self.contended(sleep);
        }
    }

    #[cold]
    fn contended(&self, sleep: impl Fn()) {
        for _ in 0..LOOKS {
            core::hint::spin_loop();
            if self.0.load(Ordering::Relaxed) == FREE && self.0.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return;
            }
        }
        // From here on this thread takes the lock as `WAITED`: it cannot
        // tell whether others sleep, so it wakes one when it lets go. A
        // sleeper is thus always followed by a holder that signals.
        while self.0.swap(WAITED, Ordering::Acquire) != FREE {
            sleep();
        }
    }

    #[inline]
    fn unlock(&self, wake: impl FnOnce()) {
        if self.0.swap(FREE, Ordering::Release) == WAITED {
            wake();
        }
    }
}

/// A value behind a lock.
pub(crate) struct Lock<T> {
    state: State,
    /// The slot of the notification waiters sleep on (0: not made yet).
    note: AtomicU64,
    value: UnsafeCell<T>,
}

// SAFETY: `value` is only touched holding the lock (`with`).
#[allow(unsafe_code)]
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub(crate) const fn new(value: T) -> Lock<T> {
        Lock { state: State(AtomicU32::new(FREE)), note: AtomicU64::new(0), value: UnsafeCell::new(value) }
    }

    /// `f` with the value, once no other thread has it. `f` must not take
    /// the same lock again.
    #[inline]
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        self.state.lock(|| self.sleep());
        // SAFETY: the lock is held, so this is the only reference, and `f`
        // cannot keep it.
        #[allow(unsafe_code)]
        let r = f(unsafe { &mut *self.value.get() });
        self.state.unlock(|| {
            let _ = sys::signal(Cap(self.note.load(Ordering::Relaxed)));
        });
        r
    }

    #[cold]
    fn sleep(&self) {
        // The call is made of registers alone: a thread between filling
        // its message buffer and sending it can wait here.
        if sys::recv(Cap(self.note.load(Ordering::Relaxed)), Wait::Forever).is_err() {
            sys::yield_now();
        }
    }

    /// Make the notification the lock's waiters sleep on, once.
    fn prepare(&self) -> Result<(), Error> {
        if self.note.load(Ordering::Relaxed) == 0 {
            let note = crate::mem::Object::new(ObjectType::Notification, 0)?;
            // `Object` is plain data: the notification stays for as long
            // as the program runs.
            self.note.store(note.cap().0, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Make what every lock's waiters sleep on: called before a thread is made,
/// so that the first call is made while the program has one thread. Until
/// it succeeds there is no second thread.
pub(crate) fn prepare() -> Result<(), Error> {
    #[cfg(target_os = "silica")]
    crate::HEAP.lock().prepare()?;
    crate::mem::TREE.prepare()?;
    crate::mem::RESERVE_POOL.prepare()?;
    crate::mem::PEER_POOL.prepare()?;
    crate::ipc::POOL.prepare()?;
    crate::random::GENERATOR.prepare()
}

#[cfg(test)]
mod tests;
