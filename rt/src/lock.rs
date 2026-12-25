use crate::sys::{self, Cap, Error, ObjectType, Wait};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const FREE: u32 = 0;
const HELD: u32 = 1;
const WAITED: u32 = 2;

const LOOKS: u32 = 64;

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

pub(crate) struct Lock<T> {
    state: State,
    note: AtomicU64,
    value: UnsafeCell<T>,
}

#[allow(unsafe_code)]
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub(crate) const fn new(value: T) -> Lock<T> {
        Lock { state: State(AtomicU32::new(FREE)), note: AtomicU64::new(0), value: UnsafeCell::new(value) }
    }

    #[inline]
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        self.state.lock(|| self.sleep());
        #[allow(unsafe_code)]
        let r = f(unsafe { &mut *self.value.get() });
        self.state.unlock(|| {
            let _ = sys::signal(Cap(self.note.load(Ordering::Relaxed)));
        });
        r
    }

    #[cold]
    fn sleep(&self) {
        if sys::recv(Cap(self.note.load(Ordering::Relaxed)), Wait::Forever).is_err() {
            sys::yield_now();
        }
    }

    pub(crate) fn prepare(&self) -> Result<(), Error> {
        if self.note.load(Ordering::Relaxed) == 0 {
            let note = crate::mem::Object::new(ObjectType::Notification, 0)?;
            self.note.store(note.cap().0, Ordering::Relaxed);
        }
        Ok(())
    }
}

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
