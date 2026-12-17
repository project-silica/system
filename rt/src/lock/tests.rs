//! The lock's state machine on the host, with a notification that behaves
//! as the kernel's does: signals made while nobody sleeps become one.

extern crate std;

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Note {
    /// A signal nobody has taken; threads asleep; sleepers let go.
    inner: Mutex<(bool, usize, usize)>,
    woken: Condvar,
    sleeps: AtomicUsize,
    wakes: AtomicUsize,
}

impl Note {
    fn sleep(&self) {
        self.sleeps.fetch_add(1, Ordering::Relaxed);
        let mut g = self.inner.lock().unwrap();
        if core::mem::take(&mut g.0) {
            return;
        }
        g.1 += 1;
        while g.2 == 0 {
            g = self.woken.wait(g).unwrap();
        }
        g.2 -= 1;
    }

    fn wake(&self) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
        let mut g = self.inner.lock().unwrap();
        if g.1 > 0 {
            g.1 -= 1;
            g.2 += 1;
            self.woken.notify_one();
        } else {
            g.0 = true;
        }
    }

    fn asleep(&self) -> usize {
        self.inner.lock().unwrap().1
    }
}

/// Many threads, few processors, a holder that is sometimes slow: no two
/// hold it at once, and none is left asleep (the test would not end).
#[test]
fn one_holder_at_a_time_and_nobody_left_asleep() {
    const THREADS: usize = 16;
    const TURNS: usize = 4000;
    let (state, note) = (State(AtomicU32::new(FREE)), Note::default());
    let (held, count) = (AtomicBool::new(false), AtomicUsize::new(0));
    thread::scope(|s| {
        for t in 0..THREADS {
            let (state, note, held, count) = (&state, &note, &held, &count);
            s.spawn(move || {
                for k in 0..TURNS {
                    state.lock(|| note.sleep());
                    assert!(!held.swap(true, Ordering::Relaxed), "two threads hold the lock");
                    let n = count.load(Ordering::Relaxed);
                    if (k + t) % 64 == 0 {
                        thread::yield_now();
                    }
                    count.store(n + 1, Ordering::Relaxed);
                    held.store(false, Ordering::Relaxed);
                    state.unlock(|| note.wake());
                }
            });
        }
    });
    assert_eq!(count.load(Ordering::Relaxed), THREADS * TURNS);
    assert_eq!(state.0.load(Ordering::Relaxed), FREE);
    assert_eq!(note.asleep(), 0);
}

/// Threads that wait for a lock held for long are asleep, not spinning, and
/// all get it once it is let go.
#[test]
fn waiters_sleep_until_the_holder_lets_go() {
    let (state, note) = (State(AtomicU32::new(FREE)), Note::default());
    state.lock(|| note.sleep());
    thread::scope(|s| {
        for _ in 0..8 {
            let (state, note) = (&state, &note);
            s.spawn(move || {
                state.lock(|| note.sleep());
                state.unlock(|| note.wake());
            });
        }
        let until = Instant::now() + Duration::from_secs(20);
        while note.asleep() < 8 {
            assert!(Instant::now() < until, "{} of 8 waiters asleep", note.asleep());
            thread::sleep(Duration::from_millis(1));
        }
        let looks = note.sleeps.load(Ordering::Relaxed);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(note.sleeps.load(Ordering::Relaxed), looks, "a waiter came back unwoken");
        state.unlock(|| note.wake());
    });
    assert_eq!(state.0.load(Ordering::Relaxed), FREE);
}

/// A lock nobody else wants makes no system call.
#[test]
fn a_lock_nobody_waits_for_signals_nobody() {
    let (state, note) = (State(AtomicU32::new(FREE)), Note::default());
    for _ in 0..1000 {
        state.lock(|| note.sleep());
        state.unlock(|| note.wake());
    }
    assert_eq!((note.sleeps.load(Ordering::Relaxed), note.wakes.load(Ordering::Relaxed)), (0, 0));
}
