use alloc::vec::Vec;
use core::ops::Range;
use silica_rt::ipc::{Handle, free_slot, release_slot};
use silica_rt::mem::SharedMemory;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};

const MOST_BITS: u8 = sys::LARGE_BITS;
const PAGE_BITS: u8 = 12;
const COUNT: usize = 2048;

pub trait Frame: Sized {
    fn new(bits: u8) -> Option<Self>;
    fn lent(&self) -> bool;
}

pub fn lend(mem: &SharedMemory) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, mem.frame(), Rights::READ, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

impl Frame for SharedMemory {
    fn new(bits: u8) -> Option<Self> {
        SharedMemory::new(bits).ok()
    }

    fn lent(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.frame().0), Ok(Some(s)) if s.derived)
    }
}

struct Window<M> {
    file: u64,
    from: u64,
    size: u64,
    mem: M,
    used: u64,
}

impl<M> Window<M> {
    fn to(&self) -> u64 {
        self.from + self.size
    }
}

pub struct Windows<M> {
    kept: Vec<Window<M>>,
    removed: Vec<Window<M>>,
    bytes: u64,
    most: u64,
    largest: u8,
    turn: u64,
}

fn piece(at: u64, size: u64, largest: u8) -> (u64, u8) {
    let end = size.next_multiple_of(1 << PAGE_BITS);
    let bits = (PAGE_BITS + 1..=largest).rev().find(|bits| (at >> bits << bits) + (1 << bits) <= end).unwrap_or(PAGE_BITS);
    (at >> bits << bits, bits)
}

impl<M: Frame> Windows<M> {
    pub fn new(most: u64) -> Windows<M> {
        let largest = (most / 8).checked_ilog2().unwrap_or(0).clamp(PAGE_BITS.into(), MOST_BITS.into()) as u8;
        Windows { kept: Vec::new(), removed: Vec::new(), bytes: 0, most, largest, turn: 0 }
    }

    fn within(&self, file: u64, from: u64, to: u64) -> Range<usize> {
        let first = self.kept.partition_point(|w| (w.file, w.to()) <= (file, from));
        first..self.kept.partition_point(|w| (w.file, w.from) < (file, to)).max(first)
    }

    pub fn get<E>(
        &mut self,
        file: u64,
        at: u64,
        size: u64,
        fill: impl FnOnce(&M, u64, usize) -> Result<(), E>,
    ) -> Result<Option<(&M, u64, u64)>, E> {
        self.turn += 1;
        let mut found = self.within(file, at, at + 1);
        if found.is_empty() {
            let (from, bits) = piece(at, size, self.largest);
            let Some(mem) = self.room(bits) else { return Ok(None) };
            fill(&mem, from, (1usize << bits).min((size - from) as usize))?;
            let w = Window { file, from, size: 1 << bits, mem, used: 0 };
            found = self.within(file, from, w.to());
            self.forget(found.clone());
            self.bytes += w.size;
            self.kept.insert(found.start, w);
        }
        Ok(self.kept.get_mut(found.start).map(|w| {
            w.used = self.turn;
            (&w.mem, w.from, w.size)
        }))
    }

    pub fn changed(&mut self, file: u64, from: u64, to: u64) {
        self.forget(self.within(file, from, to));
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    pub fn has(&self, file: u64) -> bool {
        !self.within(file, 0, u64::MAX).is_empty()
    }

    pub fn removed(&mut self, file: u64) {
        for w in self.kept.drain(self.within(file, 0, u64::MAX)) {
            if w.mem.lent() {
                self.removed.push(w);
            } else {
                self.bytes -= w.size;
            }
        }
        let mut held: u64 = self.removed.iter().map(|w| w.size).sum();
        while held > self.most / 2 {
            held -= self.removed[0].size;
            self.forget_removed(0);
        }
    }

    pub fn shrink(&mut self) {
        while self.bytes > self.most / 4 && self.let_go() {}
    }

    fn forget(&mut self, which: Range<usize>) {
        self.bytes -= self.kept.drain(which).map(|w| w.size).sum::<u64>();
    }

    fn forget_removed(&mut self, i: usize) {
        self.bytes -= self.removed.remove(i).size;
    }

    fn room(&mut self, bits: u8) -> Option<M> {
        loop {
            if self.bytes + (1 << bits) <= self.most
                && self.kept.len() + self.removed.len() < COUNT
                && let Some(mem) = M::new(bits)
            {
                return Some(mem);
            }
            if !self.let_go() {
                return None;
            }
        }
    }

    fn let_go(&mut self) -> bool {
        if let Some(i) = self.removed.iter().position(|w| !w.mem.lent()) {
            self.forget_removed(i);
            return true;
        }
        let (mut oldest, mut free) = (None::<usize>, None::<usize>);
        for (i, w) in self.kept.iter().enumerate() {
            let older = |than: Option<usize>| than.is_none_or(|j| w.used < self.kept[j].used);
            if older(oldest) {
                oldest = Some(i);
            }
            if older(free) && !w.mem.lent() {
                free = Some(i);
            }
        }
        if let Some(i) = free.or(oldest) {
            self.forget(i..i + 1);
        } else if !self.removed.is_empty() {
            self.forget_removed(0);
        } else {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::vec;

    std::thread_local! {
        static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
    }

    struct Fake {
        size: u64,
        data: RefCell<Vec<u8>>,
        held: Rc<()>,
    }

    impl Frame for Fake {
        fn new(bits: u8) -> Option<Fake> {
            let size = 1u64 << bits;
            LEFT.set(LEFT.get().checked_sub(size)?);
            Some(Fake { size, data: RefCell::new(vec![0; size as usize]), held: Rc::new(()) })
        }

        fn lent(&self) -> bool {
            Rc::strong_count(&self.held) > 1
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            LEFT.set(LEFT.get().saturating_add(self.size));
        }
    }

    const M: u64 = 1 << 20;

    fn byte(at: u64) -> u8 {
        (at / 4096 + at % 251) as u8
    }

    fn ask(w: &mut Windows<Fake>, file: u64, at: u64, size: u64) -> (u64, u64, bool, std::rc::Weak<()>, Rc<()>) {
        let mut read = false;
        let got = w.get(file, at, size, |m, from, len| {
            read = true;
            let mut data = m.data.borrow_mut();
            (0..len).for_each(|i| data[i] = byte(from + i as u64));
            Ok::<_, ()>(())
        });
        let (mem, from, len) = got.unwrap().expect("no memory");
        assert!(from <= at && at < from + len);
        let within = (at - from) as usize;
        assert_eq!(mem.data.borrow()[within], byte(at));
        assert_eq!(mem.size, len);
        (from, len, read, Rc::downgrade(&mem.held), mem.held.clone())
    }

    #[test]
    fn a_file_is_cut_into_whole_frames() {
        for size in [1, 4096, 4097, 100_000, M, 2 * M, 2 * M + 1, 7 * M + 300_000] {
            let mut w = Windows::<Fake>::new(64 * M);
            let (mut at, mut frames) = (0, 0);
            while at < size {
                let (from, len, read, ..) = ask(&mut w, 9, at, size);
                assert!(read && from == at && at % len == 0, "{at} of {size}: {from}+{len}");
                let again = ask(&mut w, 9, at + (len - 1).min(size - 1 - at), size);
                assert_eq!((again.0, again.1, again.2), (from, len, false));
                at += len;
                frames += 1;
            }
            assert_eq!(at, size.next_multiple_of(4096), "nothing past the last page of {size}");
            assert!(frames <= size / (2 * M) + 10);
        }
    }

    #[test]
    fn a_change_takes_back_what_it_changes_and_no_more() {
        let mut w = Windows::<Fake>::new(64 * M);
        let size = 6 * M + 5000;
        for at in [0, 2 * M, 4 * M, 6 * M] {
            ask(&mut w, 1, at, size);
            ask(&mut w, 2, at, size);
        }
        w.changed(1, 2 * M + 7, 2 * M + 8);
        let read = |w: &mut Windows<Fake>, file, size| [0, 2 * M, 4 * M, 6 * M].map(|at| ask(w, file, at, size).2);
        assert_eq!(read(&mut w, 1, size), [false, true, false, false]);
        w.changed(1, size, 9 * M);
        assert_eq!(read(&mut w, 1, 9 * M), [false, false, false, true]);
        w.changed(1, 4 * M, u64::MAX);
        assert_eq!([0, 2 * M, 4 * M].map(|at| ask(&mut w, 1, at, 5 * M).2), [false, false, true]);
        assert_eq!(read(&mut w, 2, size), [false; 4]);
        ask(&mut w, 3, 0, 4096);
        assert_eq!(ask(&mut w, 3, 5000, 8192).1, 8192);
        assert_eq!(ask(&mut w, 3, 0, 8192).1, 8192);
        let (old, new) = (3 * M + M / 2, 9 * M);
        [0, 2 * M, 3 * M].iter().for_each(|at| assert!(ask(&mut w, 4, *at, old).2));
        w.changed(4, old, new);
        assert_eq!(ask(&mut w, 4, old + 5, new).1, 2 * M);
        assert!([2 * M, 3 * M, old, 4 * M - 1].iter().all(|at| !ask(&mut w, 4, *at, new).2));
        w.changed(4, 0, u64::MAX);
        w.changed(3, 0, u64::MAX);
        w.changed(2, 0, u64::MAX);
        w.changed(1, 0, u64::MAX);
        assert_eq!(w.bytes, 0);
        assert!(w.kept.is_empty() && !w.has(1));
    }

    #[test]
    fn room_is_made_of_what_nobody_holds_first() {
        let mut w = Windows::<Fake>::new(16 * M);
        let size = 200 * M;
        let holds: Vec<_> = (0..3).map(|i| ask(&mut w, 1, i * 2 * M, size).4).collect();
        for i in 3..40 {
            ask(&mut w, 1, i * 2 * M, size);
            assert!(w.bytes <= 16 * M);
        }
        assert!((0..3).all(|i| !ask(&mut w, 1, i * 2 * M, size).2), "what was held was taken for what was not");
        let more: Vec<_> = (50..70).map(|i| ask(&mut w, 1, i * 2 * M, size).4).collect();
        assert!(w.bytes <= 16 * M && ask(&mut w, 1, 0, size).2);
        drop((holds, more));
        w.shrink();
        assert!(w.bytes <= 4 * M);

        let mut w = Windows::<Fake>::new(16 * M);
        LEFT.set(5 * M);
        for i in 0..10 {
            assert!(ask(&mut w, 1, i * 2 * M, size).2);
        }
        LEFT.set(0);
        w.changed(1, 0, u64::MAX);
        LEFT.set(0);
        assert!(w.get(1, 0, size, |_, _, _| Ok::<_, ()>(())).unwrap().is_none());
        LEFT.set(u64::MAX);
    }

    #[test]
    fn a_removed_file_stays_with_who_maps_it() {
        let mut w = Windows::<Fake>::new(32 * M);
        let (.., weak, hold) = ask(&mut w, 1, 0, 4 * M);
        let (.., other, _) = ask(&mut w, 1, 2 * M, 4 * M);
        w.removed(1);
        assert!(!w.has(1) && other.upgrade().is_none());
        for i in 0..40 {
            ask(&mut w, 2, i * 2 * M, 100 * M);
        }
        drop(hold);
        assert!(weak.upgrade().is_some(), "taken back though held");
        let holds: Vec<_> = (10..30)
            .map(|file| {
                let hold = ask(&mut w, file, 0, 2 * M).4;
                w.removed(file);
                hold
            })
            .collect();
        assert!(weak.upgrade().is_none());
        assert!(w.removed.len() == 8 && w.bytes <= 32 * M, "{} pieces", w.removed.len());
        drop(holds);
    }

    #[test]
    fn a_piece_that_cannot_be_read_is_not_kept() {
        let mut w = Windows::<Fake>::new(16 * M);
        assert_eq!(w.get(1, 0, M, |_, _, _| Err("bad")).err(), Some("bad"));
        assert!(w.bytes == 0 && !w.has(1));
        assert!(ask(&mut w, 1, 0, M).2);
    }
}
