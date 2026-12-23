//! Pieces of files kept in frames of their own, lent read-only to every
//! program that maps them (`silica.fs.File.map_ro`): what one read from the
//! disk brought serves them all, with nothing copied.
//!
//! A file is cut into naturally aligned pieces of the largest power of two
//! that fits, up to [`MOST_BITS`]: 2 MiB each, then smaller ones towards its
//! end. So no frame holds anything past the page a file ends in, and a
//! program can map a whole file where it likes with whole frames.
//!
//! A frame may be taken back at any time: when its piece of the file changes,
//! and when there is no room left for another. Those nobody holds go first
//! (the kernel says so: `Inspect`'s `INSPECT_DERIVED`). Who mapped one asks
//! again, so nobody can keep the service's memory, and nobody goes on reading
//! what the file no longer says.
//!
//! What was in a file that is removed cannot be asked for again. The pieces
//! somebody holds stay for as long as they do, in up to half of the room.

use alloc::vec::Vec;
use core::ops::Range;
use silica_rt::ipc::{Handle, free_slot, release_slot};
use silica_rt::mem::SharedMemory;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};

/// The largest piece: one entry of a page table's upper level.
const MOST_BITS: u8 = sys::LARGE_BITS;
const PAGE_BITS: u8 = 12;
/// Pieces kept at most: each has a slot, and is looked at when there is no
/// room for another.
const COUNT: usize = 2048;

/// The memory a piece is kept in.
pub trait Frame: Sized {
    /// `2^bits` bytes of zeros.
    fn new(bits: u8) -> Option<Self>;
    /// Whether anybody holds what [`lend`] gave.
    fn lent(&self) -> bool;
}

/// `mem` to read, for a client: derived from this program's own capability,
/// by which the kernel tells whether it is still held.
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
    /// Where in the file it begins, and how much of it this is.
    from: u64,
    size: u64,
    mem: M,
    /// When it was last asked for.
    used: u64,
}

impl<M> Window<M> {
    fn to(&self) -> u64 {
        self.from + self.size
    }
}

/// See the module's description.
pub struct Windows<M> {
    /// By file and place in it. None overlap.
    kept: Vec<Window<M>>,
    /// Pieces of removed files somebody held, the oldest first.
    removed: Vec<Window<M>>,
    /// Bytes in both, and the most there may be.
    bytes: u64,
    most: u64,
    /// Bits of the largest piece here: eight of them fit.
    largest: u8,
    turn: u64,
}

/// The piece of a file of `size` bytes that has byte `at`, which lies in it:
/// where it begins, and its size in bits.
fn piece(at: u64, size: u64, largest: u8) -> (u64, u8) {
    let end = size.next_multiple_of(1 << PAGE_BITS);
    let bits = (PAGE_BITS + 1..=largest).rev().find(|bits| (at >> bits << bits) + (1 << bits) <= end).unwrap_or(PAGE_BITS);
    (at >> bits << bits, bits)
}

impl<M: Frame> Windows<M> {
    /// Up to `most` bytes of them.
    pub fn new(most: u64) -> Windows<M> {
        let largest = (most / 8).checked_ilog2().unwrap_or(0).clamp(PAGE_BITS.into(), MOST_BITS.into()) as u8;
        Windows { kept: Vec::new(), removed: Vec::new(), bytes: 0, most, largest, turn: 0 }
    }

    /// The pieces of `file` that have any of its bytes `from` to `to`.
    fn within(&self, file: u64, from: u64, to: u64) -> Range<usize> {
        let first = self.kept.partition_point(|w| (w.file, w.to()) <= (file, from));
        first..self.kept.partition_point(|w| (w.file, w.from) < (file, to)).max(first)
    }

    /// The piece of `file` that has byte `at`, which lies within its `size`
    /// bytes, and where in the file it begins. `fill` reads it, from there
    /// on, when it is not here. `Ok(None)`: there is no memory for it.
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
            // Smaller ones may lie there, of when the file was shorter.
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

    /// Bytes `from` to `to` of `file` are not what they were.
    pub fn changed(&mut self, file: u64, from: u64, to: u64) {
        self.forget(self.within(file, from, to));
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Whether there is any piece of `file`: if not, nobody need say what
    /// became of it.
    pub fn has(&self, file: u64) -> bool {
        !self.within(file, 0, u64::MAX).is_empty()
    }

    /// `file` is gone, with what was in it.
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

    /// Keep no more than a quarter of what there may be: others need the
    /// memory.
    pub fn shrink(&mut self) {
        while self.bytes > self.most / 4 && self.let_go() {}
    }

    fn forget(&mut self, which: Range<usize>) {
        self.bytes -= self.kept.drain(which).map(|w| w.size).sum::<u64>();
    }

    fn forget_removed(&mut self, i: usize) {
        self.bytes -= self.removed.remove(i).size;
    }

    /// Memory for a piece of `2^bits` bytes more.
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

    /// Give up a piece: of a removed file and held by nobody any more, or
    /// else the one not asked for the longest, those nobody holds first.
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
            // The kernel is asked only about those that would do.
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
        /// Bytes of memory there are.
        static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
    }

    struct Fake {
        size: u64,
        data: RefCell<Vec<u8>>,
        /// What a holder has a copy of: `None` once it is taken back.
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

    /// Asks for byte `at` of a file; where the piece is, how large, whether
    /// it was read for this, and a hold on it.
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
                // Whoever asks for a byte in the middle gets the same one.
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
        // It grows from its old end: the piece with that end, and not one
        // that merely has it for its own.
        w.changed(1, size, 9 * M);
        assert_eq!(read(&mut w, 1, 9 * M), [false, false, false, true]);
        w.changed(1, 4 * M, u64::MAX);
        assert_eq!([0, 2 * M, 4 * M].map(|at| ask(&mut w, 1, at, 5 * M).2), [false, false, true]);
        assert_eq!(read(&mut w, 2, size), [false; 4]);
        // One that ended a page earlier, now in a larger piece.
        ask(&mut w, 3, 0, 4096);
        assert_eq!(ask(&mut w, 3, 5000, 8192).1, 8192);
        assert_eq!(ask(&mut w, 3, 0, 8192).1, 8192);
        // The same where the larger one begins before all of the smaller.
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
        // All held: the one asked for the longest ago goes. Nobody can keep
        // the service from serving others.
        let more: Vec<_> = (50..70).map(|i| ask(&mut w, 1, i * 2 * M, size).4).collect();
        assert!(w.bytes <= 16 * M && ask(&mut w, 1, 0, size).2);
        drop((holds, more));
        w.shrink();
        assert!(w.bytes <= 4 * M);

        // Less memory than there may be: what is there goes round.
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
        // Not for longer, and never more than half of the room.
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
