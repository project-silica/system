//! The locks of a volume's files: who holds which, and who waits, in the
//! order they asked (`silica.fs.File`'s `lock`).
//!
//! There is one rule: a lock is held when no earlier one of its file, held
//! or waited for, conflicts with it. Two conflict unless both are shared.
//! So those who wait are served in turn, and a stream of shared locks
//! keeps no exclusive one out.
//!
//! Whether a holder is still there is the kernel's to say, not this
//! module's: it is asked ([`Holder::alive`]) wherever the answer decides
//! something, so a lock let go a moment ago stands in nobody's way.

use alloc::vec::Vec;

/// Locks one file can have, held and waited for.
const OF_A_FILE: usize = 64;
/// Locks there can be, of every file together: each costs the server two
/// capability slots, of the 1024 a program has.
const ALL: usize = 256;

/// What a lock lasts as long as.
pub trait Holder {
    /// Whether it is still there.
    fn alive(&self) -> bool;
    /// Tell it that the lock is its own now. A holder that is gone is found
    /// out by [`Holder::alive`].
    fn tell(&self);
    /// Whether `other` is the same one.
    fn same(&self, other: &Self) -> bool;
}

struct Lock<H> {
    file: u64,
    start: u64,
    end: u64,
    shared: bool,
    held: bool,
    holder: H,
}

fn range_end(offset: u64, len: u64) -> u64 {
    if len == 0 { u64::MAX } else { offset.saturating_add(len) }
}

fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Why a lock was not even kept to wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The holder has a lock of this file, or waits for one.
    Twice,
    /// There are as many as there can be.
    NoRoom,
}

/// The locks, in the order they were asked for.
pub struct Locks<H>(Vec<Lock<H>>);

impl<H: Holder> Locks<H> {
    /// None.
    pub const fn new() -> Locks<H> {
        Locks(Vec::new())
    }

    /// Lock the whole `file` for `holder`: whether it is held.
    #[cfg(test)]
    pub fn lock(&mut self, file: u64, shared: bool, holder: H, wait: bool) -> Result<bool, Refused> {
        self.lock_range(file, 0, 0, shared, holder, wait)
    }

    /// Lock `[offset, offset + len)` (or `[offset, u64::MAX)` when `len == 0`)
    /// of `file` for `holder`: whether it is held. One that is not is kept to
    /// be held in its turn if it is to `wait`, else forgotten.
    pub fn lock_range(&mut self, file: u64, offset: u64, len: u64, shared: bool, holder: H, wait: bool) -> Result<bool, Refused> {
        self.settle(Some(file));
        if self.0.len() >= ALL {
            self.settle(None);
        }
        let start = offset;
        let end = range_end(offset, len);
        let (mut count, mut held) = (0, true);
        for l in self.0.iter().filter(|l| l.file == file) {
            count += 1;
            if overlaps(start, end, l.start, l.end) {
                if l.holder.same(&holder) {
                    return Err(Refused::Twice);
                }
                held &= shared && l.shared;
            }
        }
        if !held && !wait {
            return Ok(false);
        }
        if count >= OF_A_FILE || self.0.len() >= ALL {
            return Err(Refused::NoRoom);
        }
        self.0.push(Lock { file, start, end, shared, held, holder });
        Ok(held)
    }

    /// Forget the locks (of `file`, or of every one) whose holder is gone,
    /// and give those that waited for them what is theirs now.
    pub fn settle(&mut self, file: Option<u64>) {
        self.0.retain(|l| file.is_some_and(|f| f != l.file) || l.holder.alive());
        for i in 0..self.0.len() {
            let (before, rest) = self.0.split_at_mut(i);
            let Some(l) = rest.first_mut() else { return };
            if !l.held && before.iter().all(|b| b.file != l.file || !overlaps(b.start, b.end, l.start, l.end) || (b.shared && l.shared)) {
                l.held = true;
                l.holder.tell();
            }
        }
    }
}

impl<H: Holder> Default for Locks<H> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::Cell;

    #[derive(Clone, Default)]
    struct Program(Rc<(Cell<bool>, Cell<u32>)>);

    impl Program {
        fn end(&self) {
            self.0.0.set(true);
        }
        fn told(&self) -> u32 {
            self.0.1.get()
        }
    }

    impl Holder for Program {
        fn alive(&self) -> bool {
            !self.0.0.get()
        }
        fn tell(&self) {
            self.0.1.set(self.0.1.get() + 1);
        }
        fn same(&self, other: &Self) -> bool {
            Rc::ptr_eq(&self.0, &other.0)
        }
    }

    fn program() -> Program {
        Program::default()
    }

    #[test]
    fn exclusive_keeps_every_other_out_of_its_file_alone() {
        let mut l = Locks::new();
        let a = program();
        assert_eq!(l.lock(1, false, a.clone(), false), Ok(true));
        assert_eq!(l.lock(1, true, program(), false), Ok(false));
        assert_eq!(l.lock(1, false, program(), false), Ok(false));
        assert_eq!(l.lock(2, false, program(), false), Ok(true));
        assert_eq!(l.lock(1, true, a.clone(), true), Err(Refused::Twice));
        // Nobody heard of its end yet: who asks finds out.
        a.end();
        assert_eq!(l.lock(1, true, program(), false), Ok(true));
    }

    #[test]
    fn those_who_wait_are_served_in_the_order_they_asked() {
        let mut l = Locks::new();
        let [a, b, c, d, e] = [program(), program(), program(), program(), program()];
        assert_eq!(l.lock(1, true, a.clone(), true), Ok(true));
        assert_eq!(l.lock(1, false, b.clone(), true), Ok(false));
        assert_eq!(l.lock(1, true, c.clone(), true), Ok(false));
        assert_eq!(l.lock(1, true, d.clone(), true), Ok(false));
        assert_eq!(l.lock(1, false, e.clone(), true), Ok(false));
        a.end();
        l.settle(None);
        l.settle(None);
        assert_eq!([b.told(), c.told(), d.told(), e.told()], [1, 0, 0, 0]);
        b.end();
        l.settle(None);
        assert_eq!([b.told(), c.told(), d.told(), e.told()], [1, 1, 1, 0]);
        c.end();
        l.settle(None);
        assert_eq!(e.told(), 0);
        d.end();
        l.settle(None);
        assert_eq!(e.told(), 1);
    }

    #[test]
    fn one_that_waits_and_goes_is_not_waited_for() {
        let mut l = Locks::new();
        let [a, b, c] = [program(), program(), program()];
        assert_eq!(l.lock(1, true, a, true), Ok(true));
        assert_eq!(l.lock(1, false, b.clone(), true), Ok(false));
        assert_eq!(l.lock(1, true, c.clone(), true), Ok(false));
        b.end();
        l.settle(None);
        assert_eq!((b.told(), c.told()), (0, 1));
    }

    #[test]
    fn room_is_bounded_for_a_file_and_in_all_and_comes_back() {
        let mut l = Locks::new();
        let mut all = Vec::new();
        for file in 0..(ALL / OF_A_FILE) as u64 {
            for _ in 0..OF_A_FILE {
                let p = program();
                assert_eq!(l.lock(file, true, p.clone(), false), Ok(true));
                all.push(p);
            }
            assert_eq!(l.lock(file, true, program(), false), Err(Refused::NoRoom));
        }
        assert_eq!(l.lock(99, true, program(), false), Err(Refused::NoRoom));
        // Room in all is found at once, whoever's file it was.
        all[0].end();
        assert_eq!(l.lock(99, true, program(), false), Ok(true));
    }

    #[test]
    fn byte_ranges_interlock_and_allow_disjoint_sqlite_bytes() {
        const PENDING: u64 = 0x4000_0000;
        const RESERVED: u64 = 0x4000_0001;
        const SHARED_FIRST: u64 = 0x4000_0002;
        const SHARED_SIZE: u64 = 510;

        let mut l = Locks::new();
        let [a, b, c] = [program(), program(), program()];
        // Exclusive lock on RESERVED byte does not block SHARED_FIRST range.
        assert_eq!(l.lock_range(1, RESERVED, 1, false, a.clone(), false), Ok(true));
        assert_eq!(l.lock_range(1, SHARED_FIRST, SHARED_SIZE, true, b.clone(), false), Ok(true));
        // Exclusive lock on PENDING byte does not conflict with RESERVED or SHARED_FIRST.
        assert_eq!(l.lock_range(1, PENDING, 1, false, c.clone(), false), Ok(true));
        // Exclusive lock on SHARED_FIRST range conflicts with b's shared lock and waits.
        let waiter = program();
        assert_eq!(l.lock_range(1, SHARED_FIRST, SHARED_SIZE, false, waiter.clone(), true), Ok(false));
        // Whole-file lock conflicts with all held ranges.
        assert_eq!(l.lock(1, false, program(), false), Ok(false));
        // Releasing b wakes waiter without needing a or c to release.
        b.end();
        l.settle(Some(1));
        assert_eq!(waiter.told(), 1);
    }
}
