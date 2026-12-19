//! The program's memory as a buddy tree of Untyped blocks.
//!
//! Each source (an Untyped the program was given) is the root of a binary
//! tree. A block is handed out whole when it has the size asked for, or
//! split first: the kernel carves an Untyped's children upward from its
//! start, so two children of half its size made one after the other are
//! its two halves, and splitting is two `Retype`s. A block given back
//! (emptied by the caller's `CapRevoke`) merges with its buddy when that
//! is free too: both are deleted, which leaves their parent with no
//! children, and the kernel makes a childless Untyped whole again. So
//! memory freed at one size serves any other, and nothing is lost to
//! fragmentation that the tree can mend.
//!
//! The tree's nodes are records in a table, a record per block that exists
//! (handed out, free, or split). The first [`FIRST`] are part of the
//! program. Before they run out the table moves to one twice the size, in a
//! block of its own from this very tree, so a program can have as many
//! blocks as its memory and CapSpace hold. Records are kept back for the
//! splits that block may take ([`SPARE`]), so there is always room to grow.
//!
//! Finding a free block, its buddy, or the record of a slot looks at no
//! other block: free blocks are listed by size, and slots are hashed.
//!
//! Everything here runs under the caller's lock; the kernel operations are
//! behind [`Ops`] so the bookkeeping runs on the host too.

use crate::sys::Error;

/// Records that are part of the program, a power of two (8 KiB in `.bss`,
/// growing dynamically to `512`, `1024`, ... on demand).
pub(crate) const FIRST: usize = 256;
/// Records kept for the splits that the block of a larger table may take:
/// two a level, from the largest block to the smallest (a page).
const SPARE: usize = 2 * (64 - 12);
const NONE: u32 = u32::MAX;

const UNUSED: u8 = 0;
const FREE: u8 = 1;
const USED: u8 = 2;
const SPLIT: u8 = 3;

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Record {
    /// The block's slot in the program's CapSpace.
    slot: u32,
    /// The record of the block it is half of (`NONE`: a source), and of the
    /// other half.
    up: u32,
    buddy: u32,
    /// Its neighbours among the free blocks of its size; `next` of an unused
    /// record is the next unused one.
    prev: u32,
    next: u32,
    /// The next record whose slot falls in the same bucket.
    chain: u32,
    /// The first record of bucket `i`, in record `i`: nothing of that record's
    /// block.
    bucket: u32,
    bits: u8,
    state: u8,
    /// True when this root source was leased dynamically via `MemoryLease`
    /// and may be returned to the parent broker once all children merge free.
    leased: bool,
}

const EMPTY: Record =
    Record { slot: 0, up: NONE, buddy: NONE, prev: NONE, next: NONE, chain: NONE, bucket: NONE, bits: 0, state: UNUSED, leased: false };
const ZERO: Record = Record { slot: 0, up: 0, buddy: 0, prev: 0, next: 0, chain: 0, bucket: 0, bits: 0, state: UNUSED, leased: false };

/// A table made by [`Ops::table`].
pub(crate) struct Table {
    /// A power of two of them.
    pub(crate) records: &'static mut [Record],
    /// The block its memory is, and the frame made from that.
    pub(crate) block: u64,
    pub(crate) frame: u64,
}

/// What the tree asks of the kernel.
pub(crate) trait Ops {
    /// An empty Untyped of `2^bits` bytes made from the one in slot
    /// `parent`, in a new slot: the next part of it upward.
    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error>;
    /// Delete the empty Untyped in `slot` and let the slot go.
    fn delete(&mut self, slot: u64);
    /// The memory of the empty block `block`, of `2^bits` bytes, as records.
    /// Without one, the block is still empty.
    fn table(&mut self, block: u64, bits: u8) -> Option<Table>;
    /// Let the memory of `table` go: its block, empty again.
    fn drop_table(&mut self, table: Table) -> u64;
}

/// The tree.
pub(crate) struct Blocks {
    first: [Record; FIRST],
    grown: Option<Table>,
    /// The first unused record that had a block before, how many there are,
    /// and the records from here on never had one.
    unused: u32,
    unused_count: usize,
    fresh: usize,
    /// The first free block of each size, which sizes have one, and their
    /// bytes together.
    lists: [u32; 64],
    sizes: u64,
    bytes: u64,
    /// Lazy initialization flag so static `TREE` stays 100% zero-initialized in
    /// `.bss` (zero `.data` bytes copied on `spawn`).
    inited: bool,
}

impl Blocks {
    pub(crate) const fn new() -> Blocks {
        Blocks {
            first: [ZERO; FIRST],
            grown: None,
            unused: 0,
            unused_count: 0,
            fresh: 0,
            lists: [0; 64],
            sizes: 0,
            bytes: 0,
            inited: false,
        }
    }

    #[inline(always)]
    fn ensure_init(&mut self) {
        if !self.inited {
            self.init_slow();
        }
    }

    #[cold]
    #[inline(never)]
    fn init_slow(&mut self) {
        self.first.fill(EMPTY);
        self.unused = NONE;
        self.lists.fill(NONE);
        self.inited = true;
    }

    fn table(&mut self) -> &mut [Record] {
        match &mut self.grown {
            Some(t) => t.records,
            None => &mut self.first,
        }
    }

    fn len(&self) -> usize {
        self.grown.as_ref().map_or(FIRST, |t| t.records.len())
    }

    fn at(&mut self, i: u32) -> &mut Record {
        &mut self.table()[i as usize]
    }

    fn get(&mut self, i: u32) -> Record {
        *self.at(i)
    }

    /// Records that have no block.
    fn room(&self) -> usize {
        self.unused_count + self.len() - self.fresh
    }

    /// A record for the block in `slot`, in its bucket. `None` when the
    /// table is full.
    fn record(&mut self, slot: u32, bits: u8, up: u32) -> Option<u32> {
        let i = if self.unused != NONE {
            let i = self.unused;
            self.unused = self.get(i).next;
            self.unused_count -= 1;
            i
        } else if self.fresh < self.len() {
            self.fresh += 1;
            (self.fresh - 1) as u32
        } else {
            return None;
        };
        let bucket = slot & (self.len() - 1) as u32;
        let chain = core::mem::replace(&mut self.at(bucket).bucket, i);
        let r = self.at(i);
        *r = Record { slot, up, chain, bits, state: USED, bucket: r.bucket, ..EMPTY };
        Some(i)
    }

    /// Record `i` has no block any more.
    fn forget(&mut self, i: u32) {
        let gone = self.get(i);
        let bucket = gone.slot & (self.len() - 1) as u32;
        let mut at = self.get(bucket).bucket;
        if at == i {
            self.at(bucket).bucket = gone.chain;
        } else {
            while at != NONE {
                let next = self.get(at).chain;
                if next == i {
                    self.at(at).chain = gone.chain;
                    break;
                }
                at = next;
            }
        }
        let next = self.unused;
        let r = self.at(i);
        *r = Record { bucket: r.bucket, next, ..EMPTY };
        self.unused = i;
        self.unused_count += 1;
    }

    /// Block `i` is free: first among those of its size.
    fn list(&mut self, i: u32) {
        let size = usize::from(self.get(i).bits);
        let next = core::mem::replace(&mut self.lists[size], i);
        if next != NONE {
            self.at(next).prev = i;
        }
        let r = self.at(i);
        (r.state, r.prev, r.next) = (FREE, NONE, next);
        self.sizes |= 1 << size;
        self.bytes = self.bytes.saturating_add(1 << size);
    }

    /// Free block `i` is now in `state`, and no longer listed.
    fn unlist(&mut self, i: u32, state: u8) {
        let Record { prev, next, bits, .. } = self.get(i);
        let size = usize::from(bits);
        if prev == NONE {
            self.lists[size] = next;
        } else {
            self.at(prev).next = next;
        }
        if next != NONE {
            self.at(next).prev = prev;
        }
        if self.lists[size] == NONE {
            self.sizes &= !(1 << size);
        }
        self.bytes -= 1 << size;
        let r = self.at(i);
        (r.state, r.prev, r.next) = (state, NONE, NONE);
    }

    /// The smallest free block of at least `2^bits` bytes.
    fn smallest(&self, bits: u8) -> Option<u32> {
        let sizes = self.sizes.checked_shr(bits.into())?;
        (sizes != 0).then(|| self.lists[usize::from(bits) + sizes.trailing_zeros() as usize])
    }

    /// Add the Untyped in `slot`, of `2^bits` bytes, as a source. False
    /// when the table has no room (the source is then not used).
    pub(crate) fn add_source(&mut self, ops: &mut impl Ops, slot: u64, bits: u8) -> bool {
        self.add_source_inner(ops, slot, bits, false)
    }

    /// Add a dynamically leased Untyped in `slot` of `2^bits` bytes that may
    /// later be detached and returned via [`Blocks::take_free_leased`] once
    /// all of its children are freed and coalesced.
    pub(crate) fn add_leased_source(&mut self, ops: &mut impl Ops, slot: u64, bits: u8) -> bool {
        self.add_source_inner(ops, slot, bits, true)
    }

    fn add_source_inner(&mut self, ops: &mut impl Ops, slot: u64, bits: u8, leased: bool) -> bool {
        self.ensure_init();
        let Ok(slot) = u32::try_from(slot) else { return false };
        if bits > 63 {
            return false;
        }
        if self.room() <= SPARE {
            self.grow(ops);
        }
        let Some(i) = self.record(slot, bits, NONE) else { return false };
        self.at(i).leased = leased;
        self.list(i);
        true
    }

    /// Detach one completely free dynamically leased root source, returning
    /// `(slot, bits)` so the caller can return it to the parent broker.
    pub(crate) fn take_free_leased(&mut self) -> Option<(u64, u8)> {
        let mut sizes = self.sizes;
        while sizes != 0 {
            let sz = sizes.trailing_zeros() as usize;
            sizes &= sizes - 1;
            let mut i = self.lists[sz];
            while i != NONE {
                let r = self.get(i);
                if r.up == NONE && r.leased {
                    self.unlist(i, USED);
                    self.forget(i);
                    return Some((u64::from(r.slot), r.bits));
                }
                i = r.next;
            }
        }
        None
    }

    /// Bytes in free blocks.
    pub(crate) fn available(&self) -> u64 {
        self.bytes
    }

    /// An empty block of `2^bits` bytes: a free one of that size, or the
    /// smallest larger free one split down to it. Its slot.
    pub(crate) fn alloc(&mut self, ops: &mut impl Ops, bits: u8) -> Result<u64, Error> {
        let from = self.smallest(bits).ok_or(Error::NoMemory)?;
        if self.room() < 2 * usize::from(self.get(from).bits - bits) + SPARE {
            self.grow(ops);
        }
        self.take(ops, bits)
    }

    /// The table moves to one twice its size. When there is no block for
    /// that, it stays as it is, for the records it still has.
    fn grow(&mut self, ops: &mut impl Ops) {
        let len = self.len() * 2;
        let bits = (len * size_of::<Record>()).trailing_zeros() as u8;
        let Ok(block) = self.take(ops, bits) else { return };
        let Some(table) = ops.table(block, bits) else {
            self.free(ops, block);
            return;
        };
        let (old, len) = (self.len(), table.records.len());
        table.records[..old].copy_from_slice(self.table());
        table.records[old..].fill(EMPTY);
        for r in &mut table.records[..old] {
            (r.bucket, r.chain) = (NONE, NONE);
        }
        for i in 0..self.fresh {
            if table.records[i].state != UNUSED {
                let bucket = table.records[i].slot as usize & (len - 1);
                table.records[i].chain = core::mem::replace(&mut table.records[bucket].bucket, i as u32);
            }
        }
        if let Some(last) = self.grown.replace(table) {
            let block = ops.drop_table(last);
            self.free(ops, block);
        }
    }

    fn take(&mut self, ops: &mut impl Ops, bits: u8) -> Result<u64, Error> {
        let mut i = self.smallest(bits).ok_or(Error::NoMemory)?;
        // Every split level needs two records; check upfront so a deep split
        // never runs out of table entries partway down.
        if self.room() < 2 * usize::from(self.get(i).bits - bits) {
            return Err(Error::NoMemory);
        }
        self.unlist(i, USED);
        while self.get(i).bits > bits {
            let (parent, half) = (u64::from(self.get(i).slot), self.get(i).bits - 1);
            let halves = self.halves(ops, parent, half, i);
            let (a, b) = match halves {
                Ok(h) => h,
                Err(e) => {
                    self.give(ops, i);
                    return Err(e);
                }
            };
            self.at(a).buddy = b;
            self.at(b).buddy = a;
            self.at(i).state = SPLIT;
            self.list(b);
            i = a;
        }
        Ok(u64::from(self.get(i).slot))
    }

    /// The two halves of block `up`, whose slot is `parent`, or nothing.
    fn halves(&mut self, ops: &mut impl Ops, parent: u64, half: u8, up: u32) -> Result<(u32, u32), Error> {
        let a = ops.carve(parent, half)?;
        let b = ops.carve(parent, half).inspect_err(|_| ops.delete(a))?;
        let records = match (u32::try_from(a), u32::try_from(b)) {
            (Ok(sa), Ok(sb)) if self.room() >= 2 => self.record(sa, half, up).zip(self.record(sb, half, up)),
            _ => None,
        };
        records.ok_or_else(|| {
            ops.delete(a);
            ops.delete(b);
            Error::NoMemory
        })
    }

    /// Block `i`, empty and not listed, is free: merged with its buddy, and
    /// theirs upward, as far as each buddy is also free.
    fn give(&mut self, ops: &mut impl Ops, mut i: u32) {
        loop {
            let Record { slot, up, buddy, .. } = self.get(i);
            if up == NONE || self.get(buddy).state != FREE {
                self.list(i);
                return;
            }
            self.unlist(buddy, USED);
            ops.delete(u64::from(slot));
            ops.delete(u64::from(self.get(buddy).slot));
            self.forget(i);
            self.forget(buddy);
            i = up;
        }
    }

    /// The block in `slot`, emptied by the caller, is free again, merged
    /// with its buddy and theirs as far as they are free. False when the
    /// slot is no block this tree handed out.
    pub(crate) fn free(&mut self, ops: &mut impl Ops, slot: u64) -> bool {
        let Ok(slot) = u32::try_from(slot) else { return false };
        let bucket = slot & (self.len() - 1) as u32;
        let mut i = self.get(bucket).bucket;
        while i != NONE {
            let r = self.get(i);
            if r.slot == slot && r.state == USED {
                self.give(ops, i);
                return true;
            }
            i = r.chain;
        }
        false
    }

    /// Records in use, for tests.
    #[cfg(test)]
    pub(crate) fn records(&self) -> usize {
        self.len() - self.room()
    }
}

#[cfg(test)]
mod tests;
