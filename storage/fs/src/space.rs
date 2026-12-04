//! Which blocks are in use: a bitmap, kept on disk in blocks that never
//! move and so never need allocating themselves.
//!
//! Bitmap block `i` covers blocks `i * 32768 ..`; it has two places on
//! disk and is written to the one the last checkpoint does not use. What
//! says which place is current, and holds its tag, is a pointer in a block
//! one level up, laid out the same way, until one block is left: its
//! pointer is in the superblock. A checkpoint therefore replaces the whole
//! bitmap as it replaces the tree, by writing one new superblock, and the
//! one before stays whole beside it.
//!
//! A pointer that is null stands for a block of zeros: nothing below it in
//! use. A new volume's bitmap is one null pointer.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use crate::crypt::{Dev, Ptr};
use crate::{BLOCK, Disk, Error};

/// Blocks one bitmap block covers.
const COVER: u64 = (BLOCK * 8) as u64;
/// Pointers in a block of an upper level.
const FAN: usize = BLOCK / Ptr::LEN;
/// Where the bitmap's own blocks start: after the two superblocks.
const BASE: u64 = 2;

type Words = [u64; BLOCK / 8];

pub struct Space {
    total: u64,
    /// The first block that can be allocated.
    start: u64,
    free: u64,
    /// `ptrs[k][i]`: block `i` of level `k`. Level 0 is the bitmap; the
    /// last level has one block.
    ptrs: Vec<Vec<Ptr>>,
    /// Where each level's blocks start.
    base: Vec<u64>,
    bits: Vec<Option<Box<Words>>>,
    dirty: BTreeSet<u32>,
    /// Where the next search starts: allocations of one commit lie
    /// together.
    cursor: u64,
}

impl Space {
    /// How the blocks of a volume of `total` blocks are laid out; `None`
    /// when it is too small to hold anything.
    fn layout(total: u64) -> Option<(Vec<usize>, Vec<u64>, u64)> {
        let mut counts = vec![total.div_ceil(COVER) as usize];
        while *counts.last()? > 1 {
            counts.push(counts.last()?.div_ceil(FAN));
        }
        let mut base = Vec::new();
        let mut at = BASE;
        for n in &counts {
            base.push(at);
            at += 2 * *n as u64;
        }
        (total >= at + crate::MIN_DATA && total < crate::crypt::LIMIT).then_some((counts, base, at))
    }

    /// The first block of a volume of `total` blocks that holds data.
    pub fn start_of(total: u64) -> Option<u64> {
        Space::layout(total).map(|l| l.2)
    }

    /// A volume with nothing in use.
    pub fn new(total: u64) -> Option<Space> {
        let (counts, base, start) = Space::layout(total)?;
        Some(Space {
            total,
            start,
            free: total - start,
            ptrs: counts.iter().map(|n| vec![Ptr::NULL; *n]).collect(),
            base,
            bits: counts.first().map(|n| (0..*n).map(|_| None).collect())?,
            dirty: BTreeSet::new(),
            cursor: start,
        })
    }

    /// The bitmap `root` points at, with `free` blocks free. Reads the
    /// upper levels; a bitmap block is read when first looked at.
    pub fn load<D: Disk>(dev: &mut Dev<D>, total: u64, root: Ptr, free: u64) -> Result<Space, Error> {
        let mut s = Space::new(total).ok_or(Error::Corrupt)?;
        if free > s.free {
            return Err(Error::Corrupt);
        }
        s.free = free;
        let top = s.ptrs.len() - 1;
        s.ptrs[top][0] = root;
        for k in (1..=top).rev() {
            for j in 0..s.ptrs[k].len() {
                let ptr = s.ptrs[k][j];
                if ptr.is_null() {
                    continue;
                }
                s.check(k, j, &ptr)?;
                let page = dev.read(&ptr)?;
                for (n, below) in s.ptrs[k - 1].iter_mut().skip(j * FAN).take(FAN).enumerate() {
                    *below = Ptr::decode(&page[n * Ptr::LEN..]);
                }
            }
        }
        if !root.is_null() {
            s.check(top, 0, &root)?;
        }
        Ok(s)
    }

    /// A pointer to block `i` of level `k` points at one of its two places.
    fn check(&self, k: usize, i: usize, ptr: &Ptr) -> Result<(), Error> {
        let first = self.base[k] + 2 * i as u64;
        if ptr.addr == first || ptr.addr == first + 1 { Ok(()) } else { Err(Error::Corrupt) }
    }

    pub fn free(&self) -> u64 {
        self.free
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    fn words<D: Disk>(&mut self, dev: &mut Dev<D>, i: usize) -> Result<&mut Words, Error> {
        if self.bits[i].is_none() {
            let mut words = Box::new([0u64; BLOCK / 8]);
            let ptr = self.ptrs[0][i];
            if !ptr.is_null() {
                self.check(0, i, &ptr)?;
                let page = dev.read(&ptr)?;
                for (w, b) in words.iter_mut().zip(page.as_chunks::<8>().0) {
                    *w = u64::from_le_bytes(*b);
                }
            }
            self.bits[i] = Some(words);
        }
        Ok(self.bits[i].as_mut().expect("just loaded"))
    }

    /// Take a free block.
    pub fn alloc<D: Disk>(&mut self, dev: &mut Dev<D>) -> Result<u64, Error> {
        if self.free == 0 {
            return Err(Error::NoSpace);
        }
        let mut at = self.cursor.clamp(self.start, self.total - 1);
        // From the cursor to the end, then from the start to the cursor.
        for (from, to) in [(at, self.total), (self.start, at)] {
            at = from;
            while at < to {
                let i = (at / COVER) as usize;
                let w = ((at % COVER) / 64) as usize;
                let words = self.words(dev, i)?;
                // The word with the bits below `at` taken as in use.
                let busy = words[w] | ((1u64 << (at % 64)) - 1);
                if busy != u64::MAX {
                    let bit = busy.trailing_ones() as u64;
                    let found = at - at % 64 + bit;
                    if found >= to {
                        break;
                    }
                    words[w] |= 1 << bit;
                    self.dirty.insert(i as u32);
                    self.free -= 1;
                    self.cursor = found + 1;
                    return Ok(found);
                }
                at = at - at % 64 + 64;
            }
        }
        // The count said there was one: it and the bitmap disagree.
        Err(Error::Corrupt)
    }

    fn bit<D: Disk>(&mut self, dev: &mut Dev<D>, addr: u64, to: bool) -> Result<(), Error> {
        if addr < self.start || addr >= self.total {
            return Err(Error::Corrupt);
        }
        let i = (addr / COVER) as usize;
        let w = ((addr % COVER) / 64) as usize;
        let mask = 1u64 << (addr % 64);
        let words = self.words(dev, i)?;
        // In use twice, or free twice: two things claim one block.
        if (words[w] & mask != 0) == to {
            return Err(Error::Corrupt);
        }
        words[w] ^= mask;
        self.dirty.insert(i as u32);
        if to {
            self.free = self.free.checked_sub(1).ok_or(Error::Corrupt)?;
        } else {
            self.free += 1;
        }
        Ok(())
    }

    /// Note a free block as in use: what the log says was allocated.
    pub fn mark<D: Disk>(&mut self, dev: &mut Dev<D>, addr: u64) -> Result<(), Error> {
        self.bit(dev, addr, true)
    }

    /// Give a block back.
    pub fn release<D: Disk>(&mut self, dev: &mut Dev<D>, addr: u64) -> Result<(), Error> {
        self.bit(dev, addr, false)
    }

    /// Write what changed since the last call, each block to the place its
    /// current version is not in, and return the pointer for the
    /// superblock.
    pub fn persist<D: Disk>(&mut self, dev: &mut Dev<D>, txg: u64) -> Result<Ptr, Error> {
        let mut dirty: Vec<usize> = core::mem::take(&mut self.dirty).into_iter().map(|i| i as usize).collect();
        for k in 0..self.ptrs.len() {
            let mut above = Vec::new();
            for &i in &dirty {
                let mut page = crate::zeroed();
                if k == 0 {
                    let words = self.bits[i].as_ref().expect("a changed block is loaded");
                    for (b, w) in page.as_chunks_mut::<8>().0.iter_mut().zip(words.iter()) {
                        *b = w.to_le_bytes();
                    }
                } else {
                    for (n, ptr) in self.ptrs[k - 1].iter().skip(i * FAN).take(FAN).enumerate() {
                        ptr.encode(&mut page[n * Ptr::LEN..]);
                    }
                }
                let first = self.base[k] + 2 * i as u64;
                let addr = if self.ptrs[k][i].addr == first { first + 1 } else { first };
                self.ptrs[k][i] = dev.write(addr, txg, &mut page)?;
                if above.last() != Some(&(i / FAN)) {
                    above.push(i / FAN);
                }
            }
            dirty = above;
        }
        Ok(self.ptrs[self.ptrs.len() - 1][0])
    }
}

impl Space {
    /// Whether block `addr` is in use.
    pub fn used<D: Disk>(&mut self, dev: &mut Dev<D>, addr: u64) -> Result<bool, Error> {
        if addr < self.start || addr >= self.total {
            return Err(Error::Corrupt);
        }
        let words = self.words(dev, (addr / COVER) as usize)?;
        Ok(words[((addr % COVER) / 64) as usize] & 1 << (addr % 64) != 0)
    }

    /// Blocks that hold data, in use or not.
    pub fn capacity(&self) -> u64 {
        self.total - self.start
    }
}
