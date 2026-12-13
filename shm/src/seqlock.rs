//! Lock-free single-writer seqlock slot in shared [`Mmio`] memory.
//!
//! Used for level-triggered state published from one process to another
//! (such as a window's latest `Configure` state inside a surface's 4 KiB
//! event ring page) so level-triggered state can never be lost to ring overflow.
//!
//! **Trust:** Neither side trusts the other. A hostile writer that leaves `seq`
//! odd or mutates continuously causes [`SeqSlotReader::read`] to return `None`
//! after a bounded number of attempts rather than spinning forever.

use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::mmio::Mmio;

/// Maximum reader retries before reporting an inconsistent / hostile writer.
const MAX_READ_TRIES: usize = 64;

/// Byte length of a seqlock slot carrying `WORDS` 32-bit payload words (`seq` + payload).
pub const fn slot_bytes(words: usize) -> usize {
    (1 + words) * 4
}

fn atomic_u32_at(region: &Mmio, offset: usize) -> &AtomicU32 {
    debug_assert!(offset.is_multiple_of(4) && offset + 4 <= region.len());
    // SAFETY: `offset` is 4-byte aligned and bounds-checked inside `region`, which
    // its `Mmio` promises is valid mapped shared memory for the lifetime of access.
    #[allow(unsafe_code)]
    unsafe {
        AtomicU32::from_ptr((region.addr() + offset) as *mut u32)
    }
}

/// Single-writer handle to a seqlock state slot inside a shared `Mmio` region.
#[derive(Debug)]
pub struct SeqSlotWriter<const WORDS: usize> {
    region: Mmio,
    offset: usize,
    seq: u32,
}

impl<const WORDS: usize> SeqSlotWriter<WORDS> {
    /// Bind a writer at byte `offset` inside `region` (4-byte aligned, fits `(1 + WORDS) * 4` bytes).
    pub fn new(region: Mmio, offset: usize) -> Option<Self> {
        let len = slot_bytes(WORDS);
        if !offset.is_multiple_of(4) || !region.addr().is_multiple_of(4) || offset.checked_add(len)? > region.len() {
            return None;
        }
        // Start from an even sequence counter >= existing even value.
        let cur = atomic_u32_at(&region, offset).load(Ordering::Relaxed);
        let seq = (cur + 1) & !1;
        atomic_u32_at(&region, offset).store(seq, Ordering::Release);
        Some(Self { region, offset, seq })
    }

    /// Publish a fresh snapshot of `words` atomically under the seqlock.
    pub fn write(&mut self, words: &[u32; WORDS]) {
        let odd = self.seq.wrapping_add(1);
        let even = self.seq.wrapping_add(2);
        let seq_atom = atomic_u32_at(&self.region, self.offset);
        seq_atom.store(odd, Ordering::Relaxed);
        fence(Ordering::Release);
        for (i, &w) in words.iter().enumerate() {
            atomic_u32_at(&self.region, self.offset + (i + 1) * 4).store(w, Ordering::Relaxed);
        }
        seq_atom.store(even, Ordering::Release);
        self.seq = even;
    }
}

/// Reader handle to a seqlock state slot inside a shared `Mmio` region.
#[derive(Debug)]
pub struct SeqSlotReader<const WORDS: usize> {
    region: Mmio,
    offset: usize,
}

impl<const WORDS: usize> SeqSlotReader<WORDS> {
    /// Bind a reader at byte `offset` inside `region`.
    pub fn new(region: Mmio, offset: usize) -> Option<Self> {
        let len = slot_bytes(WORDS);
        if !offset.is_multiple_of(4) || !region.addr().is_multiple_of(4) || offset.checked_add(len)? > region.len() {
            return None;
        }
        Some(Self { region, offset })
    }

    /// Read a consistent snapshot of `WORDS`, returning `(seq, words)` or `None` if
    /// no state has been written yet (`seq == 0`) or a hostile writer kept mutating.
    pub fn read(&self) -> Option<(u32, [u32; WORDS])> {
        let seq_atom = atomic_u32_at(&self.region, self.offset);
        for _ in 0..MAX_READ_TRIES {
            let s1 = seq_atom.load(Ordering::Acquire);
            if s1 == 0 {
                return None;
            }
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let mut out = [0u32; WORDS];
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = atomic_u32_at(&self.region, self.offset + (i + 1) * 4).load(Ordering::Relaxed);
            }
            fence(Ordering::Acquire);
            let s2 = seq_atom.load(Ordering::Relaxed);
            if s1 == s2 {
                return Some((s1, out));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn seqlock_roundtrip_and_hostile_odd_bounded() {
        let mut backing = vec![0u64; 16];
        let addr = backing.as_mut_ptr() as usize;
        let len = backing.len() * 8;
        // SAFETY: `backing` is live for the duration of this test and 8-byte aligned.
        #[allow(unsafe_code)]
        let mmio = unsafe { Mmio::new(addr, len) };
        let mut w = SeqSlotWriter::<8>::new(mmio, 0).unwrap();
        let r = SeqSlotReader::<8>::new(mmio, 0).unwrap();

        assert_eq!(r.read(), None, "unwritten seq 0 yields None");
        let v1 = [1, 2, 3, 4, 5, 6, 7, 8];
        w.write(&v1);
        assert_eq!(r.read(), Some((2, v1)));

        let v2 = [1280, 800, 0x15, 42, 0, 200, 3, 0];
        w.write(&v2);
        assert_eq!(r.read(), Some((4, v2)));

        // Hostile writer stuck on odd seq returns None without spinning forever.
        atomic_u32_at(&mmio, 0).store(5, Ordering::Release);
        assert_eq!(r.read(), None);
    }
}
