//! Zero-heap coalescing virtual address interval allocator (`VaPool`).
//!
//! Used by [`super::reserve`], [`super::unreserve`], and [`super::Lent`] so
//! long-running Silica processes and services recycle freed VA ranges across
//! `USER_TOP` without heap recursion or bump-only exhaustion.

/// Page granularity for all VA reservations.
const PAGE: u64 = 4096;

/// Maximum disjoint free intervals tracked before dropping the highest
/// fragment; coalescing keeps the active count small in practice.
const MAX_FREE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Interval {
    start: u64,
    end: u64,
}

impl Interval {
    const EMPTY: Self = Self { start: 0, end: 0 };
}

/// Coalescing first-fit free-list interval allocator over `[base, end)`.
/// Zero-initialized so static pools live strictly in `.bss` (`0` bytes in `.data`),
/// and non-generic so all pools share one compiled copy of `alloc`/`free`/`insert`.
pub(crate) struct VaPool {
    bump: u64,
    free: [Interval; MAX_FREE],
    nfree: usize,
}

impl VaPool {
    pub(crate) const fn new() -> Self {
        Self { bump: 0, free: [Interval::EMPTY; MAX_FREE], nfree: 0 }
    }

    /// Reserve `bytes` aligned to `align` (a power of two, clamped to >= 4 KiB).
    #[inline(never)]
    pub(crate) fn alloc(&mut self, base: u64, end: u64, bytes: u64, align: u64) -> Option<u64> {
        if self.bump == 0 {
            self.bump = base;
        }
        let size = bytes.max(PAGE).checked_add(PAGE - 1)? & !(PAGE - 1);
        let align = align.max(PAGE);
        if !align.is_power_of_two() {
            return None;
        }
        let mask = align - 1;
        let n = self.nfree.min(MAX_FREE);

        for (i, &iv) in self.free[..n].iter().enumerate() {
            let aligned = iv.start.checked_add(mask)? & !mask;
            let alloc_end = aligned.checked_add(size)?;
            if alloc_end <= iv.end {
                self.free.copy_within(i.wrapping_add(1)..n, i);
                self.nfree = n.wrapping_sub(1);
                self.insert(iv.start, aligned);
                self.insert(alloc_end, iv.end);
                return Some(aligned);
            }
        }

        let aligned = self.bump.checked_add(mask)? & !mask;
        let alloc_end = aligned.checked_add(size)?;
        if alloc_end > end {
            return None;
        }
        let old = self.bump;
        self.bump = alloc_end;
        self.insert(old, aligned);
        Some(aligned)
    }

    /// Return `[addr, addr + bytes)` back to the pool, coalescing with
    /// adjacent free intervals and retracting `bump` when the tail frees.
    #[inline(never)]
    pub(crate) fn free(&mut self, base: u64, addr: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let Some(size) = bytes.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1)) else {
            return;
        };
        let start = addr & !(PAGE - 1);
        let Some(end) = start.checked_add(size) else {
            return;
        };
        if start < base || end > self.bump {
            return;
        }
        self.insert(start, end);
        while let Some(last) = self.nfree.checked_sub(1).and_then(|i| self.free.get(i)) {
            if last.end != self.bump {
                break;
            }
            self.bump = last.start;
            self.nfree = self.nfree.wrapping_sub(1);
        }
    }

    #[inline(never)]
    fn insert(&mut self, mut start: u64, mut end: u64) {
        if end <= start {
            return;
        }
        let n = self.nfree.min(MAX_FREE);
        let slice = &self.free[..n];
        let lo = slice.iter().take_while(|iv| iv.end < start).count();
        let mut hi = lo;
        for iv in &slice[lo..] {
            if iv.start > end {
                break;
            }
            start = start.min(iv.start);
            end = end.max(iv.end);
            hi = hi.wrapping_add(1);
        }
        let merged = Interval { start, end };
        if hi > lo {
            self.free[lo] = merged;
            self.free.copy_within(hi..n, lo.wrapping_add(1));
            self.nfree = n.wrapping_sub(hi.wrapping_sub(lo).wrapping_sub(1));
        } else {
            let keep = n.min(MAX_FREE - 1);
            if lo > keep {
                return;
            }
            self.free.copy_within(lo..keep, lo.wrapping_add(1));
            self.free[lo] = merged;
            self.nfree = keep.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disjoint_insert_before_multiple_free_intervals_preserves_all() {
        let mut p = VaPool::new();
        let (b0, e0) = (0x1000_0000, 0x1010_0000);
        let a = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let _b = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let c = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let _d = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let e = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let _f = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        // Free c and e first (nfree = 2), then insert disjoint a BEFORE both.
        p.free(b0, c, 0x1000);
        p.free(b0, e, 0x1000);
        p.free(b0, a, 0x1000);
        assert_eq!(p.nfree, 3);
        assert_eq!(p.free[0], Interval { start: a, end: a + 0x1000 });
        assert_eq!(p.free[1], Interval { start: c, end: c + 0x1000 });
        assert_eq!(p.free[2], Interval { start: e, end: e + 0x1000 });
        // Re-allocating must return 3 distinct addresses: a, c, e.
        let r1 = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let r2 = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        let r3 = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        assert_eq!((r1, r2, r3), (a, c, e));
    }

    #[test]
    fn coalesces_adjacent_frees_and_reuses_at_different_sizes() {
        let mut p = VaPool::new();
        let (b0, e0) = (0x1000_0000, 0x1010_0000); // 1 MiB
        let a = p.alloc(b0, e0, 0x40000, 0x1000).unwrap();
        let b = p.alloc(b0, e0, 0x40000, 0x1000).unwrap();
        let c = p.alloc(b0, e0, 0x40000, 0x1000).unwrap();
        let d = p.alloc(b0, e0, 0x40000, 0x1000).unwrap();
        assert!(p.alloc(b0, e0, 0x1000, 0x1000).is_none(), "pool exhausted");

        p.free(b0, c, 0x40000);
        p.free(b0, b, 0x40000);
        let big = p.alloc(b0, e0, 0x80000, 0x1000).expect("coalesced 512 KiB range");
        assert_eq!(big, b);

        p.free(b0, a, 0x40000);
        p.free(b0, big, 0x80000);
        p.free(b0, d, 0x40000);
        assert_eq!(p.nfree, 0);
        assert_eq!(p.bump, 0x1000_0000);
        let full = p.alloc(b0, e0, 0x100000, 0x100000).expect("full 1 MiB re-alloc");
        assert_eq!(full, 0x1000_0000);
    }

    #[test]
    fn preserves_alignment_padding_for_smaller_allocations() {
        let mut p = VaPool::new();
        let (b0, e0) = (0x1000_0000, 0x1040_0000);
        let a = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        assert_eq!(a, 0x1000_0000);
        let b = p.alloc(b0, e0, 0x20_0000, 0x20_0000).unwrap();
        assert_eq!(b, 0x1020_0000);
        let c = p.alloc(b0, e0, 0x1000, 0x1000).unwrap();
        assert_eq!(c, 0x1000_1000);
    }

    #[test]
    fn repeated_mixed_size_churn_never_exhausts() {
        let mut p = VaPool::new();
        let (b0, e0) = (0x80_0000_0000, 0x80_0100_0000); // 16 MiB
        for _ in 0..5000 {
            let x = p.alloc(b0, e0, 0x40_0000, 0x20_0000).expect("4 MiB");
            let y = p.alloc(b0, e0, 0x10_0000, 0x1000).expect("1 MiB");
            let z = p.alloc(b0, e0, 0x2000, 0x1000).expect("8 KiB");
            p.free(b0, y, 0x10_0000);
            p.free(b0, z, 0x2000);
            p.free(b0, x, 0x40_0000);
        }
        assert_eq!(p.bump, 0x80_0000_0000);
        assert_eq!(p.nfree, 0);
    }
}
