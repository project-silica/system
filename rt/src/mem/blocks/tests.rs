//! The tree against a model of the kernel's Untyped rules: children carved
//! upward from a watermark that returns to the start only when an Untyped
//! has no children, a child strictly smaller than its parent, and only an
//! empty Untyped deleted.

extern crate std;
use super::*;
use std::collections::HashMap;
use std::vec::Vec;

struct Untyped {
    base: u64,
    bits: u8,
    parent: Option<u64>,
    watermark: u64,
    children: usize,
}

#[derive(Default)]
struct Kernel {
    slots: HashMap<u64, Untyped>,
    next: u64,
    carves: usize,
    tables: usize,
}

impl Kernel {
    fn source(&mut self, base: u64, bits: u8) -> u64 {
        self.next += 1;
        self.slots.insert(self.next, Untyped { base, bits, parent: None, watermark: 0, children: 0 });
        self.next
    }
}

impl Ops for Kernel {
    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
        let p = self.slots.get_mut(&parent).expect("carving from no Untyped");
        if p.children == 0 {
            p.watermark = 0;
        }
        if bits >= p.bits {
            return Err(Error::NoMemory);
        }
        let size = 1u64 << bits;
        let start = (p.watermark + size - 1) & !(size - 1);
        if start + size > 1 << p.bits {
            return Err(Error::NoMemory);
        }
        p.watermark = start + size;
        p.children += 1;
        let base = p.base + start;
        self.next += 1;
        self.carves += 1;
        self.slots.insert(self.next, Untyped { base, bits, parent: Some(parent), watermark: 0, children: 0 });
        Ok(self.next)
    }

    fn delete(&mut self, slot: u64) {
        let u = self.slots.remove(&slot).expect("deleting no Untyped");
        assert_eq!(u.children, 0, "deleted an Untyped that still had children");
        if let Some(p) = u.parent {
            self.slots.get_mut(&p).unwrap().children -= 1;
        }
    }

    fn table(&mut self, block: u64, bits: u8) -> Option<Table> {
        assert_eq!((self.slots[&block].bits, self.slots[&block].children), (bits, 0), "a table in no empty block");
        self.slots.get_mut(&block).unwrap().children = 1;
        self.tables += 1;
        let records = std::vec![EMPTY; (1 << bits) / size_of::<Record>()];
        Some(Table { records: records.leak(), block, frame: 0 })
    }

    fn drop_table(&mut self, table: Table) -> u64 {
        self.slots.get_mut(&table.block).unwrap().children = 0;
        self.tables -= 1;
        table.block
    }
}

/// Memory given back at one size serves another: a source used up in
/// 64 KiB blocks and given back is one 4 MiB block again, then four of
/// 1 MiB. Before, the freed blocks were kept for 64 KiB requests alone.
#[test]
fn memory_freed_at_one_size_serves_another() {
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    let src = k.source(0, 22);
    assert!(b.add_source(&mut k, src, 22));
    let small: Vec<u64> = core::iter::from_fn(|| b.alloc(&mut k, 16).ok()).collect();
    assert_eq!(small.len(), 64, "a 4 MiB source holds 64 blocks of 64 KiB");
    assert_eq!(b.available(), 0);
    for s in &small {
        assert!(b.free(*s));
    }
    assert_eq!(b.available(), 4 << 20);
    let whole = b.alloc(&mut k, 22).expect("the source whole again");
    assert_eq!(whole, src);
    assert_eq!(b.records(), 1, "every block merged back into the source");
    assert!(b.free(whole));
    let mid: Vec<u64> = (0..4).map(|_| b.alloc(&mut k, 20).expect("1 MiB")).collect();
    assert_eq!(b.alloc(&mut k, 12), Err(Error::NoMemory));
    for s in mid {
        assert!(b.free(s));
    }
    b.merge(&mut k);
    assert_eq!(b.records(), 1);
    assert!(!b.free(999), "a slot never handed out is not taken");
}

/// What a program takes and gives back over and over costs no kernel call but
/// its own: the block is there as it was.
#[test]
fn a_block_given_back_serves_the_next_request_of_its_size_as_it_is() {
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    let src = k.source(0, 24);
    assert!(b.add_source(&mut k, src, 24));
    let first = b.alloc(&mut k, 14).unwrap();
    let (carves, blocks) = (k.carves, k.slots.len());
    for _ in 0..100 {
        assert!(b.free(first));
        assert_eq!(b.alloc(&mut k, 14), Ok(first));
    }
    assert_eq!((k.carves, k.slots.len()), (carves, blocks), "it was merged and split again");
}

/// Random requests and returns at every size: blocks never overlap, every
/// byte is either free or handed out, and when all are back the tree is
/// its sources again.
#[test]
fn random_use_keeps_the_tree_whole() {
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    let mut total = 0u64;
    for (base, bits) in [(0u64, 22u8), (1 << 30, 20), (2 << 30, 24)] {
        let s = k.source(base, bits);
        assert!(b.add_source(&mut k, s, bits));
        total += 1 << bits;
    }
    let mut held: Vec<(u64, u8)> = Vec::new();
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut rand = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..if cfg!(miri) { 300 } else { 20_000 } {
        if rand() % 2 == 0 || held.is_empty() {
            let bits = 12 + (rand() % 12) as u8;
            if let Ok(s) = b.alloc(&mut k, bits) {
                assert_eq!(k.slots[&s].bits, bits);
                held.push((s, bits));
            }
        } else {
            let (s, _) = held.swap_remove((rand() % held.len() as u64) as usize);
            assert!(b.free(s));
        }
        let used: u64 = held.iter().map(|(_, bits)| 1u64 << bits).sum();
        assert_eq!(b.available() + used, total, "every byte free or handed out");
        let mut spans: Vec<(u64, u64)> = held.iter().map(|(s, bits)| (k.slots[s].base, 1u64 << bits)).collect();
        spans.sort();
        assert!(spans.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0), "two blocks overlap");
    }
    for (s, _) in held.drain(..) {
        assert!(b.free(s));
    }
    b.merge(&mut k);
    assert_eq!(b.records(), 3, "the tree is its sources again");
    assert_eq!(b.available(), total);
}

/// A table with no room for a split's two halves refuses the request and
/// leaves the tree as it was.
#[test]
fn no_room_for_records_refuses_without_harm() {
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    for i in 0..FIRST as u64 - 1 {
        let s = k.source(i << 30, 13);
        assert!(b.add_source(&mut k, s, 13));
    }
    let carves = k.carves;
    assert_eq!(b.alloc(&mut k, 12), Err(Error::NoMemory));
    assert_eq!(k.carves, carves, "nothing was carved");
    assert_eq!(b.alloc(&mut k, 13).map(|s| k.slots[&s].bits), Ok(13), "a whole source still is");
}

struct FailingKernel {
    inner: Kernel,
    carves_left: usize,
}

impl Ops for FailingKernel {
    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
        if self.carves_left == 0 {
            return Err(Error::NoMemory);
        }
        self.carves_left -= 1;
        self.inner.carve(parent, bits)
    }

    fn delete(&mut self, slot: u64) {
        self.inner.delete(slot);
    }

    fn table(&mut self, block: u64, bits: u8) -> Option<Table> {
        self.inner.table(block, bits)
    }

    fn drop_table(&mut self, table: Table) -> u64 {
        self.inner.drop_table(table)
    }
}

/// As many blocks as the memory holds, not as a table made beforehand has
/// room for: 64 MiB in pages. (A browser had 1,000 blocks and 750 MiB free,
/// and was refused a page.)
#[test]
fn blocks_are_limited_by_memory_alone() {
    let bits = if cfg!(miri) { 24 } else { 26 };
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    let src = k.source(0, bits);
    assert!(b.add_source(&mut k, src, bits));
    let mut held: Vec<u64> = core::iter::from_fn(|| b.alloc(&mut k, 12).ok()).collect();
    assert_eq!(b.available(), 0, "every page was given");
    assert_eq!(k.tables, 1, "one table, the last");
    let table = b.len() * size_of::<Record>();
    assert_eq!((held.len() << 12) + table, 1 << bits, "all but the table is the program's");
    assert!(table < 1 << (bits - 5), "a page's records take less than a 32nd of it");
    // Given back in another order than they were taken.
    let half = held.split_off(held.len() / 2);
    for s in half.into_iter().chain(held.into_iter().rev()) {
        assert!(b.free(s));
    }
    assert_eq!(b.available() as usize + table, 1 << bits);
}

/// A table that cannot be had (no memory for it) leaves the tree as it was,
/// and the blocks the records still hold are given.
#[test]
fn a_table_refused_leaves_the_tree_whole() {
    struct NoTables(Kernel);
    impl Ops for NoTables {
        fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
            self.0.carve(parent, bits)
        }
        fn delete(&mut self, slot: u64) {
            self.0.delete(slot);
        }
        fn table(&mut self, _: u64, _: u8) -> Option<Table> {
            None
        }
        fn drop_table(&mut self, _: Table) -> u64 {
            unreachable!("no table was made")
        }
    }
    let mut k = NoTables(Kernel::default());
    let mut b = Blocks::new();
    let src = k.0.source(0, 24);
    assert!(b.add_source(&mut k, src, 24));
    let held: Vec<u64> = core::iter::from_fn(|| b.alloc(&mut k, 12).ok()).collect();
    assert!(held.len() > FIRST / 3, "{} blocks", held.len());
    for s in held {
        assert!(b.free(s));
    }
    b.merge(&mut k);
    assert_eq!((b.records(), b.available()), (1, 1 << 24));
}

/// A carve failure partway down a multi-level split rolls back every split
/// level cleanly, leaving the original source whole with no leaked nodes or
/// kernel Untyped children.
#[test]
fn mid_split_carve_failure_rolls_back_cleanly() {
    for carves_left in 0..8 {
        let mut fk = FailingKernel { inner: Kernel::default(), carves_left };
        let mut b = Blocks::new();
        let src = fk.inner.source(0, 16);
        assert!(b.add_source(&mut fk, src, 16));
        assert_eq!(b.alloc(&mut fk, 12), Err(Error::NoMemory), "carves_left={carves_left}");
        assert_eq!(b.records(), 1, "carves_left={carves_left}: all split records coalesced");
        assert_eq!(b.available(), 1 << 16, "carves_left={carves_left}: no bytes lost");
        assert_eq!(fk.inner.slots.len(), 1, "carves_left={carves_left}: no kernel Untypeds leaked");
        assert_eq!(b.alloc(&mut fk.inner, 16), Ok(src), "carves_left={carves_left}: source still whole");
    }
}

/// Upfront record check rejects a multi-level split before any carve when
/// the table has enough room for one level (2 records) but not all levels.
#[test]
fn upfront_record_check_prevents_partial_split() {
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    for i in 0..FIRST as u64 - 4 {
        let s = k.source(i << 30, 12);
        assert!(b.add_source(&mut k, s, 12));
        assert!(b.alloc(&mut k, 12).is_ok());
    }
    // 1 free 14-bit source + 3 unused records (needs 4 records to split 14 -> 12).
    let src = k.source((FIRST as u64) << 30, 14);
    assert!(b.add_source(&mut k, src, 14));
    let before = k.carves;
    assert_eq!(b.alloc(&mut k, 12), Err(Error::NoMemory));
    assert_eq!(k.carves, before, "no carve started when full split cannot fit");
    assert_eq!(b.records(), FIRST - 3);
}

#[test]
fn independent_sources_coalesce_without_crossing_ownership_boundaries() {
    let mut k = Kernel::default();
    let mut b = Blocks::new();
    let boot = k.source(0, 16);
    assert!(b.add_source(&mut k, boot, 16));
    let a = b.alloc(&mut k, 16).unwrap();
    let second = k.source(1 << 16, 16);
    assert!(b.add_source(&mut k, second, 16));
    let c1 = b.alloc(&mut k, 15).unwrap();
    let c2 = b.alloc(&mut k, 15).unwrap();
    assert!(b.free(c1));
    assert!(b.free(a));
    assert_eq!(b.available(), (1 << 16) + (1 << 15));
    assert!(b.free(c2));
    assert_eq!(b.available(), 1 << 17);
    assert_eq!(b.alloc(&mut k, 17), Err(Error::NoMemory));
    assert_eq!(b.alloc(&mut k, 16), Ok(second));
    assert_eq!(b.alloc(&mut k, 16), Ok(boot));
}
