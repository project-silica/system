extern crate std;
use super::*;
use std::collections::HashMap;

pub(super) struct Untyped {
    pub(super) base: u64,
    pub(super) bits: u8,
    pub(super) parent: Option<u64>,
    pub(super) watermark: u64,
    pub(super) children: usize,
}

#[derive(Default)]
pub(crate) struct Kernel {
    pub(super) slots: HashMap<u64, Untyped>,
    next: u64,
    pub(super) carves: usize,
    pub(super) tables: usize,
}

impl Kernel {
    pub(crate) fn source(&mut self, base: u64, bits: u8) -> u64 {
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
