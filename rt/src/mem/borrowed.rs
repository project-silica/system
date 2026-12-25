use super::blocks::{Blocks, Ops, Table};
use super::{Kernel, Object};
use crate::lock::Lock;
use crate::sys::{self, Cap, Error, ObjectType};

const LOANS: usize = 8;
const LEAST_BITS: u8 = 21;
const MOST_BITS: u8 = 24;

pub trait Lender: Sync {
    fn lend(&self, bits: u8) -> Option<([Cap; 2], u64)>;
    fn take_back(&self, loan: u64);
}

struct Carver;

impl Ops for Carver {
    const TABLES: bool = false;

    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
        Kernel.carve(parent, bits)
    }

    fn delete(&mut self, slot: u64) {
        Kernel.delete(slot);
    }

    fn table(&mut self, _block: u64, _bits: u8) -> Option<Table> {
        None
    }

    fn drop_table(&mut self, table: Table) -> u64 {
        table.block
    }
}

pub(super) struct Loans {
    blocks: Blocks,
    held: [Option<([u64; 2], u64)>; LOANS],
}

impl Loans {
    pub(super) const fn new() -> Loans {
        Loans { blocks: Blocks::new(), held: [None; LOANS] }
    }

    pub(super) fn alloc(&mut self, ops: &mut impl Ops, lender: &dyn Lender, bits: u8) -> Result<(u64, u8), Error> {
        let bits = bits.max(LEAST_BITS);
        if bits > MOST_BITS {
            return Err(Error::NoMemory);
        }
        let taken = self.held.iter().flatten().count();
        if taken > 0
            && let Ok(block) = self.blocks.alloc(ops, bits)
        {
            return Ok((block, bits));
        }
        let room = self.held.iter().position(Option::is_none).ok_or(Error::NoMemory)?;
        let wanted = (LEAST_BITS + taken as u8).clamp(bits, MOST_BITS);
        let lent = [wanted, bits].into_iter().take(1 + usize::from(wanted > bits)).find_map(|half| Some((lender.lend(half + 1)?, half)));
        let ((halves, loan), half) = lent.ok_or(Error::NoMemory)?;
        let halves = halves.map(|h| h.0);
        for h in halves {
            self.blocks.add_source(ops, h, half);
        }
        self.held[room] = Some((halves, loan));
        let block = self.blocks.alloc(ops, bits);
        if block.is_err() {
            self.settle(ops, lender);
        }
        block.map(|b| (b, bits))
    }

    pub(super) fn free(&mut self, ops: &mut impl Ops, lender: &dyn Lender, block: u64) {
        self.blocks.free(block);
        self.settle(ops, lender);
    }

    fn settle(&mut self, ops: &mut impl Ops, lender: &dyn Lender) {
        self.blocks.merge(ops);
        for held in &mut self.held {
            if let Some((halves, loan)) = *held
                && self.blocks.remove_sources(halves)
            {
                *held = None;
                halves.into_iter().for_each(|h| ops.delete(h));
                lender.take_back(loan);
            }
        }
    }

    pub(super) fn room(&self) -> u64 {
        self.blocks.available() + ((self.held.iter().filter(|h| h.is_none()).count() as u64) << (MOST_BITS + 1))
    }
}

pub struct Borrowed<L> {
    lender: L,
    loans: Lock<Loans>,
}

pub(super) trait Elastic: Sync {
    fn frame(&self, bits: u8) -> Result<Object, Error>;
    fn give_back(&self, block: Cap);
    fn room(&self) -> u64;
}

impl<L: Lender> Borrowed<L> {
    pub const fn new(lender: L) -> Borrowed<L> {
        Borrowed { lender, loans: Lock::new(Loans::new()) }
    }

    pub fn lender(&self) -> &L {
        &self.lender
    }

    pub fn install(&'static self) -> Result<(), Error> {
        self.loans.prepare()?;
        super::ELASTIC.with(|e| *e = Some(self));
        Ok(())
    }
}

impl<L: Lender> Elastic for Borrowed<L> {
    fn frame(&self, bits: u8) -> Result<Object, Error> {
        let (block, block_bits) = self.loans.with(|l| l.alloc(&mut Carver, &self.lender, bits))?;
        let made = crate::ipc::free_slot().ok_or(Error::NoMemory).and_then(|slot| {
            sys::retype(Cap(block), ObjectType::Frame, bits, crate::slots::SPACE, slot, 1)
                .map(|()| slot)
                .inspect_err(|_| crate::ipc::release_slot(slot))
        });
        match made {
            Ok(slot) => Ok(Object { cap: Cap(slot), block: Cap(block), bits: block_bits, borrowed: true }),
            Err(e) => {
                self.give_back(Cap(block));
                Err(e)
            }
        }
    }

    fn give_back(&self, block: Cap) {
        self.loans.with(|l| l.free(&mut Carver, &self.lender, block.0));
    }

    fn room(&self) -> u64 {
        self.loans.with(|l| l.room())
    }
}

#[cfg(test)]
mod tests;
