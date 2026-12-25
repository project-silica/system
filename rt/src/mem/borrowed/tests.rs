extern crate std;
use super::super::blocks::fake;
use super::*;
use std::sync::Mutex;
use std::vec::Vec;

#[derive(Default)]
struct Bank {
    kernel: Mutex<fake::Kernel>,
    out: Mutex<Vec<(u64, u8)>>,
    left: Mutex<u64>,
    asked: Mutex<Vec<u8>>,
}

impl Bank {
    fn with(bytes: u64) -> Bank {
        Bank { left: Mutex::new(bytes), ..Bank::default() }
    }

    fn out(&self) -> usize {
        self.out.lock().unwrap().len()
    }
}

impl Lender for Bank {
    fn lend(&self, bits: u8) -> Option<([Cap; 2], u64)> {
        self.asked.lock().unwrap().push(bits);
        let mut left = self.left.lock().unwrap();
        *left = left.checked_sub(1 << bits)?;
        let halves = [0, 1 << (bits - 1)].map(|base| self.kernel.lock().unwrap().source(base, bits - 1));
        self.out.lock().unwrap().push((halves[0], bits));
        Some((halves.map(Cap), halves[0]))
    }

    fn take_back(&self, loan: u64) {
        let mut out = self.out.lock().unwrap();
        let at = out.iter().position(|l| l.0 == loan).expect("a loan given back twice");
        *self.left.lock().unwrap() += 1 << out.remove(at).1;
    }
}

struct Shared<'a>(&'a Bank);

impl Ops for Shared<'_> {
    const TABLES: bool = false;

    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
        self.0.kernel.lock().unwrap().carve(parent, bits)
    }
    fn delete(&mut self, slot: u64) {
        self.0.kernel.lock().unwrap().delete(slot);
    }
    fn table(&mut self, _block: u64, _bits: u8) -> Option<Table> {
        None
    }
    fn drop_table(&mut self, table: Table) -> u64 {
        table.block
    }
}

#[test]
fn a_loan_goes_back_when_its_last_block_does() {
    let bank = Bank::with(1 << 30);
    let (mut ops, mut loans) = (Shared(&bank), Loans::new());
    let first = loans.alloc(&mut ops, &bank, 16).expect("a loan");
    assert_eq!(first.1, LEAST_BITS, "a small frame takes the least block, so that the records suffice");
    let more: Vec<_> = (0..3).map(|_| loans.alloc(&mut ops, &bank, 21).expect("more")).collect();
    assert_eq!(bank.out(), 2, "loans of 4 and 8 MiB hold four blocks");
    for (block, _) in more {
        loans.free(&mut ops, &bank, block);
    }
    assert_eq!(bank.out(), 1, "only the loan in use is kept");
    loans.free(&mut ops, &bank, first.0);
    assert_eq!((bank.out(), *bank.left.lock().unwrap()), (0, 1 << 30));
    assert_eq!(loans.blocks.records(), 0);
}

#[test]
fn every_byte_of_every_loan_can_be_used_at_once() {
    let bank = Bank::with(1 << 30);
    let (mut ops, mut loans) = (Shared(&bank), Loans::new());
    let mut held: Vec<_> = core::iter::from_fn(|| loans.alloc(&mut ops, &bank, LEAST_BITS).ok()).collect();
    let lent: u64 = bank.out.lock().unwrap().iter().map(|l| 1 << l.1).sum();
    assert_eq!((bank.out(), (held.len() as u64) << LEAST_BITS), (LOANS, lent));
    assert_eq!(loans.room(), 0);
    let odd: Vec<_> = held.iter().skip(1).step_by(2).copied().collect();
    let even: Vec<_> = held.drain(..).step_by(2).collect();
    for (block, _) in odd.into_iter().chain(even) {
        loans.free(&mut ops, &bank, block);
    }
    assert_eq!((bank.out(), loans.blocks.records()), (0, 0));
}

#[test]
fn a_lender_with_little_left_gives_what_is_needed_and_one_with_nothing_refuses() {
    let bank = Bank::with(12 << 20);
    let (mut ops, mut loans) = (Shared(&bank), Loans::new());
    let held = [21, 21, 22, 22].map(|bits| loans.alloc(&mut ops, &bank, bits).expect("lent"));
    assert_eq!(loans.alloc(&mut ops, &bank, 21), Err(Error::NoMemory));
    assert_eq!(*bank.asked.lock().unwrap(), [22, 23, 24, 22], "once for more than is needed, once for just that");
    assert_eq!(loans.alloc(&mut ops, &bank, MOST_BITS + 1), Err(Error::NoMemory));
    assert_eq!(bank.asked.lock().unwrap().len(), 4, "what no loan can hold is not asked for");
    for (block, _) in held {
        loans.free(&mut ops, &bank, block);
    }
    assert_eq!(bank.out(), 0);
}
