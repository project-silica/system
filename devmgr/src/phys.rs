use libsys::{self as sys, Cap, Error, ObjectType};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{free_slot, release_slot};
use silica_rt::slots;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Whole,
    Halved,
    Frame,
    Handed,
}

#[derive(Clone, Copy)]
struct Piece {
    base: u64,
    bits: u8,
    cap: Cap,
    untyped: Cap,
    kind: Kind,
}

pub struct DeviceMemory {
    pieces: Vec<Piece>,
}

fn split(whole: Cap, bits: u8) -> Result<[Cap; 2], Error> {
    let low = free_slot().ok_or(Error::NoMemory)?;
    let Some(high) = free_slot() else {
        release_slot(low);
        return Err(Error::NoMemory);
    };
    let half = |slot| sys::retype(whole, ObjectType::Untyped, bits - 1, slots::SPACE, slot, 1);
    if let Err(e) = half(low).and_then(|()| half(high)) {
        #[allow(unsafe_code)]
        let _ = unsafe { sys::cap_revoke(whole) };
        release_slot(low);
        release_slot(high);
        return Err(e);
    }
    Ok([Cap(low), Cap(high)])
}

impl DeviceMemory {
    pub fn new() -> DeviceMemory {
        DeviceMemory { pieces: Vec::new() }
    }

    fn halve(&mut self, i: usize) -> Result<(), Error> {
        self.pieces.try_reserve(2).map_err(|_| Error::NoMemory)?;
        let p = self.pieces[i];
        let bits = p.bits - 1;
        for (half, cap) in (0u64..).zip(split(p.cap, p.bits)?) {
            self.pieces.push(Piece { base: p.base + (half << bits), bits, cap, untyped: cap, kind: Kind::Whole });
        }
        self.pieces[i].kind = Kind::Halved;
        Ok(())
    }

    pub fn add(&mut self, base: u64, bits: u8, cap: Cap) {
        self.pieces.push(Piece { base, bits, cap, untyped: cap, kind: Kind::Whole });
    }

    pub fn frame(&mut self, base: u64, bits: u8) -> Result<Cap, Error> {
        if !(12..=46).contains(&bits) || base & ((1 << bits) - 1) != 0 {
            return Err(Error::BadArg);
        }
        let Some(end) = base.checked_add(1u64 << bits) else {
            return Err(Error::BadArg);
        };
        loop {
            let covers =
                |p: &Piece| p.kind != Kind::Halved && p.base <= base && p.base.checked_add(1u64 << p.bits).is_some_and(|pe| end <= pe);
            let i = self.pieces.iter().position(covers).ok_or(Error::BadArg)?;
            let p = self.pieces[i];
            match p.kind {
                Kind::Frame if p.bits == bits => return Ok(p.cap),
                Kind::Frame | Kind::Handed => return Err(Error::InUse),
                Kind::Whole if p.bits == bits => {
                    let slot = free_slot().ok_or(Error::NoMemory)?;
                    sys::retype(p.cap, ObjectType::Frame, bits, slots::SPACE, slot, 1).inspect_err(|_| release_slot(slot))?;
                    self.pieces[i] = Piece { cap: Cap(slot), untyped: p.cap, kind: Kind::Frame, ..p };
                    return Ok(Cap(slot));
                }
                _ => {
                    self.halve(i)?;
                }
            }
        }
    }

    #[allow(unsafe_code)]
    pub unsafe fn halves(&mut self, base: u64, bits: u8) -> Result<[Cap; 2], Error> {
        if !(13..=46).contains(&bits) || base & ((1 << bits) - 1) != 0 {
            return Err(Error::BadArg);
        }
        let Some(end) = base.checked_add(1u64 << bits) else {
            return Err(Error::BadArg);
        };
        loop {
            let covers =
                |p: &Piece| p.kind != Kind::Halved && p.base <= base && p.base.checked_add(1u64 << p.bits).is_some_and(|pe| end <= pe);
            let i = self.pieces.iter().position(covers).ok_or(Error::BadArg)?;
            let p = self.pieces[i];
            match p.kind {
                Kind::Handed if p.bits == bits => {
                    unsafe { sys::cap_revoke(p.cap) }?;
                    return split(p.cap, bits);
                }
                Kind::Frame | Kind::Handed => return Err(Error::InUse),
                Kind::Whole if p.bits == bits => {
                    let halves = split(p.cap, bits)?;
                    self.pieces[i].kind = Kind::Handed;
                    return Ok(halves);
                }
                _ => {
                    self.halve(i)?;
                }
            }
        }
    }

    #[allow(unsafe_code)]
    pub unsafe fn release(&mut self, base: u64, bits: u8) {
        let Some(i) = self.pieces.iter().position(|p| matches!(p.kind, Kind::Frame | Kind::Handed) && p.base == base && p.bits == bits)
        else {
            return;
        };
        let p = self.pieces[i];
        if unsafe { sys::cap_revoke(p.untyped) }.is_err() {
            return;
        }
        if p.kind == Kind::Frame {
            release_slot(p.cap.0);
        }
        self.pieces[i] = Piece { cap: p.untyped, kind: Kind::Whole, ..p };
        let (mut base, mut bits) = (p.base, p.bits);
        loop {
            let parent_base = base & !((1u64 << (bits + 1)) - 1);
            let Some(pi) = self.pieces.iter().position(|q| q.kind == Kind::Halved && q.base == parent_base && q.bits == bits + 1) else {
                return;
            };
            let half = |b: u64| self.pieces.iter().position(|q| q.kind == Kind::Whole && q.base == b && q.bits == bits);
            let (Some(lo), Some(hi)) = (half(parent_base), half(parent_base + (1 << bits))) else { return };
            let parent = self.pieces[pi];
            if unsafe { sys::cap_revoke(parent.cap) }.is_err() {
                return;
            }
            let (lo_cap, hi_cap) = (self.pieces[lo].cap, self.pieces[hi].cap);
            release_slot(lo_cap.0);
            release_slot(hi_cap.0);
            self.pieces[pi].kind = Kind::Whole;
            let (a, b) = if lo > hi { (lo, hi) } else { (hi, lo) };
            self.pieces.swap_remove(a);
            self.pieces.swap_remove(b);
            (base, bits) = (parent_base, bits + 1);
        }
    }
}
