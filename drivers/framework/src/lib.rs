#![no_std]
#![deny(unsafe_code)]

pub mod dma;
pub mod framebuffer;
#[cfg(feature = "harness")]
pub mod inject;
pub mod irq;
pub mod mac;
pub mod oldest;
pub mod pci;
pub mod virtio;

use core::ops::Range;
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, mem, slots};

#[inline]
pub fn io_limit(limit: u64) -> u64 {
    #[cfg(feature = "harness")]
    if inject::armed() {
        return inject::ARMED_TIMEOUT_NS;
    }
    limit
}

static NAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const SETTLE_FIRST_NS: u64 = 50_000;
const SETTLE_LONGEST_NS: u64 = 10_000_000;

pub fn settle(bound_ns: u64, what: &'static str, mut done: impl FnMut() -> Result<bool, DeviceError>) -> Result<(), DeviceError> {
    use core::sync::atomic::Ordering;
    let clock = silica_rt::clock();
    let deadline = clock.now().saturating_add(bound_ns);
    let mut nap = SETTLE_FIRST_NS;
    loop {
        if done()? {
            return Ok(());
        }
        let now = clock.now();
        if now >= deadline {
            return Err(DeviceError::Timeout(what));
        }
        if NAP.load(Ordering::Relaxed) == 0
            && let Ok(n) = mem::Object::new(ObjectType::Notification, 0)
        {
            NAP.store(n.cap().0, Ordering::Relaxed);
        }
        match NAP.load(Ordering::Relaxed) {
            0 => sys::yield_now(),
            n => {
                let _ = sys::recv(Cap(n), sys::Wait::Until((now + nap).min(deadline)));
            }
        }
        nap = (nap * 2).min(SETTLE_LONGEST_NS);
    }
}

pub mod grant {
    pub const SERVICE: u64 = 0;
    pub const IDENTITY: u64 = 1;
    pub const INTERRUPTS: u64 = 2;
    pub const CONFIG: u64 = 3;
    pub const BAR0: u64 = 4;
    pub const DMA_FAULTS: u64 = 10;
    pub const BUS: u64 = 11;
    pub const WINDOW_UPPER: u64 = 12;
    pub const COUNT: usize = 13;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    NotADriver,
    Missing(&'static str),
    Protocol(&'static str),
    Timeout(&'static str),
    Refused(&'static str, u64),
    Kernel(sys::Error),
}

impl From<sys::Error> for DeviceError {
    fn from(e: sys::Error) -> DeviceError {
        DeviceError::Kernel(e)
    }
}

#[derive(Debug)]
pub struct Device {
    pub id: u32,
    pub lines: Range<u32>,
    pub dma_top: u64,
    pub starts: u32,
    config: Mmio,
    bars: [Option<Mmio>; 6],
    window: Option<(usize, [Cap; 2], u8)>,
}

pub const fn granted(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

impl Device {
    pub fn take(info: &ProcessInfo) -> Result<Device, DeviceError> {
        Device::take_inner(info, None)
    }

    pub fn take_wc(info: &ProcessInfo, wc_bar: usize) -> Result<Device, DeviceError> {
        Device::take_inner(info, Some(wc_bar))
    }

    fn take_inner(info: &ProcessInfo, wc_bar: Option<usize>) -> Result<Device, DeviceError> {
        if (info.grants as usize) < grant::COUNT {
            return Err(DeviceError::NotADriver);
        }
        let frame = |n: u64| match sys::inspect_slot(slots::SPACE, granted(n).0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame => Ok(Some(s.bits)),
            Ok(None) => Ok(None),
            _ => Err(DeviceError::NotADriver),
        };
        let bits = frame(grant::CONFIG)?.ok_or(DeviceError::NotADriver)?;
        let at = mem::map(granted(grant::CONFIG), bits, Rights::READ)?;
        #[allow(unsafe_code)]
        let config = unsafe { Mmio::new(at, 1 << bits) };
        let mut bars = [None; 6];
        let mut window = None;
        for (i, bar) in bars.iter_mut().enumerate() {
            let cap = granted(grant::BAR0 + i as u64);
            match sys::inspect_slot(slots::SPACE, cap.0) {
                Ok(Some(s)) if s.ty == ObjectType::Untyped => {
                    window = Some((i, [cap, granted(grant::WINDOW_UPPER)], s.bits));
                    continue;
                }
                Ok(Some(s)) if s.ty == ObjectType::Frame => {
                    let bits = s.bits;
                    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
                    let at = if wc_bar == Some(i) {
                        mem::map_wc(cap, bits, rw).or_else(|_| mem::map(cap, bits, rw))?
                    } else {
                        mem::map(cap, bits, rw)?
                    };
                    #[allow(unsafe_code)]
                    let m = unsafe { Mmio::new(at, 1 << bits) };
                    let offset = pci::Config::new(config).bar_address(i).map_or(0, |(a, _)| (a & ((1 << bits) - 1)) as usize);
                    *bar = Some(if offset == 0 { m } else { m.part(offset, (1 << bits) - offset).ok_or(DeviceError::NotADriver)? });
                }
                Ok(None) => {}
                _ => return Err(DeviceError::NotADriver),
            }
        }
        let first = info.args[1] as u32;
        #[cfg(feature = "harness")]
        inject::arm((info.args[4] >> 32) as u32);
        Ok(Device {
            id: info.args[0] as u32,
            lines: first..first + info.args[2] as u32,
            dma_top: info.args[3],
            starts: info.args[4] as u32,
            config,
            bars,
            window,
        })
    }

    pub fn platform(info: &ProcessInfo) -> Result<(Mmio, u32), DeviceError> {
        if (info.grants as usize) < grant::COUNT {
            return Err(DeviceError::NotADriver);
        }
        let bits = match sys::inspect_slot(slots::SPACE, granted(grant::BAR0).0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame => s.bits,
            _ => return Err(DeviceError::NotADriver),
        };
        let at = mem::map(granted(grant::BAR0), bits, Rights(Rights::READ.0 | Rights::WRITE.0))?;
        #[allow(unsafe_code)]
        let registers = unsafe { Mmio::new(at, 1 << bits) };
        Ok((registers, info.args[4] as u32))
    }

    pub fn over(config: Mmio, bars: [Option<Mmio>; 6], lines: u32) -> Device {
        Device { id: 0, lines: 0..lines, dma_top: 0, starts: 0, config, bars, window: None }
    }

    pub fn msix_entry(&self, index: u16) -> Result<(u32, Mmio), DeviceError> {
        let pci::Msix { vectors, bar, offset, .. } = self.config().msix().ok_or(DeviceError::Missing("MSI-X"))?;
        let line = self.lines.start.checked_add(index as u32).filter(|l| *l < self.lines.end && index < vectors);
        let line = line.ok_or(DeviceError::Missing("an interrupt line for this MSI-X entry"))?;
        let table = self.bar(bar as usize).ok_or(DeviceError::Protocol("the MSI-X table is in a BAR the device does not have"))?;
        let entry = (offset as usize).checked_add(index as usize * 16).and_then(|at| table.part(at, 16));
        Ok((line, entry.ok_or(DeviceError::Protocol("the MSI-X table lies outside its BAR"))?))
    }

    pub fn config(&self) -> pci::Config {
        pci::Config::new(self.config)
    }

    pub fn bar(&self, index: usize) -> Option<Mmio> {
        self.bars.get(index).copied().flatten()
    }

    pub fn window(&self, index: usize) -> Option<BarPool> {
        self.window.filter(|w| w.0 == index).map(|(_, halves, bits)| BarPool::new(halves, bits))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PoolKind {
    Whole,
    Halved,
    Frame,
}

#[derive(Clone, Copy)]
struct PoolPiece {
    offset: u64,
    bits: u8,
    cap: Cap,
    untyped: Cap,
    kind: PoolKind,
    cached: bool,
}

pub struct BarPool {
    pieces: silica_rt::alloc::vec::Vec<PoolPiece>,
    total_bytes: u64,
}

impl BarPool {
    fn new(halves: [Cap; 2], bits: u8) -> Self {
        let half = 1u64 << bits;
        let whole = |(i, cap): (u64, Cap)| PoolPiece { offset: i * half, bits, cap, untyped: cap, kind: PoolKind::Whole, cached: false };
        Self { pieces: (0..).zip(halves).map(whole).collect(), total_bytes: 2 * half }
    }

    pub fn len(&self) -> u64 {
        self.total_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.total_bytes == 0
    }

    pub fn frame(&mut self, offset: u64, bits: u8, cached: bool) -> Result<Cap, sys::Error> {
        use silica_rt::ipc::{free_slot, release_slot};
        if !(12..=34).contains(&bits) || offset & ((1u64 << bits) - 1) != 0 {
            return Err(sys::Error::BadArg);
        }
        let Some(end) = offset.checked_add(1u64 << bits) else {
            return Err(sys::Error::BadArg);
        };
        if end > self.total_bytes {
            return Err(sys::Error::BadArg);
        }
        loop {
            let covers = |p: &PoolPiece| {
                p.kind != PoolKind::Halved && p.offset <= offset && p.offset.checked_add(1u64 << p.bits).is_some_and(|pe| end <= pe)
            };
            let i = self.pieces.iter().position(covers).ok_or(sys::Error::BadArg)?;
            let p = self.pieces[i];
            match p.kind {
                PoolKind::Frame if p.bits == bits && p.cached == cached => return Ok(p.cap),
                PoolKind::Frame => return Err(sys::Error::InUse),
                PoolKind::Whole if p.bits == bits => {
                    let slot = free_slot().ok_or(sys::Error::NoMemory)?;
                    if cached {
                        sys::retype_cached_frame(p.cap, bits, slots::SPACE, slot)
                    } else {
                        sys::retype(p.cap, ObjectType::Frame, bits, slots::SPACE, slot, 1)
                    }
                    .inspect_err(|_| release_slot(slot))?;
                    self.pieces[i] = PoolPiece { cap: Cap(slot), untyped: p.cap, kind: PoolKind::Frame, cached, ..p };
                    return Ok(Cap(slot));
                }
                _ => {
                    self.pieces.try_reserve(2).map_err(|_| sys::Error::NoMemory)?;
                    let s0 = free_slot().ok_or(sys::Error::NoMemory)?;
                    let Some(s1) = free_slot() else {
                        release_slot(s0);
                        return Err(sys::Error::NoMemory);
                    };
                    if let Err(e) = sys::retype(p.cap, ObjectType::Untyped, p.bits - 1, slots::SPACE, s0, 1) {
                        release_slot(s0);
                        release_slot(s1);
                        return Err(e);
                    }
                    if let Err(e) = sys::retype(p.cap, ObjectType::Untyped, p.bits - 1, slots::SPACE, s1, 1) {
                        #[allow(unsafe_code)]
                        let _ = unsafe { sys::cap_revoke(p.cap) };
                        release_slot(s0);
                        release_slot(s1);
                        return Err(e);
                    }
                    for (half, slot) in [(0u64, s0), (1u64, s1)] {
                        self.pieces.push(PoolPiece {
                            offset: p.offset + (half << (p.bits - 1)),
                            bits: p.bits - 1,
                            cap: Cap(slot),
                            untyped: Cap(slot),
                            kind: PoolKind::Whole,
                            cached: false,
                        });
                    }
                    self.pieces[i].kind = PoolKind::Halved;
                }
            }
        }
    }

    pub fn release(&mut self, offset: u64, bits: u8) {
        use silica_rt::ipc::release_slot;
        let Some(i) = self.pieces.iter().position(|p| p.kind == PoolKind::Frame && p.offset == offset && p.bits == bits) else {
            return;
        };
        let p = self.pieces[i];
        #[allow(unsafe_code)]
        if unsafe { sys::cap_revoke(p.untyped) }.is_err() {
            return;
        }
        release_slot(p.cap.0);
        self.pieces[i] = PoolPiece { cap: p.untyped, kind: PoolKind::Whole, ..p };
        let (mut cur_off, mut cur_bits) = (p.offset, p.bits);
        loop {
            let parent_off = cur_off & !((1u64 << (cur_bits + 1)) - 1);
            let Some(pi) = self.pieces.iter().position(|q| q.kind == PoolKind::Halved && q.offset == parent_off && q.bits == cur_bits + 1)
            else {
                return;
            };
            let half = |o: u64| self.pieces.iter().position(|q| q.kind == PoolKind::Whole && q.offset == o && q.bits == cur_bits);
            let (Some(lo), Some(hi)) = (half(parent_off), half(parent_off + (1u64 << cur_bits))) else {
                return;
            };
            let parent = self.pieces[pi];
            #[allow(unsafe_code)]
            if unsafe { sys::cap_revoke(parent.cap) }.is_err() {
                return;
            }
            let (lo_cap, hi_cap) = (self.pieces[lo].cap, self.pieces[hi].cap);
            release_slot(lo_cap.0);
            release_slot(hi_cap.0);
            self.pieces[pi].kind = PoolKind::Whole;
            let (a, b) = if lo > hi { (lo, hi) } else { (hi, lo) };
            self.pieces.swap_remove(a);
            self.pieces.swap_remove(b);
            (cur_off, cur_bits) = (parent_off, cur_bits + 1);
        }
    }
}
