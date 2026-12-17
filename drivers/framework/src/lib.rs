//! The driver framework: what a Silica driver is written against.
//!
//! A driver is an ordinary program (`silica_rt`) that the device manager
//! starts for one device, holding that device's capabilities and nothing
//! else. What it is given, by grant number (`slots::FIRST_GRANT + n`):
//!
//! | grant | what |
//! | --- | --- |
//! | 0 | an endpoint to receive on: where its clients call it (its class protocol) |
//! | 1 | the device's identity: authority to say what the device reaches by DMA and which message interrupts it raises |
//! | 2 | the interrupt lines set aside for it |
//! | 3 | the device's PCI configuration space, 4 KiB, read-only |
//! | 4 to 9 | its memory BARs 0 to 5, each a frame of device registers (empty where the device has none) |
//!
//! and in `ProcessInfo::args`: 0 the device's identity (PCI segment, bus,
//! device, function, as `Syscall::DeviceAttach` takes it), 1 its first
//! interrupt line, 2 how many lines it has, 3 one past the highest address
//! a device can be given on this machine (0: the machine cannot confine
//! DMA), 4 how many times a driver was started for this device before (low
//! half; in a test image, built with the `harness` feature, the high half is
//! a fault for this run to commit on purpose, `inject`).
//!
//! A device gets one interrupt line per MSI-X table entry it has, up to 8
//! ([`Device::lines`]); [`irq`] binds them. A 64-bit BAR is the BAR of its
//! lower number (`bar(0)` for BARs 0 and 1 together; `bar(1)` is then
//! empty).
//!
//! [`Device::take`] turns that into a [`Device`]: registers mapped, ready to
//! use. The device manager has already switched on the device's memory
//! decoding, bus mastering and MSI-X; the driver never writes configuration
//! space. Until the driver attaches the device to a device address space
//! ([`dma::Dma`]) the device reaches no memory at all, and it reaches none
//! again the moment the driver ends, however it ends.
//!
//! # Declaring what a driver drives
//!
//! A driver is a program of the `system` workspace (as `silica_rt`
//! describes) whose `Cargo.toml` says which devices it is for:
//!
//! ```text
//! [package.metadata.silica]
//! drivers = ["pci 1af4:1042", "class 01.08.02"]
//! ```
//!
//! `pci <vendor>:<device>` (four hexadecimal digits each) names one kind of
//! device; `class <class>.<subclass>.<interface>` (two each) every device of
//! that kind, as the PCI class code says (`01.08.02` is an NVMe controller).
//! The image build collects these into the boot archive's `drivers` list,
//! and the device manager starts the first driver that names a device's
//! identifiers, else the first that names its class. Which program gets a
//! device's authority is said by that list alone, which is part of the
//! checked boot archive: an image that wants another program in a driver's
//! place for one kind of device (a test image's hostile driver) is built
//! with a `pci` line for it ahead of the others.
//!
//! The device manager knows what a device is for from its class code (01:
//! storage, a provider of `silica.block.Device`) and hands clients the
//! driver's endpoint ([`grant::SERVICE`]) through `silica.device.Manager`.
//! A block driver implements `silica_block::service::Device` and serves it
//! with `silica_rt::ipc::serve_events`.
//!
//! # What happens when a driver fails
//!
//! A driver that faults, or exits with a status other than 0, is destroyed
//! (its memory, its capabilities, and its device's view of memory with
//! them), its device is silenced, and it is started again: at once the
//! first time, then after a wait that doubles up to a minute, never given
//! up for good (`silica_proc::Restarts`); [`Device::starts`] says how many
//! times it has been. Its clients see `peer_gone` and open the new one. A
//! driver that exits with 0 is not started again. Reading memory a client
//! lent it (`silica_rt::mem::map_peer`) never faults: memory the client
//! took back reads as zeros.
//!
//! A driver that cannot go on ends with a nonzero status (or
//! `silica_rt::exit`, from anywhere) and is restarted, which resets its
//! device. One that finds a device it will never support (a format it does
//! not know) says why and ends with status 0: it is not restarted, and the
//! device is left alone.
//!
//! A driver is told when the machine is turning off: its parent signals
//! `silica_rt::END` on the notification it listens on ([`irq::Signals`]),
//! and a driver with something to finish does so and exits 0 (a block
//! driver's service flushes the device's write cache and lets the device
//! shut down as its specification asks: an NVMe controller's normal
//! shutdown). A driver that does not exit within the device manager's bound
//! is ended where it stands; what a client was told is flushed is on the
//! medium regardless.
//!
//! # Waiting for a device
//!
//! A register that changes when the device is ready (a reset finished, a
//! controller enabled) is waited for with [`settle`]: it looks, sleeps and
//! looks again until the bound the device's own specification gives for
//! that step, and no driver spins a processor meanwhile.
//!
//! A driver's `Cargo.toml` needs only the runtime, this crate, and its
//! class's crate:
//!
//! ```text
//! [package]
//! name = "mydisk"
//! version.workspace = true
//! edition.workspace = true
//! license.workspace = true
//! publish.workspace = true
//!
//! [package.metadata.silica]
//! drivers = ["pci 1234:5678"]
//!
//! [[bin]]
//! name = "mydisk"
//! path = "src/main.rs"
//! test = false
//! bench = false
//!
//! [dependencies]
//! silica-rt = { workspace = true }
//! silica-driver = { workspace = true }
//! silica-block = { workspace = true }
//!
//! [lints]
//! workspace = true
//! ```
//!
//! and a line in the workspace's `members`. What it prints goes to the
//! console prefixed by nothing: begin lines with the driver's name. Test
//! results a harness reads are `TEST <driver>.<name> PASS` lines.
//!
//! A device is not trusted. Every offset and length read from one is
//! checked before use ([`Mmio::part`](silica_rt::mmio::Mmio::part)), and a
//! device that answers nonsense gets an error, never a panic.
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

/// How long a driver waits for its device to answer a request: `limit`, the
/// device's own. (In a test image, built with the `harness` feature, a run
/// with a fault armed waits `inject::ARMED_TIMEOUT_NS` instead, so the
/// test of a device that never answers takes a second.)
#[inline]
pub fn io_limit(limit: u64) -> u64 {
    #[cfg(feature = "harness")]
    if inject::armed() {
        return inject::ARMED_TIMEOUT_NS;
    }
    limit
}

/// What a driver sleeps on between looks at a register ([`settle`]): a
/// notification nobody signals (a receive with a deadline is how a program
/// sleeps), made the first time it is needed and kept.
static NAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The first sleep between two looks at a register; each one after is twice
/// as long, up to [`SETTLE_LONGEST_NS`].
const SETTLE_FIRST_NS: u64 = 50_000;
const SETTLE_LONGEST_NS: u64 = 10_000_000;

/// Wait for the device to finish a step it reports in a register: `done`
/// reads it (`Ok(true)`: finished; an error ends the wait with that error),
/// now and after each sleep, until `bound_ns` have passed, when the wait
/// fails with `DeviceError::Timeout(what)`. `bound_ns` is what the device's
/// specification gives the step (NVMe's CAP.TO and RTD3E, the 82574's reset
/// time), not a number of the driver's own. A device that is ready at once
/// costs one read; one that takes its whole time costs no processor, and
/// nothing the driver listens on is consumed meanwhile.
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
            // No memory for it: the bound still holds, the sleep does not.
            0 => sys::yield_now(),
            n => {
                // The deadline passing is the wake-up.
                let _ = sys::recv(Cap(n), sys::Wait::Until((now + nap).min(deadline)));
            }
        }
        nap = (nap * 2).min(SETTLE_LONGEST_NS);
    }
}

/// Grant numbers of what the device manager gives a driver.
pub mod grant {
    /// The endpoint its clients call it on.
    pub const SERVICE: u64 = 0;
    /// The device's identity.
    pub const IDENTITY: u64 = 1;
    /// Its interrupt lines.
    pub const INTERRUPTS: u64 = 2;
    /// Its configuration space.
    pub const CONFIG: u64 = 3;
    /// Its first BAR; the others follow.
    pub const BAR0: u64 = 4;
    /// Optional write-only badged notification signalled by the kernel when
    /// the IOMMU refuses a DMA access from this device (owned by `devmgr`).
    pub const DMA_FAULTS: u64 = 10;
    /// Optional `silica.device.Manager` endpoint badged with `DEVICE_BUS`,
    /// granted only to bus host drivers (e.g. `xhci`) to publish/unpublish
    /// hotplugged child devices.
    pub const BUS: u64 = 11;
    /// The upper half of the BAR that the driver divides itself
    /// ([`Device::window`](super::Device::window)), whose lower half is in
    /// the BAR's own place: an Untyped is made only of a larger one, so a
    /// whole BAR that stays the device manager's is handed over as two.
    pub const WINDOW_UPPER: u64 = 12;
    /// How many grants a driver gets.
    pub const COUNT: usize = 13;
}

/// What can be wrong with a device or with what the driver was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// The program was not started as a driver: a grant is missing or is
    /// not what a driver gets.
    NotADriver,
    /// The device lacks something the driver needs (a capability, a BAR, a
    /// feature); the string says what.
    Missing(&'static str),
    /// The device said something its specification does not allow; the
    /// string says what.
    Protocol(&'static str),
    /// The device did not answer in the time its specification gives it.
    Timeout(&'static str),
    /// The device refused a command (what the string says) with this
    /// status, in the device's own terms.
    Refused(&'static str, u64),
    /// A kernel operation failed (most often `NoMemory`).
    Kernel(sys::Error),
}

impl From<sys::Error> for DeviceError {
    fn from(e: sys::Error) -> DeviceError {
        DeviceError::Kernel(e)
    }
}

/// The driver's device.
#[derive(Debug)]
pub struct Device {
    /// Its identity (PCI segment, bus, device, function).
    pub id: u32,
    /// The interrupt lines set aside for it.
    pub lines: Range<u32>,
    /// One past the highest device address, or 0 where DMA is not confined.
    pub dma_top: u64,
    /// How many times a driver was started for this device before this one
    /// (0 the first time): a driver started again may find its device in
    /// whatever state the last one left it, and resets it.
    pub starts: u32,
    config: Mmio,
    bars: [Option<Mmio>; 6],
    window: Option<(usize, [Cap; 2], u8)>,
}

/// The capability a driver was granted as grant `n`.
pub const fn granted(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

impl Device {
    /// The device this driver was started for, its registers mapped.
    pub fn take(info: &ProcessInfo) -> Result<Device, DeviceError> {
        Device::take_inner(info, None)
    }

    /// Like [`Device::take`], mapping BAR `wc_bar` write-combining (for linear
    /// framebuffers such as GOP), falling back to uncached if WC is refused.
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
        // SAFETY: the device's configuration space, just mapped, for as
        // long as the program runs.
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
                    // SAFETY: the device's registers, just mapped, for as long
                    // as the program runs.
                    #[allow(unsafe_code)]
                    let m = unsafe { Mmio::new(at, 1 << bits) };
                    // Registers smaller than a page come as their page: they
                    // start where the BAR's address says within it.
                    let offset = pci::Config::new(config).bar_address(i).map_or(0, |(a, _)| (a & ((1 << bits) - 1)) as usize);
                    *bar = Some(if offset == 0 { m } else { m.part(offset, (1 << bits) - offset).ok_or(DeviceError::NotADriver)? });
                }
                Ok(None) => {}
                _ => return Err(DeviceError::NotADriver),
            }
        }
        let first = info.args[1] as u32;
        // A fault to commit on purpose, for this run only: test images
        // alone are built with it (`inject`, the `harness` feature).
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

    /// The registers of a device no bus describes (the firmware's tables
    /// do: the TPM), for the driver the device manager started for it: its
    /// one grant of registers ([`grant::BAR0`]), mapped. Such a device has
    /// no configuration space, no interrupt line and no DMA; all its driver
    /// is told beside is how many were started for it before
    /// ([`Device::starts`]).
    pub fn platform(info: &ProcessInfo) -> Result<(Mmio, u32), DeviceError> {
        if (info.grants as usize) < grant::COUNT {
            return Err(DeviceError::NotADriver);
        }
        let bits = match sys::inspect_slot(slots::SPACE, granted(grant::BAR0).0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame => s.bits,
            _ => return Err(DeviceError::NotADriver),
        };
        let at = mem::map(granted(grant::BAR0), bits, Rights(Rights::READ.0 | Rights::WRITE.0))?;
        // SAFETY: the device's registers, just mapped, for as long as the
        // program runs.
        #[allow(unsafe_code)]
        let registers = unsafe { Mmio::new(at, 1 << bits) };
        Ok((registers, info.args[4] as u32))
    }

    /// A device whose configuration space is `config` (4 KiB) and whose
    /// BARs are `bars`, with `lines` interrupt lines, unconfined, not given
    /// by the device manager: how a test or a fuzzer plays a device against
    /// the code that reads one.
    pub fn over(config: Mmio, bars: [Option<Mmio>; 6], lines: u32) -> Device {
        Device { id: 0, lines: 0..lines, dma_top: 0, starts: 0, config, bars, window: None }
    }

    /// MSI-X table entry `index` of the device, and the line that carries
    /// it: where [`irq::Interrupt::bind`] writes the message. An entry
    /// beyond the table, the lines, or the BAR the device says holds the
    /// table is an error.
    pub fn msix_entry(&self, index: u16) -> Result<(u32, Mmio), DeviceError> {
        let pci::Msix { vectors, bar, offset, .. } = self.config().msix().ok_or(DeviceError::Missing("MSI-X"))?;
        let line = self.lines.start.checked_add(index as u32).filter(|l| *l < self.lines.end && index < vectors);
        let line = line.ok_or(DeviceError::Missing("an interrupt line for this MSI-X entry"))?;
        let table = self.bar(bar as usize).ok_or(DeviceError::Protocol("the MSI-X table is in a BAR the device does not have"))?;
        let entry = (offset as usize).checked_add(index as usize * 16).and_then(|at| table.part(at, 16));
        Ok((line, entry.ok_or(DeviceError::Protocol("the MSI-X table lies outside its BAR"))?))
    }

    /// Its configuration space (read-only).
    pub fn config(&self) -> pci::Config {
        pci::Config::new(self.config)
    }

    /// The registers behind memory BAR `index`, if the device has it.
    pub fn bar(&self, index: usize) -> Option<Mmio> {
        self.bars.get(index).copied().flatten()
    }

    /// The memory behind BAR `index`, for the driver to divide among its
    /// clients, if the device manager handed it over so (a GPU's window of
    /// host memory, say).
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
    /// A `Frame`: the processor may cache it.
    cached: bool,
}

/// Safe binary-buddy splitter over a PCI BAR Device `Untyped` (such as
/// Virtio-GPU's host-visible SHM BAR). Carves isolated power-of-two `Frame`
/// capabilities for individual client allocations so no client can ever see
/// another client's SHM bytes, and revokes + merges them on release in O(1).
pub struct BarPool {
    pieces: silica_rt::alloc::vec::Vec<PoolPiece>,
    total_bytes: u64,
}

impl BarPool {
    /// The BAR whose halves are the device Untypeds `halves`, of `2^bits`
    /// bytes each.
    fn new(halves: [Cap; 2], bits: u8) -> Self {
        let half = 1u64 << bits;
        let whole = |(i, cap): (u64, Cap)| PoolPiece { offset: i * half, bits, cap, untyped: cap, kind: PoolKind::Whole, cached: false };
        Self { pieces: (0..).zip(halves).map(whole).collect(), total_bytes: 2 * half }
    }

    /// Total byte span of the BAR pool.
    pub fn len(&self) -> u64 {
        self.total_bytes
    }

    /// Whether the BAR pool is empty.
    pub fn is_empty(&self) -> bool {
        self.total_bytes == 0
    }

    /// Carve (or return existing) isolated `ObjectType::Frame` capability of
    /// `2^bits` bytes at naturally aligned `offset` within this BAR. With
    /// `cached`, the processor may cache what is there, as the device says
    /// of memory it shares; every mapping of the frame is then so. `InUse`
    /// while the same bytes are a frame of the other kind.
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
                        // SAFETY: `s0` was just retyped from `p.cap` and never mapped or handed out.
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

    /// Revoke the isolated `Frame` at `(offset, bits)` (instantly unmapping it
    /// from any client that held a derived capability) and merge free buddy halves.
    pub fn release(&mut self, offset: u64, bits: u8) {
        use silica_rt::ipc::release_slot;
        let Some(i) = self.pieces.iter().position(|p| p.kind == PoolKind::Frame && p.offset == offset && p.bits == bits) else {
            return;
        };
        let p = self.pieces[i];
        // SAFETY: `BarPool` never maps carved Frames into this driver's own address space;
        // revoking `p.untyped` cleanly unmaps any client-derived mappings of `p.cap`.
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
            // SAFETY: both halves are Whole and unmapped.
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
