//! The NVMe controller driver: one namespace of an NVMe controller (PCI
//! class 01.08.02) as a `silica.block.Device`.
//!
//! Written against the NVM Express Base Specification 2.0 (sections 3.1
//! registers, 3.5 controller initialization, 4.1 queues, 4.3 PRPs, 5 admin
//! commands) and the NVM Command Set Specification 1.0 (I/O commands,
//! Identify Namespace). One admin queue pair and one I/O queue pair, PRPs
//! for data. MSI-X entry 0 is the admin queue's and entry 1 the I/O
//! queue's; a controller with one vector (or a driver granted one line)
//! has both queues interrupt on entry 0, and every interrupt is then looked
//! at as the I/O queue's.
//!
//! Namespaces: every active one is identified (the first 1024 the
//! controller lists), the first this driver can serve is served, and each
//! of the others is reported with why it is not: one whose format carries
//! metadata or a block size outside 512 bytes to 64 KiB, and every one after
//! the served one, since the device manager names one disk per controller.
//! Blocks of 512 bytes to 64 KiB are served alike: a 4 KiB block that starts
//! part-way into a page of the client's memory spans two pages, and the PRPs
//! say so. A controller with no namespace this driver can serve is left
//! alone (the driver ends with status 0, which is not a failure).
//!
//! The device is not trusted: every completion's phase, queue, submission
//! queue head and command identifier is checked against what the driver
//! submitted before anything is done with it, and so is the namespace list.
//! A controller that answers nonsense, reports fatal status or stops
//! answering ends the driver with a failure; the device manager then starts
//! it again, which resets the controller, and the block client sends its
//! requests again.
//!
//! Not handled yet: serving more than one namespace (each would be a disk
//! of its own: the device manager's identities and endpoints are one per
//! PCI function today), namespaces with metadata or protection information,
//! more than one I/O queue, namespaces attached or detached while the driver
//! runs (they are seen when it is next started).
//!
//! Asked to end as the machine turns off, the block service flushes the
//! controller's cache and the driver shuts it down in order (`CC.SHN`,
//! waiting for `CSTS.SHST` as long as the controller's RTD3E says), so it
//! records no unsafe shutdown.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::convert::Infallible;

use silica_block::device::{Error, Info};
use silica_block::service::{CLIENT, Completions, Device as BlockDevice, Refusal, Service, Ticket};
use silica_block::{Op, Request, Status};
use silica_driver::dma::{Dma, DmaMemory, Shared};
#[cfg(feature = "harness")]
use silica_driver::inject::{self, Fault};
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::oldest::Oldest;
use silica_driver::{Device, DeviceError};
use silica_rt::alloc::vec::Vec;
use silica_rt::mmio::Mmio;
use silica_rt::println;
use silica_rt::sys::{self, Cap, Wait};

use nvme::{
    MAX_INFLIGHT, MAX_IO_ENTRIES, MAX_NAMESPACES, MAX_TRANSFER, NO_BLOCKS, Namespace, PAGE, PRP_LIST_BYTES, PRP_POOL_ORDERS, PrpPlan,
    Queue, RDY_SETTLE_DELAY_NS, ShutdownStatus, inflight_slots, max_transfer_bytes, min_inflight_slots, needs_rdy_settle_delay, plan_prps,
    prp_frames_needed, prp_lists_per_frame, prp_scaled_slots, prp_slot_location, shutdown_status, status,
};

silica_rt::main!(main);

// Controller registers (base specification, section 3.1.4).
const CAP: usize = 0x00;
const VS: usize = 0x08;
const CC: usize = 0x14;
const CSTS: usize = 0x1C;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELLS: usize = 0x1000;

const CC_EN: u32 = 1;
/// I/O submission entries of 64 bytes (2^6), completion entries of 16 (2^4);
/// NVM command set, 4 KiB pages, round robin: all zero.
const CC_ENTRY_SIZES: u32 = (6 << 16) | (4 << 20);
const CSTS_RDY: u32 = 1;
const CSTS_CFS: u32 = 2;
/// How long a controller that gives no RTD3E may take to shut down.
const SHUTDOWN_NS: u64 = 5_000_000_000;

const ADMIN_CREATE_SQ: u32 = 0x01;
const ADMIN_CREATE_CQ: u32 = 0x05;
const ADMIN_IDENTIFY: u32 = 0x06;
const ADMIN_SET_FEATURES: u32 = 0x09;
const FEATURE_QUEUES: u32 = 0x07;
const IO_FLUSH: u32 = 0x00;
const IO_WRITE: u32 = 0x01;
const IO_READ: u32 = 0x02;

const ADMIN_ENTRIES: u16 = 32;
/// How long an admin command may take (the specification gives none).
const ADMIN_TIMEOUT_NS: u64 = 5_000_000_000;
/// How often a register is read while waiting for the controller.
const POLL_NS: u64 = 50_000;
/// The longest between two looks at the admin queue while a command is in
/// progress (the interval doubles from `POLL_NS` up to this).
const ADMIN_POLL_MAX_NS: u64 = 10_000_000;

// The bits of the driver's notification: interrupt n signals 2 << n.
const ADMIN_BIT: u64 = 2;
const IO_BIT: u64 = 4;
/// How long the controller may take over an I/O command before the driver
/// gives up on it (Linux's default too): it ends, and the device manager
/// starts it again, which resets the controller.
const IO_TIMEOUT_NS: u64 = 30_000_000_000;

fn main(info: &'static silica_rt::ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("nvme: giving up on the controller: {:?}", e);
            1
        }
    }
}

fn now() -> u64 {
    silica_rt::clock().now()
}

/// The smallest power of two (at least a page) holding `bytes`, in bits.
fn bits_for(bytes: usize) -> u8 {
    bytes.next_power_of_two().trailing_zeros().max(12) as u8
}

/// A 64-bit register as two 32-bit accesses, low half first: what every
/// controller accepts.
fn read64(regs: &Mmio, at: usize) -> u64 {
    regs.read32(at) as u64 | (regs.read32(at + 4) as u64) << 32
}

fn write64(regs: &Mmio, at: usize, value: u64) {
    regs.write32(at, value as u32);
    regs.write32(at + 4, (value >> 32) as u32);
}

/// Queue pair `id` of `entries` entries in new DMA memory, with its
/// doorbells, and the device addresses of its submission and completion
/// queues.
fn queue(dma: &Dma, regs: &Mmio, stride: usize, id: u16, entries: u16) -> Result<(Queue, (DmaMemory, DmaMemory), u64, u64), DeviceError> {
    let bell = |n: usize| regs.part(DOORBELLS + n * stride, 4).ok_or(DeviceError::Missing("a doorbell inside BAR 0"));
    // The device only reads its submissions; only completions are its to write.
    let sq = dma.memory(bits_for(entries as usize * 64), false)?;
    let cq = dma.memory(bits_for(entries as usize * 16), true)?;
    let q = Queue::over(id, entries, sq.shared(), cq.shared(), bell(2 * id as usize)?, bell(2 * id as usize + 1)?)
        .ok_or(DeviceError::Missing("a queue of at least two entries"))?;
    let (sq_at, cq_at) = (sq.device_address(), cq.device_address());
    Ok((q, (sq, cq), sq_at, cq_at))
}

/// The controller during bring-up, when the driver waits for one thing at a time.
struct Controller {
    regs: Mmio,
    /// CAP.TO: the longest CSTS.RDY may take to follow CC.EN.
    ready_ns: u64,
    /// The driver's notification, where the admin queue's interrupt arrives.
    listen: Cap,
    admin: Queue,
    admin_mem: (DmaMemory, DmaMemory),
    cid: u16,
    /// Every bit its admin waits took from that notification: it is the
    /// driver's one notification, so they took its parent's
    /// `silica_rt::END` and its clients' wake-ups too (`main` gives them
    /// back before it serves).
    taken: u64,
}

impl Controller {
    fn status(&self) -> Result<u32, DeviceError> {
        match self.regs.read32(CSTS) {
            u32::MAX => Err(DeviceError::Protocol("the registers read as all ones: the controller is gone")),
            s => Ok(s),
        }
    }

    /// Wait for CSTS.RDY to read `ready`, as long as CAP.TO allows.
    fn wait_ready(&self, ready: bool) -> Result<(), DeviceError> {
        silica_driver::settle(self.ready_ns, if ready { "CSTS.RDY to set" } else { "CSTS.RDY to clear" }, || {
            let status = self.status()?;
            if ready && status & CSTS_CFS != 0 {
                return Err(DeviceError::Protocol("the controller reports fatal status"));
            }
            Ok((status & CSTS_RDY != 0) == ready)
        })
    }

    /// Run one admin command to completion: its completion's first word.
    fn admin(&mut self, mut command: [u32; 16], what: &'static str) -> Result<u32, DeviceError> {
        self.cid = (self.cid + 1) & 0x7FFF;
        command[0] |= (self.cid as u32) << 16;
        // An injected fault (`inject`): this command's interrupt is lost.
        #[cfg(feature = "harness")]
        let lose_interrupt = inject::planned() == Some(Fault::AdminMissed) && inject::due() == Some(Fault::AdminMissed);
        self.admin.push(&command);
        self.admin.ring();
        let start = now();
        let deadline = start + ADMIN_TIMEOUT_NS;
        // The interrupt normally ends the wait; the queue is looked at
        // again after a poll interval that doubles from POLL_NS, so a lost
        // interrupt costs milliseconds, not the whole timeout, and a
        // controller that has died is seen as soon (CSTS).
        let mut poll = POLL_NS;
        // A lost interrupt is lost from the moment the command is rung,
        // whether the completion comes before the first look or after: the
        // fault is committed here, not when (or if) the interrupt arrives.
        #[cfg(feature = "harness")]
        let lost = lose_interrupt && inject::pending(Fault::AdminMissed);
        #[cfg(not(feature = "harness"))]
        let lost = false;
        // An injected fault: the controller answers this, its first admin
        // command, 3 s late. The driver waits as it does for any answer,
        // and whatever it is told meanwhile (its parent's END: the machine
        // turned off as it comes up) arrives during this wait.
        #[cfg(feature = "harness")]
        if inject::planned() == Some(Fault::SlowStart) && inject::due() == Some(Fault::SlowStart) && inject::pending(Fault::SlowStart) {
            let late = now() + 3_000_000_000;
            while now() < late {
                if let Ok(m) = sys::recv(self.listen, Wait::Until(late)) {
                    self.taken |= m.badge;
                }
            }
        }
        let mut woken = !lost;
        loop {
            if let Some(c) = self.admin.pop()? {
                if !woken {
                    println!(
                        "nvme: {what}: its completion came without its interrupt; found by polling after {} us",
                        (now() - start) / 1000
                    );
                }
                self.admin.release();
                if c.cid != self.cid {
                    return Err(DeviceError::Protocol("an admin completion names a command not in progress"));
                }
                if c.status & 0x7FF != 0 {
                    println!("nvme: {} failed: status type {}, code {:#x}", what, c.status >> 8 & 7, c.status & 0xFF);
                    return Err(DeviceError::Missing(what));
                }
                return Ok(c.result);
            }
            if self.status()? & CSTS_CFS != 0 {
                return Err(DeviceError::Protocol("the controller reports fatal status"));
            }
            let t = now();
            if t >= deadline {
                return Err(DeviceError::Timeout(what));
            }
            let until = (t + poll).min(deadline);
            // Lost: the driver does not know it came, and waits on.
            woken = match sys::recv(self.listen, Wait::Until(until)) {
                Ok(m) => {
                    self.taken |= m.badge;
                    !lost
                }
                Err(_) => false,
            };
            poll = (poll * 2).min(ADMIN_POLL_MAX_NS);
        }
    }

    fn identify(&mut self, buffer: &DmaMemory, cns: u32, nsid: u32, what: &'static str) -> Result<(), DeviceError> {
        let mut c = [0u32; 16];
        c[0] = ADMIN_IDENTIFY;
        c[1] = nsid;
        c[6] = buffer.device_address() as u32;
        c[7] = (buffer.device_address() >> 32) as u32;
        c[10] = cns;
        self.admin(c, what).map(|_| ())
    }

    fn create_queue(&mut self, opcode: u32, q: &Queue, address: u64, cdw11: u32, what: &'static str) -> Result<(), DeviceError> {
        let mut c = [0u32; 16];
        c[0] = opcode;
        c[6] = address as u32;
        c[7] = (address >> 32) as u32;
        c[10] = (q.entries as u32 - 1) << 16 | q.id as u32;
        c[11] = cdw11;
        self.admin(c, what).map(|_| ())
    }
}

/// Namespace `nsid` as Identify Namespace describes it: `Ok(Err(why))` for
/// one this driver cannot serve, `Err` for a controller that cannot be
/// relied on.
fn namespace(ctl: &mut Controller, buffer: &DmaMemory, nsid: u32) -> Result<Result<Namespace, &'static str>, DeviceError> {
    ctl.identify(buffer, 0, nsid, "Identify Namespace")?;
    nvme::namespace(&buffer.shared(), nsid)
}

/// The controller's active namespaces, in increasing order (at most
/// [`MAX_NAMESPACES`]). `namespaces` is Identify Controller's NN.
fn active_namespaces(ctl: &mut Controller, buffer: &DmaMemory, version: u32, namespaces: u32) -> Result<Vec<u32>, DeviceError> {
    if version < 0x0001_0100 {
        // No list before NVMe 1.1: every identifier up to NN, the inactive
        // ones told apart by Identify Namespace.
        return Ok((1..=namespaces.min(MAX_NAMESPACES as u32)).collect());
    }
    match ctl.identify(buffer, 2, 0, "Identify Active Namespace List") {
        Ok(()) => nvme::active_list(&buffer.shared(), namespaces),
        Err(DeviceError::Refused(..)) => Ok((1..=namespaces.min(MAX_NAMESPACES as u32)).collect()),
        Err(e) => Err(e),
    }
}

/// Multi-frame PRP list pool backed by small 16 KiB (order-14) or 4 KiB
/// (order-12) DMA frames, indexed in O(1) without hot-path allocations.
struct PrpPool {
    frames: Vec<DmaMemory>,
    mems: Vec<Mmio>,
    lists_per_frame: usize,
    slots: u16,
}

/// Allocate a multi-frame PRP list pool trying larger DMA frame orders first
/// (`256 KiB -> 128 KiB -> 64 KiB -> 16 KiB -> 4 KiB`) to minimize kernel
/// Frame objects and VT-d IOTLB flushes on hot-unplug, while gracefully
/// falling back and scaling `slots` down to at least `min_slots` under tight
/// or fragmented memory.
fn alloc_prp_pool(dma: &Dma, desired_slots: u16, min_slots: u16) -> Result<PrpPool, DeviceError> {
    let try_order = |frame_bits: u8, lists_per_frame: usize| -> Result<Option<PrpPool>, DeviceError> {
        let needed = prp_frames_needed(desired_slots, lists_per_frame);
        let mut frames = Vec::new();
        let mut mems = Vec::new();
        for _ in 0..needed {
            match dma.memory(frame_bits, false) {
                Ok(frame) => {
                    if frames.try_reserve(1).is_err() || mems.try_reserve(1).is_err() {
                        break;
                    }
                    let shared = frame.shared();
                    frames.push(frame);
                    mems.push(shared);
                }
                Err(DeviceError::Kernel(sys::Error::NoMemory)) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(prp_scaled_slots(desired_slots, frames.len(), lists_per_frame, min_slots).map(|slots| PrpPool {
            frames,
            mems,
            lists_per_frame,
            slots,
        }))
    };

    let desired_cap = (desired_slots as usize).max(1).next_power_of_two();
    for (idx, &order) in PRP_POOL_ORDERS.iter().enumerate() {
        let is_last = idx + 1 == PRP_POOL_ORDERS.len();
        let lists = prp_lists_per_frame(order);
        if lists == 0 || (!is_last && lists > desired_cap) {
            continue;
        }
        if let Some(pool) = try_order(order, lists)?
            && (pool.slots == desired_slots || is_last)
        {
            return Ok(pool);
        }
        // Drop partial larger-order pool before trying smaller frames so its
        // memory is immediately reclaimed for the fallback order.
    }
    Err(DeviceError::Kernel(sys::Error::NoMemory))
}

/// The driver's part of the block service: the I/O queue pair.
struct Disk {
    dma: Dma,
    info: Info,
    regs: Mmio,
    nsid: u32,
    /// Active namespace IDs served by this controller (first is the default).
    ns_ids: Vec<u32>,
    /// Per-namespace geometry `(nsid, block_bits, Info)`.
    ns_list: Vec<(u32, u32, Info)>,
    io: Queue,
    /// Multi-frame PRP list pool (16 KiB or 4 KiB DMA frames), read by the device.
    prp_frames: Vec<DmaMemory>,
    prp_mems: Vec<Mmio>,
    prp_lists_per_frame: usize,
    /// The request each command identifier carries, while the device has
    /// it, and when it was started.
    tickets: Vec<Option<(Ticket, u64)>>,
    /// The oldest of them, found without a walk.
    oldest: Oldest,
    free: Vec<u16>,
    /// Commands pushed since the doorbell was last rung.
    unrung: bool,
    /// Cached monotonic timestamp for the current submission batch (reset in `kick`).
    batch_now: u64,
    /// The bit the I/O queue's interrupt signals: `IO_BIT`, or `ADMIN_BIT`
    /// when both queues share a vector (which interrupt an injected
    /// `missed` loses).
    #[cfg(feature = "harness")]
    io_bit: u64,
    /// How long the controller may take to shut down (Identify Controller's
    /// RTD3E, nanoseconds), or a few seconds when it gives none.
    shutdown_ns: u64,
    // Kept alive for as long as the controller may use them.
    _admin: Queue,
    _admin_mem: (DmaMemory, DmaMemory),
    _io_mem: (DmaMemory, DmaMemory),
    _interrupts: (Option<Interrupt>, Option<Interrupt>),
}

impl Disk {
    /// The PRP entries of `blocks` blocks at device address `address`, the
    /// list (if one is needed) written in command `cid`'s place.
    fn prps(&self, cid: u16, address: u64, blocks: u32, max_blocks: u32, block_bits: u32) -> Option<(u64, u64)> {
        match plan_prps(address, blocks, max_blocks, block_bits, PRP_LIST_BYTES)? {
            PrpPlan::Single { prp1 } => Some((prp1, 0)),
            PrpPlan::Double { prp1, prp2 } => Some((prp1, prp2)),
            PrpPlan::List { prp1, first_list_page, list_entries } => {
                let (frame_idx, list_off) = prp_slot_location(cid, self.prp_lists_per_frame)?;
                let prp_frame = self.prp_frames.get(frame_idx)?;
                let prp_mem = self.prp_mems.get(frame_idx)?;
                let mut page = first_list_page;
                for i in 0..list_entries {
                    prp_mem.write64(list_off + i * 8, page);
                    page += PAGE;
                }
                Some((prp1, prp_frame.device_address() + list_off as u64))
            }
        }
    }
}

/// The controller cannot be relied on: end, so that the device manager
/// resets it by starting the driver again and the client sends again what
/// was in progress.
fn give_up(why: DeviceError) -> ! {
    println!("nvme: giving up on the controller: {:?}", why);
    silica_rt::exit(2)
}

impl BlockDevice for Disk {
    type Mapping = Shared;

    fn info(&self) -> Info {
        self.info.clone()
    }

    fn namespaces(&self) -> &[u32] {
        &self.ns_ids
    }

    fn namespace_info(&self, nsid: u32) -> Option<Info> {
        self.ns_list.iter().find(|(id, _, _)| *id == nsid).map(|(_, _, info)| info.clone())
    }

    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Shared), Error> {
        let s = self.dma.share(frame, bits, writable).map_err(|_| Error::NoRoom)?;
        Ok((s.address, s))
    }

    fn unmap(&mut self, mapping: Shared) {
        self.dma.unshare(mapping)
    }

    fn start(&mut self, request: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal> {
        self.start_ns(self.nsid, request, address, ticket)
    }

    fn start_ns(&mut self, nsid: u32, request: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal> {
        let Some(&(_, block_bits, ref info)) = self.ns_list.iter().find(|(id, _, _)| *id == nsid) else {
            return Err(Refusal::Fail(Status::Invalid));
        };
        let max_blocks = info.max_blocks;
        if self.io.full() {
            return Err(Refusal::Busy);
        }
        let Some(cid) = self.free.pop() else { return Err(Refusal::Busy) };
        let (opcode, prp1, prp2) = match request.op {
            Op::Flush => (IO_FLUSH, 0, 0),
            Op::Read | Op::Write => match self.prps(cid, address, request.blocks, max_blocks, block_bits) {
                Some((a, b)) => (if matches!(request.op, Op::Read) { IO_READ } else { IO_WRITE }, a, b),
                None => {
                    self.free.push(cid);
                    return Err(Refusal::Fail(Status::Invalid));
                }
            },
        };
        let mut c = [0u32; 16];
        c[0] = opcode | (cid as u32) << 16;
        c[1] = nsid;
        c[6] = prp1 as u32;
        c[7] = (prp1 >> 32) as u32;
        c[8] = prp2 as u32;
        c[9] = (prp2 >> 32) as u32;
        if opcode != IO_FLUSH {
            c[10] = request.block as u32;
            c[11] = (request.block >> 32) as u32;
            c[12] = request.blocks - 1;
        }
        let at = if self.batch_now != 0 {
            self.batch_now
        } else {
            let t = now();
            self.batch_now = t;
            t
        };
        self.tickets[cid as usize] = Some((ticket, at));
        let tickets = &self.tickets;
        self.oldest.started(cid as u32, at, tickets.len(), |s, t| tickets[s as usize].is_some_and(|(_, x)| x == t));
        // An injected fault (`silica_driver::inject`): the controller never
        // sees this command.
        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
            return Ok(());
        }
        self.io.push(&c);
        self.unrung = true;
        Ok(())
    }

    fn kick(&mut self) {
        self.batch_now = 0;
        // An injected fault: the controller resets itself instead.
        #[cfg(feature = "harness")]
        if inject::pending(Fault::Reset) {
            self.regs.write32(CC, self.regs.read32(CC) & !CC_EN);
            self.unrung = false;
            return;
        }
        if self.unrung {
            self.io.ring();
            self.unrung = false;
        }
    }

    fn signals(&mut self, bits: u64, done: &mut Completions<'_>) {
        // An injected fault: this interrupt never came (what it brought
        // waits for the next look).
        #[cfg(feature = "harness")]
        if bits & self.io_bit != 0 && inject::pending(Fault::Missed) {
            return;
        }
        let mut taken = 0usize;
        loop {
            let c = match self.io.pop() {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => give_up(e),
            };
            taken += 1;
            let cid = c.cid;
            // An injected fault: the controller wrote nonsense in it.
            #[cfg(feature = "harness")]
            let cid = if inject::pending(Fault::Garbage) { u16::MAX } else { cid };
            let Some((ticket, _)) = self.tickets.get_mut(cid as usize).and_then(Option::take) else {
                give_up(DeviceError::Protocol("a completion names a command not in progress"));
            };
            self.free.push(c.cid);
            done(ticket, status(c.status));
        }
        if taken > 0 {
            self.io.release();
        } else if bits & (ADMIN_BIT | IO_BIT) != 0 {
            // An interrupt with nothing to show for it: is the controller still well?
            match self.regs.read32(CSTS) {
                u32::MAX => give_up(DeviceError::Protocol("the registers read as all ones: the controller is gone")),
                s if s & CSTS_CFS != 0 => give_up(DeviceError::Protocol("the controller reports fatal status")),
                _ => {}
            }
        }
    }

    fn deadline(&self) -> Option<u64> {
        let limit = silica_driver::io_limit(IO_TIMEOUT_NS);
        let tickets = &self.tickets;
        self.oldest.oldest(|s, t| tickets[s as usize].is_some_and(|(_, x)| x == t)).map(|t| t + limit)
    }

    fn timeout(&mut self, done: &mut Completions<'_>) {
        // What finished without an interrupt first, then the verdict.
        self.signals(0, done);
        if self.deadline().is_some_and(|d| d <= now()) {
            give_up(DeviceError::Timeout("an I/O command the controller never completed"));
        }
    }

    fn shutdown(&mut self) {
        // A normal shutdown (NVMe base specification 2.0, 3.6.2): CC.SHN
        // 01b, then CSTS.SHST reads 10b once the controller has made what
        // it holds durable. A controller turned off without it records an
        // unsafe shutdown and may lose what its cache held.
        let cc = self.regs.read32(CC);
        if cc == u32::MAX {
            println!("nvme: controller gone during shutdown; skipping shutdown wait");
            return;
        }
        self.regs.write32(CC, cc & !(3 << 14) | 1 << 14);
        let regs = &self.regs;
        match silica_driver::settle(self.shutdown_ns, "CSTS.SHST to say the shutdown is complete", || {
            match shutdown_status(regs.read32(CSTS)) {
                ShutdownStatus::Complete => Ok(true),
                ShutdownStatus::Pending => Ok(false),
                ShutdownStatus::Aborted => Err(DeviceError::Protocol("controller gone or fatal during shutdown")),
            }
        }) {
            Ok(()) => println!("nvme: the controller shut down in order"),
            Err(DeviceError::Protocol(why)) => println!("nvme: aborting shutdown wait: {why}"),
            Err(_) => println!("nvme: the controller did not finish its shutdown within {} ms", self.shutdown_ns / 1_000_000),
        }
    }
}

fn run(info: &silica_rt::ProcessInfo) -> Result<Infallible, DeviceError> {
    let device = Device::take(info)?;
    let regs = device.bar(0).ok_or(DeviceError::Missing("BAR 0, the controller's registers"))?;
    if regs.len() < DOORBELLS + 8 {
        return Err(DeviceError::Missing("BAR 0 large enough for the admin doorbells"));
    }
    let cfg = device.config();
    let vendor = cfg.registers().read16(0x00);
    let dev_id = cfg.registers().read16(0x02);
    let rdy_settle = needs_rdy_settle_delay(vendor, dev_id);
    let lines = device.lines.end.saturating_sub(device.lines.start);
    if lines == 0 {
        return Err(DeviceError::Missing("an interrupt"));
    }
    let dma = Dma::new(&device)?;
    let signals = Signals::new()?;
    let (admin_irq, io_irq) = if let Some(msix) = cfg.msix() {
        if msix.vectors == 0 {
            return Err(DeviceError::Missing("an interrupt"));
        }
        let admin = Interrupt::bind_to(&device, 0, signals.sender(ADMIN_BIT)?)?;
        let io = if msix.vectors >= 2 && lines >= 2 { Some(Interrupt::bind_to(&device, 1, signals.sender(IO_BIT)?)?) } else { None };
        (Some(admin), io)
    } else if cfg.msi().is_some() {
        // Single-vector PCI MSI is already bound by `devmgr` to `slots::EVENTS`
        // on `pci::MSI_SIGNAL` (which equals `ADMIN_BIT`).
        (None, None)
    } else {
        return Err(DeviceError::Missing("MSI-X or MSI"));
    };
    // Injected interrupts arrive as the I/O queue's would.
    #[cfg(feature = "harness")]
    let io_bit = if io_irq.is_some() { IO_BIT } else { ADMIN_BIT };
    #[cfg(feature = "harness")]
    inject::interrupts(signals.sender(io_bit)?);

    let cap = read64(&regs, CAP);
    if cap == u64::MAX {
        return Err(DeviceError::Protocol("the registers read as all ones: the controller is gone"));
    }
    if cap >> 37 & 1 == 0 {
        return Err(DeviceError::Missing("the NVM command set"));
    }
    if cap >> 48 & 0xF != 0 {
        return Err(DeviceError::Missing("4 KiB memory pages"));
    }
    let io_entries = nvme::queue_entries(cap, MAX_IO_ENTRIES);
    let stride = 4usize << (cap >> 32 & 0xF);
    let version = regs.read32(VS);

    let (admin, admin_mem, asq, acq) = queue(&dma, &regs, stride, 0, ADMIN_ENTRIES)?;
    let mut ctl = Controller {
        regs: regs.part(0, regs.len()).ok_or(DeviceError::Missing("BAR 0"))?,
        ready_ns: (cap >> 24 & 0xFF).max(1) * 500_000_000,
        listen: signals.listen(),
        admin,
        admin_mem,
        cid: 0,
        taken: 0,
    };

    // Reset: a driver started again finds the controller as the last one left it.
    let cc = regs.read32(CC);
    if cc & CC_EN != 0 {
        // Let an enable in progress finish first; a controller in fatal state never will.
        let _ = ctl.wait_ready(true);
        regs.write32(CC, cc & !CC_EN);
        if rdy_settle && let Some(bits) = signals.wait(Some(silica_rt::clock().now().saturating_add(RDY_SETTLE_DELAY_NS))) {
            ctl.taken |= bits;
        }
    }
    ctl.wait_ready(false)?;
    let a = ADMIN_ENTRIES as u32 - 1;
    regs.write32(AQA, a << 16 | a);
    write64(&regs, ASQ, asq);
    write64(&regs, ACQ, acq);
    regs.write32(CC, CC_ENTRY_SIZES | CC_EN);
    if rdy_settle && let Some(bits) = signals.wait(Some(silica_rt::clock().now().saturating_add(RDY_SETTLE_DELAY_NS))) {
        ctl.taken |= bits;
    }
    ctl.wait_ready(true)?;

    let buffer = dma.memory(12, true)?;
    let m = buffer.shared();
    ctl.identify(&buffer, 1, 0, "Identify Controller")?;
    let mdts = m.read8(77);
    let (sqes, cqes) = (m.read8(512), m.read8(513));
    if sqes & 0xF > 6 || sqes >> 4 < 6 || cqes & 0xF > 4 || cqes >> 4 < 4 {
        return Err(DeviceError::Missing("64-byte submission and 16-byte completion entries"));
    }
    let namespaces = m.read32(516);
    let write_cache = m.read8(525) & 1 != 0;
    let shutdown_ns = match m.read32(88) as u64 {
        0 => SHUTDOWN_NS,
        us => (us * 1000).clamp(1_000_000, 60_000_000_000),
    };
    let mut model = [0u8; 40];
    for (i, b) in model.iter_mut().enumerate() {
        *b = match m.read8(24 + i) {
            c @ 0x20..=0x7E => c,
            _ => b'?',
        };
    }

    // All active namespaces this driver can serve; the first is the default.
    let max_bytes = max_transfer_bytes(mdts, MAX_TRANSFER);
    let mut ns_ids: Vec<u32> = Vec::new();
    let mut ns_list: Vec<(u32, u32, Info)> = Vec::new();
    for nsid in active_namespaces(&mut ctl, &buffer, version, namespaces)? {
        match namespace(&mut ctl, &buffer, nsid)? {
            Ok(ns) => {
                let max_blocks = (max_bytes >> ns.block_bits) as u32;
                if max_blocks == 0 {
                    println!("nvme: namespace {nsid}: not served: block size exceeds controller max transfer");
                    continue;
                }
                let info_ns = Info { block_size: 1 << ns.block_bits, blocks: ns.blocks, read_only: ns.read_only, write_cache, max_blocks };
                ns_ids.push(ns.id);
                ns_list.push((ns.id, ns.block_bits, info_ns));
            }
            // Before NVMe 1.1 the identifiers tried include inactive ones.
            Err(why) if version < 0x0001_0100 && why == NO_BLOCKS => {}
            Err(why) => println!("nvme: namespace {nsid}: not served: {why}"),
        }
    }
    drop(buffer);
    let Some(&(default_nsid, _, ref default_info)) = ns_list.first() else {
        // Nothing here this driver will ever serve: ending well leaves the
        // controller alone, where a failure would have it started again.
        println!("nvme: no namespace this driver can serve; leaving the controller alone");
        silica_rt::exit(0)
    };
    let info_out = default_info.clone();

    // One I/O queue pair (zero-based counts of submission and completion queues).
    let mut c = [0u32; 16];
    c[0] = ADMIN_SET_FEATURES;
    c[10] = FEATURE_QUEUES;
    ctl.admin(c, "Set Features (Number of Queues)")?;
    let (io, io_mem, sq, cq) = queue(&dma, &regs, stride, 1, io_entries)?;
    let vector = io_irq.is_some() as u32;
    // Physically contiguous, interrupts on, on `vector`.
    ctl.create_queue(ADMIN_CREATE_CQ, &io, cq, vector << 16 | 3, "Create I/O Completion Queue")?;
    ctl.create_queue(ADMIN_CREATE_SQ, &io, sq, (io.id as u32) << 16 | 1, "Create I/O Submission Queue")?;

    println!(
        "nvme: {}: namespace {}, {} blocks of {} bytes, {} I/O entries, MSI-X {}, write cache {}, max {} blocks per request",
        core::str::from_utf8(&model).unwrap_or("?").trim_end(),
        default_nsid,
        info_out.blocks,
        info_out.block_size,
        io_entries,
        if io_irq.is_some() { "0 and 1" } else { "0 only" },
        if write_cache { "on" } else { "off" },
        info_out.max_blocks,
    );
    for &(id, _, ref info_ns) in &ns_list[1..] {
        println!("nvme: namespace {id}: {} blocks of {} bytes, served", info_ns.blocks, info_ns.block_size);
    }

    let desired_slots = inflight_slots(io_entries, MAX_INFLIGHT);
    let min_slots = min_inflight_slots(io_entries);
    let PrpPool { frames: prp_frames, mems: prp_mems, lists_per_frame: prp_lists_per_frame, slots } =
        alloc_prp_pool(&dma, desired_slots, min_slots)?;
    if slots < desired_slots {
        println!(
            "nvme: PRP pool scaled to {slots} in-flight slots ({} x {} KiB frames)",
            prp_frames.len(),
            (prp_lists_per_frame * PRP_LIST_BYTES) / 1024
        );
    }
    let disk = Disk {
        dma,
        info: info_out,
        regs,
        nsid: default_nsid,
        ns_ids,
        ns_list,
        prp_frames,
        prp_mems,
        prp_lists_per_frame,
        tickets: (0..slots).map(|_| None).collect(),
        oldest: Oldest::for_slots(slots as usize)?,
        free: (0..slots).rev().collect(),
        unrung: false,
        batch_now: 0,
        #[cfg(feature = "harness")]
        io_bit,
        shutdown_ns,
        io,
        _admin: ctl.admin,
        _admin_mem: ctl.admin_mem,
        _io_mem: io_mem,
        _interrupts: (admin_irq, io_irq),
    };
    // What the admin waits took that was not theirs goes back on the
    // notification, for the loop below to see: the parent's END above all.
    // Taken and dropped, a machine turned off while this driver was coming
    // up was never told to the service, which never flushed the cache or
    // shut the controller down, and was ended where it stood 8 s later
    // (shutdown_flush on a hosted runner, 2026-11-26).
    let back = ctl.taken & !ADMIN_BIT;
    // (The capability that signals them lives as long as the driver.)
    if back != 0 {
        let _ = sys::signal(signals.sender(back)?);
    }
    let mut service = Service::new(disk, signals.sender(CLIENT)?, silica_driver::granted(silica_driver::grant::SERVICE));
    silica_rt::ipc::serve_events(silica_driver::granted(silica_driver::grant::SERVICE), signals.listen(), &mut service)
}
