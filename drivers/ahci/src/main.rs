//! The SATA AHCI 1.3.1 controller driver: one active SATA disk as a
//! `silica.block.Device`.
//!
//! Uses PCI BAR 5 (ABAR) and single-vector PCI MSI bound by `devmgr` to
//! `slots::EVENTS` (`pci::MSI_SIGNAL`), keeping PCI configuration space
//! read-only. Transfers go directly between client-registered DMA frames and
//! the controller via zero-copy PRDTs, using up to 32-deep SATA NCQ
//! (`READ_FPDMA_QUEUED` / `WRITE_FPDMA_QUEUED` + `PxSACT`) when supported by
//! both HBA and drive, with strict `Op::Flush` barrier serialization and
//! graceful fallback to legacy `READ_DMA_EXT` / `WRITE_DMA_EXT`.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use ahci::{
    ATA_CMD_FLUSH_CACHE_EXT, ATA_CMD_IDENTIFY, ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT, BOHC, BOHC_BB_TIMEOUT_NS, BOHC_BOS_TIMEOUT_NS,
    CAP, CAP2, CMD_READ_FPDMA_QUEUED, CMD_WRITE_FPDMA_QUEUED, CmdKind, FlushAction, GHC, GHC_AE, GHC_HR, GHC_IE, IS, MAX_PRDT, MAX_SLOTS,
    PI, PORT_BASE, PORT_PROBE_TIMEOUT_NS, PORT_STOP_TIMEOUT_NS, PORT_STRIDE, PX_CI, PX_CLB, PX_CLBU, PX_CMD, PX_CMD_CR, PX_CMD_FR,
    PX_CMD_FRE, PX_CMD_POD, PX_CMD_ST, PX_CMD_SUD, PX_FB, PX_FBU, PX_IE, PX_IE_MASK, PX_IS, PX_SACT, PX_SERR, PX_SIG, PX_SSTS, PX_TFD,
    PortQueue, PrdtEntry, StopPortStep, TFD_BSY, TFD_DRQ, TFD_ERR, bohc_bios_busy, bohc_bios_owned, bohc_request_os_ownership,
    build_h2d_fis, build_ncq_h2d_fis, build_prdt, cap_slots, cap_sss, cap2_boh, cmd_table_offset, is_ata_signature, is_non_ata_signature,
    is_port_error, negotiate_mode, next_stop_port_step, parse_identify, port_device_detected, port_present, table_frame_bits,
};
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use silica_block::device::{Error, Info};
use silica_block::service::{CLIENT, Completions, Device as BlockDevice, Refusal, Service, Ticket};
use silica_block::{Op, Request, Status};
use silica_driver::dma::{self, Dma, DmaMemory, Shared};
#[cfg(feature = "harness")]
use silica_driver::inject::{self, Fault};
use silica_driver::irq::Signals;
use silica_driver::oldest::Oldest;
use silica_driver::pci::MSI_SIGNAL;
use silica_driver::{Device, DeviceError, grant, granted};
use silica_rt::ipc::serve_events;
use silica_rt::mmio::Mmio;
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

const RESET_TIMEOUT_NS: u64 = 1_000_000_000;
const CMD_TIMEOUT_NS: u64 = 5_000_000_000;
const MAX_TRANSFER_BYTES: u32 = 128 * 1024;
const MAX_DRAIN_ITERS: usize = MAX_SLOTS * 2;

fn now() -> u64 {
    silica_rt::clock().now()
}

fn port_reg(port: usize, off: usize) -> usize {
    PORT_BASE + port * PORT_STRIDE + off
}

fn write_cmd_raw(cl_mem: &Mmio, tables_mem: &Mmio, tables_addr: u64, slot: usize, fis: &[u8; 20], write: bool, prdts: &[PrdtEntry]) {
    let toff = cmd_table_offset(slot).expect("AHCI command slot out of range");
    for (i, chunk) in fis.as_chunks::<4>().0.iter().enumerate() {
        tables_mem.write32(toff + i * 4, u32::from_le_bytes(*chunk));
    }
    for (i, p) in prdts.iter().enumerate() {
        let po = toff + 0x80 + i * 16;
        tables_mem.write32(po, p.dba);
        tables_mem.write32(po + 4, p.dbau);
        tables_mem.write32(po + 8, 0);
        tables_mem.write32(po + 12, p.dbc);
    }
    // Command header at `slot * 32`: CFL=5 dwords, W bit 6, PRDTL in bits 16..31.
    let ho = slot * 32;
    let flags = 5u32 | if write { 1 << 6 } else { 0 } | ((prdts.len() as u32) << 16);
    let ctba = tables_addr + toff as u64;
    cl_mem.write32(ho, flags);
    cl_mem.write32(ho + 4, 0); // PRDBC cleared
    cl_mem.write32(ho + 8, ctba as u32);
    cl_mem.write32(ho + 12, (ctba >> 32) as u32);
    cl_mem.write32(ho + 16, 0);
    cl_mem.write32(ho + 20, 0);
    cl_mem.write32(ho + 24, 0);
    cl_mem.write32(ho + 28, 0);
}

struct Disk {
    dma: Dma,
    info: Info,
    regs: Mmio,
    port: usize,
    /// Command List (offset 0, 1 KiB for 32 headers) + Received FIS (offset 1024, 256 B).
    _cl_fb: DmaMemory,
    cl_mem: Mmio,
    /// Up to 32 × 256-byte Command Tables (4 KiB for <=16 slots, 8 KiB for 17..=32 slots).
    tables: DmaMemory,
    tables_mem: Mmio,
    slots: Vec<Option<(Ticket, u64)>>,
    /// Flush ticket parked while waiting for active NCQ commands to drain to 0.
    queued_flush: Option<(Ticket, u64)>,
    oldest: Oldest,
    queue: PortQueue,
    #[cfg(feature = "harness")]
    stuck_mask: u32,
}

impl Disk {
    fn write_cmd(&self, slot: usize, fis: &[u8; 20], write: bool, prdts: &[PrdtEntry]) {
        write_cmd_raw(&self.cl_mem, &self.tables_mem, self.tables.device_address(), slot, fis, write, prdts);
    }

    fn issue_flush(&mut self, slot: usize, ticket: Ticket) {
        let fis = build_h2d_fis(ATA_CMD_FLUSH_CACHE_EXT, 0, 0);
        self.write_cmd(slot, &fis, false, &[]);
        let at = now();
        self.slots[slot] = Some((ticket, at));
        let slots = &self.slots;
        self.oldest.started(slot as u32, at, slots.len(), |s, t| slots[s as usize].is_some_and(|(_, x)| x == t));
        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
            self.stuck_mask |= 1u32 << slot;
            return;
        }
        self.queue.mark_pending(slot, CmdKind::NonQueued);
        // Ring PxCI immediately: Flush is never batched with NCQ commands, and
        // Service::next_flush() may invoke start(Flush) outside pump().
        self.kick();
    }

    fn give_up(&self, why: DeviceError) -> ! {
        println!("ahci: giving up on controller: {why:?}");
        silica_rt::exit(2)
    }
}

impl BlockDevice for Disk {
    type Mapping = Shared;

    fn info(&self) -> Info {
        self.info.clone()
    }

    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Shared), Error> {
        let s = self.dma.share(frame, bits, writable).map_err(|_| Error::NoRoom)?;
        Ok((s.address, s))
    }

    fn unmap(&mut self, mapping: Shared) {
        self.dma.unshare(mapping)
    }

    fn start(&mut self, request: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal> {
        if matches!(request.op, Op::Flush) {
            return match self.queue.alloc_flush() {
                Some(FlushAction::IssueNow(slot)) => {
                    self.issue_flush(slot, ticket);
                    Ok(())
                }
                Some(FlushAction::WaitForDrain) => {
                    self.queued_flush = Some((ticket, now()));
                    Ok(())
                }
                None => Err(Refusal::Busy),
            };
        }

        let bytes = request.blocks as u64 * self.info.block_size as u64;
        let mut prdts = [PrdtEntry { dba: 0, dbau: 0, dbc: 0 }; MAX_PRDT];
        let Some(prdt_n) = build_prdt(address, bytes, &mut prdts) else {
            return Err(Refusal::Fail(Status::Invalid));
        };
        let count = u16::try_from(request.blocks).map_err(|_| Refusal::Fail(Status::Invalid))?;
        let Some((slot, kind)) = self.queue.alloc_io() else {
            return Err(Refusal::Busy);
        };
        let write = matches!(request.op, Op::Write);
        let fis = match kind {
            CmdKind::Ncq => {
                let cmd = if write { CMD_WRITE_FPDMA_QUEUED } else { CMD_READ_FPDMA_QUEUED };
                build_ncq_h2d_fis(cmd, request.block, count, slot as u8)
            }
            CmdKind::NonQueued => {
                let cmd = if write { ATA_CMD_WRITE_DMA_EXT } else { ATA_CMD_READ_DMA_EXT };
                build_h2d_fis(cmd, request.block, count)
            }
        };
        self.write_cmd(slot, &fis, write, &prdts[..prdt_n]);
        let at = now();
        self.slots[slot] = Some((ticket, at));
        let slots = &self.slots;
        self.oldest.started(slot as u32, at, slots.len(), |s, t| slots[s as usize].is_some_and(|(_, x)| x == t));
        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
            self.stuck_mask |= 1u32 << slot;
            return Ok(());
        }
        self.queue.mark_pending(slot, kind);
        Ok(())
    }

    fn kick(&mut self) {
        let (sact, ci) = self.queue.take_doorbells();
        if ci != 0 {
            fence(Ordering::Release);
            dma::write_barrier();
            if sact != 0 {
                // AHCI 1.3.1 §5.5.2: PxSACT MUST be written before PxCI for NCQ commands.
                self.regs.write32(port_reg(self.port, PX_SACT), sact);
                dma::write_barrier();
            }
            self.regs.write32(port_reg(self.port, PX_CI), ci);
        }
    }

    fn signals(&mut self, bits: u64, done: &mut Completions<'_>) {
        #[cfg(feature = "harness")]
        if bits & MSI_SIGNAL != 0 && inject::pending(Fault::Missed) {
            return;
        }
        let _ = bits;
        // Edge-triggered MSI drain loop (AHCI 1.3.1 §10.7.2.1): clear PxIS and
        // complete ready slots before clearing HBA IS, then verify PxIS stayed
        // 0 after IS clear so a completion arriving in that window never leaves
        // IS latched without a fresh MSI edge. Bounded to prevent livelock.
        for _ in 0..MAX_DRAIN_ITERS {
            let pis = self.regs.read32(port_reg(self.port, PX_IS));
            if pis != 0 && pis != u32::MAX {
                self.regs.write32(port_reg(self.port, PX_IS), pis);
            }
            let serr = self.regs.read32(port_reg(self.port, PX_SERR));
            if serr != 0 && serr != u32::MAX {
                self.regs.write32(port_reg(self.port, PX_SERR), serr);
            }
            let tfd = self.regs.read32(port_reg(self.port, PX_TFD));
            if pis == u32::MAX || tfd == u32::MAX || is_port_error(pis, tfd, serr) {
                if pis != u32::MAX {
                    self.regs.write32(IS, 1 << self.port);
                }
                dma::read_barrier();
                let (active, _) = self.queue.fail_all();
                for slot in 0..self.slots.len() {
                    if active & (1u32 << slot) != 0
                        && let Some((ticket, _)) = self.slots[slot].take()
                    {
                        done(ticket, Err(Status::Io));
                    }
                }
                if let Some((ticket, _)) = self.queued_flush.take() {
                    done(ticket, Err(Status::Io));
                }
                let _ = stop_port(&self.regs, self.port);
                self.give_up(DeviceError::Protocol("AHCI port taskfile/bus error"));
            }
            // Read PxCI before PxSACT: NCQ clears PxCI on queue-ack and PxSACT on
            // Set Device Bits completion, so reading PxCI first avoids missing a
            // concurrent SDB completion.
            let ci = self.regs.read32(port_reg(self.port, PX_CI));
            let sact = self.regs.read32(port_reg(self.port, PX_SACT));
            #[cfg(feature = "harness")]
            let (sact, ci) = (sact | self.stuck_mask, ci | self.stuck_mask);
            let (finished, release_flush) = self.queue.complete(sact, ci);
            if finished != 0 || release_flush.is_some() {
                dma::read_barrier();
                for slot in 0..self.slots.len() {
                    if finished & (1u32 << slot) != 0
                        && let Some((ticket, _)) = self.slots[slot].take()
                    {
                        done(ticket, Ok(()));
                    }
                }
                if let Some(flush_slot) = release_flush
                    && let Some((ticket, _)) = self.queued_flush.take()
                {
                    self.issue_flush(flush_slot, ticket);
                }
            }
            // Only clear HBA IS once PxIS has drained; then re-read PxIS to
            // flush the posted write and catch any completion that landed just
            // before IS was cleared.
            if self.regs.read32(port_reg(self.port, PX_IS)) != 0 {
                continue;
            }
            self.regs.write32(IS, 1 << self.port);
            if self.regs.read32(port_reg(self.port, PX_IS)) == 0 {
                break;
            }
        }
    }

    fn deadline(&self) -> Option<u64> {
        let slots = &self.slots;
        self.oldest.oldest(|s, t| slots[s as usize].is_some_and(|(_, x)| x == t)).map(|t| t + silica_driver::io_limit(CMD_TIMEOUT_NS))
    }

    fn timeout(&mut self, done: &mut Completions<'_>) {
        self.signals(0, done);
        if self.deadline().is_some_and(|d| d <= now()) {
            let _ = stop_port(&self.regs, self.port);
            self.give_up(DeviceError::Timeout("an AHCI command never completed"));
        }
    }

    fn shutdown(&mut self) {
        let _ = stop_port(&self.regs, self.port);
    }
}

/// Place an AHCI port into the idle state per AHCI 1.3.1 §10.1.2.
///
/// Strictly separates the two phases: first clears `PxCMD.ST` and waits up to
/// 500 ms for `PxCMD.CR == 0`, and ONLY THEN clears `PxCMD.FRE` and waits up
/// to 500 ms for `PxCMD.FR == 0`.
fn stop_port(regs: &Mmio, port: usize) -> Result<(), DeviceError> {
    let read_cmd = || -> Result<u32, DeviceError> {
        let cmd = regs.read32(port_reg(port, PX_CMD));
        if cmd == u32::MAX {
            return Err(DeviceError::Protocol("AHCI registers read as all ones"));
        }
        Ok(cmd)
    };

    // Phase 1: clear ST (if set) and settle until CR == 0 (500 ms per AHCI §10.1.2).
    match next_stop_port_step(read_cmd()?) {
        StopPortStep::ClearSt(next) => {
            regs.write32(port_reg(port, PX_CMD), next);
            let _ = regs.read32(port_reg(port, PX_CMD));
            silica_driver::settle(PORT_STOP_TIMEOUT_NS, "AHCI port CR clear", || Ok(read_cmd()? & PX_CMD_CR == 0))?;
        }
        StopPortStep::WaitCr => {
            silica_driver::settle(PORT_STOP_TIMEOUT_NS, "AHCI port CR clear", || Ok(read_cmd()? & PX_CMD_CR == 0))?;
        }
        StopPortStep::ClearFre(_) | StopPortStep::WaitFr | StopPortStep::Idle => {}
    }

    // Phase 2: only once ST == 0 and CR == 0, clear FRE and settle until FR == 0 (500 ms).
    match next_stop_port_step(read_cmd()?) {
        StopPortStep::ClearFre(next) => {
            regs.write32(port_reg(port, PX_CMD), next);
            let _ = regs.read32(port_reg(port, PX_CMD));
            silica_driver::settle(PORT_STOP_TIMEOUT_NS, "AHCI port FR clear", || Ok(read_cmd()? & PX_CMD_FR == 0))?;
        }
        StopPortStep::WaitFr => {
            silica_driver::settle(PORT_STOP_TIMEOUT_NS, "AHCI port FR clear", || Ok(read_cmd()? & PX_CMD_FR == 0))?;
        }
        StopPortStep::Idle => {}
        StopPortStep::ClearSt(_) | StopPortStep::WaitCr => {
            return Err(DeviceError::Protocol("AHCI port ST/CR remained set during stop"));
        }
    }
    Ok(())
}

fn start_port(regs: &Mmio, port: usize) -> Result<(), DeviceError> {
    // Enable FIS receive + spin-up/power-on first so the device can deliver
    // its initial D2H FIS after HBA reset and clear PxTFD.BSY.
    let cmd = regs.read32(port_reg(port, PX_CMD)) | PX_CMD_FRE | PX_CMD_SUD | PX_CMD_POD;
    regs.write32(port_reg(port, PX_CMD), cmd);
    let _ = regs.read32(port_reg(port, PX_CMD));
    silica_driver::settle(RESET_TIMEOUT_NS, "AHCI port idle", || {
        let tfd = regs.read32(port_reg(port, PX_TFD));
        if tfd == u32::MAX {
            return Err(DeviceError::Protocol("AHCI registers read as all ones"));
        }
        Ok(tfd & (TFD_BSY | TFD_DRQ) == 0)
    })?;
    // AHCI §10.1.2: verify PxCMD.CR == 0 before setting PxCMD.ST.
    silica_driver::settle(PORT_STOP_TIMEOUT_NS, "AHCI port CR clear before start", || {
        let c = regs.read32(port_reg(port, PX_CMD));
        if c == u32::MAX {
            return Err(DeviceError::Protocol("AHCI registers read as all ones"));
        }
        Ok(c & PX_CMD_CR == 0)
    })?;
    regs.write32(port_reg(port, PX_CMD), cmd | PX_CMD_ST);
    let _ = regs.read32(port_reg(port, PX_CMD));
    Ok(())
}

/// Perform AHCI 1.3.1 §10.6.3 BIOS/OS Handoff via `BOHC` when `CAP2.BOH` is set.
fn bios_handoff(regs: &Mmio) -> Result<(), DeviceError> {
    let cap2 = regs.read32(CAP2);
    if cap2 == u32::MAX {
        return Err(DeviceError::Protocol("AHCI registers read as all ones"));
    }
    if !cap2_boh(cap2) {
        return Ok(());
    }
    let bohc = regs.read32(BOHC);
    if bohc == u32::MAX {
        return Err(DeviceError::Protocol("AHCI registers read as all ones"));
    }
    regs.write32(BOHC, bohc_request_os_ownership(bohc));
    let _ = regs.read32(BOHC); // flush posted MMIO write
    match silica_driver::settle(BOHC_BOS_TIMEOUT_NS, "AHCI BIOS/OS handoff (BOS)", || {
        let v = regs.read32(BOHC);
        if v == u32::MAX {
            return Err(DeviceError::Protocol("AHCI registers read as all ones"));
        }
        Ok(!bohc_bios_owned(v))
    }) {
        Ok(()) | Err(DeviceError::Timeout(_)) => {}
        Err(e) => return Err(e),
    }
    let after = regs.read32(BOHC);
    if after == u32::MAX {
        return Err(DeviceError::Protocol("AHCI registers read as all ones"));
    }
    if bohc_bios_busy(after) {
        match silica_driver::settle(BOHC_BB_TIMEOUT_NS, "AHCI BIOS/OS handoff (BB)", || {
            let v = regs.read32(BOHC);
            if v == u32::MAX {
                return Err(DeviceError::Protocol("AHCI registers read as all ones"));
            }
            Ok(!bohc_bios_owned(v) && !bohc_bios_busy(v))
        }) {
            Ok(()) | Err(DeviceError::Timeout(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let final_bohc = regs.read32(BOHC);
    if final_bohc == u32::MAX {
        return Err(DeviceError::Protocol("AHCI registers read as all ones"));
    }
    if bohc_bios_owned(final_bohc) {
        return Err(DeviceError::Timeout("BIOS did not release AHCI BOHC ownership"));
    }
    Ok(())
}

/// Probe a present port whose `PxSIG` has not yet latched by enabling `FRE`
/// with a valid temporary `CLB`/`FB` so the initial Register D2H FIS can latch
/// `PxSIG` and clear `PxTFD.BSY`/`DRQ`. Stops the port if it is not ATA.
fn probe_unlatched_port(regs: &Mmio, port: usize, cl_addr: u64, fb_addr: u64) -> Result<bool, DeviceError> {
    stop_port(regs, port)?;
    regs.write32(port_reg(port, PX_CLB), cl_addr as u32);
    regs.write32(port_reg(port, PX_CLBU), (cl_addr >> 32) as u32);
    regs.write32(port_reg(port, PX_FB), fb_addr as u32);
    regs.write32(port_reg(port, PX_FBU), (fb_addr >> 32) as u32);
    regs.write32(port_reg(port, PX_SERR), u32::MAX);
    regs.write32(port_reg(port, PX_IS), u32::MAX);
    let cmd = regs.read32(port_reg(port, PX_CMD)) | PX_CMD_FRE | PX_CMD_SUD | PX_CMD_POD;
    regs.write32(port_reg(port, PX_CMD), cmd);
    let _ = regs.read32(port_reg(port, PX_CMD));

    match silica_driver::settle(PORT_PROBE_TIMEOUT_NS, "AHCI port signature latch", || {
        let tfd = regs.read32(port_reg(port, PX_TFD));
        if tfd == u32::MAX {
            return Err(DeviceError::Protocol("AHCI registers read as all ones"));
        }
        let sig = regs.read32(port_reg(port, PX_SIG));
        Ok(is_ata_signature(sig) || is_non_ata_signature(sig) || (tfd & (TFD_BSY | TFD_DRQ) == 0 && sig != 0xFFFF_FFFF && sig != 0))
    }) {
        Ok(()) | Err(DeviceError::Timeout(_)) => {}
        Err(e) => return Err(e),
    }

    let sig = regs.read32(port_reg(port, PX_SIG));
    if is_ata_signature(sig) {
        Ok(true)
    } else {
        let _ = stop_port(regs, port);
        Ok(false)
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: ahci: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let regs = device.bar(5).ok_or(DeviceError::Missing("BAR 5 (AHCI ABAR)"))?;
    if regs.len() < 0x180 {
        return Err(DeviceError::Missing("AHCI ABAR registers"));
    }
    let dma = Dma::new(&device)?;

    // AHCI 1.3.1 §10.6.3: take OS ownership via BOHC BEFORE touching HBA reset.
    bios_handoff(&regs)?;

    // Quick probe before HBA reset: when staggered spin-up (CAP.SSS) is not
    // active and no implemented port reports a connected/negotiating SATA
    // device, exit immediately so we don't stall on empty q35 ICH9 AHCI.
    let cap_pre = regs.read32(CAP);
    if cap_pre == u32::MAX {
        return Err(DeviceError::Protocol("AHCI registers read as all ones"));
    }
    let pi_pre = regs.read32(PI);
    let any_possible = cap_sss(cap_pre)
        || (0..32).any(|p| {
            pi_pre & (1 << p) != 0 && port_reg(p, PX_CI) + 4 <= regs.len() && port_device_detected(regs.read32(port_reg(p, PX_SSTS)))
        });
    if !any_possible {
        println!("ahci: no active SATA disk found; leaving controller alone");
        silica_rt::exit(0)
    }

    // Enable AHCI mode and perform HBA reset.
    regs.write32(GHC, regs.read32(GHC) | GHC_AE);
    regs.write32(GHC, regs.read32(GHC) | GHC_HR);
    silica_driver::settle(RESET_TIMEOUT_NS, "AHCI HBA reset", || {
        let ghc = regs.read32(GHC);
        if ghc == u32::MAX {
            return Err(DeviceError::Protocol("AHCI registers read as all ones"));
        }
        Ok(ghc & GHC_HR == 0)
    })?;
    regs.write32(GHC, GHC_AE);

    let cap = regs.read32(CAP);
    let hw_slots = cap_slots(cap).min(MAX_SLOTS);
    let pi = regs.read32(PI);
    let mut valid_ports_mask: u32 = 0;
    for p in 0..32 {
        if pi & (1 << p) == 0 {
            continue;
        }
        if port_reg(p, PX_CI) + 4 > regs.len() {
            break;
        }
        valid_ports_mask |= 1u32 << p;
        // If CAP.SSS (staggered spin-up) is set, assert SUD + POD on each
        // implemented port so bare-metal drives spin up and negotiate COMRESET.
        if cap_sss(cap) {
            let cmd = regs.read32(port_reg(p, PX_CMD));
            regs.write32(port_reg(p, PX_CMD), cmd | PX_CMD_SUD | PX_CMD_POD);
            let _ = regs.read32(port_reg(p, PX_CMD));
        }
    }

    let cl_fb = dma.memory(12, true)?;
    let tables = dma.memory(table_frame_bits(hw_slots), false)?;
    let cl_mem = cl_fb.shared();
    let tables_mem = tables.shared();
    let cl_addr = cl_fb.device_address();
    let fb_addr = cl_addr + 1024;

    // Poll implemented ports across a bounded settle window (200 ms), returning
    // immediately once an ATA disk is ready (zero extra delay on QEMU) while
    // skipping non-ATA signatures (ATAPI, SEMB, PM) and allowing COMRESET links
    // on bare metal to settle.
    let mut found_port = None;
    let mut skipped_mask: u32 = 0;
    match silica_driver::settle(PORT_PROBE_TIMEOUT_NS, "AHCI SATA port discovery", || {
        for p in 0..32 {
            let bit = 1u32 << p;
            if valid_ports_mask & bit == 0 || skipped_mask & bit != 0 {
                continue;
            }
            let ssts = regs.read32(port_reg(p, PX_SSTS));
            if ssts == u32::MAX {
                return Err(DeviceError::Protocol("AHCI registers read as all ones"));
            }
            if !port_present(ssts) {
                continue;
            }
            let sig = regs.read32(port_reg(p, PX_SIG));
            if is_ata_signature(sig) {
                found_port = Some(p);
                return Ok(true);
            }
            if is_non_ata_signature(sig) {
                skipped_mask |= bit;
                continue;
            }
            // Link is up (DET=3, IPM=1) but PxSIG is not latched yet: enable FRE
            // with our temporary CLB/FB so the initial D2H FIS latches PxSIG.
            if probe_unlatched_port(&regs, p, cl_addr, fb_addr)? {
                found_port = Some(p);
                return Ok(true);
            }
            skipped_mask |= bit;
        }
        // Stop waiting early if every implemented port has already been ruled out.
        Ok(found_port.is_some() || skipped_mask == valid_ports_mask)
    }) {
        Ok(()) | Err(DeviceError::Timeout(_)) => {}
        Err(e) => return Err(e),
    }

    let Some(port) = found_port else {
        println!("ahci: no active SATA disk found; leaving controller alone");
        silica_rt::exit(0)
    };

    stop_port(&regs, port)?;
    regs.write32(port_reg(port, PX_CLB), cl_addr as u32);
    regs.write32(port_reg(port, PX_CLBU), (cl_addr >> 32) as u32);
    regs.write32(port_reg(port, PX_FB), fb_addr as u32);
    regs.write32(port_reg(port, PX_FBU), (fb_addr >> 32) as u32);
    regs.write32(port_reg(port, PX_SERR), u32::MAX);
    regs.write32(port_reg(port, PX_IS), u32::MAX);
    regs.write32(IS, 1 << port);
    start_port(&regs, port)?;

    // Run ATA IDENTIFY DEVICE on slot 0 (polled before enabling interrupts).
    let id_buf = dma.memory(12, true)?;
    let mut prdts = [PrdtEntry { dba: 0, dbau: 0, dbc: 0 }; MAX_PRDT];
    let n = build_prdt(id_buf.device_address(), 512, &mut prdts).ok_or(DeviceError::Protocol("bad IDENTIFY PRDT"))?;
    let fis = build_h2d_fis(ATA_CMD_IDENTIFY, 0, 0);
    write_cmd_raw(&cl_mem, &tables_mem, tables.device_address(), 0, &fis, false, &prdts[..n]);
    fence(Ordering::Release);
    dma::write_barrier();
    regs.write32(port_reg(port, PX_CI), 1);
    silica_driver::settle(CMD_TIMEOUT_NS, "ATA IDENTIFY", || Ok(regs.read32(port_reg(port, PX_CI)) & 1 == 0))?;
    if regs.read32(port_reg(port, PX_TFD)) & TFD_ERR != 0 {
        return Err(DeviceError::Protocol("ATA IDENTIFY failed"));
    }
    dma::read_barrier();
    let mut raw_id = [0u8; 512];
    let id_shared = id_buf.shared();
    for (i, b) in raw_id.iter_mut().enumerate() {
        *b = id_shared.read8(i);
    }
    let drive = parse_identify(&raw_id).map_err(DeviceError::Protocol)?;
    let mode = negotiate_mode(cap, &drive);
    let max_blocks = (MAX_TRANSFER_BYTES / drive.block_size).max(1);
    let info = Info { block_size: drive.block_size, blocks: drive.blocks, read_only: false, write_cache: drive.write_cache, max_blocks };

    let disk = Disk {
        dma,
        info,
        regs,
        port,
        _cl_fb: cl_fb,
        cl_mem,
        tables,
        tables_mem,
        slots: (0..mode.max_slots).map(|_| None).collect(),
        queued_flush: None,
        oldest: Oldest::for_slots(mode.max_slots)?,
        queue: PortQueue::new(mode),
        #[cfg(feature = "harness")]
        stuck_mask: 0,
    };

    // Clear pending status/errors and enable port + HBA interrupts (including SDBE for NCQ).
    disk.regs.write32(port_reg(port, PX_SERR), u32::MAX);
    disk.regs.write32(port_reg(port, PX_IS), u32::MAX);
    disk.regs.write32(IS, 1 << port);
    disk.regs.write32(port_reg(port, PX_IE), PX_IE_MASK);
    disk.regs.write32(GHC, GHC_AE | GHC_IE);

    println!(
        "ahci: port {}: {}, {} blocks of {} bytes, {} slots ({}), write cache {}, DMA {}",
        port,
        core::str::from_utf8(&drive.model).unwrap_or("?").trim_end(),
        drive.blocks,
        drive.block_size,
        mode.max_slots,
        if mode.ncq { "NCQ" } else { "DMA" },
        if drive.write_cache { "on" } else { "off" },
        if disk.dma.confined() { "confined by the IOMMU" } else { "not confined" },
    );

    let signals = Signals::new()?;
    let _ = MSI_SIGNAL;
    let mut service = Service::new(disk, signals.sender(CLIENT)?, granted(grant::SERVICE));
    serve_events(granted(grant::SERVICE), signals.listen(), &mut service)
}
