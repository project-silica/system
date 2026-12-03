//! The SATA AHCI 1.3.1 controller driver: one active SATA disk as a
//! `silica.block.Device`.
//!
//! Uses PCI BAR 5 (ABAR) and single-vector PCI MSI bound by `devmgr` to
//! `slots::EVENTS` (`pci::MSI_SIGNAL`), keeping PCI configuration space
//! read-only. Transfers go directly between client-registered DMA frames and
//! the controller via zero-copy PRDTs.
#![no_std]
#![no_main]

extern crate alloc;

use ahci::{
    ATA_CMD_FLUSH_CACHE_EXT, ATA_CMD_IDENTIFY, ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT, CAP, GHC, GHC_AE, GHC_HR, GHC_IE, IS, MAX_PRDT,
    PI, PORT_BASE, PORT_STRIDE, PX_CI, PX_CLB, PX_CLBU, PX_CMD, PX_CMD_CR, PX_CMD_FR, PX_CMD_FRE, PX_CMD_ST, PX_FB, PX_FBU, PX_IE,
    PX_IE_ERR, PX_IE_MASK, PX_IS, PX_SERR, PX_SIG, PX_SSTS, PX_TFD, PrdtEntry, SATA_SIG_ATA, SLOTS, TFD_BSY, TFD_DRQ, TFD_ERR,
    build_h2d_fis, build_prdt, parse_identify, port_present,
};
use alloc::vec::Vec;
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

fn now() -> u64 {
    silica_rt::clock().now()
}

fn port_reg(port: usize, off: usize) -> usize {
    PORT_BASE + port * PORT_STRIDE + off
}

struct Disk {
    dma: Dma,
    info: Info,
    regs: Mmio,
    port: usize,
    /// Command List (offset 0, 1 KiB) + Received FIS (offset 1024, 256 B).
    _cl_fb: DmaMemory,
    cl_mem: Mmio,
    /// 16 × 256-byte Command Tables in one 4 KiB DMA page.
    tables: DmaMemory,
    tables_mem: Mmio,
    slots: Vec<Option<(Ticket, u64)>>,
    oldest: Oldest,
    active_mask: u32,
    pending_ci: u32,
    max_slots: usize,
}

impl Disk {
    fn write_cmd(&self, slot: usize, fis: &[u8; 20], write: bool, prdts: &[PrdtEntry]) {
        // Command table at `slot * 256`.
        let toff = slot * 256;
        for (i, chunk) in fis.as_chunks::<4>().0.iter().enumerate() {
            self.tables_mem.write32(toff + i * 4, u32::from_le_bytes(*chunk));
        }
        for (i, p) in prdts.iter().enumerate() {
            let po = toff + 0x80 + i * 16;
            self.tables_mem.write32(po, p.dba);
            self.tables_mem.write32(po + 4, p.dbau);
            self.tables_mem.write32(po + 8, 0);
            self.tables_mem.write32(po + 12, p.dbc);
        }
        // Command header at `slot * 32`: CFL=5 dwords, W bit 6, PRDTL in bits 16..31.
        let ho = slot * 32;
        let flags = 5u32 | if write { 1 << 6 } else { 0 } | ((prdts.len() as u32) << 16);
        let ctba = self.tables.device_address() + toff as u64;
        self.cl_mem.write32(ho, flags);
        self.cl_mem.write32(ho + 4, 0); // PRDBC cleared
        self.cl_mem.write32(ho + 8, ctba as u32);
        self.cl_mem.write32(ho + 12, (ctba >> 32) as u32);
        self.cl_mem.write32(ho + 16, 0);
        self.cl_mem.write32(ho + 20, 0);
        self.cl_mem.write32(ho + 24, 0);
        self.cl_mem.write32(ho + 28, 0);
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
        let Some(slot) = (0..self.max_slots).find(|&i| self.slots[i].is_none()) else {
            return Err(Refusal::Busy);
        };
        let mut prdts = [PrdtEntry { dba: 0, dbau: 0, dbc: 0 }; MAX_PRDT];
        let (fis, write, prdt_n) = match request.op {
            Op::Flush => (build_h2d_fis(ATA_CMD_FLUSH_CACHE_EXT, 0, 0), false, 0usize),
            Op::Read | Op::Write => {
                let bytes = request.blocks as u64 * self.info.block_size as u64;
                let Some(n) = build_prdt(address, bytes, &mut prdts) else {
                    return Err(Refusal::Fail(Status::Invalid));
                };
                let count = u16::try_from(request.blocks).map_err(|_| Refusal::Fail(Status::Invalid))?;
                let cmd = if matches!(request.op, Op::Read) { ATA_CMD_READ_DMA_EXT } else { ATA_CMD_WRITE_DMA_EXT };
                (build_h2d_fis(cmd, request.block, count), matches!(request.op, Op::Write), n)
            }
        };
        self.write_cmd(slot, &fis, write, &prdts[..prdt_n]);
        let at = now();
        self.slots[slot] = Some((ticket, at));
        let slots = &self.slots;
        self.oldest.started(slot as u32, at, slots.len(), |s, t| slots[s as usize].is_some_and(|(_, x)| x == t));
        self.active_mask |= 1 << slot;
        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
            return Ok(());
        }
        self.pending_ci |= 1 << slot;
        Ok(())
    }

    fn kick(&mut self) {
        if self.pending_ci != 0 {
            dma::write_barrier();
            self.regs.write32(port_reg(self.port, PX_CI), self.pending_ci);
            self.pending_ci = 0;
        }
    }

    fn signals(&mut self, bits: u64, done: &mut Completions<'_>) {
        #[cfg(feature = "harness")]
        if bits & MSI_SIGNAL != 0 && inject::pending(Fault::Missed) {
            return;
        }
        let _ = bits;
        let pis = self.regs.read32(port_reg(self.port, PX_IS));
        if pis != 0 {
            self.regs.write32(port_reg(self.port, PX_IS), pis);
        }
        self.regs.write32(IS, 1 << self.port);
        let err = pis & PX_IE_ERR != 0 || self.regs.read32(port_reg(self.port, PX_TFD)) & TFD_ERR != 0;
        let ci = self.regs.read32(port_reg(self.port, PX_CI));
        let finished = self.active_mask & !ci;
        if finished == 0 && !err {
            return;
        }
        dma::read_barrier();
        for slot in 0..self.max_slots {
            let bit = 1u32 << slot;
            if finished & bit != 0 || (err && self.active_mask & bit != 0) {
                self.active_mask &= !bit;
                if let Some((ticket, _)) = self.slots[slot].take() {
                    done(ticket, if err { Err(Status::Io) } else { Ok(()) });
                }
            }
        }
        if err {
            self.give_up(DeviceError::Protocol("AHCI port taskfile/bus error"));
        }
    }

    fn deadline(&self) -> Option<u64> {
        let slots = &self.slots;
        self.oldest.oldest(|s, t| slots[s as usize].is_some_and(|(_, x)| x == t)).map(|t| t + silica_driver::io_limit(CMD_TIMEOUT_NS))
    }

    fn timeout(&mut self, done: &mut Completions<'_>) {
        self.signals(0, done);
        if self.deadline().is_some_and(|d| d <= now()) {
            self.give_up(DeviceError::Timeout("an AHCI command never completed"));
        }
    }
}

fn stop_port(regs: &Mmio, port: usize) -> Result<(), DeviceError> {
    let cmd = regs.read32(port_reg(port, PX_CMD));
    if cmd & (PX_CMD_ST | PX_CMD_CR | PX_CMD_FRE | PX_CMD_FR) != 0 {
        regs.write32(port_reg(port, PX_CMD), cmd & !(PX_CMD_ST | PX_CMD_FRE));
        silica_driver::settle(RESET_TIMEOUT_NS, "AHCI port stop", || {
            Ok(regs.read32(port_reg(port, PX_CMD)) & (PX_CMD_CR | PX_CMD_FR) == 0)
        })?;
    }
    Ok(())
}

fn start_port(regs: &Mmio, port: usize) -> Result<(), DeviceError> {
    // Enable FIS receive + spin-up/power-on first so the device can deliver
    // its initial D2H FIS after HBA reset and clear PxTFD.BSY.
    let cmd = regs.read32(port_reg(port, PX_CMD)) | PX_CMD_FRE | (1 << 1) | (1 << 2);
    regs.write32(port_reg(port, PX_CMD), cmd);
    let _ = regs.read32(port_reg(port, PX_CMD));
    silica_driver::settle(RESET_TIMEOUT_NS, "AHCI port idle", || Ok(regs.read32(port_reg(port, PX_TFD)) & (TFD_BSY | TFD_DRQ) == 0))?;
    regs.write32(port_reg(port, PX_CMD), cmd | PX_CMD_ST);
    Ok(())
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

    // Quick probe before HBA reset: if no implemented port has a connected
    // SATA device, exit immediately so we don't stall on empty q35 ICH9 AHCI.
    let pi_pre = regs.read32(PI);
    let any_present =
        (0..32).any(|p| pi_pre & (1 << p) != 0 && port_reg(p, PX_CI) + 4 <= regs.len() && port_present(regs.read32(port_reg(p, PX_SSTS))));
    if !any_present {
        println!("ahci: no active SATA disk found; leaving controller alone");
        silica_rt::exit(0)
    }

    // Enable AHCI mode and perform HBA reset.
    regs.write32(GHC, regs.read32(GHC) | GHC_AE);
    regs.write32(GHC, regs.read32(GHC) | GHC_HR);
    silica_driver::settle(RESET_TIMEOUT_NS, "AHCI HBA reset", || Ok(regs.read32(GHC) & GHC_HR == 0))?;
    regs.write32(GHC, GHC_AE);

    let cap = regs.read32(CAP);
    let hw_slots = (((cap >> 8) & 0x1F) as usize) + 1;
    let max_slots = hw_slots.min(SLOTS);
    let pi = regs.read32(PI);
    let mut found_port = None;
    for p in 0..32 {
        if pi & (1 << p) == 0 {
            continue;
        }
        if port_reg(p, PX_CI) + 4 > regs.len() {
            break;
        }
        let ssts = regs.read32(port_reg(p, PX_SSTS));
        let sig = regs.read32(port_reg(p, PX_SIG));
        if port_present(ssts) && (sig == SATA_SIG_ATA || sig == 0xFFFF_FFFF) {
            found_port = Some(p);
            break;
        }
    }
    let Some(port) = found_port else {
        println!("ahci: no active SATA disk found; leaving controller alone");
        silica_rt::exit(0)
    };

    stop_port(&regs, port)?;
    let cl_fb = dma.memory(12, true)?;
    let tables = dma.memory(12, false)?;
    let cl_addr = cl_fb.device_address();
    let fb_addr = cl_addr + 1024;
    regs.write32(port_reg(port, PX_CLB), cl_addr as u32);
    regs.write32(port_reg(port, PX_CLBU), (cl_addr >> 32) as u32);
    regs.write32(port_reg(port, PX_FB), fb_addr as u32);
    regs.write32(port_reg(port, PX_FBU), (fb_addr >> 32) as u32);
    regs.write32(port_reg(port, PX_SERR), u32::MAX);
    regs.write32(port_reg(port, PX_IS), u32::MAX);
    regs.write32(IS, 1 << port);
    start_port(&regs, port)?;

    let mut disk = Disk {
        dma,
        info: Info { block_size: 512, blocks: 1, read_only: false, write_cache: false, max_blocks: 1 },
        regs,
        port,
        cl_mem: cl_fb.shared(),
        _cl_fb: cl_fb,
        tables_mem: tables.shared(),
        tables,
        slots: (0..max_slots).map(|_| None).collect(),
        oldest: Oldest::for_slots(max_slots)?,
        active_mask: 0,
        pending_ci: 0,
        max_slots,
    };

    // Run ATA IDENTIFY DEVICE on slot 0 (polled before enabling interrupts).
    let id_buf = disk.dma.memory(12, true)?;
    let mut prdts = [PrdtEntry { dba: 0, dbau: 0, dbc: 0 }; MAX_PRDT];
    let n = build_prdt(id_buf.device_address(), 512, &mut prdts).ok_or(DeviceError::Protocol("bad IDENTIFY PRDT"))?;
    let fis = build_h2d_fis(ATA_CMD_IDENTIFY, 0, 0);
    disk.write_cmd(0, &fis, false, &prdts[..n]);
    dma::write_barrier();
    disk.regs.write32(port_reg(port, PX_CI), 1);
    silica_driver::settle(CMD_TIMEOUT_NS, "ATA IDENTIFY", || Ok(disk.regs.read32(port_reg(port, PX_CI)) & 1 == 0))?;
    if disk.regs.read32(port_reg(port, PX_TFD)) & TFD_ERR != 0 {
        return Err(DeviceError::Protocol("ATA IDENTIFY failed"));
    }
    dma::read_barrier();
    let mut raw_id = [0u8; 512];
    let id_shared = id_buf.shared();
    for (i, b) in raw_id.iter_mut().enumerate() {
        *b = id_shared.read8(i);
    }
    let drive = parse_identify(&raw_id).map_err(DeviceError::Protocol)?;
    let max_blocks = (MAX_TRANSFER_BYTES / drive.block_size).max(1);
    disk.info = Info { block_size: drive.block_size, blocks: drive.blocks, read_only: false, write_cache: drive.write_cache, max_blocks };

    // Clear pending status and enable port + HBA interrupts (MSI bound by devmgr).
    disk.regs.write32(port_reg(port, PX_IS), u32::MAX);
    disk.regs.write32(IS, 1 << port);
    disk.regs.write32(port_reg(port, PX_IE), PX_IE_MASK);
    disk.regs.write32(GHC, GHC_AE | GHC_IE);

    println!(
        "ahci: port {}: {}, {} blocks of {} bytes, {} slots, write cache {}, DMA {}",
        port,
        core::str::from_utf8(&drive.model).unwrap_or("?").trim_end(),
        drive.blocks,
        drive.block_size,
        max_slots,
        if drive.write_cache { "on" } else { "off" },
        if disk.dma.confined() { "confined by the IOMMU" } else { "not confined" },
    );

    let signals = Signals::new()?;
    let _ = MSI_SIGNAL;
    let mut service = Service::new(disk, signals.sender(CLIENT)?, granted(grant::SERVICE));
    serve_events(granted(grant::SERVICE), signals.listen(), &mut service)
}
