//! Intel I225-V / I225-LM / I226-V (Foxville) 2.5GbE network driver for Silica.
//!
//! Serves `silica.net.Device` via `silica_net::service::Service` over BAR 0
//! registers (`Mmio`) and IOMMU-confined DMA rings (`Dma`, `DmaMemory`).
//! Frames are transferred zero-copy directly between the NIC and client-lent
//! frames; the driver CPU never reads or writes packet payloads.
//!
//! Hardware model:
//! - One Advanced RX queue (`0xC000`, 1024 × 16 B = 16 KiB ring, 1-buffer 2 KiB
//!   descriptors via `SRRCTL0`) and one Advanced TX queue (`0xE000`, 1024 × 16 B,
//!   plain data descriptors plus cached Context + Data descriptors for L4
//!   checksum offload and TCP/IPv4 TSO). Both queues use Foxville prefetch/host/
//!   write-back thresholds (`PTHRESH=8, HTHRESH=4, WTHRESH=1`).
//! - Real-silicon `SW_FW_SYNC` (`SWSM.SWESMBI`) locking around `CTRL.RST`,
//!   `EERD` NVM reads, and PHY/EEE programming (`EEER = 0`, `IPCNFG` EEE clear,
//!   Clause-45 MMD `7.0x0020` 2.5GBASE-T advertisement verification).
//! - Extended MSI-X interrupt architecture (`GPIE.MSIX_MODE`, `IVAR0`,
//!   `IVAR_MISC`, `EIMS`/`EIMC`/`EIAC`/`EIAM`): RX on vector 0 (`EITR` 32 µs),
//!   TX on vector 1 (`EITR` 32 µs), Link/Other on vector 2 (`EITR` 0), with
//!   automatic single-vector fallback on vector 0 when fewer than 3 entries exist.
//! - Clean shutdown on `silica_rt::END`: masks interrupts, disables RX/TX queues
//!   and MAC units, clears `CTRL_EXT.DRV_LOAD`, and exits 0.
//! - Untrusted hardware stance: any out-of-order `DD`, multi-descriptor `!EOP`,
//!   length `> RECEIVE_BYTES`, `0xFFFF_FFFF` dead-device register/descriptor read,
//!   or TX watchdog timeout (`TX_TIMEOUT_NS`) silences the NIC and exits non-zero
//!   so `devmgr` resets and restarts the driver cleanly.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

#[cfg(feature = "harness")]
use i225::RXD_STAT_DD;
use i225::{
    AutoNegStatus, Broken, CTRL, CTRL_GIO_MASTER_DISABLE, CTRL_RST, CTRL_SLU, DESC, DTXMXPKTSZ, DTXMXPKTSZ_DEFAULT, EECD, EERD, EIAC, EIAM,
    EICR, EIMC, EIMS, GPIE, GPIE_DEFAULT, IAM, ICR, IMC, IMS, IMS_LSC, IVAR_MISC, IVAR0, MDIC, MIN_BAR0_LEN, MTA, MTA_ENTRIES, MdicStatus,
    MsixConfig, RAH_AV, RAH0, RAL0, RCTL, RCTL_DEFAULT, RDBAH0, RDBAL0, RDH0, RDLEN0, RDT0, RECEIVE_BYTES, RING, RING_ORDER, RLPML,
    RLPML_DEFAULT, RXCSUM, RXCSUM_IPOFLD, RXCSUM_TUOFLD, RXDCTL_DEFAULT, RXDCTL_ENABLE, RXDCTL0, RXPBSIZE, RXPBSIZE_DEFAULT, Ring,
    SIG_OTHER, SIG_RX, SIG_TX, SRRCTL_DEFAULT, SRRCTL0, STATUS, STATUS_GIO_MASTER_ENABLE, SW_EEP_SM, SW_FW_LOCK_MASK, SW_FW_SYNC, SWSM,
    TCTL, TCTL_DEFAULT, TCTL_EN, TDBAH0, TDBAL0, TDH0, TDLEN0, TDT0, TIPG, TIPG_COPPER, TXDCTL_DEFAULT, TXDCTL_ENABLE, TXDCTL0, TXPBSIZE,
    TXPBSIZE_DEFAULT, TxOffload, check_reg, clear_drv_load, clear_pba, decode_link, disable_eee, eecd_auto_rd_done, eerd_cmd, eerd_poll,
    eitr, ensure_2_5g_autoneg, mdic_decode, msix_layout, parse_nvm_mac, read_or_init_mac, receive, recover_stale_swfw_sync, set_drv_load,
    transmit, try_acquire_swfw_sync, try_release_swfw_sync, write_mac,
};
use silica_driver::dma::{self, Dma, DmaMemory, Shared};
#[cfg(feature = "harness")]
use silica_driver::inject::{self, Fault};
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::mac::{self, Shown};
use silica_driver::{Device, DeviceError, grant, granted};
use silica_net::device::{Error, Info};
use silica_net::service::{CLIENT, Completions, Refusal, Service, Ticket};
use silica_net::{
    OFFLOAD_CHECKSUM, OFFLOAD_RX_CHECKSUM, OFFLOAD_TCP4_SEGMENT, OFFLOAD_TCP6_SEGMENT, Op, RX_FLAG_IP_CSUM_VALID, RX_FLAG_L4_CSUM_VALID,
    RX_LEN_MASK, Request, Status,
};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::serve_events;
use silica_rt::mmio::Mmio;
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

/// Transmit watchdog timeout (5 seconds; shortened to `ARMED_TIMEOUT_NS` in harness runs).
const TX_TIMEOUT_NS: u64 = 5_000_000_000;
/// Bounded wait for `CTRL.RST` self-clear (I225 datasheet: ~3 ms typical, 100 ms max).
const RESET_TIMEOUT_NS: u64 = 100_000_000;
/// Bounded wait for PCIe master transactions to drain (`STATUS.GIO_MASTER_ENABLE == 0`).
const PCIE_MASTER_TIMEOUT_NS: u64 = 50_000_000;
/// Bounded wait for NVM auto-read (`EECD.AUTO_RD`).
const NVM_TIMEOUT_NS: u64 = 50_000_000;
/// Bounded wait for `RXDCTL.ENABLE` / `TXDCTL.ENABLE` state transitions.
const QUEUE_TIMEOUT_NS: u64 = 50_000_000;
/// Bounded wait for `SW_FW_SYNC` (`SWSM.SWESMBI`) lock acquisition/release.
const SWFW_TIMEOUT_NS: u64 = 100_000_000;
/// Bounded wait for a single `EERD` 16-bit NVM/Shadow-RAM read.
const EERD_TIMEOUT_NS: u64 = 10_000_000;
/// Bounded wait for a single `MDIC` internal PHY transaction (~64 µs typical).
const MDIC_TIMEOUT_NS: u64 = 10_000_000;

fn now() -> u64 {
    silica_rt::clock().now()
}

fn alloc_ring(dma: &Dma) -> Result<(DmaMemory, Ring<Ticket>), DeviceError> {
    let memory = dma.memory(RING_ORDER, true)?;
    let ring = Ring::over(memory.shared()).ok_or(DeviceError::Missing("a 16 KiB frame for a descriptor ring"))?;
    Ok((memory, ring))
}

#[cfg(feature = "harness")]
#[derive(Default)]
struct Injected {
    stuck: bool,
    unplugged: bool,
}

struct Nic {
    regs: Mmio,
    dma: Dma,
    rx: Ring<Ticket>,
    tx: Ring<Ticket>,
    #[cfg_attr(not(feature = "harness"), allow(dead_code))]
    rings: [DmaMemory; 2],
    msix: MsixConfig,
    info: Info,
    _interrupts: Vec<Interrupt>,
    #[cfg(feature = "harness")]
    injected: Injected,
}

impl Nic {
    /// Silence the controller: mask all interrupts, stop MAC RX/TX and descriptor
    /// queues, and clear `CTRL_EXT.DRV_LOAD` so firmware knows no driver owns it.
    fn quiesce(&self) {
        self.regs.write32(IMC, u32::MAX);
        self.regs.write32(EIMC, u32::MAX);
        self.regs.write32(RCTL, 0);
        self.regs.write32(TCTL, 0);
        let rxdctl = self.regs.read32(RXDCTL0);
        if rxdctl != u32::MAX {
            self.regs.write32(RXDCTL0, rxdctl & !RXDCTL_ENABLE);
        }
        let txdctl = self.regs.read32(TXDCTL0);
        if txdctl != u32::MAX {
            self.regs.write32(TXDCTL0, txdctl & !TXDCTL_ENABLE);
        }
        let _ = silica_driver::settle(QUEUE_TIMEOUT_NS, "RX/TX queues to disable", || {
            let r = self.regs.read32(RXDCTL0);
            let t = self.regs.read32(TXDCTL0);
            if r == u32::MAX || t == u32::MAX {
                return Ok(true);
            }
            Ok((r & RXDCTL_ENABLE == 0) && (t & TXDCTL_ENABLE == 0))
        });
        let _ = clear_drv_load(&self.regs);
    }

    fn shutdown(&self) -> ! {
        println!("i225: shutting down cleanly");
        self.quiesce();
        silica_rt::exit(0)
    }

    fn give_up(&self, why: DeviceError) -> ! {
        let r = |off: usize| self.regs.read32(off);
        println!(
            "i225: rx hw {}..{} sw {}..{}, tx hw {}..{} sw {}..{}, STATUS {:#x}, RCTL {:#x}, TCTL {:#x}, RXDCTL {:#x}, TXDCTL {:#x}",
            r(RDH0),
            r(RDT0),
            self.rx.next,
            self.rx.tail,
            r(TDH0),
            r(TDT0),
            self.tx.next,
            self.tx.tail,
            r(STATUS),
            r(RCTL),
            r(TCTL),
            r(RXDCTL0),
            r(TXDCTL0),
        );
        println!("ERROR: i225: {why:?}; giving up on the device");
        self.quiesce();
        silica_rt::exit(2)
    }

    /// Link dropped: stop TX queue 0, fail all held TX tickets with `Status::Io`,
    /// reset `TDH0`/`TDT0` to 0, and re-enable TX queue 0 so link-up resumes cleanly.
    fn drop_transmits(&mut self, done: &mut Completions<'_>) {
        let tctl = self.regs.read32(TCTL);
        let txdctl = self.regs.read32(TXDCTL0);
        if tctl == u32::MAX || txdctl == u32::MAX {
            self.give_up(DeviceError::Protocol("registers read as all ones during link-down TX drain"));
        }
        self.regs.write32(TCTL, tctl & !TCTL_EN);
        self.regs.write32(TXDCTL0, txdctl & !TXDCTL_ENABLE);
        if let Err(e) = silica_driver::settle(QUEUE_TIMEOUT_NS, "TXDCTL0.ENABLE to clear", || {
            let v = check_reg(self.regs.read32(TXDCTL0)).map_err(|b| DeviceError::Protocol(b.why()))?;
            Ok(v & TXDCTL_ENABLE == 0)
        }) {
            self.give_up(e);
        }
        let mut dropped = 0usize;
        self.tx.drain(|ticket| {
            dropped += 1;
            done(ticket, Err(Status::Io));
        });
        self.regs.write32(TDH0, 0);
        self.regs.write32(TDT0, 0);
        self.regs.write32(TXDCTL0, TXDCTL_DEFAULT);
        if let Err(e) = silica_driver::settle(QUEUE_TIMEOUT_NS, "TXDCTL0.ENABLE to set", || {
            let v = check_reg(self.regs.read32(TXDCTL0)).map_err(|b| DeviceError::Protocol(b.why()))?;
            Ok(v & TXDCTL_ENABLE != 0)
        }) {
            self.give_up(e);
        }
        self.regs.write32(TCTL, tctl);
        if dropped != 0 {
            println!("i225: dropped {dropped} queued transmits on link down");
        }
    }

    fn drain_rx(&mut self, done: &mut Completions<'_>) {
        loop {
            match self.rx.pop_rx() {
                Ok(Some(d)) => match receive(&d) {
                    Ok(Ok(length)) => {
                        let mut val = length & RX_LEN_MASK;
                        if d.ip_csum_ok() {
                            val |= RX_FLAG_IP_CSUM_VALID;
                        }
                        if d.l4_csum_ok() {
                            val |= RX_FLAG_L4_CSUM_VALID;
                        }
                        done(d.ticket, Ok(val));
                    }
                    Ok(Err(())) => done(d.ticket, Err(Status::Io)),
                    Err(broken) => self.give_up(DeviceError::Protocol(broken.why())),
                },
                Ok(None) => break,
                Err(broken) => self.give_up(DeviceError::Protocol(broken.why())),
            }
        }
    }

    fn drain_tx(&mut self, done: &mut Completions<'_>) {
        loop {
            match self.tx.pop_tx() {
                Ok(Some(d)) => {
                    if let Err(broken) = transmit(&d) {
                        self.give_up(DeviceError::Protocol(broken.why()));
                    }
                    done(d.ticket, Ok(0));
                }
                Ok(None) => break,
                Err(broken) => self.give_up(DeviceError::Protocol(broken.why())),
            }
        }
    }
}

impl silica_net::service::Device for Nic {
    type Mapping = Shared;

    fn info(&self) -> Info {
        self.info.clone()
    }

    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Shared), Error> {
        let shared = self.dma.share(frame, bits, writable).map_err(|_| Error::NoRoom)?;
        Ok((shared.address, shared))
    }

    fn unmap(&mut self, mapping: Shared) {
        self.dma.unshare(mapping);
    }

    fn start(&mut self, r: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal> {
        #[cfg(feature = "harness")]
        {
            inject::due();
            if inject::pending(Fault::Unplugged) {
                self.injected.unplugged = true;
            }
        }
        match r.op {
            Op::Receive => self.rx.add_rx(address, ticket, now()).then_some(()).ok_or(Refusal::Busy),
            Op::Transmit => {
                if !self.info.link_up {
                    return Err(Refusal::Fail(Status::Io));
                }
                let added = if r.offload.checksum {
                    let offload = TxOffload {
                        checksum_start: r.offload.checksum_start,
                        checksum_offset: r.offload.checksum_offset,
                        segmentation: r.offload.segmentation,
                        ipv6: r.offload.ipv6,
                        header_bytes: r.offload.header_bytes,
                        mss: r.offload.segment,
                    };
                    self.tx.add_tx_offload(address, r.length, offload, ticket, now())
                } else {
                    self.tx.add_tx(address, r.length, ticket, now())
                };
                match added {
                    Ok(true) => {}
                    Ok(false) => return Err(Refusal::Busy),
                    Err(_) => return Err(Refusal::Fail(Status::Invalid)),
                }
                #[cfg(feature = "harness")]
                {
                    if inject::pending(Fault::Stuck) {
                        self.injected.stuck = true;
                    }
                    if inject::pending(Fault::Reset) {
                        let ctrl = self.regs.read32(CTRL);
                        if ctrl != u32::MAX {
                            self.regs.write32(CTRL, ctrl | CTRL_RST);
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn holding(&self) -> usize {
        self.rx.holding() + self.tx.holding()
    }

    fn forget_client(&mut self) -> ! {
        println!("i225: previous client ended with {} descriptors held by device; restarting to reclaim", self.holding());
        self.quiesce();
        silica_rt::exit_again()
    }

    fn kick(&mut self) {
        if self.rx.added || self.tx.added {
            dma::write_barrier();
        }
        if self.rx.added {
            self.regs.write32(RDT0, self.rx.tail as u32);
            self.rx.added = false;
        }
        #[cfg(feature = "harness")]
        let tx_visible = !self.injected.stuck;
        #[cfg(not(feature = "harness"))]
        let tx_visible = true;
        if self.tx.added && tx_visible {
            self.regs.write32(TDT0, self.tx.tail as u32);
        }
        self.tx.added = false;
    }

    fn signals(&mut self, bits: u64, done: &mut Completions<'_>, link: &mut dyn FnMut(bool)) {
        if bits & silica_rt::END != 0 {
            self.shutdown();
        }

        #[cfg(feature = "harness")]
        let (missed, holding) = {
            if self.rx.holding() > 0 && inject::pending(Fault::Garbage) {
                let words = self.rings[0].shared();
                let o = self.rx.next * DESC;
                // Corrupt oldest RX descriptor: length past buffer, DD set, no EOP.
                words.write16(o + 12, u16::MAX);
                words.write32(o + 8, RXD_STAT_DD);
            }
            (bits != 0 && inject::pending(Fault::Missed), self.injected.unplugged && !self.info.link_up)
        };
        #[cfg(not(feature = "harness"))]
        let (missed, holding) = (false, false);

        if !missed {
            self.drain_rx(done);
        }
        if !missed && !holding {
            self.drain_tx(done);
        }

        if bits & SIG_OTHER != 0 {
            if let Err(broken) = check_reg(self.regs.read32(ICR)) {
                self.give_up(DeviceError::Protocol(broken.why()));
            }
            let state = match decode_link(self.regs.read32(STATUS)) {
                Ok(s) => s,
                Err(broken) => self.give_up(DeviceError::Protocol(broken.why())),
            };
            if state.up != self.info.link_up {
                self.info.link_up = state.up;
                if state.up {
                    println!("i225: link up ({}, {} duplex)", state.speed.as_str(), if state.full_duplex { "full" } else { "half" });
                } else {
                    println!("i225: link down");
                    self.drop_transmits(done);
                }
                link(state.up);
            }
        }

        let rearm = self.msix.rearm_mask(bits);
        if rearm != 0 {
            self.regs.write32(EIMS, rearm);
            // Guard against a completion arriving in the window between ring drain
            // and EIMS unmask so no MSI-X edge can ever be lost under 2.5GbE load.
            if !missed {
                self.drain_rx(done);
                if !holding {
                    self.drain_tx(done);
                }
            }
        }
    }

    fn deadline(&self) -> Option<u64> {
        self.tx.oldest().map(|t| t + silica_driver::io_limit(TX_TIMEOUT_NS))
    }

    fn timeout(&mut self, done: &mut Completions<'_>) {
        // Reclaim anything completed without an interrupt before declaring a hang.
        self.signals(0, done, &mut |_| {});
        if self.deadline().is_some_and(|d| d <= now()) {
            self.give_up(DeviceError::Timeout("a frame the device never sent"));
        }
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: i225: {e:?}");
            1
        }
    }
}

/// Acquire `mask` bits in `SW_FW_SYNC` via `SWSM.SWESMBI` using bounded `settle`.
///
/// Strictly honors firmware/software ownership on real I225/I226 silicon
/// (`SWSM.SWESMBI` is released immediately after updating `SW_FW_SYNC`). On
/// timeout, attempts stale software-bit recovery (never clearing firmware-owned
/// bits) before failing closed so the driver never races Intel ME/AMT firmware.
fn acquire_swfw_sync(regs: &Mmio, mask: u32) -> Result<(), DeviceError> {
    match silica_driver::settle(SWFW_TIMEOUT_NS, "SW_FW_SYNC acquire", || {
        try_acquire_swfw_sync(regs, mask).map_err(|b| DeviceError::Protocol(b.why()))
    }) {
        Ok(()) => Ok(()),
        Err(DeviceError::Timeout(what)) => {
            if recover_stale_swfw_sync(regs, mask).map_err(|b| DeviceError::Protocol(b.why()))?
                && try_acquire_swfw_sync(regs, mask).map_err(|b| DeviceError::Protocol(b.why()))?
            {
                println!("i225: recovered stale SW_FW_SYNC ({mask:#x}) lock");
                return Ok(());
            }
            let swsm = check_reg(regs.read32(SWSM)).map_err(|b| DeviceError::Protocol(b.why()))?;
            let sync = check_reg(regs.read32(SW_FW_SYNC)).map_err(|b| DeviceError::Protocol(b.why()))?;
            println!("ERROR: i225: SW_FW_SYNC ({mask:#x}) timed out (SWSM {swsm:#x}, SW_FW_SYNC {sync:#x})");
            Err(DeviceError::Timeout(what))
        }
        Err(e) => Err(e),
    }
}

/// Release `mask` bits in `SW_FW_SYNC` via `SWSM.SWESMBI` using bounded `settle`.
fn release_swfw_sync(regs: &Mmio, mask: u32) -> Result<(), DeviceError> {
    silica_driver::settle(SWFW_TIMEOUT_NS, "SW_FW_SYNC release", || {
        try_release_swfw_sync(regs, mask).map_err(|b| DeviceError::Protocol(b.why()))
    })
}

/// Execute `f` while holding `SW_FW_SYNC` (`mask`), always releasing once acquired.
fn with_swfw_sync<T>(regs: &Mmio, mask: u32, f: impl FnOnce() -> Result<T, DeviceError>) -> Result<T, DeviceError> {
    acquire_swfw_sync(regs, mask)?;
    let result = f();
    let rel = release_swfw_sync(regs, mask);
    match result {
        Ok(v) => {
            rel?;
            Ok(v)
        }
        Err(e) => Err(e),
    }
}

/// Read one 16-bit word from Shadow RAM / NVM via `EERD` (`0x12014`).
/// Caller must hold `SW_FW_SYNC`.
fn read_eerd_word(regs: &Mmio, word_addr: u16) -> Result<u16, DeviceError> {
    regs.write32(EERD, eerd_cmd(word_addr));
    let mut out = 0u16;
    silica_driver::settle(EERD_TIMEOUT_NS, "EERD.DONE", || match eerd_poll(regs.read32(EERD)) {
        Ok(Some(data)) => {
            out = data;
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(b) => Err(DeviceError::Protocol(b.why())),
    })?;
    Ok(out)
}

/// Read the burned-in MAC from `RAL0`/`RAH0`, falling back to an `SW_FW_SYNC`-protected
/// `EERD` read of NVM words `0..=2`, and finally to a locally administered address
/// only when NVM words read cleanly as unprogrammed/invalid (never on EERD timeout).
fn read_mac_with_eerd(regs: &Mmio, device_id: u32) -> Result<(u64, bool), DeviceError> {
    let low = regs.read32(RAL0);
    let high = regs.read32(RAH0);
    if low == u32::MAX && high == u32::MAX {
        return Err(DeviceError::Protocol(Broken::DeviceGone.why()));
    }
    if high & RAH_AV != 0 {
        let addr = u64::from(low) | (u64::from(high & 0xFFFF) << 32);
        if mac::usable(addr) {
            return Ok((addr, true));
        }
    }
    let eerd_mac = with_swfw_sync(regs, SW_EEP_SM, || {
        let w0 = read_eerd_word(regs, 0)?;
        let w1 = read_eerd_word(regs, 1)?;
        let w2 = read_eerd_word(regs, 2)?;
        Ok(parse_nvm_mac(w0, w1, w2))
    })?;
    if let Some(addr) = eerd_mac {
        write_mac(regs, addr);
        return Ok((addr, true));
    }
    read_or_init_mac(regs, device_id).map_err(|b| DeviceError::Protocol(b.why()))
}

/// Disable broken I225-V B2/B3 Energy-Efficient Ethernet and verify 2.5GBASE-T
/// copper auto-negotiation under `SW_FW_SYNC`.
fn configure_phy_and_eee(regs: &Mmio) -> Result<(), DeviceError> {
    with_swfw_sync(regs, SW_FW_LOCK_MASK, || {
        disable_eee(regs).map_err(|b| DeviceError::Protocol(b.why()))?;
        let mut settle_err: Option<DeviceError> = None;
        let mut wait_mdic = |r: &Mmio| -> Result<Option<u16>, Broken> {
            if settle_err.is_some() {
                return Ok(None);
            }
            let mut result: Result<Option<u16>, Broken> = Ok(None);
            if let Err(e) = silica_driver::settle(MDIC_TIMEOUT_NS, "MDIC ready", || match mdic_decode(r.read32(MDIC)) {
                MdicStatus::Ok(v) => {
                    result = Ok(Some(v));
                    Ok(true)
                }
                MdicStatus::Busy => Ok(false),
                MdicStatus::PhyError => {
                    result = Ok(None);
                    Ok(true)
                }
                MdicStatus::DeviceGone => {
                    result = Err(Broken::DeviceGone);
                    Ok(true)
                }
            }) {
                settle_err = Some(e);
                return Ok(None);
            }
            result
        };
        let status = ensure_2_5g_autoneg(regs, &mut wait_mdic).map_err(|b| DeviceError::Protocol(b.why()))?;
        if let Some(e) = settle_err {
            return Err(e);
        }
        match status {
            AutoNegStatus::EnabledAndRestarted { phy } => {
                println!("i225: unmasked 2.5GBASE-T auto-negotiation on PHY {phy}");
            }
            AutoNegStatus::AlreadyEnabled { .. } | AutoNegStatus::Unavailable => {}
        }
        Ok(())
    })
}

/// Reset the I225 controller cleanly under `SW_FW_SYNC` and wait for reset + `EECD.AUTO_RD`.
fn reset(regs: &Mmio) -> Result<(), DeviceError> {
    // Disable PCIe master transactions before reset so pending DMA cannot hang the bus.
    let ctrl_pre = check_reg(regs.read32(CTRL)).map_err(|b| DeviceError::Protocol(b.why()))?;
    regs.write32(CTRL, ctrl_pre | CTRL_GIO_MASTER_DISABLE);
    silica_driver::settle(PCIE_MASTER_TIMEOUT_NS, "STATUS.GIO_MASTER_ENABLE to clear", || {
        let status = check_reg(regs.read32(STATUS)).map_err(|b| DeviceError::Protocol(b.why()))?;
        Ok(status & STATUS_GIO_MASTER_ENABLE == 0)
    })?;

    // Silence all interrupts and stop RX/TX before resetting.
    regs.write32(IMC, u32::MAX);
    regs.write32(EIMC, u32::MAX);
    regs.write32(IAM, 0);
    regs.write32(EIAM, 0);
    regs.write32(RCTL, 0);
    regs.write32(TCTL, 0);
    let rxdctl = check_reg(regs.read32(RXDCTL0)).map_err(|b| DeviceError::Protocol(b.why()))?;
    regs.write32(RXDCTL0, rxdctl & !RXDCTL_ENABLE);
    let txdctl = check_reg(regs.read32(TXDCTL0)).map_err(|b| DeviceError::Protocol(b.why()))?;
    regs.write32(TXDCTL0, txdctl & !TXDCTL_ENABLE);
    let _ = regs.read32(STATUS);

    with_swfw_sync(regs, SW_FW_LOCK_MASK, || {
        let ctrl = check_reg(regs.read32(CTRL)).map_err(|b| DeviceError::Protocol(b.why()))?;
        regs.write32(CTRL, (ctrl & !CTRL_GIO_MASTER_DISABLE) | CTRL_RST);

        #[cfg(feature = "harness")]
        if inject::planned() == Some(Fault::SlowStart) && inject::due() == Some(Fault::SlowStart) && inject::pending(Fault::SlowStart) {
            let late = now() + 3_000_000_000;
            let _ = silica_driver::settle(2 * 3_000_000_000, "injected slow reset", || Ok(now() >= late));
        }

        silica_driver::settle(RESET_TIMEOUT_NS, "CTRL.RST to clear", || {
            let c = check_reg(regs.read32(CTRL)).map_err(|b| DeviceError::Protocol(b.why()))?;
            Ok(c & CTRL_RST == 0)
        })?;

        regs.write32(IMC, u32::MAX);
        regs.write32(EIMC, u32::MAX);
        let _ = regs.read32(ICR);
        regs.write32(EICR, u32::MAX);

        silica_driver::settle(NVM_TIMEOUT_NS, "NVM auto-read (EECD.AUTO_RD)", || {
            eecd_auto_rd_done(regs.read32(EECD)).map_err(|b| DeviceError::Protocol(b.why()))
        })?;
        Ok(())
    })
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let regs = device.bar(0).ok_or(DeviceError::Missing("BAR 0 (I225 registers)"))?;
    if regs.len() < MIN_BAR0_LEN {
        return Err(DeviceError::Missing("BAR 0 of at least 128 KiB for I225 registers"));
    }
    let dma = Dma::new(&device)?;
    reset(&regs)?;

    let (address, from_nvm) = read_mac_with_eerd(&regs, device.id)?;
    for i in 0..MTA_ENTRIES {
        regs.write32(MTA + 4 * i, 0);
    }

    // Disable EEE (I225-V B2/B3 link-drop errata) and ensure 2.5GBASE-T AN advertisement.
    configure_phy_and_eee(&regs)?;

    // Set Link Up; keep auto-negotiation active for 10M/100M/1G/2.5G.
    let ctrl = check_reg(regs.read32(CTRL)).map_err(|b| DeviceError::Protocol(b.why()))?;
    regs.write32(CTRL, ctrl | CTRL_SLU);

    // MSI-X binding: RX=0, TX=1, Link/Other=2 (or single-vector fallback on 0).
    let signals = Signals::new()?;
    let vectors = device.config().msix().map_or(0, |m| m.vectors) as u32;
    let lines = device.lines.end.saturating_sub(device.lines.start);
    let entries = vectors.min(lines);
    if entries == 0 {
        return Err(DeviceError::Missing("an MSI-X interrupt"));
    }
    let msix = msix_layout(entries);
    let mut interrupts = Vec::new();
    if msix.multi_vector {
        interrupts.push(Interrupt::bind_to(&device, 0, signals.sender(SIG_RX)?)?);
        interrupts.push(Interrupt::bind_to(&device, 1, signals.sender(SIG_TX)?)?);
        interrupts.push(Interrupt::bind_to(&device, 2, signals.sender(SIG_OTHER)?)?);
    } else {
        interrupts.push(Interrupt::bind_to(&device, 0, signals.sender(SIG_RX | SIG_TX | SIG_OTHER)?)?);
    }

    #[cfg(feature = "harness")]
    inject::interrupts(signals.sender(SIG_RX | SIG_TX)?);

    // Configure Extended MSI-X interrupt routing, auto-clear, and auto-mask.
    regs.write32(GPIE, GPIE_DEFAULT);
    regs.write32(IVAR0, msix.ivar0);
    regs.write32(IVAR_MISC, msix.ivar_misc);
    for v in 0..usize::from(msix.bound_vectors) {
        regs.write32(eitr(v), msix.eitr_value(v));
    }
    regs.write32(EIAC, msix.eiac);
    regs.write32(EIAM, msix.eiam);

    // Allocate descriptor rings and configure Foxville packet buffers + max DMA TX fetch.
    let (rx_memory, rx) = alloc_ring(&dma)?;
    let (tx_memory, tx) = alloc_ring(&dma)?;
    regs.write32(RXPBSIZE, RXPBSIZE_DEFAULT);
    regs.write32(TXPBSIZE, TXPBSIZE_DEFAULT);
    regs.write32(DTXMXPKTSZ, DTXMXPKTSZ_DEFAULT);
    clear_pba(&regs).map_err(|b| DeviceError::Protocol(b.why()))?;

    // RX Queue 0: Advanced 1-buffer 2 KiB descriptors + RLPML + RX checksum verification.
    let rx_at = rx_memory.device_address();
    regs.write32(RDBAL0, rx_at as u32);
    regs.write32(RDBAH0, (rx_at >> 32) as u32);
    regs.write32(RDLEN0, (RING * DESC) as u32);
    regs.write32(RDH0, 0);
    regs.write32(RDT0, 0);
    regs.write32(SRRCTL0, SRRCTL_DEFAULT);
    regs.write32(RXCSUM, RXCSUM_IPOFLD | RXCSUM_TUOFLD);
    regs.write32(RLPML, RLPML_DEFAULT);
    regs.write32(RXDCTL0, RXDCTL_DEFAULT);
    silica_driver::settle(QUEUE_TIMEOUT_NS, "RXDCTL0.ENABLE to set", || {
        let v = check_reg(regs.read32(RXDCTL0)).map_err(|b| DeviceError::Protocol(b.why()))?;
        Ok(v & RXDCTL_ENABLE != 0)
    })?;
    regs.write32(RCTL, RCTL_DEFAULT);

    // TX Queue 0: Advanced descriptors, pad short packets, copper IPG.
    let tx_at = tx_memory.device_address();
    regs.write32(TDBAL0, tx_at as u32);
    regs.write32(TDBAH0, (tx_at >> 32) as u32);
    regs.write32(TDLEN0, (RING * DESC) as u32);
    regs.write32(TDH0, 0);
    regs.write32(TDT0, 0);
    regs.write32(TIPG, TIPG_COPPER);
    regs.write32(TXDCTL0, TXDCTL_DEFAULT);
    silica_driver::settle(QUEUE_TIMEOUT_NS, "TXDCTL0.ENABLE to set", || {
        let v = check_reg(regs.read32(TXDCTL0)).map_err(|b| DeviceError::Protocol(b.why()))?;
        Ok(v & TXDCTL_ENABLE != 0)
    })?;
    regs.write32(TCTL, TCTL_DEFAULT);

    // Inform firmware that OS driver is active, then unmask interrupts.
    set_drv_load(&regs).map_err(|b| DeviceError::Protocol(b.why()))?;
    regs.write32(IMS, IMS_LSC);
    regs.write32(EIMS, msix.eims);

    let link = decode_link(regs.read32(STATUS)).map_err(|b| DeviceError::Protocol(b.why()))?;
    println!(
        "i225: {} ({}), MTU 1500, link {} ({}), MSI-X {} vector(s), DMA {}",
        Shown(address),
        if from_nvm { "NVM" } else { "local" },
        if link.up { "up" } else { "down" },
        link.speed.as_str(),
        msix.bound_vectors,
        if dma.confined() { "confined by IOMMU" } else { "unconfined" },
    );

    let nic = Nic {
        info: Info {
            address,
            mtu: 1500,
            link_up: link.up,
            receive_bytes: RECEIVE_BYTES,
            offloads: OFFLOAD_CHECKSUM | OFFLOAD_TCP4_SEGMENT | OFFLOAD_RX_CHECKSUM | OFFLOAD_TCP6_SEGMENT,
            segment_bytes: 65535,
        },
        regs,
        dma,
        rx,
        tx,
        rings: [rx_memory, tx_memory],
        msix,
        _interrupts: interrupts,
        #[cfg(feature = "harness")]
        injected: Injected::default(),
    };
    let mut service = Service::new(nic, signals.sender(CLIENT)?);
    serve_events(granted(grant::SERVICE), signals.listen(), &mut service)
}
