//! Pure AHCI 1.3.1 register, FIS, PRDT, NCQ queue-state, and ATA IDENTIFY
//! parsing library.
//!
//! Nothing here allocates DMA memory or makes syscalls; the driver (`main.rs`)
//! maps BAR 5 and runs the service, while host tests and fuzzers exercise
//! every untrusted device response and NCQ/Flush barrier transition here.
#![no_std]
#![forbid(unsafe_code)]

/// Generic Host Control (HBA) register offsets (AHCI 1.3.1 §3.1).
pub const CAP: usize = 0x00;
pub const GHC: usize = 0x04;
pub const IS: usize = 0x08;
pub const PI: usize = 0x0C;
pub const CAP2: usize = 0x24;
pub const BOHC: usize = 0x28;

/// HBA `CAP` bits (AHCI 1.3.1 §3.1.1).
pub const CAP_SSS: u32 = 1 << 27;
pub const CAP_SNCQ: u32 = 1 << 30;
pub const CAP_NCS_SHIFT: u32 = 8;
pub const CAP_NCS_MASK: u32 = 0x1F;

/// HBA `CAP2` bits (AHCI 1.3.1 §3.1.10).
pub const CAP2_BOH: u32 = 1 << 0;

/// HBA `BOHC` bits (AHCI 1.3.1 §3.1.11, BIOS/OS Handoff §10.6.3).
pub const BOHC_BOS: u32 = 1 << 0;
pub const BOHC_OOS: u32 = 1 << 1;
pub const BOHC_SOOE: u32 = 1 << 2;
pub const BOHC_OOC: u32 = 1 << 3;
pub const BOHC_BB: u32 = 1 << 4;

/// AHCI 1.3.1 §10.6.3 BIOS/OS handoff wait for `BOHC.BOS` to clear (25 ms).
pub const BOHC_BOS_TIMEOUT_NS: u64 = 25_000_000;
/// AHCI 1.3.1 §10.6.3 BIOS/OS handoff extended wait when `BOHC.BB` is set (2 s).
pub const BOHC_BB_TIMEOUT_NS: u64 = 2_000_000_000;
/// AHCI 1.3.1 §10.1.2 port-stop wait per phase (`CR` clear, then `FR` clear: 500 ms each).
pub const PORT_STOP_TIMEOUT_NS: u64 = 500_000_000;
/// Bounded link/signature settle window during bare-metal HBA port discovery (200 ms).
pub const PORT_PROBE_TIMEOUT_NS: u64 = 200_000_000;

/// GHC bits.
pub const GHC_HR: u32 = 1 << 0;
pub const GHC_IE: u32 = 1 << 1;
pub const GHC_AE: u32 = 1 << 31;

/// Port register base and stride (AHCI 1.3.1 §3.3).
pub const PORT_BASE: usize = 0x100;
pub const PORT_STRIDE: usize = 0x80;

pub const PX_CLB: usize = 0x00;
pub const PX_CLBU: usize = 0x04;
pub const PX_FB: usize = 0x08;
pub const PX_FBU: usize = 0x0C;
pub const PX_IS: usize = 0x10;
pub const PX_IE: usize = 0x14;
pub const PX_CMD: usize = 0x18;
pub const PX_TFD: usize = 0x20;
pub const PX_SIG: usize = 0x24;
pub const PX_SSTS: usize = 0x28;
pub const PX_SERR: usize = 0x30;
pub const PX_SACT: usize = 0x34;
pub const PX_CI: usize = 0x38;

/// Port command bits (AHCI 1.3.1 §3.3.7).
pub const PX_CMD_ST: u32 = 1 << 0;
pub const PX_CMD_SUD: u32 = 1 << 1;
pub const PX_CMD_POD: u32 = 1 << 2;
pub const PX_CMD_FRE: u32 = 1 << 4;
pub const PX_CMD_FR: u32 = 1 << 14;
pub const PX_CMD_CR: u32 = 1 << 15;

/// Port interrupt enable / status bits (AHCI 1.3.1 §3.3.5 / §3.3.6).
pub const PX_IE_DHRS: u32 = 1 << 0;
pub const PX_IE_PSS: u32 = 1 << 1;
pub const PX_IE_DSS: u32 = 1 << 2;
pub const PX_IE_SDBS: u32 = 1 << 3;
pub const PX_IS_SDBS: u32 = PX_IE_SDBS;
pub const PX_IS_IFS: u32 = 1 << 27;
pub const PX_IS_HBDS: u32 = 1 << 28;
pub const PX_IS_HBFS: u32 = 1 << 29;
pub const PX_IS_TFES: u32 = 1 << 30;
pub const PX_IE_ERR: u32 = PX_IS_IFS | PX_IS_HBDS | PX_IS_HBFS | PX_IS_TFES;
pub const PX_IE_MASK: u32 = PX_IE_DHRS | PX_IE_PSS | PX_IE_DSS | PX_IE_SDBS | PX_IE_ERR;

/// Fatal non-recovered `PxSERR` error bits (AHCI 1.3.1 §3.3.12):
/// Persistent Communication/Data Integrity (`C`, bit 9), Protocol (`P`, bit 10),
/// and Internal (`E`, bit 11).
pub const PX_SERR_FATAL: u32 = (1 << 9) | (1 << 10) | (1 << 11);

/// Port TFD status bits.
pub const TFD_ERR: u32 = 1 << 0;
pub const TFD_DRQ: u32 = 1 << 3;
pub const TFD_BSY: u32 = 1 << 7;

/// SATA drive signatures (AHCI 1.3.1 §3.3.9 / SATA 3.x).
pub const SATA_SIG_ATA: u32 = 0x0000_0101;
pub const SATA_SIG_ATAPI: u32 = 0xEB14_0101;
pub const SATA_SIG_SEMB: u32 = 0xC33C_0101;
pub const SATA_SIG_PM: u32 = 0x9669_0101;

/// ATA commands (legacy DMA EXT, NCQ FPDMA Queued, Flush, Identify).
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const CMD_READ_FPDMA_QUEUED: u8 = 0x60;
pub const CMD_WRITE_FPDMA_QUEUED: u8 = 0x61;
pub const ATA_CMD_READ_FPDMA_QUEUED: u8 = CMD_READ_FPDMA_QUEUED;
pub const ATA_CMD_WRITE_FPDMA_QUEUED: u8 = CMD_WRITE_FPDMA_QUEUED;
pub const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;
pub const ATA_CMD_IDENTIFY: u8 = 0xEC;

/// ATA IDENTIFY word 76 bit 8: drive supports SATA Native Command Queuing.
pub const SATA_CAP_NCQ: u16 = 1 << 8;

/// Register Host-to-Device FIS type.
pub const FIS_TYPE_REG_H2D: u8 = 0x27;

/// Maximum PRDT entries per 256-byte command table (128 B header + 8 × 16 B).
pub const MAX_PRDT: usize = 8;
/// Maximum bytes per PRDT entry (AHCI 1.3.1 §4.2.3.3: 4 MiB, even byte count).
pub const MAX_PRDT_BYTES: u64 = 4 * 1024 * 1024;
/// Byte stride of one AHCI Command Table (128 B CFIS/ATAPI/rsvd + 8 × 16 B PRDT).
pub const CMD_TABLE_STRIDE: usize = 256;
/// Maximum number of AHCI command slots per port (32 × 256 B = 8 KiB).
pub const MAX_SLOTS: usize = 32;
/// Backwards-compatible alias for [`MAX_SLOTS`].
pub const SLOTS: usize = MAX_SLOTS;

/// Extract hardware command slot count from HBA `CAP` (`CAP.NCS + 1`, `1..=32`).
pub const fn cap_slots(cap: u32) -> usize {
    (((cap >> CAP_NCS_SHIFT) & CAP_NCS_MASK) as usize) + 1
}

/// Whether HBA `CAP` advertises Native Command Queuing (`CAP.SNCQ`, bit 30).
pub const fn cap_sncq(cap: u32) -> bool {
    cap & CAP_SNCQ != 0
}

/// Whether HBA `CAP` advertises Staggered Spin-up (`CAP.SSS`, bit 27).
pub const fn cap_sss(cap: u32) -> bool {
    cap & CAP_SSS != 0
}

/// Whether HBA `CAP2` advertises BIOS/OS Handoff (`CAP2.BOH`, bit 0).
pub const fn cap2_boh(cap2: u32) -> bool {
    cap2 != u32::MAX && (cap2 & CAP2_BOH != 0)
}

/// Compute the `BOHC` value to request OS ownership (`BOHC.OOS = 1`) per AHCI §10.6.3.
pub const fn bohc_request_os_ownership(bohc: u32) -> u32 {
    bohc | BOHC_OOS
}

/// Whether BIOS still holds ownership (`BOHC.BOS == 1`).
pub const fn bohc_bios_owned(bohc: u32) -> bool {
    bohc & BOHC_BOS != 0
}

/// Whether BIOS is actively finishing handoff cleanup (`BOHC.BB == 1`).
pub const fn bohc_bios_busy(bohc: u32) -> bool {
    bohc & BOHC_BB != 0
}

/// Whether BIOS/OS handoff has fully settled (`OOS == 1`, `BOS == 0`, `BB == 0`).
pub const fn bohc_handoff_complete(bohc: u32) -> bool {
    bohc != u32::MAX && (bohc & BOHC_OOS != 0) && (bohc & (BOHC_BOS | BOHC_BB) == 0)
}

/// Next step required to transition a port's `PxCMD` register into the idle state
/// per AHCI 1.3.1 §10.1.2.
///
/// Never clears `ST` and `FRE` in the same write: `ST` is cleared and `CR` must
/// settle to `0` before `FRE` is cleared and `FR` settles to `0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPortStep {
    /// Port is already idle (`ST`, `CR`, `FRE`, `FR` are all clear).
    Idle,
    /// Write `cmd & !PX_CMD_ST` to clear `ST`, then wait up to 500 ms for `CR == 0`.
    ClearSt(u32),
    /// `ST` is already clear; wait up to 500 ms for `CR == 0` before touching `FRE`.
    WaitCr,
    /// `ST` and `CR` are both clear: write `cmd & !PX_CMD_FRE` to clear `FRE`,
    /// then wait up to 500 ms for `FR == 0`.
    ClearFre(u32),
    /// `ST`, `CR`, and `FRE` are clear: wait up to 500 ms for `FR == 0`.
    WaitFr,
}

/// Compute the next AHCI 1.3.1 §10.1.2 port-stop transition for `cmd`.
pub const fn next_stop_port_step(cmd: u32) -> StopPortStep {
    if cmd & PX_CMD_ST != 0 {
        StopPortStep::ClearSt(cmd & !PX_CMD_ST)
    } else if cmd & PX_CMD_CR != 0 {
        StopPortStep::WaitCr
    } else if cmd & PX_CMD_FRE != 0 {
        StopPortStep::ClearFre(cmd & !PX_CMD_FRE)
    } else if cmd & PX_CMD_FR != 0 {
        StopPortStep::WaitFr
    } else {
        StopPortStep::Idle
    }
}

/// Whether a latched `PxSIG` value identifies an ATA block disk (`0x0000_0101`).
///
/// Rejects ATAPI optical drives (`0xEB14_0101`), enclosure management bridges
/// (`0xC33C_0101`), port multipliers (`0x9669_0101`), and unlatched values.
pub const fn is_ata_signature(sig: u32) -> bool {
    sig == SATA_SIG_ATA
}

/// Whether a `PxSIG` value is a known non-ATA device class (ATAPI, SEMB, or PM).
pub const fn is_non_ata_signature(sig: u32) -> bool {
    matches!(sig, SATA_SIG_ATAPI | SATA_SIG_SEMB | SATA_SIG_PM)
}

/// Whether `PxSSTS` reports device presence (`DET == 1` or `DET == 3`),
/// including links still completing COMRESET negotiation.
pub const fn port_device_detected(ssts: u32) -> bool {
    let det = ssts & 0xF;
    det == 1 || det == 3
}

/// Byte offset of command table `slot` inside the contiguous command-table DMA buffer.
pub const fn cmd_table_offset(slot: usize) -> Option<usize> {
    if slot < MAX_SLOTS { Some(slot * CMD_TABLE_STRIDE) } else { None }
}

/// Frame order (`bits`, size `2^bits`) needed for `slots` 256-byte Command Tables:
/// 4 KiB (`12`) for `1..=16` slots, 8 KiB (`13`) for `17..=32` slots.
pub const fn table_frame_bits(slots: usize) -> u8 {
    if slots > 16 { 13 } else { 12 }
}

/// Whether `PxIS`, `PxTFD`, or `PxSERR` indicates a fatal port/taskfile/bus error.
pub const fn is_port_error(pis: u32, tfd: u32, serr: u32) -> bool {
    pis & PX_IE_ERR != 0 || tfd & TFD_ERR != 0 || serr & PX_SERR_FATAL != 0
}

/// Parsed ATA IDENTIFY DEVICE geometry and capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriveInfo {
    pub block_size: u32,
    pub blocks: u64,
    pub write_cache: bool,
    /// Drive advertises SATA NCQ support (`IDENTIFY` word 76 bit 8).
    pub ncq: bool,
    /// Drive maximum queue depth (`1..=32`, from `IDENTIFY` word 75 bits 4:0 + 1).
    pub queue_depth: u8,
    pub model: [u8; 40],
}

/// Alias for [`DriveInfo`].
pub type IdentifyInfo = DriveInfo;

/// Negotiated AHCI port command mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortMode {
    /// True when SATA NCQ (`READ_FPDMA_QUEUED` / `WRITE_FPDMA_QUEUED` + `PxSACT`) is enabled.
    pub ncq: bool,
    /// Active command slot count (`1..=MAX_SLOTS`).
    pub max_slots: usize,
}

/// Compute the port's effective command mode from HBA `CAP` and parsed `DriveInfo`.
///
/// Enables SATA NCQ with depth `min(cap_slots(cap), drive.queue_depth)` when both
/// `CAP.SNCQ` and `drive.ncq` are set and the resulting depth is at least 2.
/// Otherwise falls back cleanly to legacy non-queued DMA (`READ_DMA_EXT` / `WRITE_DMA_EXT`)
/// strictly capped to `max_slots = 1` (QD=1), guaranteeing `FLUSH_CACHE_EXT` can
/// never reorder ahead of an in-flight `WRITE_DMA_EXT` and avoiding HBA bugs with
/// multiple non-queued bits set in `PxCI`.
pub fn negotiate_mode(cap: u32, drive: &DriveInfo) -> PortMode {
    let hw_slots = cap_slots(cap).min(MAX_SLOTS);
    let drive_depth = (drive.queue_depth as usize).clamp(1, MAX_SLOTS);
    let ncq_depth = hw_slots.min(drive_depth);
    if cap_sncq(cap) && drive.ncq && ncq_depth >= 2 {
        PortMode { ncq: true, max_slots: ncq_depth }
    } else {
        PortMode { ncq: false, max_slots: 1 }
    }
}

/// Whether `PxSSTS` reports an active device with PHY communication established.
pub fn port_present(ssts: u32) -> bool {
    let det = ssts & 0xF;
    let ipm = (ssts >> 8) & 0xF;
    det == 3 && ipm == 1
}

/// Parse the 512-byte ATA IDENTIFY DEVICE response (`256` little-endian `u16`s).
pub fn parse_identify(buf: &[u8]) -> Result<DriveInfo, &'static str> {
    if buf.len() < 512 {
        return Err("IDENTIFY buffer shorter than 512 bytes");
    }
    let word = |i: usize| u16::from_le_bytes([buf[2 * i], buf[2 * i + 1]]);
    // Word 83 bit 10: LBA48 address feature set supported.
    let blocks = if word(83) & (1 << 10) != 0 {
        u64::from(word(100)) | (u64::from(word(101)) << 16) | (u64::from(word(102)) << 32) | (u64::from(word(103)) << 48)
    } else {
        u64::from(word(60)) | (u64::from(word(61)) << 16)
    };
    if blocks == 0 {
        return Err("drive reports zero sectors");
    }
    // Logical sector size: 512 unless word 106 bit 14=1, bit 15=0, bit 12=1.
    let w106 = word(106);
    let block_size = if (w106 & 0xC000) == 0x4000 && (w106 & (1 << 12)) != 0 {
        let words_per_sector = u32::from(word(117)) | (u32::from(word(118)) << 16);
        let bytes = words_per_sector.saturating_mul(2);
        if !bytes.is_power_of_two() || !(512..=65536).contains(&bytes) {
            return Err("unsupported logical sector size");
        }
        bytes
    } else {
        512
    };
    let write_cache = word(85) & (1 << 5) != 0;
    // Word 76 bit 8: SATA NCQ supported (0xFFFF means not reported / invalid per ACS-3).
    let w76 = word(76);
    let ncq = w76 != 0xFFFF && (w76 & SATA_CAP_NCQ) != 0;
    // Word 75 bits 4:0: max queue depth - 1 (valid only when NCQ is supported).
    let queue_depth = if ncq { (((word(75) & 0x1F) as u8) + 1).clamp(1, MAX_SLOTS as u8) } else { 1 };
    let mut model = [b' '; 40];
    for i in 0..20 {
        let w = word(27 + i);
        let hi = (w >> 8) as u8;
        let lo = (w & 0xFF) as u8;
        model[2 * i] = if (0x20..=0x7E).contains(&hi) { hi } else { b'?' };
        model[2 * i + 1] = if (0x20..=0x7E).contains(&lo) { lo } else { b'?' };
    }
    Ok(DriveInfo { block_size, blocks, write_cache, ncq, queue_depth, model })
}

/// Build a 20-byte Register Host-to-Device FIS (AHCI / SATA §10.3.4) for
/// non-queued commands (`READ_DMA_EXT`, `WRITE_DMA_EXT`, `FLUSH_CACHE_EXT`, `IDENTIFY`).
pub fn build_h2d_fis(cmd: u8, lba: u64, count: u16) -> [u8; 20] {
    let mut fis = [0u8; 20];
    fis[0] = FIS_TYPE_REG_H2D;
    fis[1] = 1 << 7; // C = 1 (command register update)
    fis[2] = cmd;
    fis[4] = (lba & 0xFF) as u8;
    fis[5] = ((lba >> 8) & 0xFF) as u8;
    fis[6] = ((lba >> 16) & 0xFF) as u8;
    fis[7] = if cmd == ATA_CMD_IDENTIFY || cmd == ATA_CMD_FLUSH_CACHE_EXT { 0 } else { 1 << 6 }; // LBA mode
    fis[8] = ((lba >> 24) & 0xFF) as u8;
    fis[9] = ((lba >> 32) & 0xFF) as u8;
    fis[10] = ((lba >> 40) & 0xFF) as u8;
    fis[12] = (count & 0xFF) as u8;
    fis[13] = (count >> 8) as u8;
    fis
}

/// Build a 20-byte Register Host-to-Device FIS for SATA NCQ FPDMA Queued
/// commands (`CMD_READ_FPDMA_QUEUED` 0x60 / `CMD_WRITE_FPDMA_QUEUED` 0x61).
///
/// Per ACS-3 / SATA 3.x:
/// - `fis[3]`  (Features 7:0)  = `sectors[7:0]`
/// - `fis[11]` (Features 15:8) = `sectors[15:8]`
/// - `fis[12]` (Count 7:0)     = `(tag & 0x1F) << 3` (NCQ tag in bits 7:3)
/// - `fis[13]` (Count 15:8)    = `0` (priority 0)
/// - `fis[7]`  (Device)        = `1 << 6` (LBA mode)
pub fn build_ncq_h2d_fis(cmd: u8, lba: u64, sectors: u16, tag: u8) -> [u8; 20] {
    let mut fis = [0u8; 20];
    fis[0] = FIS_TYPE_REG_H2D;
    fis[1] = 1 << 7; // C = 1 (command register update)
    fis[2] = cmd;
    fis[3] = (sectors & 0xFF) as u8;
    fis[4] = (lba & 0xFF) as u8;
    fis[5] = ((lba >> 8) & 0xFF) as u8;
    fis[6] = ((lba >> 16) & 0xFF) as u8;
    fis[7] = 1 << 6; // LBA mode
    fis[8] = ((lba >> 24) & 0xFF) as u8;
    fis[9] = ((lba >> 32) & 0xFF) as u8;
    fis[10] = ((lba >> 40) & 0xFF) as u8;
    fis[11] = ((sectors >> 8) & 0xFF) as u8;
    fis[12] = (tag & 0x1F) << 3;
    fis[13] = 0;
    fis
}

/// One PRDT entry `(dba, dbau, dbc_i)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrdtEntry {
    pub dba: u32,
    pub dbau: u32,
    pub dbc: u32,
}

/// Split a physically contiguous DMA buffer `(addr, bytes)` into AHCI PRDT entries.
/// Returns `None` if `bytes == 0`, odd, or exceeds `MAX_PRDT * MAX_PRDT_BYTES`.
pub fn build_prdt(mut addr: u64, mut bytes: u64, out: &mut [PrdtEntry; MAX_PRDT]) -> Option<usize> {
    if bytes == 0 || bytes & 1 != 0 || addr & 1 != 0 {
        return None;
    }
    let mut n = 0usize;
    while bytes > 0 {
        if n >= MAX_PRDT {
            return None;
        }
        let chunk = bytes.min(MAX_PRDT_BYTES);
        let is_last = chunk == bytes;
        let dbc = ((chunk - 1) as u32) | if is_last { 1 << 31 } else { 0 };
        out[n] = PrdtEntry { dba: addr as u32, dbau: (addr >> 32) as u32, dbc };
        addr = addr.checked_add(chunk)?;
        bytes -= chunk;
        n += 1;
    }
    Some(n)
}

/// Command kind scheduled on an AHCI port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdKind {
    /// SATA NCQ FPDMA queued command (doorbell via `PxSACT` then `PxCI`).
    Ncq,
    /// Non-queued command (`FLUSH_CACHE_EXT`, or legacy `READ_DMA_EXT`/`WRITE_DMA_EXT`, doorbell via `PxCI` only).
    NonQueued,
}

/// Action returned when submitting `Op::Flush` to [`PortQueue::alloc_flush`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushAction {
    /// Issue `FLUSH_CACHE_EXT` immediately on the returned command slot.
    IssueNow(usize),
    /// Active NCQ commands are in flight; flush is parked until `ncq_active` drains to 0.
    /// New NCQ commands are refused (`Busy`) until this flush finishes.
    WaitForDrain,
}

/// Pure AHCI port command-slot allocator and NCQ/Flush barrier state machine.
///
/// Enforces the SATA rule that non-queued commands (`FLUSH_CACHE_EXT`) are never
/// mixed with active NCQ commands on the same port:
/// - While `ncq_active != 0`, a flush parks (`FlushAction::WaitForDrain`) and blocks
///   new NCQ commands until all active NCQ tags finish, then releases slot 0 for
///   `FLUSH_CACHE_EXT`.
/// - While `FLUSH_CACHE_EXT` is in flight (`non_queued_active != 0` in NCQ mode),
///   all new NCQ commands and additional flushes are refused until the flush completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortQueue {
    ncq_enabled: bool,
    max_slots: usize,
    ncq_active: u32,
    non_queued_active: u32,
    pending_sact: u32,
    pending_ci: u32,
    flush_queued: bool,
}

impl PortQueue {
    /// Create an idle queue for the negotiated [`PortMode`].
    ///
    /// Legacy non-queued DMA (`!mode.ncq` or `max_slots < 2`) is strictly capped
    /// to QD=1 (`max_slots = 1`) so non-queued writes and `FLUSH_CACHE_EXT` never
    /// overlap in `PxCI`.
    pub const fn new(mode: PortMode) -> Self {
        let clamped = if mode.max_slots == 0 {
            1
        } else if mode.max_slots > MAX_SLOTS {
            MAX_SLOTS
        } else {
            mode.max_slots
        };
        let ncq_enabled = mode.ncq && clamped >= 2;
        let max_slots = if ncq_enabled { clamped } else { 1 };
        Self { ncq_enabled, max_slots, ncq_active: 0, non_queued_active: 0, pending_sact: 0, pending_ci: 0, flush_queued: false }
    }

    pub const fn ncq_enabled(&self) -> bool {
        self.ncq_enabled
    }

    pub const fn max_slots(&self) -> usize {
        self.max_slots
    }

    pub const fn ncq_active(&self) -> u32 {
        self.ncq_active
    }

    pub const fn non_queued_active(&self) -> u32 {
        self.non_queued_active
    }

    pub const fn active_mask(&self) -> u32 {
        self.ncq_active | self.non_queued_active
    }

    pub const fn flush_queued(&self) -> bool {
        self.flush_queued
    }

    const fn valid_mask(&self) -> u32 {
        if self.max_slots >= MAX_SLOTS { u32::MAX } else { (1u32 << self.max_slots) - 1 }
    }

    /// Allocate a command slot for `Op::Read` or `Op::Write`.
    ///
    /// Returns `None` (`Busy`) if no slot is free or if NCQ mode is draining/running a flush.
    pub fn alloc_io(&mut self) -> Option<(usize, CmdKind)> {
        if self.ncq_enabled {
            if self.flush_queued || self.non_queued_active != 0 {
                return None;
            }
            let free = self.valid_mask() & !self.ncq_active;
            if free == 0 {
                return None;
            }
            let slot = free.trailing_zeros() as usize;
            self.ncq_active |= 1u32 << slot;
            Some((slot, CmdKind::Ncq))
        } else {
            let free = self.valid_mask() & !self.non_queued_active;
            if free == 0 {
                return None;
            }
            let slot = free.trailing_zeros() as usize;
            self.non_queued_active |= 1u32 << slot;
            Some((slot, CmdKind::NonQueued))
        }
    }

    /// Request a slot or drain barrier for `Op::Flush`.
    ///
    /// Returns `None` (`Busy`) if a flush is already waiting/in flight (NCQ mode)
    /// or all slots are occupied (legacy mode).
    pub fn alloc_flush(&mut self) -> Option<FlushAction> {
        if self.ncq_enabled {
            if self.flush_queued || self.non_queued_active != 0 {
                return None;
            }
            if self.ncq_active != 0 {
                self.flush_queued = true;
                return Some(FlushAction::WaitForDrain);
            }
            self.non_queued_active |= 1u32;
            Some(FlushAction::IssueNow(0))
        } else {
            let free = self.valid_mask() & !self.non_queued_active;
            if free == 0 {
                return None;
            }
            let slot = free.trailing_zeros() as usize;
            self.non_queued_active |= 1u32 << slot;
            Some(FlushAction::IssueNow(slot))
        }
    }

    /// Record a freshly programmed command slot to be rung on the next [`Self::take_doorbells`].
    pub fn mark_pending(&mut self, slot: usize, kind: CmdKind) {
        debug_assert!(slot < self.max_slots);
        let bit = 1u32 << slot;
        self.pending_ci |= bit;
        if kind == CmdKind::Ncq {
            self.pending_sact |= bit;
        }
    }

    /// Consume pending `(PxSACT, PxCI)` doorbell masks to write to the HBA.
    ///
    /// Caller MUST issue a write/release memory barrier before writing registers,
    /// write `PxSACT` first (when non-zero), then write `PxCI`.
    pub fn take_doorbells(&mut self) -> (u32, u32) {
        let sact = self.pending_sact;
        let ci = self.pending_ci;
        debug_assert!(sact == 0 || sact == ci);
        self.pending_sact = 0;
        self.pending_ci = 0;
        (sact, ci)
    }

    /// Reconcile hardware `PxSACT` and `PxCI` registers against active slots.
    ///
    /// Returns `(finished_mask, release_flush_slot)`:
    /// - `finished_mask`: slots whose bits have cleared in both `PxSACT` and `PxCI`.
    /// - `release_flush_slot`: `Some(slot)` when `ncq_active` has just drained to 0
    ///   with a parked flush ready to be issued as `FLUSH_CACHE_EXT`.
    pub fn complete(&mut self, hw_sact: u32, hw_ci: u32) -> (u32, Option<usize>) {
        let still_active = hw_sact | hw_ci | self.pending_sact | self.pending_ci;
        let active = self.active_mask();
        let finished = active & !still_active;
        self.ncq_active &= !finished;
        self.non_queued_active &= !finished;
        let release_flush = if self.flush_queued && self.ncq_active == 0 && self.non_queued_active == 0 {
            self.flush_queued = false;
            self.non_queued_active |= 1u32;
            Some(0)
        } else {
            None
        };
        (finished, release_flush)
    }

    /// Clear all active/pending state after a fatal port error.
    /// Returns `(all_active_mask, had_queued_flush)`.
    pub fn fail_all(&mut self) -> (u32, bool) {
        let active = self.active_mask();
        let had_flush = self.flush_queued;
        self.ncq_active = 0;
        self.non_queued_active = 0;
        self.pending_sact = 0;
        self.pending_ci = 0;
        self.flush_queued = false;
        (active, had_flush)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_identify(blocks: u64) -> [u8; 512] {
        let mut buf = [0u8; 512];
        let mut set_word = |i: usize, val: u16| {
            let le = val.to_le_bytes();
            buf[2 * i] = le[0];
            buf[2 * i + 1] = le[1];
        };
        set_word(83, 1 << 10); // LBA48 supported
        set_word(100, (blocks & 0xFFFF) as u16);
        set_word(101, ((blocks >> 16) & 0xFFFF) as u16);
        set_word(102, ((blocks >> 32) & 0xFFFF) as u16);
        set_word(103, ((blocks >> 48) & 0xFFFF) as u16);
        set_word(85, 1 << 5); // write cache enabled
        buf
    }

    fn set_word(buf: &mut [u8; 512], i: usize, val: u16) {
        let le = val.to_le_bytes();
        buf[2 * i] = le[0];
        buf[2 * i + 1] = le[1];
    }

    #[test]
    fn identify_ncq_and_queue_depth_extraction() {
        // NCQ off (word 76 = 0), even if word 75 has non-zero garbage.
        let mut id = base_identify(1024);
        set_word(&mut id, 76, 0x0000);
        set_word(&mut id, 75, 31);
        let info = parse_identify(&id).unwrap();
        assert!(!info.ncq);
        assert_eq!(info.queue_depth, 1);

        // Word 76 = 0xFFFF (not reported / hostile all-ones) -> NCQ off.
        set_word(&mut id, 76, 0xFFFF);
        set_word(&mut id, 75, 31);
        let info = parse_identify(&id).unwrap();
        assert!(!info.ncq);
        assert_eq!(info.queue_depth, 1);

        // NCQ on, word 75 = 0 -> depth 1.
        set_word(&mut id, 76, SATA_CAP_NCQ);
        set_word(&mut id, 75, 0);
        let info = parse_identify(&id).unwrap();
        assert!(info.ncq);
        assert_eq!(info.queue_depth, 1);

        // NCQ on, word 75 = 15 -> depth 16.
        set_word(&mut id, 75, 15);
        let info = parse_identify(&id).unwrap();
        assert!(info.ncq);
        assert_eq!(info.queue_depth, 16);

        // NCQ on, word 75 = 31 -> depth 32.
        set_word(&mut id, 75, 31);
        let info = parse_identify(&id).unwrap();
        assert!(info.ncq);
        assert_eq!(info.queue_depth, 32);

        // NCQ on, word 75 > 31 (all bits set / upper reserved bits set) -> masked/clamped to 1..=32.
        set_word(&mut id, 75, 0x00FF);
        let info = parse_identify(&id).unwrap();
        assert!(info.ncq);
        assert_eq!(info.queue_depth, 32);

        set_word(&mut id, 75, 0xFFFF);
        let info = parse_identify(&id).unwrap();
        assert!(info.ncq);
        assert_eq!(info.queue_depth, 32);

        set_word(&mut id, 75, 0xFFE7); // reserved bits set, low 5 bits = 7 -> depth 8
        let info = parse_identify(&id).unwrap();
        assert!(info.ncq);
        assert_eq!(info.queue_depth, 8);
    }

    #[test]
    fn negotiate_mode_combinations() {
        let mut id = base_identify(4096);
        set_word(&mut id, 76, SATA_CAP_NCQ);
        set_word(&mut id, 75, 31); // drive depth 32
        let drive32 = parse_identify(&id).unwrap();

        // Both CAP.SNCQ and drive NCQ, 32 hw slots -> NCQ 32.
        let cap_sncq_32 = CAP_SNCQ | (31 << CAP_NCS_SHIFT);
        assert_eq!(negotiate_mode(cap_sncq_32, &drive32), PortMode { ncq: true, max_slots: 32 });

        // CAP has 16 hw slots, drive has 32 -> NCQ 16.
        let cap_sncq_16 = CAP_SNCQ | (15 << CAP_NCS_SHIFT);
        assert_eq!(negotiate_mode(cap_sncq_16, &drive32), PortMode { ncq: true, max_slots: 16 });

        // CAP has 32 hw slots, drive has 8 -> NCQ 8.
        set_word(&mut id, 75, 7);
        let drive8 = parse_identify(&id).unwrap();
        assert_eq!(negotiate_mode(cap_sncq_32, &drive8), PortMode { ncq: true, max_slots: 8 });

        // Drive depth 1 -> NCQ depth < 2 -> fallback to legacy DMA (strictly QD=1).
        set_word(&mut id, 75, 0);
        let drive1 = parse_identify(&id).unwrap();
        assert_eq!(negotiate_mode(cap_sncq_32, &drive1), PortMode { ncq: false, max_slots: 1 });

        // HBA has only 1 slot (NCS = 0) -> fallback to legacy DMA (strictly QD=1).
        let cap_sncq_1 = CAP_SNCQ;
        assert_eq!(negotiate_mode(cap_sncq_1, &drive32), PortMode { ncq: false, max_slots: 1 });

        // HBA lacks CAP.SNCQ -> fallback to legacy DMA (strictly QD=1).
        let cap_no_sncq_32 = 31 << CAP_NCS_SHIFT;
        assert_eq!(negotiate_mode(cap_no_sncq_32, &drive32), PortMode { ncq: false, max_slots: 1 });

        // Drive lacks NCQ -> fallback to legacy DMA (strictly QD=1).
        set_word(&mut id, 76, 0);
        let drive_no_ncq = parse_identify(&id).unwrap();
        assert_eq!(negotiate_mode(cap_sncq_32, &drive_no_ncq), PortMode { ncq: false, max_slots: 1 });

        // Out-of-range queue_depth (> 32) clamped cleanly to 32.
        let mut hostile_drive = drive32;
        hostile_drive.queue_depth = 99;
        assert_eq!(negotiate_mode(cap_sncq_32, &hostile_drive), PortMode { ncq: true, max_slots: 32 });
    }

    #[test]
    fn ncq_h2d_fis_byte_layout() {
        let lba: u64 = 0x0000_AABB_CCDD_EEFF;
        let sectors: u16 = 0x1234;
        let tag: u8 = 29; // 0b11101 -> << 3 = 0b1110_1000 = 0xE8

        let fis = build_ncq_h2d_fis(CMD_READ_FPDMA_QUEUED, lba, sectors, tag);
        assert_eq!(
            fis,
            [
                FIS_TYPE_REG_H2D, // 0: 0x27
                0x80,             // 1: C = 1
                0x60,             // 2: READ_FPDMA_QUEUED
                0x34,             // 3: Features 7:0 = sectors 7:0
                0xFF,             // 4: LBA 7:0
                0xEE,             // 5: LBA 15:8
                0xDD,             // 6: LBA 23:16
                0x40,             // 7: Device = LBA mode (bit 6)
                0xCC,             // 8: LBA 31:24
                0xBB,             // 9: LBA 39:32
                0xAA,             // 10: LBA 47:40
                0x12,             // 11: Features 15:8 = sectors 15:8
                0xE8,             // 12: Count 7:0 = (29 & 0x1F) << 3
                0x00,             // 13: Count 15:8 = priority 0
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ]
        );

        // Verify WRITE_FPDMA_QUEUED and tag masking (tag >= 32 masked to 5 bits).
        let wfis = build_ncq_h2d_fis(CMD_WRITE_FPDMA_QUEUED, 0x01_02_03_04_05_06, 0x0008, 0xFF);
        assert_eq!(wfis[2], 0x61);
        assert_eq!(wfis[3], 0x08);
        assert_eq!(wfis[11], 0x00);
        assert_eq!(wfis[12], 0x1F << 3); // 0xF8
        assert_eq!(wfis[7], 0x40);
    }

    #[test]
    fn command_table_offsets_and_frame_order() {
        assert_eq!(table_frame_bits(1), 12);
        assert_eq!(table_frame_bits(16), 12);
        assert_eq!(table_frame_bits(17), 13);
        assert_eq!(table_frame_bits(32), 13);
        for slot in 0..32 {
            let off = cmd_table_offset(slot).unwrap();
            assert_eq!(off % 128, 0); // AHCI 128-byte CTBA alignment
            assert!(off + CMD_TABLE_STRIDE <= (1 << 13));
        }
        assert_eq!(cmd_table_offset(32), None);
    }

    #[test]
    fn ncq_32_deep_fill_and_out_of_order_completion() {
        let mut q = PortQueue::new(PortMode { ncq: true, max_slots: 32 });
        assert!(q.ncq_enabled());

        // Fill all 32 NCQ slots.
        for expected in 0..32 {
            let (slot, kind) = q.alloc_io().unwrap();
            assert_eq!(slot, expected);
            assert_eq!(kind, CmdKind::Ncq);
            q.mark_pending(slot, kind);
        }
        // 33rd request must be refused (Busy).
        assert_eq!(q.alloc_io(), None);
        assert_eq!(q.take_doorbells(), (u32::MAX, u32::MAX));

        // Drive acknowledges all 32 in PxCI (PxCI -> 0) while PxSACT stays u32::MAX:
        // NO slots may be considered completed yet!
        assert_eq!(q.complete(u32::MAX, 0), (0, None));
        assert_eq!(q.ncq_active(), u32::MAX);

        // Complete odd slots out-of-order via SDB FIS (PxSACT clears odd bits).
        let even_mask = 0x5555_5555u32;
        let odd_mask = 0xAAAA_AAAAu32;
        assert_eq!(q.complete(even_mask, 0), (odd_mask, None));
        assert_eq!(q.ncq_active(), even_mask);

        // Reallocate slot 1 (lowest free odd slot).
        let (slot, kind) = q.alloc_io().unwrap();
        assert_eq!(slot, 1);
        assert_eq!(kind, CmdKind::Ncq);
        q.mark_pending(slot, kind);
        assert_eq!(q.take_doorbells(), (1 << 1, 1 << 1));

        // Complete everything remaining.
        assert_eq!(q.complete(0, 0), (even_mask | (1 << 1), None));
        assert_eq!(q.active_mask(), 0);
    }

    #[test]
    fn ncq_flush_barrier_drains_and_serializes() {
        let mut q = PortQueue::new(PortMode { ncq: true, max_slots: 32 });

        // Start two NCQ commands on slots 0 and 1.
        let (s0, k0) = q.alloc_io().unwrap();
        let (s1, k1) = q.alloc_io().unwrap();
        assert_eq!((s0, k0), (0, CmdKind::Ncq));
        assert_eq!((s1, k1), (1, CmdKind::Ncq));
        q.mark_pending(s0, k0);
        q.mark_pending(s1, k1);

        // Flush arrives while NCQ commands are active -> must wait for drain!
        assert_eq!(q.alloc_flush(), Some(FlushAction::WaitForDrain));
        assert!(q.flush_queued());
        assert_eq!(q.non_queued_active(), 0);

        // New NCQ commands and second flushes MUST be refused while draining.
        assert_eq!(q.alloc_io(), None);
        assert_eq!(q.alloc_flush(), None);

        // Kick rings ONLY the two NCQ commands (PxSACT == PxCI == 0b11).
        assert_eq!(q.take_doorbells(), (0b11, 0b11));

        // Slot 0 completes first: slot 1 still active, so flush does NOT release yet.
        assert_eq!(q.complete(0b10, 0), (0b01, None));
        assert!(q.flush_queued());
        assert_eq!(q.alloc_io(), None);

        // Slot 1 completes: ncq_active hits 0 -> flush releases onto slot 0!
        assert_eq!(q.complete(0, 0), (0b10, Some(0)));
        assert!(!q.flush_queued());
        assert_eq!(q.ncq_active(), 0);
        assert_eq!(q.non_queued_active(), 0b01);

        // Mark flush pending as NonQueued: PxSACT MUST remain 0, only PxCI = 0b01!
        q.mark_pending(0, CmdKind::NonQueued);
        assert_eq!(q.take_doorbells(), (0, 0b01));

        // While FLUSH_CACHE_EXT is in flight, NCQ and Flush MUST both be refused.
        assert_eq!(q.alloc_io(), None);
        assert_eq!(q.alloc_flush(), None);

        // Flush completes (PxCI -> 0, PxSACT == 0).
        assert_eq!(q.complete(0, 0), (0b01, None));
        assert_eq!(q.active_mask(), 0);

        // NCQ resumes immediately!
        let (s_next, k_next) = q.alloc_io().unwrap();
        assert_eq!((s_next, k_next), (0, CmdKind::Ncq));
        q.mark_pending(s_next, k_next);
        assert_eq!(q.take_doorbells(), (0b01, 0b01));
    }

    #[test]
    fn ncq_flush_on_idle_port_issues_immediately() {
        let mut q = PortQueue::new(PortMode { ncq: true, max_slots: 32 });
        assert_eq!(q.alloc_flush(), Some(FlushAction::IssueNow(0)));
        assert_eq!(q.ncq_active(), 0);
        assert_eq!(q.non_queued_active(), 0b01);
        q.mark_pending(0, CmdKind::NonQueued);
        assert_eq!(q.take_doorbells(), (0, 0b01));
        // Blocked until flush finishes.
        assert_eq!(q.alloc_io(), None);
        assert_eq!(q.complete(0, 0), (0b01, None));
        assert_eq!(q.alloc_io(), Some((0, CmdKind::Ncq)));
    }

    #[test]
    fn legacy_dma_mode_strictly_qd1_and_never_uses_sact() {
        // Even if constructed with max_slots > 1, legacy mode enforces QD=1 so
        // FLUSH_CACHE_EXT can never reorder ahead of an in-flight WRITE_DMA_EXT.
        let mut q = PortQueue::new(PortMode { ncq: false, max_slots: 16 });
        assert!(!q.ncq_enabled());
        assert_eq!(q.max_slots(), 1);

        let (s0, k0) = q.alloc_io().unwrap();
        assert_eq!((s0, k0), (0, CmdKind::NonQueued));
        // Second I/O and Flush MUST be refused (Busy) while slot 0 is active.
        assert_eq!(q.alloc_io(), None);
        assert_eq!(q.alloc_flush(), None);
        q.mark_pending(s0, k0);
        assert_eq!(q.take_doorbells(), (0, 0b01));

        // Slot 0 completes -> now Flush can issue on slot 0 with PxSACT == 0.
        assert_eq!(q.complete(0, 0), (0b01, None));
        assert_eq!(q.active_mask(), 0);
        assert_eq!(q.alloc_flush(), Some(FlushAction::IssueNow(0)));
        assert_eq!(q.alloc_io(), None);
        q.mark_pending(0, CmdKind::NonQueued);
        assert_eq!(q.take_doorbells(), (0, 0b01));
        assert_eq!(q.complete(0, 0), (0b01, None));
        assert_eq!(q.active_mask(), 0);
    }

    #[test]
    fn bohc_handoff_constants_and_helpers() {
        assert_eq!(CAP2, 0x24);
        assert_eq!(BOHC, 0x28);
        assert_eq!(CAP2_BOH, 1 << 0);
        assert_eq!(BOHC_BOS, 1 << 0);
        assert_eq!(BOHC_OOS, 1 << 1);
        assert_eq!(BOHC_BB, 1 << 4);
        assert_eq!(CAP_SSS, 1 << 27);
        assert_eq!(PX_CMD_SUD, 1 << 1);
        assert_eq!(PX_CMD_POD, 1 << 2);

        assert!(!cap2_boh(0));
        assert!(cap2_boh(CAP2_BOH));
        assert!(!cap2_boh(u32::MAX));
        assert!(cap_sss(CAP_SSS));
        assert!(!cap_sss(0));

        // Request OS ownership preserves existing bits (including BOS) and sets OOS.
        let req = bohc_request_os_ownership(BOHC_BOS);
        assert_eq!(req, BOHC_BOS | BOHC_OOS);
        assert!(bohc_bios_owned(req));
        assert!(!bohc_bios_busy(req));
        assert!(!bohc_handoff_complete(req));

        // BIOS marks itself busy while cleaning up -> not complete yet.
        let busy = BOHC_BOS | BOHC_OOS | BOHC_BB;
        assert!(bohc_bios_owned(busy));
        assert!(bohc_bios_busy(busy));
        assert!(!bohc_handoff_complete(busy));

        // BOS cleared while BB still set -> still busy.
        let bb_only = BOHC_OOS | BOHC_BB;
        assert!(!bohc_bios_owned(bb_only));
        assert!(bohc_bios_busy(bb_only));
        assert!(!bohc_handoff_complete(bb_only));

        // Both BOS and BB cleared with OOS set -> handoff complete.
        assert!(bohc_handoff_complete(BOHC_OOS));
        assert!(bohc_handoff_complete(BOHC_OOS | BOHC_OOC));
        assert!(!bohc_handoff_complete(u32::MAX));
    }

    #[test]
    fn signature_classification_accepts_only_ata() {
        assert!(is_ata_signature(SATA_SIG_ATA));
        assert!(!is_non_ata_signature(SATA_SIG_ATA));

        assert!(!is_ata_signature(SATA_SIG_ATAPI));
        assert!(is_non_ata_signature(SATA_SIG_ATAPI));

        assert!(!is_ata_signature(SATA_SIG_SEMB));
        assert!(is_non_ata_signature(SATA_SIG_SEMB));

        assert!(!is_ata_signature(SATA_SIG_PM));
        assert!(is_non_ata_signature(SATA_SIG_PM));

        assert!(!is_ata_signature(0xFFFF_FFFF));
        assert!(!is_non_ata_signature(0xFFFF_FFFF));
        assert!(!is_ata_signature(0));
        assert!(!is_non_ata_signature(0));
    }

    #[test]
    fn stop_port_state_transitions_never_clear_st_and_fre_together() {
        // Active port with ST | CR | FRE | FR | SUD | POD:
        let running = PX_CMD_ST | PX_CMD_CR | PX_CMD_FRE | PX_CMD_FR | PX_CMD_SUD | PX_CMD_POD;

        // Step 1: ONLY clear ST; FRE MUST remain set in the written value!
        let step1 = next_stop_port_step(running);
        let StopPortStep::ClearSt(after_st) = step1 else {
            panic!("expected ClearSt, got {step1:?}");
        };
        assert_eq!(after_st & PX_CMD_ST, 0);
        assert_ne!(after_st & PX_CMD_FRE, 0, "FRE must NOT be cleared in the same write as ST");
        assert_eq!(after_st & (PX_CMD_SUD | PX_CMD_POD), PX_CMD_SUD | PX_CMD_POD);

        // Step 2: ST is clear, CR still 1 -> must wait for CR before touching FRE.
        assert_eq!(next_stop_port_step(after_st), StopPortStep::WaitCr);

        // Step 3: CR clears to 0 -> now clear FRE.
        let cr_cleared = after_st & !PX_CMD_CR;
        let step3 = next_stop_port_step(cr_cleared);
        let StopPortStep::ClearFre(after_fre) = step3 else {
            panic!("expected ClearFre, got {step3:?}");
        };
        assert_eq!(after_fre & PX_CMD_FRE, 0);
        assert_eq!(after_fre & PX_CMD_ST, 0);

        // Step 4: FRE is clear, FR still 1 -> wait for FR to clear.
        assert_eq!(next_stop_port_step(after_fre), StopPortStep::WaitFr);

        // Step 5: FR clears to 0 -> port is Idle.
        let idle = after_fre & !PX_CMD_FR;
        assert_eq!(next_stop_port_step(idle), StopPortStep::Idle);
        assert_eq!(next_stop_port_step(0), StopPortStep::Idle);
    }

    #[test]
    fn fail_all_drains_ncq_and_parked_flush() {
        let mut q = PortQueue::new(PortMode { ncq: true, max_slots: 32 });
        let (s0, k0) = q.alloc_io().unwrap();
        q.mark_pending(s0, k0);
        assert_eq!(q.alloc_flush(), Some(FlushAction::WaitForDrain));
        let (active, had_flush) = q.fail_all();
        assert_eq!(active, 0b01);
        assert!(had_flush);
        assert_eq!(q.active_mask(), 0);
        assert!(!q.flush_queued());
        assert_eq!(q.take_doorbells(), (0, 0));
    }

    #[test]
    fn port_error_detection_ignores_benign_diag_bits() {
        assert!(!is_port_error(PX_IS_SDBS | PX_IE_DHRS, 0, 1 << 16)); // DIAG.N only
        assert!(is_port_error(PX_IS_TFES, 0, 0));
        assert!(is_port_error(PX_IS_HBFS, 0, 0));
        assert!(is_port_error(0, TFD_ERR, 0));
        assert!(is_port_error(0, 0, 1 << 10)); // PxSERR.P protocol error
    }

    #[test]
    fn ncq_flush_release_when_slot_zero_completes_last() {
        let mut q = PortQueue::new(PortMode { ncq: true, max_slots: 32 });
        let (s0, k0) = q.alloc_io().unwrap();
        assert_eq!(s0, 0);
        q.mark_pending(s0, k0);
        assert_eq!(q.alloc_flush(), Some(FlushAction::WaitForDrain));
        assert_eq!(q.take_doorbells(), (0b01, 0b01));

        // Slot 0 finishes and immediately releases parked flush onto slot 0.
        assert_eq!(q.complete(0, 0), (0b01, Some(0)));
        assert_eq!(q.ncq_active(), 0);
        assert_eq!(q.non_queued_active(), 0b01);
        q.mark_pending(0, CmdKind::NonQueued);
        assert_eq!(q.take_doorbells(), (0, 0b01));
        assert_eq!(q.complete(0, 0), (0b01, None));
        assert_eq!(q.active_mask(), 0);
    }

    #[test]
    fn ncq_spurious_hw_bits_and_unkicked_pending_safety() {
        let mut q = PortQueue::new(PortMode { ncq: true, max_slots: 8 });
        let (s0, k0) = q.alloc_io().unwrap();
        q.mark_pending(s0, k0);
        // Before kick(), complete(0, 0) must NOT treat un-kicked slot 0 as done.
        assert_eq!(q.complete(0, 0), (0, None));
        assert_eq!(q.ncq_active(), 0b01);

        assert_eq!(q.take_doorbells(), (0b01, 0b01));
        // Even if buggy hardware clears PxSACT before PxCI, slot 0 stays active.
        assert_eq!(q.complete(0, 0b01), (0, None));
        // Spurious bits outside our active_mask are ignored; clearing slot 0 finishes only slot 0.
        assert_eq!(q.complete(0xFF00_0000, 0x00FF_0000), (0b01, None));
        assert_eq!(q.active_mask(), 0);
    }
}
