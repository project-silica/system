//! Pure AHCI 1.3.1 register, FIS, PRDT, and ATA IDENTIFY parsing library.
//!
//! Nothing here allocates DMA memory or makes syscalls; the driver (`main.rs`)
//! maps BAR 5 and runs the service, while host tests and fuzzers exercise
//! every untrusted device response here.
#![no_std]
#![deny(unsafe_code)]

/// Generic Host Control (HBA) register offsets (AHCI 1.3.1 §3.1).
pub const CAP: usize = 0x00;
pub const GHC: usize = 0x04;
pub const IS: usize = 0x08;
pub const PI: usize = 0x0C;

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
pub const PX_CI: usize = 0x38;

/// Port command bits.
pub const PX_CMD_ST: u32 = 1 << 0;
pub const PX_CMD_FRE: u32 = 1 << 4;
pub const PX_CMD_FR: u32 = 1 << 14;
pub const PX_CMD_CR: u32 = 1 << 15;

/// Port interrupt enable / status bits.
pub const PX_IE_DHRS: u32 = 1 << 0;
pub const PX_IE_PSS: u32 = 1 << 1;
pub const PX_IE_DSS: u32 = 1 << 2;
pub const PX_IE_SDBS: u32 = 1 << 3;
pub const PX_IE_ERR: u32 = (1 << 27) | (1 << 28) | (1 << 29) | (1 << 30);
pub const PX_IE_MASK: u32 = PX_IE_DHRS | PX_IE_PSS | PX_IE_DSS | PX_IE_SDBS | PX_IE_ERR;

/// Port TFD status bits.
pub const TFD_ERR: u32 = 1 << 0;
pub const TFD_DRQ: u32 = 1 << 3;
pub const TFD_BSY: u32 = 1 << 7;

/// SATA drive signature (ATA disk).
pub const SATA_SIG_ATA: u32 = 0x0000_0101;

/// ATA commands.
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;
pub const ATA_CMD_IDENTIFY: u8 = 0xEC;

/// Register Host-to-Device FIS type.
pub const FIS_TYPE_REG_H2D: u8 = 0x27;

/// Maximum PRDT entries per 256-byte command table (128 B header + 8 × 16 B).
pub const MAX_PRDT: usize = 8;
/// Maximum bytes per PRDT entry (AHCI 1.3.1 §4.2.3.3: 4 MiB, even byte count).
pub const MAX_PRDT_BYTES: u64 = 4 * 1024 * 1024;
/// Number of command slots we manage (16 × 256 B = 4 KiB command tables page).
pub const SLOTS: usize = 16;

/// Parsed ATA IDENTIFY DEVICE geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriveInfo {
    pub block_size: u32,
    pub blocks: u64,
    pub write_cache: bool,
    pub model: [u8; 40],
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
    let mut model = [b' '; 40];
    for i in 0..20 {
        let w = word(27 + i);
        let hi = (w >> 8) as u8;
        let lo = (w & 0xFF) as u8;
        model[2 * i] = if (0x20..=0x7E).contains(&hi) { hi } else { b'?' };
        model[2 * i + 1] = if (0x20..=0x7E).contains(&lo) { lo } else { b'?' };
    }
    Ok(DriveInfo { block_size, blocks, write_cache, model })
}

/// Build a 20-byte Register Host-to-Device FIS (AHCI / SATA §10.3.4).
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
