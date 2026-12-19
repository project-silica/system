//! Intel I225-V / I225-LM / I226-V (Foxville) 2.5GbE core library.
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]` register definitions, Advanced
//! RX/TX/Context descriptor encoding, ring state machines, link/MAC decoders,
//! MSI-X interrupt layout, and hostile device validators.
//!
//! Nothing here allocates DMA memory or invokes syscalls. The driver binary
//! (`src/main.rs`) backs the rings and register access with `Mmio` over BAR 0
//! and IOMMU-confined `DmaMemory`, while host tests exercise every path using
//! safe in-memory mocks.
//!
//! Register offsets and bit fields follow the Intel Ethernet Controller I225
//! Datasheet (Rev 2.6+) and I226 Datasheet.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_driver::dma;
use silica_driver::mac;
use silica_rt::mmio::Mmio;

// ---------------------------------------------------------------------------
// Ring geometry & frame bounds
// ---------------------------------------------------------------------------

/// Bytes per Advanced RX / TX / Context descriptor.
pub const DESC: usize = 16;
/// Descriptors per ring (multiple of 8; 1024 × 16 B = 16 KiB = order-14 DMA frame).
pub const RING: usize = 1024;
/// Log2 byte size of one descriptor ring (`1 << 14 = 16384 = RING * DESC`).
pub const RING_ORDER: u8 = 14;
/// Maximum bytes hardware may write into each RX buffer (`SRRCTL.BSIZEPACKET = 2` KiB).
pub const RECEIVE_BYTES: u32 = 2048;
/// Minimum valid Ethernet frame length (6 B dst + 6 B src + 2 B EtherType).
pub const HEADER: u32 = 14;
/// Minimum BAR 0 mapping size needed to cover all registers through `EERD` (`0x12014`)
/// and `TXDCTL(0)` (`0xE028`). Real I225/I226 BAR 0 is 1 MiB.
pub const MIN_BAR0_LEN: usize = 0x20000;

const _: () = assert!(1usize << RING_ORDER == RING * DESC);

// ---------------------------------------------------------------------------
// General control, status, NVM & MDIO registers (BAR 0 byte offsets)
// ---------------------------------------------------------------------------

/// Device Control (`CTRL`).
pub const CTRL: usize = 0x0000;
/// Device Status (`STATUS`).
pub const STATUS: usize = 0x0008;
/// Flash / EEPROM Control (`EECD`).
pub const EECD: usize = 0x0010;
/// Extended Device Control (`CTRL_EXT`).
pub const CTRL_EXT: usize = 0x0018;
/// MDI Control (`MDIC`, internal PHY access).
pub const MDIC: usize = 0x0020;
/// Energy-Efficient Ethernet Register (`EEER`).
pub const EEER: usize = 0x0E30;
/// Internal PHY Configuration (`IPCNFG`).
pub const IPCNFG: usize = 0x0E38;
/// EEPROM / Shadow RAM Read Register (`EERD`, I225 Datasheet §8.4.2).
pub const EERD: usize = 0x12014;

// `CTRL` bits.
pub const CTRL_FD: u32 = 1 << 0;
pub const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
pub const CTRL_SLU: u32 = 1 << 6;
pub const CTRL_FRCSPD: u32 = 1 << 11;
pub const CTRL_FRCDPLX: u32 = 1 << 12;
pub const CTRL_RST: u32 = 1 << 26;
pub const CTRL_RFCE: u32 = 1 << 27;
pub const CTRL_TFCE: u32 = 1 << 28;
pub const CTRL_DEV_RST: u32 = 1 << 29;
pub const CTRL_PHY_RST: u32 = 1 << 31;

// `STATUS` bits (I225 Datasheet §8.2.2).
pub const STATUS_FD: u32 = 1 << 0;
pub const STATUS_LU: u32 = 1 << 1;
pub const STATUS_TXOFF: u32 = 1 << 4;
pub const STATUS_SPEED_SHIFT: u32 = 6;
pub const STATUS_SPEED_MASK: u32 = 0x3 << STATUS_SPEED_SHIFT;
pub const STATUS_SPEED_10: u32 = 0x0 << STATUS_SPEED_SHIFT;
pub const STATUS_SPEED_100: u32 = 0x1 << STATUS_SPEED_SHIFT;
pub const STATUS_SPEED_1000: u32 = 0x2 << STATUS_SPEED_SHIFT;
/// PHY Reset Asserted (`STATUS` bit 10; NOT a speed bit).
pub const STATUS_PHYRA: u32 = 1 << 10;
pub const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;
pub const STATUS_PF_RST_DONE: u32 = 1 << 21;
/// I225 / I226 2.5 Gb/s speed indicator (`STATUS` bit 22 = `0x0040_0000`, set
/// alongside `STATUS_SPEED_1000` in bits 7:6 per Foxville Datasheet §8.2.2).
pub const STATUS_SPEED_2500: u32 = 1 << 22;

// `EECD` / `EERD` bits.
pub const EECD_AUTO_RD: u32 = 1 << 9;
pub const EERD_START: u32 = 1 << 0;
pub const EERD_DONE: u32 = 1 << 1;
pub const EERD_ADDR_SHIFT: u32 = 2;
pub const EERD_DATA_SHIFT: u32 = 16;

// `EEER` / `IPCNFG` bits (Energy-Efficient Ethernet, disabled for I225-V B2/B3 stability).
pub const EEER_TX_LPI_EN: u32 = 1 << 16;
pub const EEER_RX_LPI_EN: u32 = 1 << 17;
pub const EEER_LPI_FC: u32 = 1 << 18;
pub const IPCNFG_EEE_100M_AN: u32 = 1 << 2;
pub const IPCNFG_EEE_1G_AN: u32 = 1 << 3;
pub const IPCNFG_EEE_2_5G_AN: u32 = 1 << 4;
pub const IPCNFG_EEE_MASK: u32 = IPCNFG_EEE_100M_AN | IPCNFG_EEE_1G_AN | IPCNFG_EEE_2_5G_AN;

// `CTRL_EXT` bits.
pub const CTRL_EXT_NS_DIS: u32 = 1 << 16;
pub const CTRL_EXT_IAME: u32 = 1 << 27;
/// Driver Loaded: signals firmware/manageability that OS driver owns the NIC.
pub const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
pub const CTRL_EXT_PBA_CLR: u32 = 1 << 31;

// `MDIC` bits & internal PHY / Clause-45 MMD constants (I225 GPY211 PHY).
pub const MDIC_DATA_MASK: u32 = 0xFFFF;
pub const MDIC_REG_SHIFT: u32 = 16;
pub const MDIC_PHY_SHIFT: u32 = 21;
pub const MDIC_OP_WRITE: u32 = 1 << 26;
pub const MDIC_OP_READ: u32 = 2 << 26;
pub const MDIC_READY: u32 = 1 << 28;
pub const MDIC_INT_EN: u32 = 1 << 29;
pub const MDIC_ERROR: u32 = 1 << 30;

/// Default MDIO address of the I225/I226 internal copper PHY (GPY211).
pub const PHY_ADDR_DEFAULT: u8 = 2;
/// Clause-22 Basic Mode Control Register (`BMCR`).
pub const PHY_BMCR: u8 = 0x00;
/// Clause-22 PHY Identifier 1 (`PHYID1`).
pub const PHY_ID1: u8 = 0x02;
/// Clause-22 PHY Identifier 2 (`PHYID2`).
pub const PHY_ID2: u8 = 0x03;
/// Clause-22 MMD Access Control Register (`REGCR`, IEEE 802.3 §22.2.4.3.11).
pub const PHY_MMD_CTRL: u8 = 0x0D;
/// Clause-22 MMD Access Address/Data Register (`ADDAR`, IEEE 802.3 §22.2.4.3.12).
pub const PHY_MMD_DATA: u8 = 0x0E;

pub const BMCR_ANRESTART: u16 = 1 << 9;
pub const BMCR_ISOLATE: u16 = 1 << 10;
pub const BMCR_POWER_DOWN: u16 = 1 << 11;
pub const BMCR_ANENABLE: u16 = 1 << 12;

/// MMD `REGCR` function: write address (`00` at bits 15:14).
pub const MMD_FUNC_ADDR: u16 = 0x0000;
/// MMD `REGCR` function: read/write data, no post-increment (`01` at bits 15:14).
pub const MMD_FUNC_DATA: u16 = 0x4000;
/// Clause-45 Auto-Negotiation MMD (`DEVAD = 7`).
pub const MMD_ANEG: u8 = 7;
/// Clause-45 MultiGBASE-T Auto-Negotiation Control Register (`7.0x0020`).
pub const MMD_ANEG_MULTIGBT_CTRL: u16 = 0x0020;
/// Advertise 2.5GBASE-T capability in `7.0x0020` (bit 7).
pub const ANEG_MULTIGBT_ADV_2_5G: u16 = 1 << 7;

// ---------------------------------------------------------------------------
// Extended MSI-X interrupt registers (I225 Datasheet §8.8, 0x1500..0x1740)
// ---------------------------------------------------------------------------

pub const ICR: usize = 0x1500;
pub const ICS: usize = 0x1504;
pub const IMS: usize = 0x1508;
pub const IMC: usize = 0x150C;
pub const IAM: usize = 0x1510;
pub const GPIE: usize = 0x1514;
pub const EICS: usize = 0x1520;
pub const EIMS: usize = 0x1524;
pub const EIMC: usize = 0x1528;
pub const EIAC: usize = 0x152C;
pub const EIAM: usize = 0x1530;
pub const EITR_BASE: usize = 0x1680;
pub const IVAR0: usize = 0x1700;
pub const IVAR_MISC: usize = 0x1740;
pub const EICR: usize = 0x1580;

/// Byte offset of Extended Interrupt Throttle Register `EITR(vector)`.
pub const fn eitr(vector: usize) -> usize {
    EITR_BASE + 4 * vector
}

/// `EITR` bit 31: do not overwrite the internal throttle counter on write.
pub const EITR_CNT_IGNR: u32 = 1 << 31;
/// Default RX/TX interrupt moderation interval (32 µs, ~31.25 kIRQ/s cap).
pub const EITR_DATA_US: u16 = 32;

/// Encode an `EITR(v)` register value for `interval_us` microseconds.
/// `0` disables moderation (immediate delivery, used for Link/Other vector).
pub const fn encode_eitr(interval_us: u16) -> u32 {
    if interval_us == 0 { 0 } else { (((interval_us as u32) & 0x1FFF) << 2) | EITR_CNT_IGNR }
}

// `ICR` / `IMS` bits.
pub const ICR_LSC: u32 = 1 << 2;
pub const ICR_RXT0: u32 = 1 << 7;
pub const ICR_DOUTSYNC: u32 = 1 << 22;
pub const ICR_DRSTA: u32 = 1 << 24;
pub const ICR_INT_ASSERTED: u32 = 1 << 31;
pub const IMS_LSC: u32 = ICR_LSC;

// `GPIE` bits.
pub const GPIE_NSICR: u32 = 1 << 0;
pub const GPIE_MSIX_MODE: u32 = 1 << 4;
pub const GPIE_EIAME: u32 = 1 << 30;
pub const GPIE_PBA_SUPPORT: u32 = 1 << 31;
/// Standard Foxville MSI-X `GPIE` configuration (MSIX_MODE | PBA_SUPPORT | EIAME | NSICR).
pub const GPIE_DEFAULT: u32 = GPIE_MSIX_MODE | GPIE_PBA_SUPPORT | GPIE_EIAME | GPIE_NSICR;

// `EICR` / `EIMS` / `EIMC` / `EIAC` / `EIAM` bits.
pub const EICR_OTHER: u32 = 1 << 31;
pub const EIMS_OTHER: u32 = 1 << 31;

// `IVAR` entry valid flag (bit 7 of each 8-bit allocation field).
pub const IVAR_VALID: u32 = 0x80;

/// Notification signal bits (non-overlapping with `silica_net::service::CLIENT = 1`
/// and `silica_rt::END = 1 << 31`).
pub const SIG_RX: u64 = 1 << 1;
pub const SIG_TX: u64 = 1 << 2;
pub const SIG_OTHER: u64 = 1 << 3;

// ---------------------------------------------------------------------------
// Packet buffer, MAC filter, checksum, and firmware sync registers
// ---------------------------------------------------------------------------

pub const RCTL: usize = 0x0100;
pub const TCTL: usize = 0x0400;
pub const TIPG: usize = 0x0410;
pub const RXPBSIZE: usize = 0x2404;
pub const TXPBSIZE: usize = 0x3404;
/// DMA TX Maximum Packet Size (`DTXMXPKTSZ`, 64-byte units; Datasheet §8.10.12).
pub const DTXMXPKTSZ: usize = 0x355C;
pub const RXCSUM: usize = 0x5000;
/// Receive Long Packet Maximum Length (`RLPML`, Datasheet §8.11.2).
pub const RLPML: usize = 0x5004;
pub const MTA: usize = 0x5200;
pub const MTA_ENTRIES: usize = 128;
pub const RAL0: usize = 0x5400;
pub const RAH0: usize = 0x5404;
pub const SWSM: usize = 0x5B50;
pub const FWSM: usize = 0x5B54;
pub const SW_FW_SYNC: usize = 0x5B5C;

// `RCTL` bits.
pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_SBP: u32 = 1 << 2;
pub const RCTL_UPE: u32 = 1 << 3;
pub const RCTL_MPE: u32 = 1 << 4;
pub const RCTL_LPE: u32 = 1 << 5;
pub const RCTL_BAM: u32 = 1 << 15;
pub const RCTL_SECRC: u32 = 1 << 26;
/// Standard RX control: enabled, accept broadcast (ARP/DHCP), strip 4-byte FCS CRC.
pub const RCTL_DEFAULT: u32 = RCTL_EN | RCTL_BAM | RCTL_SECRC;

// `TCTL` bits (I225 Datasheet §8.12.1).
pub const TCTL_EN: u32 = 1 << 1;
pub const TCTL_PSP: u32 = 1 << 3;
/// Collision threshold = 15 (bits 11:4).
pub const TCTL_CT: u32 = 0x0F << 4;
/// Collision distance = 64 byte times (bits 21:12, full-duplex IEEE 802.3 slot time).
pub const TCTL_COLD: u32 = 0x40 << 12;
/// Combined collision threshold (`0x0F << 4`) and collision distance (`0x40 << 12`).
pub const TCTL_CT_COLD: u32 = TCTL_CT | TCTL_COLD;
/// Standard TX control: enabled, pad short packets, CT=15, COLD=64.
pub const TCTL_DEFAULT: u32 = TCTL_EN | TCTL_PSP | TCTL_CT_COLD;
/// Copper inter-packet gap: IPGT=8, IPGR1=8, IPGR2=6.
pub const TIPG_COPPER: u32 = 8 | (8 << 10) | (6 << 20);

/// Default I225/I226 RX packet buffer allocation (`0x0000_00A2`: 34 KiB RXPB0 + 2 KiB BMC2OS).
pub const RXPBSIZE_DEFAULT: u32 = 0x0000_00A2;
/// Default I225/I226 TX packet buffer allocation (`0x0400_0014`: 20 KiB TXPB0 + 4 KiB OS2BMC).
pub const TXPBSIZE_DEFAULT: u32 = 0x0400_0014;
/// Default I225/I226 max DMA TX packet fetch size (`0x98` × 64 B = 9728 B, non-TSN).
pub const DTXMXPKTSZ_DEFAULT: u32 = 0x98;
/// Default `RLPML` max receive length: 14 B Eth + 4 B 802.1Q VLAN + 1500 B MTU + 4 B FCS.
pub const RLPML_DEFAULT: u32 = 1522;

// `RXCSUM` bits.
pub const RXCSUM_IPOFLD: u32 = 1 << 8;
pub const RXCSUM_TUOFLD: u32 = 1 << 9;

// `RAH0` address valid bit.
pub const RAH_AV: u32 = 1 << 31;

// `SWSM` / `FWSM` / `SW_FW_SYNC` bits (I225 Datasheet §8.15.4–§8.15.6).
pub const SWSM_SMBI: u32 = 1 << 0;
pub const SWSM_SWESMBI: u32 = 1 << 1;
pub const FWSM_FW_MODE_MASK: u32 = 0x7 << 1;
pub const FWSM_EXT_ERR_IND: u32 = 1 << 6;
pub const FWSM_FW_VAL_BIT: u32 = 1 << 15;
/// Bit shift separating software ownership masks (`15:0`) from firmware masks (`31:16`).
pub const SW_FW_SYNC_FW_SHIFT: u32 = 16;
pub const SW_EEP_SM: u32 = 1 << 0;
pub const SW_PHY_SM: u32 = 1 << 1;
pub const SW_PHY_SM0: u32 = SW_PHY_SM;
pub const SW_MAC_CSR_SM: u32 = 1 << 3;
pub const SW_FLASH_SM: u32 = 1 << 4;
pub const FW_EEP_SM: u32 = 1 << 16;
pub const FW_PHY_SM: u32 = 1 << 17;
pub const FW_PHY_SM0: u32 = FW_PHY_SM;
pub const FW_MAC_CSR_SM: u32 = 1 << 19;
pub const FW_FLASH_SM: u32 = 1 << 20;
/// Standard software lock mask for reset, NVM/EEPROM read, and PHY/EEE programming.
pub const SW_FW_LOCK_MASK: u32 = SW_MAC_CSR_SM | SW_PHY_SM;

// ---------------------------------------------------------------------------
// Queue 0 registers (I225 Datasheet §8.9 & §8.10, stride 0x40 per queue)
// ---------------------------------------------------------------------------

pub const RDBAL0: usize = 0xC000;
pub const RDBAH0: usize = 0xC004;
pub const RDLEN0: usize = 0xC008;
pub const SRRCTL0: usize = 0xC00C;
pub const RDH0: usize = 0xC010;
pub const RDT0: usize = 0xC018;
pub const RXDCTL0: usize = 0xC028;

pub const TDBAL0: usize = 0xE000;
pub const TDBAH0: usize = 0xE004;
pub const TDLEN0: usize = 0xE008;
pub const TDH0: usize = 0xE010;
pub const TDT0: usize = 0xE018;
pub const TXDCTL0: usize = 0xE028;

/// Byte offset of RX queue `q` register (`q` in `0..4`).
pub const fn rx_queue_reg(q: usize, offset: usize) -> usize {
    RDBAL0 + q * 0x40 + offset
}

/// Byte offset of TX queue `q` register (`q` in `0..4`).
pub const fn tx_queue_reg(q: usize, offset: usize) -> usize {
    TDBAL0 + q * 0x40 + offset
}

// `SRRCTL` bits.
/// Packet buffer size in 1 KiB units: `2` = 2048 B (`RECEIVE_BYTES`).
pub const SRRCTL_BSIZEPKT_2K: u32 = 2;
/// Advanced descriptor, one-buffer mode (`DESCTYPE = 0b001` at bits 27:25).
pub const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;
/// Drop packets when RX queue has no free descriptors.
pub const SRRCTL_DROP_EN: u32 = 1 << 31;
/// Standard Foxville `SRRCTL0` configuration (Advanced 1-buffer, 2 KiB, drop on empty).
pub const SRRCTL_DEFAULT: u32 = SRRCTL_BSIZEPKT_2K | SRRCTL_DESCTYPE_ADV_ONEBUF | SRRCTL_DROP_EN;

// `RXDCTL` / `TXDCTL` bits (I225 Datasheet §8.9.7 & §8.10.6).
pub const DCTL_PTHRESH_SHIFT: u32 = 0;
pub const DCTL_HTHRESH_SHIFT: u32 = 8;
pub const DCTL_WTHRESH_SHIFT: u32 = 16;
pub const DCTL_THRESH_MASK: u32 = 0x1F;
pub const RXDCTL_PTHRESH_8: u32 = 8 << DCTL_PTHRESH_SHIFT;
pub const RXDCTL_HTHRESH_4: u32 = 4 << DCTL_HTHRESH_SHIFT;
pub const RXDCTL_WTHRESH_1: u32 = 1 << DCTL_WTHRESH_SHIFT;
pub const RXDCTL_ENABLE: u32 = 1 << 25;
pub const TXDCTL_PTHRESH_8: u32 = 8 << DCTL_PTHRESH_SHIFT;
pub const TXDCTL_HTHRESH_4: u32 = 4 << DCTL_HTHRESH_SHIFT;
pub const TXDCTL_WTHRESH_1: u32 = 1 << DCTL_WTHRESH_SHIFT;
pub const TXDCTL_ENABLE: u32 = 1 << 25;

/// Encode `RXDCTL` / `TXDCTL` prefetch, host, and write-back thresholds plus queue enable.
pub const fn encode_dctl(pthresh: u8, hthresh: u8, wthresh: u8, enable: bool) -> u32 {
    (((pthresh as u32) & DCTL_THRESH_MASK) << DCTL_PTHRESH_SHIFT)
        | (((hthresh as u32) & DCTL_THRESH_MASK) << DCTL_HTHRESH_SHIFT)
        | (((wthresh as u32) & DCTL_THRESH_MASK) << DCTL_WTHRESH_SHIFT)
        | if enable { RXDCTL_ENABLE } else { 0 }
}

/// Foxville RX queue control (`PTHRESH = 8, HTHRESH = 4, WTHRESH = 1, ENABLE`).
pub const RXDCTL_DEFAULT: u32 = encode_dctl(8, 4, 1, true);
/// Foxville TX queue control (`PTHRESH = 8, HTHRESH = 4, WTHRESH = 1, ENABLE`).
pub const TXDCTL_DEFAULT: u32 = encode_dctl(8, 4, 1, true);

// ---------------------------------------------------------------------------
// Advanced RX descriptor write-back status & error bits (§7.1.5.2)
// ---------------------------------------------------------------------------

pub const RXD_STAT_DD: u32 = 1 << 0;
pub const RXD_STAT_EOP: u32 = 1 << 1;
pub const RXD_STAT_VP: u32 = 1 << 3;
pub const RXD_STAT_UDPCS: u32 = 1 << 4;
pub const RXD_STAT_L4CS: u32 = 1 << 5;
/// Foxville datasheet name (`L4I`) for `RXD_STAT_L4CS` (L4 integrity check performed).
pub const RXD_STAT_L4I: u32 = RXD_STAT_L4CS;
pub const RXD_STAT_IPCS: u32 = 1 << 6;
pub const RXD_STAT_PIF: u32 = 1 << 7;

/// TCP/UDP L4 checksum error (`staterr` bit 29, valid when `L4I` or `UDPCS` is set).
pub const RXD_ERR_TCPE: u32 = 1 << 29;
/// Foxville datasheet name (`L4E`) for `RXD_ERR_TCPE`.
pub const RXD_ERR_L4E: u32 = RXD_ERR_TCPE;
/// IPv4 header checksum error (`staterr` bit 30, valid when `IPCS` is set).
pub const RXD_ERR_IPE: u32 = 1 << 30;
/// RX data / CRC / symbol / sequence error (`staterr` bit 31, always valid).
pub const RXD_ERR_RXE: u32 = 1 << 31;
/// All RX error bit positions in `staterr`.
pub const RXD_ERR_MASK: u32 = RXD_ERR_TCPE | RXD_ERR_IPE | RXD_ERR_RXE;

/// Whether an Advanced RX write-back `staterr` flags a frame error per Foxville §7.1.5.2:
/// - `RXE` (bit 31) is always valid.
/// - `IPE` (bit 30) is valid only when `IPCS` (bit 6) is set.
/// - `L4E`/`TCPE` (bit 29) is valid only when `L4I`/`L4CS` (bit 5) or `UDPCS` (bit 4) is set.
pub const fn has_rx_error(staterr: u32) -> bool {
    (staterr & RXD_ERR_RXE != 0)
        || ((staterr & RXD_STAT_IPCS != 0) && (staterr & RXD_ERR_IPE != 0))
        || ((staterr & (RXD_STAT_L4I | RXD_STAT_UDPCS) != 0) && (staterr & RXD_ERR_L4E != 0))
}

// ---------------------------------------------------------------------------
// Advanced TX Data & Context descriptor bits (§7.2.2.2 & §7.2.2.3)
// ---------------------------------------------------------------------------

/// `DTYP = 2` (bits 23:20): Advanced TX Context Descriptor.
pub const TXD_DTYP_CTXT: u32 = 2 << 20;
/// `DTYP = 3` (bits 23:20): Advanced TX Data Descriptor.
pub const TXD_DTYP_DATA: u32 = 3 << 20;

/// `DCMD` flags (bits 31:24 of `cmd_type_len` / `type_tucmd_mlhl`).
pub const TXD_DCMD_EOP: u32 = 1 << 24;
pub const TXD_DCMD_IFCS: u32 = 1 << 25;
pub const TXD_DCMD_RS: u32 = 1 << 27;
pub const TXD_DCMD_DEXT: u32 = 1 << 29;
pub const TXD_DCMD_VLE: u32 = 1 << 30;
pub const TXD_DCMD_TSE: u32 = 1 << 31;

/// `olinfo_status` fields (bytes 12..16 of Advanced TX Data Descriptor).
pub const TXD_STAT_DD: u32 = 1 << 0;
/// Context index (`IDX`, bits 6:4) shift in both `olinfo_status` and `mss_l4len_idx`.
pub const TXD_IDX_SHIFT: u32 = 4;
pub const TXD_POPTS_IXSM: u32 = 1 << 8;
pub const TXD_POPTS_TXSM: u32 = 1 << 9;
pub const TXD_PAYLEN_SHIFT: u32 = 14;

/// Context descriptor fields (§7.2.2.2).
pub const TXD_MACLEN_SHIFT: u32 = 9;
pub const TXD_TUCMD_IPV4: u32 = 1 << 10;
pub const TXD_TUCMD_L4T_TCP: u32 = 1 << 11;
pub const TXD_L4LEN_SHIFT: u32 = 8;
pub const TXD_MSS_SHIFT: u32 = 16;

// ---------------------------------------------------------------------------
// Safe register & descriptor memory abstractions (zero unsafe in tests)
// ---------------------------------------------------------------------------

/// 32-bit BAR 0 register access. Implemented for `Mmio` in production and
/// safe in-memory mocks in host tests.
pub trait RegIo {
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, value: u32);
}

impl RegIo for Mmio {
    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        Mmio::read32(self, offset)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        Mmio::write32(self, offset, value);
    }
}

/// Shared descriptor-ring memory. Implemented for `Mmio` in production and
/// safe `RefCell<Vec<u8>>` mocks in host tests.
pub trait DescMem {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read16(&self, offset: usize) -> u16;
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, value: u32);
    fn write64(&self, offset: usize, value: u64);
}

impl DescMem for Mmio {
    #[inline]
    fn len(&self) -> usize {
        Mmio::len(self)
    }
    #[inline]
    fn read16(&self, offset: usize) -> u16 {
        Mmio::read16(self, offset)
    }
    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        Mmio::read32(self, offset)
    }
    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        Mmio::write32(self, offset, value);
    }
    #[inline]
    fn write64(&self, offset: usize, value: u64) {
        Mmio::write64(self, offset, value);
    }
}

// ---------------------------------------------------------------------------
// Protocol violations & dead-device detection
// ---------------------------------------------------------------------------

/// Why the device cannot be trusted and the driver must give up for restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// A register or descriptor word read as `0xFFFF_FFFF` (hot-unplugged or wedged PCIe link).
    DeviceGone,
    /// The device set `DD` on a later descriptor while the oldest held descriptor still has `DD == 0`.
    OutOfOrder,
    /// A received descriptor lacks `EOP` (multi-descriptor frame while `RCTL.LPE` is disabled).
    Continues,
    /// A received descriptor claims more bytes than [`RECEIVE_BYTES`].
    TooLong,
    /// A transmit request exceeds what a single Advanced TX descriptor can encode.
    InvalidTransmit,
}

impl Broken {
    pub const fn why(self) -> &'static str {
        match self {
            Broken::DeviceGone => "registers or descriptors read as all ones: device is gone",
            Broken::OutOfOrder => "descriptor completed out of order",
            Broken::Continues => "received frame lacks EOP (long frames are disabled)",
            Broken::TooLong => "received frame length exceeds receive buffer size",
            Broken::InvalidTransmit => "transmit parameters invalid for Advanced TX descriptor",
        }
    }
}

/// Reject an all-ones (`0xFFFF_FFFF`) register read indicating a dead/gone PCIe device.
#[inline]
pub const fn check_reg(val: u32) -> Result<u32, Broken> {
    if val == u32::MAX { Err(Broken::DeviceGone) } else { Ok(val) }
}

// ---------------------------------------------------------------------------
// Link speed & duplex decoder
// ---------------------------------------------------------------------------

/// Negotiated Ethernet link speed decoded from `STATUS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkSpeed {
    Down,
    Mbps10,
    Mbps100,
    Mbps1000,
    Mbps2500,
}

impl LinkSpeed {
    pub const fn mbps(self) -> u32 {
        match self {
            LinkSpeed::Down => 0,
            LinkSpeed::Mbps10 => 10,
            LinkSpeed::Mbps100 => 100,
            LinkSpeed::Mbps1000 => 1000,
            LinkSpeed::Mbps2500 => 2500,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            LinkSpeed::Down => "down",
            LinkSpeed::Mbps10 => "10 Mbps",
            LinkSpeed::Mbps100 => "100 Mbps",
            LinkSpeed::Mbps1000 => "1 Gbps",
            LinkSpeed::Mbps2500 => "2.5 Gbps",
        }
    }
}

/// Decoded link status from `STATUS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkState {
    pub up: bool,
    pub speed: LinkSpeed,
    pub full_duplex: bool,
}

/// Decode `STATUS` into link state, speed (`10M`/`100M`/`1G`/`2.5G`), and duplex.
///
/// Per Intel I225/I226 Datasheet §8.2.2 (`IGC_STATUS`), hardware asserts both
/// `STATUS_SPEED_1000` (bits 7:6 = `10b`) and `STATUS_SPEED_2500` (bit 22) for
/// 2.5GBASE-T. Returns `Err(Broken::DeviceGone)` if `status == 0xFFFF_FFFF`.
pub const fn decode_link(status: u32) -> Result<LinkState, Broken> {
    if status == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    if status & STATUS_LU == 0 {
        return Ok(LinkState { up: false, speed: LinkSpeed::Down, full_duplex: false });
    }
    let speed = match status & STATUS_SPEED_MASK {
        STATUS_SPEED_10 => LinkSpeed::Mbps10,
        STATUS_SPEED_100 => LinkSpeed::Mbps100,
        _ => {
            if status & STATUS_SPEED_2500 != 0 {
                LinkSpeed::Mbps2500
            } else {
                LinkSpeed::Mbps1000
            }
        }
    };
    Ok(LinkState { up: true, speed, full_duplex: status & STATUS_FD != 0 })
}

/// Check whether `EECD.AUTO_RD` (bit 9, NVM auto-read complete) is set.
pub const fn eecd_auto_rd_done(eecd: u32) -> Result<bool, Broken> {
    if eecd == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    Ok(eecd & EECD_AUTO_RD != 0)
}

/// Set `CTRL_EXT.DRV_LOAD` (`0x0018` bit 28) so Intel firmware knows the OS driver owns the NIC.
pub fn set_drv_load<R: RegIo>(regs: &R) -> Result<(), Broken> {
    let ctrl_ext = check_reg(regs.read32(CTRL_EXT))?;
    regs.write32(CTRL_EXT, ctrl_ext | CTRL_EXT_DRV_LOAD);
    let _ = regs.read32(STATUS);
    Ok(())
}

/// Clear `CTRL_EXT.DRV_LOAD` (`0x0018` bit 28) on clean shutdown or failure quiesce.
pub fn clear_drv_load<R: RegIo>(regs: &R) -> Result<(), Broken> {
    let ctrl_ext = check_reg(regs.read32(CTRL_EXT))?;
    regs.write32(CTRL_EXT, ctrl_ext & !CTRL_EXT_DRV_LOAD);
    let _ = regs.read32(STATUS);
    Ok(())
}

/// Trigger `CTRL_EXT.PBA_CLR` (`0x0018` bit 31) after sizing packet buffers and
/// BEFORE enabling RX/TX queues.
pub fn clear_pba<R: RegIo>(regs: &R) -> Result<(), Broken> {
    let ctrl_ext = check_reg(regs.read32(CTRL_EXT))?;
    regs.write32(CTRL_EXT, ctrl_ext | CTRL_EXT_PBA_CLR);
    let _ = regs.read32(STATUS);
    Ok(())
}

// ---------------------------------------------------------------------------
// MAC address reader / fallback generator
// ---------------------------------------------------------------------------

/// Parse 3 little-endian 16-bit NVM words (`0x00..=0x02`) into a usable unicast MAC address.
pub const fn parse_nvm_mac(w0: u16, w1: u16, w2: u16) -> Option<u64> {
    let addr = (w0 as u64) | ((w1 as u64) << 16) | ((w2 as u64) << 32);
    // Unicast (bit 0 == 0), non-zero, non-broadcast.
    if addr == 0 || addr == 0xFFFF_FFFF_FFFF || (addr & 1) != 0 { None } else { Some(addr) }
}

/// Program a 48-bit MAC address into `RAL0`/`RAH0` with `RAH_AV` set.
pub fn write_mac<R: RegIo>(regs: &R, addr: u64) {
    regs.write32(RAL0, addr as u32);
    regs.write32(RAH0, ((addr >> 32) as u32 & 0xFFFF) | RAH_AV);
}

/// Read the MAC address from `RAL0`/`RAH0`, falling back to a locally administered
/// unicast address derived from `device_id` if the NVM address is absent or unusable.
/// Returns `(mac_u64, from_nvm)`.
pub fn read_or_init_mac<R: RegIo>(regs: &R, device_id: u32) -> Result<(u64, bool), Broken> {
    let low = regs.read32(RAL0);
    let high = regs.read32(RAH0);
    if low == u32::MAX && high == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    if high & RAH_AV != 0 {
        let addr = u64::from(low) | (u64::from(high & 0xFFFF) << 32);
        if mac::usable(addr) {
            return Ok((addr, true));
        }
    }
    let fallback = mac::local(device_id);
    write_mac(regs, fallback);
    Ok((fallback, false))
}

// ---------------------------------------------------------------------------
// MSI-X interrupt vector mapping (IVAR0 / IVAR_MISC / EIMS / EIAC / EIAM)
// ---------------------------------------------------------------------------

/// Encode `IVAR0` for RX queue 0 (`rx_vec`) and TX queue 0 (`tx_vec`).
pub const fn ivar0_rx_tx(rx_vec: u8, tx_vec: u8) -> u32 {
    let rx = IVAR_VALID | ((rx_vec & 0x7) as u32);
    let tx = IVAR_VALID | ((tx_vec & 0x7) as u32);
    rx | (tx << 8)
}

/// Encode `IVAR_MISC` Other-cause entry (`other_vec`, byte 1 of `IVAR_MISC`).
pub const fn ivar_misc_other(other_vec: u8) -> u32 {
    (IVAR_VALID | ((other_vec & 0x7) as u32)) << 8
}

/// Precomputed MSI-X register configuration for either 3-vector mode
/// (`RX=0, TX=1, Other=2`) or single-vector fallback (`all=0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixConfig {
    /// Whether dedicated RX/TX/Other vectors (3 entries) are active.
    pub multi_vector: bool,
    /// Number of MSI-X table entries bound (`3` or `1`).
    pub bound_vectors: u16,
    /// Value for `IVAR0` (`0x1700`).
    pub ivar0: u32,
    /// Value for `IVAR_MISC` (`0x1740`).
    pub ivar_misc: u32,
    /// Value for `EIAC` (`0x152C`) — auto-clear on MSI-X delivery.
    pub eiac: u32,
    /// Value for `EIAM` (`0x1530`) — auto-mask on MSI-X delivery (with `GPIE.EIAME`).
    pub eiam: u32,
    /// Initial value for `EIMS` (`0x1524`).
    pub eims: u32,
}

impl MsixConfig {
    /// Compute the `EITR(vector)` register value: `32 µs` moderation on RX/TX
    /// data vectors (`0`, `1`) and `0` (immediate) on the dedicated Link/Other vector (`2`).
    pub const fn eitr_value(&self, vector: usize) -> u32 {
        if self.multi_vector && vector == 2 { encode_eitr(0) } else { encode_eitr(EITR_DATA_US) }
    }

    /// Compute the `EIMS` bits to re-enable after servicing notification `bits`.
    pub const fn rearm_mask(&self, bits: u64) -> u32 {
        if self.multi_vector {
            let mut mask = 0u32;
            if bits & SIG_RX != 0 {
                mask |= 1 << 0;
            }
            if bits & SIG_TX != 0 {
                mask |= 1 << 1;
            }
            if bits & SIG_OTHER != 0 {
                mask |= (1 << 2) | EIMS_OTHER;
            }
            mask
        } else if bits & (SIG_RX | SIG_TX | SIG_OTHER) != 0 {
            let mut mask = 1 << 0;
            if bits & SIG_OTHER != 0 {
                mask |= EIMS_OTHER;
            }
            mask
        } else {
            0
        }
    }
}

/// Build the MSI-X register layout for `entries` available vectors (`>= 1`).
pub const fn msix_layout(entries: u32) -> MsixConfig {
    if entries >= 3 {
        let vecs = (1 << 0) | (1 << 1) | (1 << 2);
        MsixConfig {
            multi_vector: true,
            bound_vectors: 3,
            ivar0: ivar0_rx_tx(0, 1),
            ivar_misc: ivar_misc_other(2),
            eiac: vecs,
            eiam: vecs,
            eims: vecs | EIMS_OTHER,
        }
    } else {
        let vec0 = 1 << 0;
        MsixConfig {
            multi_vector: false,
            bound_vectors: 1,
            ivar0: ivar0_rx_tx(0, 0),
            ivar_misc: ivar_misc_other(0),
            eiac: vec0,
            eiam: vec0,
            eims: vec0 | EIMS_OTHER,
        }
    }
}

// ---------------------------------------------------------------------------
// EERD, EEE, MDIC / Clause-45 MMD & SW_FW_SYNC helpers
// ---------------------------------------------------------------------------

/// Build an `EERD` command word to read 16-bit NVM word `word_addr`.
pub const fn eerd_cmd(word_addr: u16) -> u32 {
    EERD_START | ((word_addr as u32) << EERD_ADDR_SHIFT)
}

/// Decode an `EERD` register read: `Ok(Some(data))` when `EERD_DONE` is set,
/// `Ok(None)` while busy, `Err(Broken::DeviceGone)` on `0xFFFF_FFFF`.
pub const fn eerd_poll(word: u32) -> Result<Option<u16>, Broken> {
    if word == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    if word & EERD_DONE == 0 {
        return Ok(None);
    }
    Ok(Some((word >> EERD_DATA_SHIFT) as u16))
}

/// Disable Energy-Efficient Ethernet (`EEER = 0`, `IPCNFG` EEE AN bits cleared)
/// to avoid Intel I225-V B2/B3 2.5GbE link drops.
/// Caller should hold `SW_FW_SYNC` (`SW_MAC_CSR_SM | SW_PHY_SM`).
pub fn disable_eee<R: RegIo>(regs: &R) -> Result<(), Broken> {
    let ipcnfg = check_reg(regs.read32(IPCNFG))?;
    regs.write32(IPCNFG, ipcnfg & !IPCNFG_EEE_MASK);
    regs.write32(EEER, 0);
    Ok(())
}

/// Build an `MDIC` command word to read PHY register `reg` on PHY `phy`.
pub const fn mdic_read_cmd(phy: u8, reg: u8) -> u32 {
    MDIC_OP_READ | ((phy as u32 & 0x1F) << MDIC_PHY_SHIFT) | ((reg as u32 & 0x1F) << MDIC_REG_SHIFT)
}

/// Build an `MDIC` command word to write `data` to PHY register `reg` on PHY `phy`.
pub const fn mdic_write_cmd(phy: u8, reg: u8, data: u16) -> u32 {
    MDIC_OP_WRITE | ((phy as u32 & 0x1F) << MDIC_PHY_SHIFT) | ((reg as u32 & 0x1F) << MDIC_REG_SHIFT) | (data as u32)
}

/// Outcome of an `MDIC` register read distinguishing PHY-level `MDIC_ERROR`
/// (e.g., unoccupied MDIO address) from a dead PCIe device (`0xFFFF_FFFF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdicStatus {
    Ok(u16),
    Busy,
    PhyError,
    DeviceGone,
}

/// Decode an `MDIC` word without conflating `MDIC_ERROR` with `DeviceGone`.
pub const fn mdic_decode(word: u32) -> MdicStatus {
    if word == u32::MAX {
        MdicStatus::DeviceGone
    } else if word & MDIC_READY == 0 {
        MdicStatus::Busy
    } else if word & MDIC_ERROR != 0 {
        MdicStatus::PhyError
    } else {
        MdicStatus::Ok((word & MDIC_DATA_MASK) as u16)
    }
}

/// Decode a completed `MDIC` read: `Ok(Some(data))` when ready, `Ok(None)` while busy,
/// `Err(Broken::DeviceGone)` on `0xFFFF_FFFF` or `MDIC_ERROR`.
pub const fn mdic_poll(word: u32) -> Result<Option<u16>, Broken> {
    match mdic_decode(word) {
        MdicStatus::Ok(data) => Ok(Some(data)),
        MdicStatus::Busy => Ok(None),
        MdicStatus::PhyError | MdicStatus::DeviceGone => Err(Broken::DeviceGone),
    }
}

/// Build a Clause-22 `REGCR` (`0x0D`) word to select MMD `devad` address mode.
pub const fn mmd_addr_cmd(devad: u8) -> u16 {
    MMD_FUNC_ADDR | ((devad & 0x1F) as u16)
}

/// Build a Clause-22 `REGCR` (`0x0D`) word to select MMD `devad` data mode (no post-increment).
pub const fn mmd_data_cmd(devad: u8) -> u16 {
    MMD_FUNC_DATA | ((devad & 0x1F) as u16)
}

/// Issue a Clause-22 MDIO read using caller-supplied bounded `wait_mdic`.
/// `wait_mdic` returns `Ok(Some(data))` on completion, `Ok(None)` on PHY error/timeout,
/// or `Err(Broken::DeviceGone)` on `0xFFFF_FFFF`.
pub fn mdic_read<R: RegIo>(
    regs: &R,
    phy: u8,
    reg: u8,
    wait_mdic: &mut impl FnMut(&R) -> Result<Option<u16>, Broken>,
) -> Result<Option<u16>, Broken> {
    regs.write32(MDIC, mdic_read_cmd(phy, reg));
    wait_mdic(regs)
}

/// Issue a Clause-22 MDIO write using caller-supplied bounded `wait_mdic`.
pub fn mdic_write<R: RegIo>(
    regs: &R,
    phy: u8,
    reg: u8,
    val: u16,
    wait_mdic: &mut impl FnMut(&R) -> Result<Option<u16>, Broken>,
) -> Result<bool, Broken> {
    regs.write32(MDIC, mdic_write_cmd(phy, reg, val));
    Ok(wait_mdic(regs)?.is_some())
}

/// Read Clause-45 MMD register `(devad, reg)` via Clause-22 indirect registers `0x0D`/`0x0E`.
pub fn mmd_read<R: RegIo>(
    regs: &R,
    phy: u8,
    devad: u8,
    reg: u16,
    wait_mdic: &mut impl FnMut(&R) -> Result<Option<u16>, Broken>,
) -> Result<Option<u16>, Broken> {
    if !mdic_write(regs, phy, PHY_MMD_CTRL, mmd_addr_cmd(devad), wait_mdic)? {
        return Ok(None);
    }
    if !mdic_write(regs, phy, PHY_MMD_DATA, reg, wait_mdic)? {
        return Ok(None);
    }
    if !mdic_write(regs, phy, PHY_MMD_CTRL, mmd_data_cmd(devad), wait_mdic)? {
        return Ok(None);
    }
    mdic_read(regs, phy, PHY_MMD_DATA, wait_mdic)
}

/// Write Clause-45 MMD register `(devad, reg)` via Clause-22 indirect registers `0x0D`/`0x0E`.
pub fn mmd_write<R: RegIo>(
    regs: &R,
    phy: u8,
    devad: u8,
    reg: u16,
    val: u16,
    wait_mdic: &mut impl FnMut(&R) -> Result<Option<u16>, Broken>,
) -> Result<bool, Broken> {
    if !mdic_write(regs, phy, PHY_MMD_CTRL, mmd_addr_cmd(devad), wait_mdic)? {
        return Ok(false);
    }
    if !mdic_write(regs, phy, PHY_MMD_DATA, reg, wait_mdic)? {
        return Ok(false);
    }
    if !mdic_write(regs, phy, PHY_MMD_CTRL, mmd_data_cmd(devad), wait_mdic)? {
        return Ok(false);
    }
    mdic_write(regs, phy, PHY_MMD_DATA, val, wait_mdic)
}

/// Outcome of verifying/enabling 2.5GBASE-T copper auto-negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoNegStatus {
    /// 2.5GBASE-T advertisement (`7.0x0020` bit 7) and auto-negotiation were already active.
    AlreadyEnabled { phy: u8 },
    /// Unmasked 2.5GBASE-T advertisement (read-verified) and restarted copper auto-negotiation.
    EnabledAndRestarted { phy: u8 },
    /// Internal PHY did not respond or read-verify failed (e.g., emulator/mock); boot proceeds.
    Unavailable,
}

/// Ensure the I225/I226 internal copper PHY advertises 2.5GBASE-T (`MMD 7.0x0020` bit 7)
/// with Clause-22 auto-negotiation enabled, read-verifying any write.
/// Caller should hold `SW_FW_SYNC` (`SW_MAC_CSR_SM | SW_PHY_SM`).
pub fn ensure_2_5g_autoneg<R: RegIo>(
    regs: &R,
    wait_mdic: &mut impl FnMut(&R) -> Result<Option<u16>, Broken>,
) -> Result<AutoNegStatus, Broken> {
    let mut found = None;
    for phy in [PHY_ADDR_DEFAULT, 1] {
        if let Some(id1) = mdic_read(regs, phy, PHY_ID1, wait_mdic)?
            && id1 != 0x0000
            && id1 != 0xFFFF
        {
            found = Some(phy);
            break;
        }
    }
    let Some(phy) = found else {
        return Ok(AutoNegStatus::Unavailable);
    };
    let Some(multigbt) = mmd_read(regs, phy, MMD_ANEG, MMD_ANEG_MULTIGBT_CTRL, wait_mdic)? else {
        return Ok(AutoNegStatus::Unavailable);
    };
    let mut restart = false;
    if multigbt & ANEG_MULTIGBT_ADV_2_5G == 0 {
        let updated = multigbt | ANEG_MULTIGBT_ADV_2_5G;
        if !mmd_write(regs, phy, MMD_ANEG, MMD_ANEG_MULTIGBT_CTRL, updated, wait_mdic)? {
            return Ok(AutoNegStatus::Unavailable);
        }
        let Some(verified) = mmd_read(regs, phy, MMD_ANEG, MMD_ANEG_MULTIGBT_CTRL, wait_mdic)? else {
            return Ok(AutoNegStatus::Unavailable);
        };
        if verified & ANEG_MULTIGBT_ADV_2_5G == 0 {
            return Ok(AutoNegStatus::Unavailable);
        }
        restart = true;
    }
    let Some(bmcr) = mdic_read(regs, phy, PHY_BMCR, wait_mdic)? else {
        return Ok(AutoNegStatus::Unavailable);
    };
    let needs_an = (bmcr & BMCR_ANENABLE == 0) || (bmcr & (BMCR_POWER_DOWN | BMCR_ISOLATE) != 0);
    if restart || needs_an {
        let updated_bmcr = (bmcr & !(BMCR_POWER_DOWN | BMCR_ISOLATE)) | BMCR_ANENABLE | BMCR_ANRESTART;
        if !mdic_write(regs, phy, PHY_BMCR, updated_bmcr, wait_mdic)? {
            return Ok(AutoNegStatus::Unavailable);
        }
        Ok(AutoNegStatus::EnabledAndRestarted { phy })
    } else {
        Ok(AutoNegStatus::AlreadyEnabled { phy })
    }
}

/// Check whether software can acquire `sw_mask` bits in `SW_FW_SYNC` without
/// conflicting with firmware-held bits (`sw_mask << 16`) or existing software bits.
pub const fn sw_fw_can_acquire(sync_reg: u32, sw_mask: u32) -> Result<bool, Broken> {
    if sync_reg == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    let sw = sw_mask & 0xFFFF;
    let fw = sw << SW_FW_SYNC_FW_SHIFT;
    Ok(sync_reg & (sw | fw) == 0)
}

/// Attempt once to acquire the hardware/firmware `SWSM.SMBI` + `SWSM.SWESMBI`
/// semaphore pair per Intel I225 Datasheet §10.5.3.1.
///
/// On real Foxville silicon, reading `SWSM` when `SMBI == 0` atomically latches
/// `SMBI = 1` in hardware; the subsequent write must keep `SMBI = 1` while
/// requesting `SWESMBI = 1`. If `SWESMBI` fails to latch (firmware holds it or
/// an emulator returns 0), `SMBI` is immediately cleared so it never leaks.
///
/// Returns `Ok(true)` if software now holds `SWSM.SWESMBI`, `Ok(false)` on
/// contention, or `Err(Broken::DeviceGone)`.
pub fn try_acquire_swsm<R: RegIo>(regs: &R) -> Result<bool, Broken> {
    let swsm = check_reg(regs.read32(SWSM))?;
    if swsm & SWSM_SMBI != 0 {
        return Ok(false);
    }
    regs.write32(SWSM, swsm | SWSM_SMBI | SWSM_SWESMBI);
    let after = check_reg(regs.read32(SWSM))?;
    if after & SWSM_SWESMBI != 0 {
        Ok(true)
    } else {
        regs.write32(SWSM, after & !SWSM_SMBI);
        let _ = regs.read32(STATUS);
        Ok(false)
    }
}

/// Release `SWSM.SWESMBI` and `SWSM.SMBI` and flush the posted PCIe write
/// using `STATUS` (never `SWSM`, which would re-latch `SMBI`).
pub fn release_swsm<R: RegIo>(regs: &R) -> Result<(), Broken> {
    let swsm = check_reg(regs.read32(SWSM))?;
    regs.write32(SWSM, swsm & !(SWSM_SMBI | SWSM_SWESMBI));
    let _ = regs.read32(STATUS);
    Ok(())
}

/// Single non-blocking attempt to acquire `sw_mask` bits in `SW_FW_SYNC`
/// using the `SWSM.SWESMBI` semaphore (Foxville Datasheet §10.5.3).
///
/// `SWSM.SWESMBI` is held ONLY for the read/modify/write of `SW_FW_SYNC` and
/// is ALWAYS released before returning — never held across `CTRL.RST`, `EERD`,
/// or `MDIC` transactions.
///
/// On success (`Ok(true)`), `sw_mask` is set in `SW_FW_SYNC` and `SWSM` is released.
/// On contention (`Ok(false)`), `SWSM` is released (if acquired) and `SW_FW_SYNC` is untouched.
pub fn try_acquire_swfw_sync<R: RegIo>(regs: &R, sw_mask: u32) -> Result<bool, Broken> {
    let sw = sw_mask & 0xFFFF;
    if !try_acquire_swsm(regs)? {
        return Ok(false);
    }
    let sync = regs.read32(SW_FW_SYNC);
    let can = match sw_fw_can_acquire(sync, sw) {
        Ok(v) => v,
        Err(e) => {
            let _ = release_swsm(regs);
            return Err(e);
        }
    };
    if can {
        regs.write32(SW_FW_SYNC, sync | sw);
        release_swsm(regs)?;
        Ok(true)
    } else {
        release_swsm(regs)?;
        Ok(false)
    }
}

/// Single non-blocking attempt to release `sw_mask` bits in `SW_FW_SYNC`
/// using the `SWSM.SWESMBI` semaphore (briefly acquired and immediately released).
pub fn try_release_swfw_sync<R: RegIo>(regs: &R, sw_mask: u32) -> Result<bool, Broken> {
    let sw = sw_mask & 0xFFFF;
    if !try_acquire_swsm(regs)? {
        return Ok(false);
    }
    let sync = regs.read32(SW_FW_SYNC);
    if sync == u32::MAX {
        let _ = release_swsm(regs);
        return Err(Broken::DeviceGone);
    }
    regs.write32(SW_FW_SYNC, sync & !sw);
    release_swsm(regs)?;
    Ok(true)
}

/// Recover stale software-owned `SWSM.SMBI` or `SW_FW_SYNC` SW bits left behind
/// by a crashed previous driver instance or firmware handoff, ONLY when firmware
/// does not hold the conflicting `FW_*` bits (`(sw_mask & 0xFFFF) << 16`).
///
/// Returns `Ok(true)` if stale software lock state was cleared and the caller
/// may retry acquisition, `Ok(false)` if nothing safe could be cleared (e.g.,
/// firmware genuinely owns the resource or `SWSM` is unimplemented).
pub fn recover_stale_swfw_sync<R: RegIo>(regs: &R, sw_mask: u32) -> Result<bool, Broken> {
    let sw = sw_mask & 0xFFFF;
    let fw = sw << SW_FW_SYNC_FW_SHIFT;
    let swsm = check_reg(regs.read32(SWSM))?;
    let sync = check_reg(regs.read32(SW_FW_SYNC))?;
    let mut recovered = false;
    if swsm & SWSM_SMBI != 0 {
        release_swsm(regs)?;
        recovered = true;
    }
    if (sync & sw != 0) && (sync & fw == 0) && try_release_swfw_sync(regs, sw)? {
        recovered = true;
    }
    Ok(recovered)
}

// ---------------------------------------------------------------------------
// Completed descriptors & pure offload parameters
// ---------------------------------------------------------------------------

/// A completed Advanced RX descriptor written back by the I225.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxDone<T> {
    pub ticket: T,
    /// Lower dword: RSS type (3:0), packet type (16:4), SPH (31).
    pub pkt_info: u32,
    /// RSS hash value (or IP identification / checksum).
    pub rss_hash: u32,
    /// Combined status (bits 19:0) and error (bits 31:20) word.
    pub staterr: u32,
    /// Received frame length in bytes (FCS stripped when `RCTL.SECRC` is set).
    pub length: u16,
    /// 802.1Q VLAN tag (valid when `RXD_STAT_VP` is set).
    pub vlan: u16,
}

impl<T> RxDone<T> {
    pub const fn ip_csum_checked(&self) -> bool {
        self.staterr & RXD_STAT_IPCS != 0
    }
    pub const fn ip_csum_ok(&self) -> bool {
        self.ip_csum_checked() && (self.staterr & RXD_ERR_IPE == 0)
    }
    pub const fn l4_csum_checked(&self) -> bool {
        self.staterr & (RXD_STAT_L4CS | RXD_STAT_UDPCS) != 0
    }
    pub const fn l4_csum_ok(&self) -> bool {
        self.l4_csum_checked() && (self.staterr & RXD_ERR_TCPE == 0)
    }
    pub const fn has_vlan(&self) -> bool {
        self.staterr & RXD_STAT_VP != 0
    }
    pub const fn has_error(&self) -> bool {
        has_rx_error(self.staterr)
    }
}

/// A completed Advanced TX descriptor written back by the I225.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxDone<T> {
    pub ticket: T,
    /// Write-back word 3 (`olinfo_status`, containing `TXD_STAT_DD` in bit 0).
    pub status: u32,
}

/// Offload parameters for an Advanced TX Context + Data descriptor pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOffload {
    /// Byte offset from frame start where L4 header begins (`14 + ip_hdr_len`).
    pub checksum_start: u16,
    /// Byte offset of L4 checksum field from `checksum_start` (16 = TCP, 6 = UDP).
    pub checksum_offset: u16,
    /// Whether TCP segmentation (TSO4 / TSO6) is requested.
    pub segmentation: bool,
    /// Whether the packet carries IPv6 (clears `TXD_TUCMD_IPV4` and `TXD_POPTS_IXSM`).
    pub ipv6: bool,
    /// Total Ethernet + IPv4/IPv6 + TCP header bytes (used when `segmentation == true`).
    pub header_bytes: u16,
    /// Maximum Segment Size in bytes (used when `segmentation == true`).
    pub mss: u16,
}

// ---------------------------------------------------------------------------
// Hostile write-back validators
// ---------------------------------------------------------------------------

/// Validate a written-back Advanced RX descriptor:
/// - `Ok(Ok(len))`: valid frame of `len` bytes (`HEADER..=RECEIVE_BYTES`, no error bits).
/// - `Ok(Err(()))`: drop / report `Status::Io` (hardware error `RXE`/`IPE`/`TCPE` or truncated `< 14` B).
/// - `Err(Broken)`: protocol violation or dead device (`0xFFFF_FFFF`, `!EOP`, or `len > RECEIVE_BYTES`).
pub const fn receive<T>(d: &RxDone<T>) -> Result<Result<u32, ()>, Broken> {
    if d.staterr == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    if d.staterr & RXD_STAT_DD == 0 {
        return Err(Broken::OutOfOrder);
    }
    if d.staterr & RXD_STAT_EOP == 0 {
        return Err(Broken::Continues);
    }
    let length = d.length as u32;
    if length > RECEIVE_BYTES {
        return Err(Broken::TooLong);
    }
    if has_rx_error(d.staterr) || length < HEADER {
        return Ok(Err(()));
    }
    Ok(Ok(length))
}

/// Validate a written-back Advanced TX descriptor.
pub const fn transmit<T>(d: &TxDone<T>) -> Result<(), Broken> {
    if d.status == u32::MAX {
        return Err(Broken::DeviceGone);
    }
    if d.status & TXD_STAT_DD == 0 {
        return Err(Broken::OutOfOrder);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure descriptor ring state machine
// ---------------------------------------------------------------------------

/// One circular descriptor ring of [`RING`] × 16-byte Advanced descriptors.
///
/// Tracks ownership strictly: every submitted descriptor is reclaimed at most
/// once, in FIFO order. Out-of-order `DD` write-backs are detected (with a
/// barrier + re-read to prevent false positives from benign hardware races).
pub struct Ring<T, M = Mmio> {
    mem: M,
    slots: Vec<Option<(T, u64)>>,
    /// Next slot to populate (written to `RDT0` / `TDT0`).
    pub tail: usize,
    /// Oldest slot currently held by the device.
    pub next: usize,
    /// Whether descriptors were added since the last doorbell kick.
    pub added: bool,
    /// Last active Advanced TX Context Descriptor parameters (`IDX = 0`), cached
    /// to avoid emitting redundant Context descriptors for consecutive packets
    /// with identical offload parameters (halving TX descriptor writes on TCP streams).
    last_ctx: Option<TxOffload>,
}

impl<T: Copy, M: DescMem> Ring<T, M> {
    /// Wrap `mem` (at least `RING * DESC` = 16384 bytes) as an empty ring.
    pub fn over(mem: M) -> Option<Self> {
        if mem.len() < RING * DESC {
            return None;
        }
        Some(Self { mem, slots: (0..RING).map(|_| None).collect(), tail: 0, next: 0, added: false, last_ctx: None })
    }

    /// Borrow the underlying descriptor memory.
    pub fn mem(&self) -> &M {
        &self.mem
    }

    /// Last active TX offload context cached in hardware context slot 0.
    pub fn last_ctx(&self) -> Option<TxOffload> {
        self.last_ctx
    }

    /// Invalidate the cached TX offload context (e.g., on queue reset).
    pub fn reset_tx_context(&mut self) {
        self.last_ctx = None;
    }

    /// Number of descriptors currently held by the device (including TX context slots).
    pub fn holding(&self) -> usize {
        (self.tail + RING - self.next) % RING
    }

    /// Whether the device holds zero descriptors.
    pub fn is_empty(&self) -> bool {
        self.next == self.tail
    }

    /// Whether no single-descriptor request can be added (`holding == RING - 1`).
    pub fn is_full(&self) -> bool {
        self.holding() == RING - 1
    }

    /// Timestamp when the oldest active request was submitted (skipping any leading
    /// TX context descriptor at `next`).
    pub fn oldest(&self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        self.slots[self.next].or_else(|| self.slots[(self.next + 1) % RING]).map(|(_, at)| at)
    }

    /// Iterator over submission timestamps of all held requests.
    pub fn given(&self) -> impl Iterator<Item = u64> + '_ {
        self.slots.iter().flatten().map(|(_, at)| *at)
    }

    /// Enqueue an Advanced RX descriptor (one-buffer read format: `{pkt_addr, hdr_addr = 0}`).
    /// Zeroing `hdr_addr` (bytes 8..16) clears `staterr.DD` before handing the slot to hardware.
    pub fn add_rx(&mut self, pkt_addr: u64, ticket: T, at: u64) -> bool {
        if self.holding() >= RING - 1 {
            return false;
        }
        let o = self.tail * DESC;
        self.mem.write64(o, pkt_addr);
        self.mem.write64(o + 8, 0);
        self.slots[self.tail] = Some((ticket, at));
        self.tail = (self.tail + 1) % RING;
        self.added = true;
        true
    }

    /// Pop the oldest completed Advanced RX descriptor, validating FIFO `DD` order.
    pub fn pop_rx(&mut self) -> Result<Option<RxDone<T>>, Broken> {
        if self.next == self.tail {
            return Ok(None);
        }
        let o = self.next * DESC;
        let mut staterr = self.mem.read32(o + 8);
        if staterr == u32::MAX {
            return Err(Broken::DeviceGone);
        }
        if staterr & RXD_STAT_DD == 0 {
            // Hostile out-of-order check: peek at the next held descriptor.
            let ahead = (self.next + 1) % RING;
            if ahead != self.tail {
                let ahead_staterr = self.mem.read32(ahead * DESC + 8);
                if ahead_staterr == u32::MAX {
                    return Err(Broken::DeviceGone);
                }
                if ahead_staterr & RXD_STAT_DD != 0 {
                    // Guard against benign hardware completion race between two reads.
                    dma::read_barrier();
                    staterr = self.mem.read32(o + 8);
                    if staterr == u32::MAX {
                        return Err(Broken::DeviceGone);
                    }
                    if staterr & RXD_STAT_DD == 0 {
                        return Err(Broken::OutOfOrder);
                    }
                } else {
                    return Ok(None);
                }
            } else {
                return Ok(None);
            }
        }
        // Order remaining write-back reads after observing DD.
        dma::read_barrier();
        let pkt_info = self.mem.read32(o);
        let rss_hash = self.mem.read32(o + 4);
        let length = self.mem.read16(o + 12);
        let vlan = self.mem.read16(o + 14);
        let Some((ticket, _)) = self.slots[self.next].take() else {
            return Err(Broken::OutOfOrder);
        };
        self.next = (self.next + 1) % RING;
        Ok(Some(RxDone { ticket, pkt_info, rss_hash, staterr, length, vlan }))
    }

    /// Enqueue a single Advanced TX Data descriptor (no checksum/TSO offload).
    /// Returns `Ok(false)` when the ring is full, `Err(Broken::InvalidTransmit)` if
    /// `length` is zero or exceeds `u16::MAX`.
    pub fn add_tx(&mut self, addr: u64, length: u32, ticket: T, at: u64) -> Result<bool, Broken> {
        if length == 0 || length > u32::from(u16::MAX) {
            return Err(Broken::InvalidTransmit);
        }
        if self.holding() >= RING - 1 {
            return Ok(false);
        }
        let o = self.tail * DESC;
        let cmd_type_len = (length & 0xFFFF) | TXD_DTYP_DATA | TXD_DCMD_DEXT | TXD_DCMD_EOP | TXD_DCMD_IFCS | TXD_DCMD_RS;
        // PAYLEN = full packet length (non-TSO); bits 3:0 (STA/DD) cleared to 0.
        let olinfo_status = (length & 0x3_FFFF) << TXD_PAYLEN_SHIFT;
        self.mem.write64(o, addr);
        self.mem.write32(o + 8, cmd_type_len);
        self.mem.write32(o + 12, olinfo_status);
        self.slots[self.tail] = Some((ticket, at));
        self.tail = (self.tail + 1) % RING;
        self.added = true;
        Ok(true)
    }

    /// Enqueue an Advanced TX offload request (L4 checksum offload or TCP/IPv4 TSO).
    ///
    /// Caches `last_ctx` for hardware context slot `IDX = 0`: when `offload` matches
    /// `self.last_ctx`, emits only 1 Advanced TX Data descriptor; on a cache miss,
    /// emits a Context + Data descriptor pair (2 slots) and updates `self.last_ctx`.
    /// Returns `Ok(false)` when insufficient ring slots are free.
    pub fn add_tx_offload(&mut self, addr: u64, length: u32, offload: TxOffload, ticket: T, at: u64) -> Result<bool, Broken> {
        if length < HEADER || length > u32::from(u16::MAX) {
            return Err(Broken::InvalidTransmit);
        }
        if u32::from(offload.checksum_start) < HEADER || u32::from(offload.checksum_start) + u32::from(offload.checksum_offset) + 2 > length
        {
            return Err(Broken::InvalidTransmit);
        }
        let iplen = u32::from(offload.checksum_start) - HEADER;
        if iplen > 0x1FF {
            return Err(Broken::InvalidTransmit);
        }
        if offload.segmentation {
            let min_iplen = if offload.ipv6 { 40 } else { 20 };
            let min_hdr = if offload.ipv6 { HEADER + 60 } else { HEADER + 40 };
            if offload.mss == 0
                || iplen < min_iplen
                || u32::from(offload.header_bytes) < min_hdr
                || u32::from(offload.header_bytes) >= length
                || offload.header_bytes < offload.checksum_start
            {
                return Err(Broken::InvalidTransmit);
            }
            let l4len = u32::from(offload.header_bytes - offload.checksum_start);
            if !(20..=0xFF).contains(&l4len) {
                return Err(Broken::InvalidTransmit);
            }
        }
        let emit_ctx = self.last_ctx != Some(offload);
        let needed = if emit_ctx { 2 } else { 1 };
        if self.holding() + needed > RING - 1 {
            return Ok(false);
        }

        let is_ipv4 = !offload.ipv6 && (offload.segmentation || iplen != 40);
        if emit_ctx {
            // Advanced TX Context Descriptor (DTYP=2, DEXT=1, IDX=0).
            let co = self.tail * DESC;
            let maclen = HEADER;
            let iplen = u32::from(offload.checksum_start) - maclen;
            let vlan_macip_lens = (iplen & 0x1FF) | ((maclen & 0x7F) << TXD_MACLEN_SHIFT);
            let is_tcp = offload.segmentation || offload.checksum_offset == 16;
            let type_tucmd_mlhl =
                TXD_DTYP_CTXT | TXD_DCMD_DEXT | if is_ipv4 { TXD_TUCMD_IPV4 } else { 0 } | if is_tcp { TXD_TUCMD_L4T_TCP } else { 0 };
            let l4len = if offload.segmentation { u32::from(offload.header_bytes - offload.checksum_start) } else { 0 };
            let mss_l4len_idx =
                ((l4len & 0xFF) << TXD_L4LEN_SHIFT) | if offload.segmentation { u32::from(offload.mss) << TXD_MSS_SHIFT } else { 0 };
            self.mem.write32(co, vlan_macip_lens);
            self.mem.write32(co + 4, 0);
            self.mem.write32(co + 8, type_tucmd_mlhl);
            self.mem.write32(co + 12, mss_l4len_idx);
            self.slots[self.tail] = None;
            self.tail = (self.tail + 1) % RING;
            self.last_ctx = Some(offload);
        }

        // Advanced TX Data Descriptor (DTYP=3, DEXT=1, EOP, IFCS, RS[, TSE], IDX=0).
        let doff = self.tail * DESC;
        let cmd_type_len = (length & 0xFFFF)
            | TXD_DTYP_DATA
            | TXD_DCMD_DEXT
            | TXD_DCMD_EOP
            | TXD_DCMD_IFCS
            | TXD_DCMD_RS
            | if offload.segmentation { TXD_DCMD_TSE } else { 0 };
        let paylen = if offload.segmentation { length - u32::from(offload.header_bytes) } else { length };
        let popts = TXD_POPTS_TXSM | if offload.segmentation && is_ipv4 { TXD_POPTS_IXSM } else { 0 };
        let olinfo_status = popts | ((paylen & 0x3_FFFF) << TXD_PAYLEN_SHIFT);
        self.mem.write64(doff, addr);
        self.mem.write32(doff + 8, cmd_type_len);
        self.mem.write32(doff + 12, olinfo_status);
        self.slots[self.tail] = Some((ticket, at));
        self.tail = (self.tail + 1) % RING;
        self.added = true;
        Ok(true)
    }

    /// Find the next completable (data) descriptor slot starting at `start` before `self.tail`.
    pub fn next_data_slot(&self, start: usize) -> Option<usize> {
        if start == self.tail {
            return None;
        }
        if self.slots[start].is_some() {
            return Some(start);
        }
        let next = (start + 1) % RING;
        if next != self.tail && self.slots[next].is_some() { Some(next) } else { None }
    }

    /// Pop the oldest completed Advanced TX descriptor (advancing past any paired
    /// context descriptor), validating FIFO `DD` order.
    pub fn pop_tx(&mut self) -> Result<Option<TxDone<T>>, Broken> {
        let Some(data_idx) = self.next_data_slot(self.next) else {
            return Ok(None);
        };
        let o = data_idx * DESC;
        let mut status = self.mem.read32(o + 12);
        if status == u32::MAX {
            return Err(Broken::DeviceGone);
        }
        if status & TXD_STAT_DD == 0 {
            // Hostile out-of-order check against the next queued TX data descriptor.
            if let Some(ahead_idx) = self.next_data_slot((data_idx + 1) % RING) {
                let ahead_status = self.mem.read32(ahead_idx * DESC + 12);
                if ahead_status == u32::MAX {
                    return Err(Broken::DeviceGone);
                }
                if ahead_status & TXD_STAT_DD != 0 {
                    dma::read_barrier();
                    status = self.mem.read32(o + 12);
                    if status == u32::MAX {
                        return Err(Broken::DeviceGone);
                    }
                    if status & TXD_STAT_DD == 0 {
                        return Err(Broken::OutOfOrder);
                    }
                } else {
                    return Ok(None);
                }
            } else {
                return Ok(None);
            }
        }
        dma::read_barrier();
        let Some((ticket, _)) = self.slots[data_idx].take() else {
            return Err(Broken::OutOfOrder);
        };
        self.next = (data_idx + 1) % RING;
        Ok(Some(TxDone { ticket, status }))
    }

    /// Reclaim every held ticket oldest-first (used after stopping the queue on
    /// link-down or reset), clearing all descriptor status words, resetting
    /// `next = 0`, `tail = 0`, and invalidating the cached TX offload context.
    pub fn drain(&mut self, mut each: impl FnMut(T)) {
        while self.next != self.tail {
            if let Some((ticket, _)) = self.slots[self.next].take() {
                each(ticket);
            }
            let o = self.next * DESC;
            self.mem.write64(o, 0);
            self.mem.write64(o + 8, 0);
            self.next = (self.next + 1) % RING;
        }
        self.next = 0;
        self.tail = 0;
        self.added = false;
        self.last_ctx = None;
    }
}

// ---------------------------------------------------------------------------
// Host unit tests & deterministic simulation tests (DST) — 100% safe Rust
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::cell::RefCell;

    /// Safe in-memory descriptor buffer for host testing under `#![forbid(unsafe_code)]`.
    struct MockMem {
        bytes: RefCell<Vec<u8>>,
    }

    impl MockMem {
        fn new(len: usize) -> Self {
            Self { bytes: RefCell::new(vec![0u8; len]) }
        }

        fn read64(&self, offset: usize) -> u64 {
            let b = self.bytes.borrow();
            u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
        }
    }

    impl DescMem for MockMem {
        fn len(&self) -> usize {
            self.bytes.borrow().len()
        }
        fn read16(&self, offset: usize) -> u16 {
            let b = self.bytes.borrow();
            u16::from_le_bytes(b[offset..offset + 2].try_into().unwrap())
        }
        fn read32(&self, offset: usize) -> u32 {
            let b = self.bytes.borrow();
            u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
        }
        fn write32(&self, offset: usize, value: u32) {
            self.bytes.borrow_mut()[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn write64(&self, offset: usize, value: u64) {
            self.bytes.borrow_mut()[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }

    /// Safe in-memory BAR 0 register bank mock.
    struct MockRegs {
        words: RefCell<Vec<u32>>,
    }

    impl MockRegs {
        fn new() -> Self {
            Self { words: RefCell::new(vec![0u32; MIN_BAR0_LEN / 4]) }
        }

        fn set_all_ones(&self) {
            self.words.borrow_mut().fill(u32::MAX);
        }
    }

    impl RegIo for MockRegs {
        fn read32(&self, offset: usize) -> u32 {
            assert!(offset.is_multiple_of(4) && offset < MIN_BAR0_LEN);
            self.words.borrow()[offset / 4]
        }
        fn write32(&self, offset: usize, value: u32) {
            assert!(offset.is_multiple_of(4) && offset < MIN_BAR0_LEN);
            self.words.borrow_mut()[offset / 4] = value;
        }
    }

    /// Helper: simulate hardware writing back an Advanced RX descriptor at `idx`.
    fn hw_complete_rx(mem: &MockMem, idx: usize, pkt_info: u32, rss_hash: u32, staterr: u32, length: u16, vlan: u16) {
        let o = idx * DESC;
        mem.write32(o, pkt_info);
        mem.write32(o + 4, rss_hash);
        mem.write32(o + 12, u32::from(length) | (u32::from(vlan) << 16));
        mem.write32(o + 8, staterr);
    }

    /// Helper: simulate hardware writing back an Advanced TX descriptor at `idx`.
    fn hw_complete_tx(mem: &MockMem, idx: usize, status: u32) {
        let o = idx * DESC;
        mem.write32(o + 12, status);
    }

    #[test]
    fn register_map_matches_i225_datasheet() {
        assert_eq!(CTRL, 0x0000);
        assert_eq!(STATUS, 0x0008);
        assert_eq!(CTRL_EXT, 0x0018);
        assert_eq!(MDIC, 0x0020);
        assert_eq!(EEER, 0x0E30);
        assert_eq!(IPCNFG, 0x0E38);
        assert_eq!(EERD, 0x12014);
        assert_eq!(ICR, 0x1500);
        assert_eq!(ICS, 0x1504);
        assert_eq!(IMS, 0x1508);
        assert_eq!(IMC, 0x150C);
        assert_eq!(GPIE, 0x1514);
        assert_eq!(EIMS, 0x1524);
        assert_eq!(EIMC, 0x1528);
        assert_eq!(EIAC, 0x152C);
        assert_eq!(EICR, 0x1580);
        assert_eq!(eitr(0), 0x1680);
        assert_eq!(eitr(2), 0x1688);
        assert_eq!(IVAR0, 0x1700);
        assert_eq!(IVAR_MISC, 0x1740);
        assert_eq!(RCTL, 0x0100);
        assert_eq!(TCTL, 0x0400);
        assert_eq!(RXPBSIZE, 0x2404);
        assert_eq!(TXPBSIZE, 0x3404);
        assert_eq!(DTXMXPKTSZ, 0x355C);
        assert_eq!(RXCSUM, 0x5000);
        assert_eq!(RLPML, 0x5004);
        assert_eq!(MTA, 0x5200);
        assert_eq!(RAL0, 0x5400);
        assert_eq!(RAH0, 0x5404);
        assert_eq!(SWSM, 0x5B50);
        assert_eq!(FWSM, 0x5B54);
        assert_eq!(SW_FW_SYNC, 0x5B5C);
        assert_eq!(SW_PHY_SM, 1 << 1);
        assert_eq!(SW_MAC_CSR_SM, 1 << 3);
        assert_eq!(FW_PHY_SM, 1 << 17);
        assert_eq!(FW_MAC_CSR_SM, 1 << 19);
        assert_eq!(RING, 1024);
        assert_eq!(1usize << RING_ORDER, RING * DESC);
        assert_eq!(RDBAL0, 0xC000);
        assert_eq!(SRRCTL0, 0xC00C);
        assert_eq!(RXDCTL0, 0xC028);
        assert_eq!(TDBAL0, 0xE000);
        assert_eq!(TXDCTL0, 0xE028);
        assert_eq!(rx_queue_reg(1, 0x28), 0xC068);
        assert_eq!(tx_queue_reg(1, 0x28), 0xE068);
    }

    #[test]
    fn link_speed_decoder_handles_all_i225_speeds_and_dead_device() {
        assert_eq!(decode_link(0), Ok(LinkState { up: false, speed: LinkSpeed::Down, full_duplex: false }));
        assert_eq!(decode_link(STATUS_LU | STATUS_SPEED_10), Ok(LinkState { up: true, speed: LinkSpeed::Mbps10, full_duplex: false }));
        assert_eq!(
            decode_link(STATUS_LU | STATUS_FD | STATUS_SPEED_100),
            Ok(LinkState { up: true, speed: LinkSpeed::Mbps100, full_duplex: true })
        );
        assert_eq!(
            decode_link(STATUS_LU | STATUS_FD | STATUS_SPEED_1000),
            Ok(LinkState { up: true, speed: LinkSpeed::Mbps1000, full_duplex: true })
        );
        // 2.5GbE sets bit 22 (STATUS_SPEED_2500 = 0x0040_0000) alongside SPEED_1000 (bits 7:6 = 10b).
        assert_eq!(STATUS_SPEED_2500, 1 << 22);
        assert_eq!(STATUS_PHYRA, 1 << 10);
        assert_eq!(
            decode_link(STATUS_LU | STATUS_FD | STATUS_SPEED_1000 | STATUS_SPEED_2500),
            Ok(LinkState { up: true, speed: LinkSpeed::Mbps2500, full_duplex: true })
        );
        // Bit 10 (STATUS_PHYRA) MUST NOT falsely report 2.5GbE!
        assert_eq!(
            decode_link(STATUS_LU | STATUS_FD | STATUS_SPEED_1000 | STATUS_PHYRA),
            Ok(LinkState { up: true, speed: LinkSpeed::Mbps1000, full_duplex: true })
        );
        // SPEED_10 / SPEED_100 with stray bit 22 still decode as 10M / 100M.
        assert_eq!(
            decode_link(STATUS_LU | STATUS_FD | STATUS_SPEED_100 | STATUS_SPEED_2500),
            Ok(LinkState { up: true, speed: LinkSpeed::Mbps100, full_duplex: true })
        );
        assert_eq!(
            decode_link(STATUS_LU | STATUS_SPEED_10 | STATUS_SPEED_2500),
            Ok(LinkState { up: true, speed: LinkSpeed::Mbps10, full_duplex: false })
        );
        assert_eq!(LinkSpeed::Mbps2500.mbps(), 2500);
        assert_eq!(LinkSpeed::Mbps2500.as_str(), "2.5 Gbps");
        assert_eq!(decode_link(u32::MAX), Err(Broken::DeviceGone));
        assert_eq!(check_reg(u32::MAX), Err(Broken::DeviceGone));
        assert_eq!(check_reg(0x1234), Ok(0x1234));
    }

    #[test]
    fn srrctl0_rctl_rlpml_tctl_gpie_and_packet_buffer_defaults() {
        // SRRCTL0: Advanced One-Buffer (DESCTYPE = 001b at bits 27:25), 2 KiB, DROP_EN.
        assert_eq!(SRRCTL_DEFAULT & 0x7F, 2, "BSIZEPACKET = 2 KiB");
        assert_eq!((SRRCTL_DEFAULT >> 25) & 0x7, 1, "DESCTYPE = 001b (Adv 1-buffer)");
        assert_ne!(SRRCTL_DEFAULT & SRRCTL_DROP_EN, 0, "DROP_EN must be set");

        // RCTL: EN | BAM | SECRC (no LPE, no SBP).
        assert_eq!(RCTL_DEFAULT, RCTL_EN | RCTL_BAM | RCTL_SECRC);
        assert_eq!(RCTL_DEFAULT & (RCTL_LPE | RCTL_SBP), 0);

        // RLPML allows 802.1Q VLAN Ethernet frames (>= 1522 B) within 2 KiB RX buffer.
        const { assert!(RLPML_DEFAULT >= 1522 && RLPML_DEFAULT <= RECEIVE_BYTES) };

        // TCTL: EN | PSP | (0x0F << 4) | (0x40 << 12).
        assert_eq!(TCTL_DEFAULT, TCTL_EN | TCTL_PSP | (0x0F << 4) | (0x40 << 12));

        // Foxville packet buffer allocations and max DMA TX fetch size.
        assert_eq!(RXPBSIZE_DEFAULT, 0x0000_00A2);
        assert_eq!(TXPBSIZE_DEFAULT, 0x0400_0014);
        assert_eq!(DTXMXPKTSZ_DEFAULT, 0x98);

        // GPIE: MSI-X mode, PBA support, EIAME, and NSICR.
        assert_eq!(GPIE_DEFAULT, GPIE_MSIX_MODE | GPIE_PBA_SUPPORT | GPIE_EIAME | GPIE_NSICR);
    }

    #[test]
    fn eecd_auto_rd_and_ctrl_ext_drv_load_helpers() {
        assert_eq!(eecd_auto_rd_done(0), Ok(false));
        assert_eq!(eecd_auto_rd_done(EECD_AUTO_RD), Ok(true));
        assert_eq!(eecd_auto_rd_done(u32::MAX), Err(Broken::DeviceGone));

        let regs = MockRegs::new();
        regs.write32(CTRL_EXT, CTRL_EXT_NS_DIS);
        // clear_pba sets PBA_CLR without clobbering existing bits.
        assert_eq!(clear_pba(&regs), Ok(()));
        assert_eq!(regs.read32(CTRL_EXT), CTRL_EXT_NS_DIS | CTRL_EXT_PBA_CLR);

        // set_drv_load sets DRV_LOAD while preserving unrelated bits.
        regs.write32(CTRL_EXT, CTRL_EXT_NS_DIS);
        assert_eq!(set_drv_load(&regs), Ok(()));
        assert_eq!(regs.read32(CTRL_EXT), CTRL_EXT_NS_DIS | CTRL_EXT_DRV_LOAD);
        assert_eq!(regs.read32(CTRL_EXT) & CTRL_EXT_PBA_CLR, 0, "set_drv_load must not flush live PBA");

        // clear_drv_load clears DRV_LOAD while preserving unrelated bits.
        assert_eq!(clear_drv_load(&regs), Ok(()));
        assert_eq!(regs.read32(CTRL_EXT), CTRL_EXT_NS_DIS);

        // Dead device propagates DeviceGone.
        regs.set_all_ones();
        assert_eq!(set_drv_load(&regs), Err(Broken::DeviceGone));
        assert_eq!(clear_drv_load(&regs), Err(Broken::DeviceGone));
        assert_eq!(clear_pba(&regs), Err(Broken::DeviceGone));
    }

    #[test]
    fn mac_reader_uses_nvm_or_programs_local_fallback() {
        let regs = MockRegs::new();
        // Valid NVM MAC: a8:a1:59:11:22:33 (Intel NUC OUI style)
        regs.write32(RAL0, 0x1159_A1A8);
        regs.write32(RAH0, 0x0000_3322 | RAH_AV);
        assert_eq!(read_or_init_mac(&regs, 0x0002_0000), Ok((0x3322_1159_A1A8, true)));

        // Multicast NVM MAC (bit 0 = 1) must be rejected and replaced with local fallback.
        regs.write32(RAL0, 0x005E_0001);
        regs.write32(RAH0, 0x0000_0001 | RAH_AV);
        let (addr, from_nvm) = read_or_init_mac(&regs, 0x0003_0000).unwrap();
        assert!(!from_nvm);
        assert!(mac::usable(addr));
        assert_eq!(addr, mac::local(0x0003_0000));
        assert_eq!(regs.read32(RAL0), addr as u32);
        assert_eq!(regs.read32(RAH0), ((addr >> 32) as u32 & 0xFFFF) | RAH_AV);

        // Zero MAC with AV=0 uses fallback.
        regs.write32(RAL0, 0);
        regs.write32(RAH0, 0);
        let (addr2, from_nvm2) = read_or_init_mac(&regs, 0x0004_0000).unwrap();
        assert!(!from_nvm2);
        assert_ne!(addr2, addr);

        // Dead device returns DeviceGone.
        regs.set_all_ones();
        assert_eq!(read_or_init_mac(&regs, 0x10), Err(Broken::DeviceGone));
    }

    #[test]
    fn msix_layout_multi_and_single_vector_fallback() {
        let multi = msix_layout(5);
        assert!(multi.multi_vector);
        assert_eq!(multi.bound_vectors, 3);
        assert_eq!(multi.ivar0, 0x0000_8180);
        assert_eq!(multi.ivar_misc, 0x0000_8200);
        assert_eq!(multi.eiac, 0b111);
        assert_eq!(multi.eiam, 0b111);
        assert_eq!(multi.eims, 0b111 | EIMS_OTHER);
        assert_eq!(multi.rearm_mask(SIG_RX), 1 << 0);
        assert_eq!(multi.rearm_mask(SIG_TX), 1 << 1);
        assert_eq!(multi.rearm_mask(SIG_OTHER), (1 << 2) | EIMS_OTHER);
        assert_eq!(multi.rearm_mask(SIG_RX | SIG_TX), (1 << 0) | (1 << 1));

        assert_eq!(multi.eitr_value(0), (32 << 2) | EITR_CNT_IGNR);
        assert_eq!(multi.eitr_value(1), (32 << 2) | EITR_CNT_IGNR);
        assert_eq!(multi.eitr_value(2), 0);

        // Fewer than 3 vectors (1 or 2) falls back cleanly to vector 0 for all causes.
        for n in [1, 2] {
            let single = msix_layout(n);
            assert!(!single.multi_vector);
            assert_eq!(single.bound_vectors, 1);
            assert_eq!(single.ivar0, 0x0000_8080);
            assert_eq!(single.ivar_misc, 0x0000_8000);
            assert_eq!(single.eiac, 1);
            assert_eq!(single.eiam, 1);
            assert_eq!(single.eims, 1 | EIMS_OTHER);
            assert_eq!(single.rearm_mask(SIG_RX), 1);
            assert_eq!(single.rearm_mask(SIG_OTHER), 1 | EIMS_OTHER);
            assert_eq!(single.eitr_value(0), (32 << 2) | EITR_CNT_IGNR);
        }
    }

    #[test]
    fn eitr_rxdctl_txdctl_eee_and_eerd_encodings() {
        assert_eq!(encode_eitr(0), 0);
        assert_eq!(encode_eitr(32), (32 << 2) | EITR_CNT_IGNR);
        assert_eq!(encode_eitr(32), 0x8000_0080);

        assert_eq!(encode_dctl(8, 4, 1, true), RXDCTL_PTHRESH_8 | RXDCTL_HTHRESH_4 | RXDCTL_WTHRESH_1 | RXDCTL_ENABLE);
        assert_eq!(RXDCTL_DEFAULT, 8 | (4 << 8) | (1 << 16) | (1 << 25));
        assert_eq!(TXDCTL_DEFAULT, 8 | (4 << 8) | (1 << 16) | (1 << 25));
        assert_eq!(encode_dctl(8, 4, 1, false), 8 | (4 << 8) | (1 << 16));

        // EEE disable clears IPCNFG EEE bits while preserving non-EEE bits, and zeroes EEER.
        let regs = MockRegs::new();
        regs.write32(IPCNFG, 0xABCD_0000 | IPCNFG_EEE_MASK | 0x3);
        regs.write32(EEER, EEER_TX_LPI_EN | EEER_RX_LPI_EN | EEER_LPI_FC);
        assert_eq!(disable_eee(&regs), Ok(()));
        assert_eq!(regs.read32(IPCNFG), 0xABCD_0003);
        assert_eq!(regs.read32(EEER), 0);
        regs.set_all_ones();
        assert_eq!(disable_eee(&regs), Err(Broken::DeviceGone));

        // EERD command / poll / NVM MAC decoding.
        assert_eq!(eerd_cmd(0x0002), EERD_START | (2 << EERD_ADDR_SHIFT));
        assert_eq!(eerd_poll(0), Ok(None));
        assert_eq!(eerd_poll(EERD_DONE | (0x3322 << EERD_DATA_SHIFT)), Ok(Some(0x3322)));
        assert_eq!(eerd_poll(u32::MAX), Err(Broken::DeviceGone));
        assert_eq!(parse_nvm_mac(0xA1A8, 0x1159, 0x3322), Some(0x3322_1159_A1A8));
        assert_eq!(parse_nvm_mac(0, 0, 0), None);
        assert_eq!(parse_nvm_mac(0xFFFF, 0xFFFF, 0xFFFF), None);
        assert_eq!(parse_nvm_mac(0x0001, 0x5E00, 0x0001), None);
    }

    #[test]
    fn sw_fw_sync_acquire_release_conflict_and_unimplemented_swsm() {
        let regs = MockRegs::new();
        let mask = SW_MAC_CSR_SM | SW_PHY_SM;

        // Clean acquire sets SW bits and releases SWSM.SWESMBI.
        assert_eq!(try_acquire_swfw_sync(&regs, mask), Ok(true));
        assert_eq!(regs.read32(SW_FW_SYNC), mask);
        assert_eq!(regs.read32(SWSM) & (SWSM_SMBI | SWSM_SWESMBI), 0);

        // Second acquire conflicts on SW bits without mutating SW_FW_SYNC.
        assert_eq!(try_acquire_swfw_sync(&regs, SW_MAC_CSR_SM), Ok(false));
        assert_eq!(regs.read32(SW_FW_SYNC), mask);
        assert_eq!(regs.read32(SWSM) & SWSM_SWESMBI, 0);

        // Release clears only our SW bits while preserving unrelated FW bits.
        regs.write32(SW_FW_SYNC, mask | FW_EEP_SM);
        assert_eq!(try_release_swfw_sync(&regs, mask), Ok(true));
        assert_eq!(regs.read32(SW_FW_SYNC), FW_EEP_SM);
        assert_eq!(regs.read32(SWSM) & SWSM_SWESMBI, 0);

        // Firmware conflict on FW_MAC_CSR_SM or FW_PHY_SM blocks acquire cleanly.
        regs.write32(SW_FW_SYNC, FW_MAC_CSR_SM);
        assert_eq!(try_acquire_swfw_sync(&regs, mask), Ok(false));
        assert_eq!(regs.read32(SW_FW_SYNC), FW_MAC_CSR_SM);
        regs.write32(SW_FW_SYNC, FW_PHY_SM);
        assert_eq!(try_acquire_swfw_sync(&regs, mask), Ok(false));

        // Once firmware releases, acquire succeeds.
        regs.write32(SW_FW_SYNC, 0);
        assert_eq!(try_acquire_swfw_sync(&regs, mask), Ok(true));
        assert_eq!(try_release_swfw_sync(&regs, mask), Ok(true));

        // Emulator / mock where SWSM always reads 0 returns Ok(false) without panicking.
        struct ZeroSwsm;
        impl RegIo for ZeroSwsm {
            fn read32(&self, _: usize) -> u32 {
                0
            }
            fn write32(&self, _: usize, _: u32) {}
        }
        assert_eq!(try_acquire_swfw_sync(&ZeroSwsm, mask), Ok(false));
        assert_eq!(try_release_swfw_sync(&ZeroSwsm, mask), Ok(false));

        // Dead device returns Err(Broken::DeviceGone).
        regs.set_all_ones();
        assert_eq!(try_acquire_swfw_sync(&regs, mask), Err(Broken::DeviceGone));
        assert_eq!(try_release_swfw_sync(&regs, mask), Err(Broken::DeviceGone));
    }

    #[test]
    fn sw_fw_sync_real_silicon_swsm_release_during_hold_and_stale_recovery() {
        // Faithful Foxville SWSM model:
        // - Reading SWSM when SMBI==0 returns SMBI==0 and atomically latches SMBI=1 in HW.
        // - Writing SWSM updates SMBI/SWESMBI, but SWESMBI only latches if fw_holds_swesmbi==false.
        struct FoxvilleSwsmRegs {
            swsm: RefCell<u32>,
            swfw: RefCell<u32>,
            fw_holds_swesmbi: RefCell<bool>,
            saw_write_without_smbi: RefCell<bool>,
        }
        impl FoxvilleSwsmRegs {
            fn new() -> Self {
                Self {
                    swsm: RefCell::new(0),
                    swfw: RefCell::new(0),
                    fw_holds_swesmbi: RefCell::new(false),
                    saw_write_without_smbi: RefCell::new(false),
                }
            }
            fn raw_swsm(&self) -> u32 {
                *self.swsm.borrow()
            }
        }
        impl RegIo for FoxvilleSwsmRegs {
            fn read32(&self, offset: usize) -> u32 {
                match offset {
                    SWSM => {
                        let cur = *self.swsm.borrow();
                        // Real silicon auto-sets SMBI=1 on read when SMBI==0!
                        if cur & SWSM_SMBI == 0 {
                            *self.swsm.borrow_mut() = cur | SWSM_SMBI;
                        }
                        cur
                    }
                    SW_FW_SYNC => *self.swfw.borrow(),
                    STATUS => 0,
                    _ => 0,
                }
            }
            fn write32(&self, offset: usize, value: u32) {
                match offset {
                    SWSM => {
                        if value & SWSM_SWESMBI != 0 && value & SWSM_SMBI == 0 {
                            *self.saw_write_without_smbi.borrow_mut() = true;
                        }
                        let mut next = value & SWSM_SMBI;
                        if value & SWSM_SWESMBI != 0 && !*self.fw_holds_swesmbi.borrow() {
                            next |= SWSM_SWESMBI;
                        }
                        *self.swsm.borrow_mut() = next;
                    }
                    SW_FW_SYNC => *self.swfw.borrow_mut() = value,
                    _ => {}
                }
            }
        }

        let hw = FoxvilleSwsmRegs::new();
        let mask = SW_MAC_CSR_SM | SW_PHY_SM;

        // 1. Acquire SW_FW_SYNC: SWSM.SWESMBI and SWSM.SMBI MUST be released immediately!
        assert_eq!(try_acquire_swfw_sync(&hw, mask), Ok(true));
        assert!(!*hw.saw_write_without_smbi.borrow(), "must preserve SMBI=1 when requesting SWESMBI");
        assert_eq!(*hw.swfw.borrow(), mask, "SW_FW_SYNC bits held across critical section");
        assert_eq!(hw.raw_swsm() & (SWSM_SMBI | SWSM_SWESMBI), 0, "SWESMBI/SMBI MUST NOT stay held");

        // 2. While firmware holds SWESMBI, try_acquire_swsm fails and MUST NOT leak SMBI=1!
        *hw.fw_holds_swesmbi.borrow_mut() = true;
        assert_eq!(try_acquire_swfw_sync(&hw, SW_EEP_SM), Ok(false));
        assert_eq!(hw.raw_swsm() & SWSM_SMBI, 0, "SMBI must be released on SWESMBI contention");
        *hw.fw_holds_swesmbi.borrow_mut() = false;

        // 3. Release SW_FW_SYNC: briefly re-acquires SWSM, clears SW bits, releases SWSM immediately.
        assert_eq!(try_release_swfw_sync(&hw, mask), Ok(true));
        assert_eq!(*hw.swfw.borrow(), 0);
        assert_eq!(hw.raw_swsm() & (SWSM_SMBI | SWSM_SWESMBI), 0);

        // 4. Stale SWSM.SMBI + stale SW_FW_SYNC SW bits (with FW bits clear) recover cleanly.
        *hw.swsm.borrow_mut() = SWSM_SMBI;
        *hw.swfw.borrow_mut() = SW_PHY_SM | FW_EEP_SM;
        assert_eq!(try_acquire_swfw_sync(&hw, SW_PHY_SM), Ok(false));
        assert_eq!(recover_stale_swfw_sync(&hw, SW_PHY_SM), Ok(true));
        assert_eq!(*hw.swfw.borrow(), FW_EEP_SM, "unrelated FW bit preserved");
        assert_eq!(hw.raw_swsm() & (SWSM_SMBI | SWSM_SWESMBI), 0);
        assert_eq!(try_acquire_swfw_sync(&hw, SW_PHY_SM), Ok(true));
        assert_eq!(try_release_swfw_sync(&hw, SW_PHY_SM), Ok(true));

        // 5. Firmware-owned conflict (FW_PHY_SM set) is NEVER cleared by stale recovery.
        *hw.swfw.borrow_mut() = FW_PHY_SM;
        assert_eq!(recover_stale_swfw_sync(&hw, SW_PHY_SM), Ok(false));
        assert_eq!(*hw.swfw.borrow(), FW_PHY_SM);
    }

    #[test]
    fn phy_clause45_2_5g_autoneg_verify_and_unmask() {
        // Simulated internal GPY211 PHY at MDIO address 2 with Clause-22 + MMD 7.0x0020.
        struct MockPhyRegs {
            bmcr: RefCell<u16>,
            mmd_ctrl: RefCell<u16>,
            mmd_addr: RefCell<u16>,
            multigbt: RefCell<u16>,
            last_mdic: RefCell<u32>,
        }
        impl MockPhyRegs {
            fn new(bmcr: u16, multigbt: u16) -> Self {
                Self {
                    bmcr: RefCell::new(bmcr),
                    mmd_ctrl: RefCell::new(0),
                    mmd_addr: RefCell::new(0),
                    multigbt: RefCell::new(multigbt),
                    last_mdic: RefCell::new(MDIC_READY),
                }
            }
        }
        impl RegIo for MockPhyRegs {
            fn read32(&self, offset: usize) -> u32 {
                assert_eq!(offset, MDIC);
                *self.last_mdic.borrow()
            }
            fn write32(&self, offset: usize, value: u32) {
                assert_eq!(offset, MDIC);
                let phy = ((value >> MDIC_PHY_SHIFT) & 0x1F) as u8;
                let reg = ((value >> MDIC_REG_SHIFT) & 0x1F) as u8;
                if phy != PHY_ADDR_DEFAULT {
                    *self.last_mdic.borrow_mut() = MDIC_READY | MDIC_ERROR;
                    return;
                }
                if value & MDIC_OP_READ != 0 {
                    let data = match reg {
                        PHY_ID1 => 0x67C9,
                        PHY_BMCR => *self.bmcr.borrow(),
                        PHY_MMD_DATA
                            if (*self.mmd_ctrl.borrow() & 0x1F) == u16::from(MMD_ANEG)
                                && *self.mmd_addr.borrow() == MMD_ANEG_MULTIGBT_CTRL =>
                        {
                            *self.multigbt.borrow()
                        }
                        _ => 0,
                    };
                    *self.last_mdic.borrow_mut() = MDIC_READY | u32::from(data);
                } else {
                    let data = (value & MDIC_DATA_MASK) as u16;
                    match reg {
                        PHY_BMCR => *self.bmcr.borrow_mut() = data,
                        PHY_MMD_CTRL => *self.mmd_ctrl.borrow_mut() = data,
                        PHY_MMD_DATA => {
                            let ctrl = *self.mmd_ctrl.borrow();
                            if ctrl & 0xC000 == MMD_FUNC_ADDR {
                                *self.mmd_addr.borrow_mut() = data;
                            } else if (ctrl & 0x1F) == u16::from(MMD_ANEG) && *self.mmd_addr.borrow() == MMD_ANEG_MULTIGBT_CTRL {
                                *self.multigbt.borrow_mut() = data;
                            }
                        }
                        _ => {}
                    }
                    *self.last_mdic.borrow_mut() = MDIC_READY | u32::from(data);
                }
            }
        }
        let mut instant_wait = |r: &MockPhyRegs| match mdic_decode(r.read32(MDIC)) {
            MdicStatus::Ok(v) => Ok(Some(v)),
            MdicStatus::PhyError | MdicStatus::Busy => Ok(None),
            MdicStatus::DeviceGone => Err(Broken::DeviceGone),
        };

        // Already advertising 2.5G with AN enabled -> no restart flap.
        let phy_ok = MockPhyRegs::new(BMCR_ANENABLE, ANEG_MULTIGBT_ADV_2_5G);
        assert_eq!(ensure_2_5g_autoneg(&phy_ok, &mut instant_wait), Ok(AutoNegStatus::AlreadyEnabled { phy: 2 }));
        assert_eq!(*phy_ok.bmcr.borrow() & BMCR_ANRESTART, 0);

        // 2.5G masked out -> unmasked, read-verified, and AN restarted.
        let phy_masked = MockPhyRegs::new(BMCR_ANENABLE, 0x0001);
        assert_eq!(ensure_2_5g_autoneg(&phy_masked, &mut instant_wait), Ok(AutoNegStatus::EnabledAndRestarted { phy: 2 }));
        assert_eq!(*phy_masked.multigbt.borrow(), 0x0001 | ANEG_MULTIGBT_ADV_2_5G);
        assert_ne!(*phy_masked.bmcr.borrow() & BMCR_ANRESTART, 0);

        // Missing/unimplemented PHY returns Unavailable without failing.
        let empty = MockRegs::new();
        let mut empty_wait = |r: &MockRegs| match mdic_decode(r.read32(MDIC)) {
            MdicStatus::Ok(v) => Ok(Some(v)),
            MdicStatus::PhyError | MdicStatus::Busy => Ok(None),
            MdicStatus::DeviceGone => Err(Broken::DeviceGone),
        };
        assert_eq!(ensure_2_5g_autoneg(&empty, &mut empty_wait), Ok(AutoNegStatus::Unavailable));

        // Dead PCIe device (reads always 0xFFFF_FFFF, writes ignored) propagates Broken::DeviceGone.
        struct DeadRegs;
        impl RegIo for DeadRegs {
            fn read32(&self, _: usize) -> u32 {
                u32::MAX
            }
            fn write32(&self, _: usize, _: u32) {}
        }
        let mut dead_wait = |r: &DeadRegs| match mdic_decode(r.read32(MDIC)) {
            MdicStatus::Ok(v) => Ok(Some(v)),
            MdicStatus::PhyError | MdicStatus::Busy => Ok(None),
            MdicStatus::DeviceGone => Err(Broken::DeviceGone),
        };
        assert_eq!(ensure_2_5g_autoneg(&DeadRegs, &mut dead_wait), Err(Broken::DeviceGone));
    }

    #[test]
    fn mdic_and_sw_fw_sync_helpers() {
        let r = mdic_read_cmd(1, 0x11);
        assert_eq!(r & MDIC_OP_READ, MDIC_OP_READ);
        assert_eq!((r >> MDIC_PHY_SHIFT) & 0x1F, 1);
        assert_eq!((r >> MDIC_REG_SHIFT) & 0x1F, 0x11);

        let w = mdic_write_cmd(1, 0x00, 0x1140);
        assert_eq!(w & MDIC_OP_WRITE, MDIC_OP_WRITE);
        assert_eq!(w & MDIC_DATA_MASK, 0x1140);

        assert_eq!(mdic_poll(0), Ok(None));
        assert_eq!(mdic_poll(MDIC_READY | 0xABCD), Ok(Some(0xABCD)));
        assert_eq!(mdic_poll(MDIC_READY | MDIC_ERROR), Err(Broken::DeviceGone));
        assert_eq!(mdic_poll(u32::MAX), Err(Broken::DeviceGone));

        assert_eq!(sw_fw_can_acquire(0, SW_PHY_SM0), Ok(true));
        assert_eq!(sw_fw_can_acquire(FW_PHY_SM0, SW_PHY_SM0), Ok(false));
        assert_eq!(sw_fw_can_acquire(SW_PHY_SM0, SW_PHY_SM0), Ok(false));
        assert_eq!(sw_fw_can_acquire(FW_EEP_SM, SW_PHY_SM0), Ok(true));
        assert_eq!(sw_fw_can_acquire(u32::MAX, SW_PHY_SM0), Err(Broken::DeviceGone));
    }

    #[test]
    fn rx_ring_lifecycle_wraparound_and_checksum_status() {
        assert!(Ring::<u32, MockMem>::over(MockMem::new(RING * DESC - 1)).is_none());
        let mut rx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();

        // Exercise > 4 full RING=1024 wrap-arounds with batching (128 * 37 = 4736 descriptors).
        let mut next_ticket = 0u32;
        for batch in 0..128 {
            let count = 37;
            for j in 0..count {
                let addr = 0x1000_0000u64 + u64::from(next_ticket) * 2048;
                assert!(rx.add_rx(addr, next_ticket, u64::from(next_ticket)));
                let slot = (rx.tail + RING - 1) % RING;
                assert_eq!(rx.mem().read64(slot * DESC), addr);
                assert_eq!(rx.mem().read64(slot * DESC + 8), 0, "hdr_addr/staterr must be cleared");
                next_ticket += 1;
                let _ = j;
            }
            assert_eq!(rx.holding(), count);
            for k in 0..count {
                let idx = rx.next;
                let expected = next_ticket - count as u32 + k as u32;
                let len = if batch % 2 == 0 { 64 + (k as u16) * 8 } else { RECEIVE_BYTES as u16 };
                let staterr = RXD_STAT_DD | RXD_STAT_EOP | RXD_STAT_IPCS | RXD_STAT_L4CS | if k % 3 == 0 { RXD_STAT_VP } else { 0 };
                hw_complete_rx(rx.mem(), idx, 0x0011_0001, 0xDEAD_BEEF, staterr, len, 42);
                let done = rx.pop_rx().unwrap().unwrap();
                assert_eq!(done.ticket, expected);
                assert_eq!(receive(&done), Ok(Ok(u32::from(len))));
                assert!(done.ip_csum_ok());
                assert!(done.l4_csum_ok());
                assert_eq!(done.has_vlan(), k % 3 == 0);
                assert_eq!(done.vlan, 42);
            }
            assert!(rx.is_empty());
        }
    }

    #[test]
    fn rx_hostile_writebacks_rejected() {
        let mut rx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();
        for i in 0..8u32 {
            assert!(rx.add_rx(0x2000_0000 + u64::from(i) * 2048, i, u64::from(i)));
        }

        // 1. Out-of-order DD: slot 1 marked DD while slot 0 has DD=0.
        hw_complete_rx(rx.mem(), 1, 0, 0, RXD_STAT_DD | RXD_STAT_EOP, 64, 0);
        assert_eq!(rx.pop_rx(), Err(Broken::OutOfOrder));
        // Clear slot 1 so we can test remaining validators cleanly.
        rx.mem().write64(DESC + 8, 0);

        // 2. Multi-descriptor frame (!EOP) -> Broken::Continues.
        hw_complete_rx(rx.mem(), 0, 0, 0, RXD_STAT_DD, 1500, 0);
        let d0 = rx.pop_rx().unwrap().unwrap();
        assert_eq!(receive(&d0), Err(Broken::Continues));

        // 3. Oversized length (> RECEIVE_BYTES) -> Broken::TooLong.
        hw_complete_rx(rx.mem(), 1, 0, 0, RXD_STAT_DD | RXD_STAT_EOP, (RECEIVE_BYTES + 1) as u16, 0);
        let d1 = rx.pop_rx().unwrap().unwrap();
        assert_eq!(receive(&d1), Err(Broken::TooLong));

        // 4. Truncated (< 14 B) -> Ok(Err(())) (I/O error).
        hw_complete_rx(rx.mem(), 2, 0, 0, RXD_STAT_DD | RXD_STAT_EOP, 13, 0);
        let d2 = rx.pop_rx().unwrap().unwrap();
        assert_eq!(receive(&d2), Ok(Err(())));

        // 5. Hardware errors: RXE (always), IPCS+IPE, L4I+L4E -> Ok(Err(())).
        for (slot, err_bits) in [(3, RXD_ERR_RXE), (4, RXD_STAT_IPCS | RXD_ERR_IPE), (5, RXD_STAT_L4I | RXD_ERR_L4E)] {
            hw_complete_rx(rx.mem(), slot, 0, 0, RXD_STAT_DD | RXD_STAT_EOP | err_bits, 128, 0);
            let d = rx.pop_rx().unwrap().unwrap();
            assert!(d.has_error());
            assert_eq!(receive(&d), Ok(Err(())));
        }

        // 6. Minimum valid length (14 B) passes cleanly.
        hw_complete_rx(rx.mem(), 6, 0, 0, RXD_STAT_DD | RXD_STAT_EOP, HEADER as u16, 0);
        let d6 = rx.pop_rx().unwrap().unwrap();
        assert_eq!(receive(&d6), Ok(Ok(HEADER)));

        // 7. Dead device 0xFFFF_FFFF in staterr -> Broken::DeviceGone.
        rx.mem().write32(7 * DESC + 8, u32::MAX);
        assert_eq!(rx.pop_rx(), Err(Broken::DeviceGone));
    }

    #[test]
    fn rxcsum_advanced_wb_error_gating() {
        let mk = |staterr: u32| RxDone { ticket: 1u32, pkt_info: 0, rss_hash: 0, staterr, length: 128, vlan: 0 };

        // Valid IPv4 + L4 checksums pass.
        let ok = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_STAT_IPCS | RXD_STAT_L4I);
        assert!(!ok.has_error());
        assert!(ok.ip_csum_ok());
        assert!(ok.l4_csum_ok());
        assert_eq!(receive(&ok), Ok(Ok(128)));

        // Bad IPv4 header checksum (IPCS + IPE) drops cleanly.
        let bad_ip = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_STAT_IPCS | RXD_ERR_IPE);
        assert!(bad_ip.has_error());
        assert!(!bad_ip.ip_csum_ok());
        assert_eq!(receive(&bad_ip), Ok(Err(())));

        // Bad TCP checksum (L4I + L4E) and bad UDP checksum (UDPCS + L4E) drop cleanly.
        let bad_tcp = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_STAT_IPCS | RXD_STAT_L4I | RXD_ERR_L4E);
        assert!(bad_tcp.has_error());
        assert!(!bad_tcp.l4_csum_ok());
        assert_eq!(receive(&bad_tcp), Ok(Err(())));

        let bad_udp = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_STAT_IPCS | RXD_STAT_UDPCS | RXD_ERR_L4E);
        assert!(bad_udp.has_error());
        assert!(!bad_udp.l4_csum_ok());
        assert_eq!(receive(&bad_udp), Ok(Err(())));

        // Per Foxville §7.1.5.2, IPE is irrelevant when IPCS==0, and L4E is irrelevant when L4I==0 && UDPCS==0.
        let non_ip_stale_ipe = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_ERR_IPE);
        assert!(!non_ip_stale_ipe.has_error());
        assert_eq!(receive(&non_ip_stale_ipe), Ok(Ok(128)));

        let unverified_l4_stale_l4e = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_STAT_IPCS | RXD_ERR_L4E);
        assert!(!unverified_l4_stale_l4e.has_error());
        assert_eq!(receive(&unverified_l4_stale_l4e), Ok(Ok(128)));

        // RXE always drops regardless of IPCS/L4I.
        let rxe = mk(RXD_STAT_DD | RXD_STAT_EOP | RXD_ERR_RXE);
        assert!(rxe.has_error());
        assert_eq!(receive(&rxe), Ok(Err(())));
    }

    #[test]
    fn tx_plain_checksum_and_tso_descriptors_and_wraparound() {
        let mut tx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();

        // Advance tail to RING - 1 (1023) so a 2-descriptor offload pair wraps across 1023 -> 0!
        let last_slot = RING - 1;
        for i in 0..last_slot as u32 {
            assert_eq!(tx.add_tx(0x3000_0000 + u64::from(i) * 64, 64, i, u64::from(i)), Ok(true));
            hw_complete_tx(tx.mem(), i as usize, TXD_STAT_DD);
            let d = tx.pop_tx().unwrap().unwrap();
            assert_eq!(d.ticket, i);
            assert_eq!(transmit(&d), Ok(()));
        }
        assert_eq!(tx.tail, last_slot);
        assert_eq!(tx.next, last_slot);

        // Test TSO wrapping last_slot (1023) -> 0!
        let tso = TxOffload {
            checksum_start: 34,  // 14 Eth + 20 IPv4
            checksum_offset: 16, // TCP checksum
            segmentation: true,
            ipv6: false,
            header_bytes: 66, // 14 + 20 + 32 (TCP with options)
            mss: 1448,
        };
        assert_eq!(tx.add_tx_offload(0x4000_0000, 16000, tso, 900, 12345), Ok(true));
        assert_eq!(tx.next, last_slot);
        assert_eq!(tx.tail, 1);
        assert_eq!(tx.holding(), 2);
        assert_eq!(tx.oldest(), Some(12345));

        // Verify Context descriptor at slot 1023.
        let c_vlan_macip = tx.mem().read32(last_slot * DESC);
        let c_tucmd = tx.mem().read32(last_slot * DESC + 8);
        let c_mss_l4 = tx.mem().read32(last_slot * DESC + 12);
        assert_eq!(c_vlan_macip & 0x1FF, 20, "IPLEN = 20");
        assert_eq!((c_vlan_macip >> TXD_MACLEN_SHIFT) & 0x7F, 14, "MACLEN = 14");
        assert_eq!(c_tucmd, TXD_DTYP_CTXT | TXD_DCMD_DEXT | TXD_TUCMD_IPV4 | TXD_TUCMD_L4T_TCP);
        assert_eq!((c_mss_l4 >> TXD_L4LEN_SHIFT) & 0xFF, 32, "L4LEN = 66 - 34 = 32");
        assert_eq!(c_mss_l4 >> TXD_MSS_SHIFT, 1448, "MSS = 1448");

        // Verify Data descriptor at slot 0.
        assert_eq!(tx.mem().read64(0), 0x4000_0000);
        let d_cmd = tx.mem().read32(8);
        let d_olinfo = tx.mem().read32(12);
        assert_eq!(d_cmd, 16000 | TXD_DTYP_DATA | TXD_DCMD_DEXT | TXD_DCMD_EOP | TXD_DCMD_IFCS | TXD_DCMD_RS | TXD_DCMD_TSE);
        assert_eq!(d_olinfo & TXD_STAT_DD, 0);
        assert_eq!(d_olinfo & (TXD_POPTS_IXSM | TXD_POPTS_TXSM), TXD_POPTS_IXSM | TXD_POPTS_TXSM);
        assert_eq!(d_olinfo >> TXD_PAYLEN_SHIFT, 16000 - 66);

        // Enqueue a UDP/IPv4 checksum-only offload at slots 1 & 2, and a plain frame at slot 3.
        let udp_csum = TxOffload { checksum_start: 34, checksum_offset: 6, segmentation: false, ipv6: false, header_bytes: 0, mss: 0 };
        assert_eq!(tx.add_tx_offload(0x5000_0000, 512, udp_csum, 901, 12346), Ok(true));
        assert_eq!(tx.add_tx(0x6000_0000, 60, 902, 12347), Ok(true));

        // Verify UDP context descriptor (IPv4=1, TCP=0) and data descriptor (TSE=0, IXSM=0, TXSM=1, PAYLEN=512).
        assert_eq!(tx.mem().read32(DESC + 8), TXD_DTYP_CTXT | TXD_DCMD_DEXT | TXD_TUCMD_IPV4);
        assert_eq!(tx.mem().read32(2 * DESC + 12), TXD_POPTS_TXSM | (512 << TXD_PAYLEN_SHIFT));

        // Hostile out-of-order TX check: mark slot 2 (ticket 901) done while slot 0 (ticket 900) is not done!
        hw_complete_tx(tx.mem(), 2, TXD_STAT_DD);
        assert_eq!(tx.pop_tx(), Err(Broken::OutOfOrder));

        // Complete slot 0, then all three pop cleanly in FIFO order.
        hw_complete_tx(tx.mem(), 0, TXD_STAT_DD);
        hw_complete_tx(tx.mem(), 3, TXD_STAT_DD);
        assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, 900);
        assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, 901);
        assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, 902);
        assert!(tx.is_empty());

        // Invalid transmits rejected without consuming slots.
        assert_eq!(tx.add_tx(0x1000, 0, 1, 0), Err(Broken::InvalidTransmit));
        assert_eq!(tx.add_tx(0x1000, 70000, 1, 0), Err(Broken::InvalidTransmit));
        assert_eq!(tx.add_tx_offload(0x1000, 60, TxOffload { mss: 0, ..tso }, 1, 0), Err(Broken::InvalidTransmit));
        assert!(tx.is_empty());
    }

    #[test]
    fn tx_context_descriptor_cache_hit_miss_and_reset() {
        let mut tx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();
        assert_eq!(tx.last_ctx(), None);

        let tcp_tso = TxOffload { checksum_start: 34, checksum_offset: 16, segmentation: true, ipv6: false, header_bytes: 54, mss: 1460 };
        let udp_csum = TxOffload { checksum_start: 34, checksum_offset: 6, segmentation: false, ipv6: false, header_bytes: 0, mss: 0 };

        // 1. Cold cache -> miss -> emits Context (slot 0) + Data (slot 1) = 2 descriptors.
        assert_eq!(tx.add_tx_offload(0x1000, 4096, tcp_tso, 1, 10), Ok(true));
        assert_eq!(tx.holding(), 2);
        assert_eq!(tx.tail, 2);
        assert_eq!(tx.last_ctx(), Some(tcp_tso));
        assert_eq!(tx.mem().read32(8) & (0xF << 20), TXD_DTYP_CTXT);
        assert_eq!(tx.mem().read32(DESC + 8) & (0xF << 20), TXD_DTYP_DATA);

        // 2. Identical TxOffload -> cache HIT -> emits Data only (slot 2) = 1 descriptor!
        assert_eq!(tx.add_tx_offload(0x2000, 8192, tcp_tso, 2, 20), Ok(true));
        assert_eq!(tx.holding(), 3);
        assert_eq!(tx.tail, 3);
        assert_eq!(tx.mem().read64(2 * DESC), 0x2000);
        assert_eq!(tx.mem().read32(2 * DESC + 8) & (0xF << 20), TXD_DTYP_DATA);
        assert_eq!(tx.mem().read32(2 * DESC + 12) >> TXD_PAYLEN_SHIFT, 8192 - 54);

        // 3. Interleaved plain TX (slot 3) preserves cached context.
        assert_eq!(tx.add_tx(0x3000, 64, 3, 30), Ok(true));
        assert_eq!(tx.holding(), 4);
        assert_eq!(tx.last_ctx(), Some(tcp_tso));

        // 4. Another matching TSO -> still a cache HIT -> 1 descriptor (slot 4).
        assert_eq!(tx.add_tx_offload(0x4000, 3000, tcp_tso, 4, 40), Ok(true));
        assert_eq!(tx.holding(), 5);

        // 5. Invalid offload rejected without perturbing cached context or ring.
        assert_eq!(tx.add_tx_offload(0x5000, 60, TxOffload { mss: 0, ..tcp_tso }, 99, 99), Err(Broken::InvalidTransmit));
        assert_eq!(tx.holding(), 5);
        assert_eq!(tx.last_ctx(), Some(tcp_tso));

        // 6. Different offload -> cache MISS -> 2 descriptors (slots 5 & 6).
        assert_eq!(tx.add_tx_offload(0x6000, 512, udp_csum, 5, 50), Ok(true));
        assert_eq!(tx.holding(), 7);
        assert_eq!(tx.last_ctx(), Some(udp_csum));
        assert_eq!(tx.mem().read32(5 * DESC + 8) & (0xF << 20), TXD_DTYP_CTXT);
        assert_eq!(tx.mem().read32(6 * DESC + 8) & (0xF << 20), TXD_DTYP_DATA);

        // Complete all 5 requests in FIFO order (data slots 1, 2, 3, 4, 6).
        for (slot, expected_ticket) in [(1, 1), (2, 2), (3, 3), (4, 4), (6, 5)] {
            hw_complete_tx(tx.mem(), slot, TXD_STAT_DD);
            let done = tx.pop_tx().unwrap().unwrap();
            assert_eq!(done.ticket, expected_ticket);
        }
        assert!(tx.is_empty());
        assert_eq!(tx.last_ctx(), Some(udp_csum));

        // 7. Ring with 1 slot remaining accepts a cache HIT (1 slot) and rejects a MISS (2 slots) without clobbering cache.
        for i in 0..(RING - 2) as u32 {
            assert_eq!(tx.add_tx(0x7000, 64, 100 + i, u64::from(i)), Ok(true));
        }
        assert_eq!(tx.add_tx_offload(0x8000, 4096, tcp_tso, 900, 900), Ok(false));
        assert_eq!(tx.last_ctx(), Some(udp_csum));
        assert_eq!(tx.add_tx_offload(0x8000, 256, udp_csum, 901, 901), Ok(true));
        assert!(tx.is_full());

        // 8. drain() resets cached context to None so next offload emits a fresh Context descriptor.
        tx.drain(|_| {});
        assert_eq!(tx.last_ctx(), None);
        assert_eq!(tx.add_tx_offload(0x9000, 256, udp_csum, 902, 902), Ok(true));
        assert_eq!(tx.holding(), 2, "must emit Context + Data after drain()");

        // 9. Context cache HIT across 1023 -> 0 wraparound and bounds rejection for iplen/l4len.
        tx.drain(|_| {});
        // Prime context at slot 0 (ctx) + slot 1 (data), then advance to tail = 1023.
        assert_eq!(tx.add_tx_offload(0xA000, 2048, tcp_tso, 1, 1), Ok(true));
        hw_complete_tx(tx.mem(), 1, TXD_STAT_DD);
        assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, 1);
        for i in 2..(RING - 1) as u32 {
            assert_eq!(tx.add_tx(0xA000, 64, i, u64::from(i)), Ok(true));
            hw_complete_tx(tx.mem(), i as usize, TXD_STAT_DD);
            assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, i);
        }
        assert_eq!(tx.tail, RING - 1);
        assert_eq!(tx.last_ctx(), Some(tcp_tso));
        // Cache HIT at slot 1023 -> 1 data descriptor at 1023, tail wraps to 0!
        assert_eq!(tx.add_tx_offload(0xB000, 4096, tcp_tso, 2000, 2000), Ok(true));
        assert_eq!(tx.tail, 0);
        assert_eq!(tx.holding(), 1);
        assert_eq!(tx.mem().read32((RING - 1) * DESC + 8) & (0xF << 20), TXD_DTYP_DATA);
        // Second cache HIT at slot 0 -> 1 data descriptor at 0, tail = 1!
        assert_eq!(tx.add_tx_offload(0xC000, 3000, tcp_tso, 2001, 2001), Ok(true));
        assert_eq!(tx.tail, 1);
        assert_eq!(tx.holding(), 2);
        hw_complete_tx(tx.mem(), RING - 1, TXD_STAT_DD);
        hw_complete_tx(tx.mem(), 0, TXD_STAT_DD);
        assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, 2000);
        assert_eq!(tx.pop_tx().unwrap().unwrap().ticket, 2001);
        assert!(tx.is_empty());

        // Oversized iplen (> 511) and oversized/undersized TSO l4len rejected cleanly.
        let huge_ip =
            TxOffload { checksum_start: 14 + 512, checksum_offset: 16, segmentation: false, ipv6: false, header_bytes: 0, mss: 0 };
        assert_eq!(tx.add_tx_offload(0xD000, 1024, huge_ip, 3000, 3000), Err(Broken::InvalidTransmit));
        let huge_l4 =
            TxOffload { checksum_start: 34, checksum_offset: 16, segmentation: true, ipv6: false, header_bytes: 34 + 256, mss: 1460 };
        assert_eq!(tx.add_tx_offload(0xD000, 2048, huge_l4, 3001, 3001), Err(Broken::InvalidTransmit));
        let tiny_l4 = TxOffload { checksum_start: 38, checksum_offset: 16, segmentation: true, ipv6: false, header_bytes: 54, mss: 1460 };
        assert_eq!(tx.add_tx_offload(0xD000, 2048, tiny_l4, 3002, 3002), Err(Broken::InvalidTransmit));
        // IPv6 TSO6 encodes IPV4=0 and POPTS=TXSM only (no IXSM).
        let tso6 = TxOffload { checksum_start: 54, checksum_offset: 16, segmentation: true, ipv6: true, header_bytes: 86, mss: 1428 };
        let ctx_slot = tx.tail;
        assert_eq!(tx.add_tx_offload(0xE000, 16000, tso6, 3003, 3003), Ok(true));
        let data_slot = (ctx_slot + 1) % RING;
        assert_eq!(tx.mem().read32(ctx_slot * DESC + 8), TXD_DTYP_CTXT | TXD_DCMD_DEXT | TXD_TUCMD_L4T_TCP);
        assert_eq!(tx.mem().read32(data_slot * DESC + 12) & (TXD_POPTS_IXSM | TXD_POPTS_TXSM), TXD_POPTS_TXSM);
    }

    #[test]
    fn tx_ring_full_backpressure_and_drain_on_link_down() {
        let mut tx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();
        // Fill RING - 2 = 1022 descriptors, leaving 1 free slot (insufficient for 2-desc offload miss, sufficient for 1 plain).
        let almost_full = (RING - 2) as u32;
        for i in 0..almost_full {
            assert_eq!(tx.add_tx(0x1000, 64, i, u64::from(i) * 10), Ok(true));
        }
        let csum = TxOffload { checksum_start: 34, checksum_offset: 16, segmentation: false, ipv6: false, header_bytes: 0, mss: 0 };
        assert_eq!(tx.add_tx_offload(0x2000, 128, csum, 999, 9999), Ok(false));
        assert_eq!(tx.add_tx(0x2000, 64, almost_full, u64::from(almost_full) * 10), Ok(true));
        assert!(tx.is_full());
        assert_eq!(tx.add_tx(0x2000, 64, almost_full + 1, u64::from(almost_full + 1) * 10), Ok(false));

        // Link goes down: drain reclaims every held ticket oldest-first and resets ring.
        let mut drained = Vec::new();
        tx.drain(|t| drained.push(t));
        assert_eq!(drained.len(), RING - 1);
        assert_eq!(drained[0], 0);
        assert_eq!(drained[RING - 2], almost_full);
        assert!(tx.is_empty());
        assert_eq!(tx.next, 0);
        assert_eq!(tx.tail, 0);
        assert!(!tx.added);
        assert_eq!(tx.last_ctx(), None);
    }

    #[test]
    fn seeded_dst_simulates_batched_io_link_flaps_and_hostile_corruption() {
        // Deterministic xorshift64 PRNG (zero external deps).
        let mut rng = 0x225F_0A1B_C3D4_E5F6u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let regs = MockRegs::new();
        regs.write32(STATUS, STATUS_LU | STATUS_FD | STATUS_SPEED_1000 | STATUS_SPEED_2500);
        let mut rx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();
        let mut tx: Ring<u32, MockMem> = Ring::over(MockMem::new(RING * DESC)).unwrap();

        let mut next_rx_id = 1u32;
        let mut next_tx_id = 1u32;
        let mut rx_completed = 0usize;
        let mut tx_completed = 0usize;
        let mut tx_dropped = 0usize;
        let mut link_up = decode_link(regs.read32(STATUS)).unwrap().up;
        assert!(link_up);
        assert_eq!(decode_link(regs.read32(STATUS)).unwrap().speed, LinkSpeed::Mbps2500);

        for tick in 0..800u64 {
            // Link flap transitions across 2.5G -> Down -> 1G -> 100M -> 2.5G.
            if tick == 150 {
                regs.write32(STATUS, 0);
            } else if tick == 180 {
                regs.write32(STATUS, STATUS_LU | STATUS_FD | STATUS_SPEED_1000);
            } else if tick == 300 {
                regs.write32(STATUS, 0);
            } else if tick == 320 {
                regs.write32(STATUS, STATUS_LU | STATUS_FD | STATUS_SPEED_1000 | STATUS_SPEED_2500);
            }
            let st = decode_link(regs.read32(STATUS)).unwrap();
            if st.up != link_up {
                link_up = st.up;
                if !link_up {
                    tx.drain(|_| tx_dropped += 1);
                }
            }

            // Enqueue a random batch of RX buffers.
            let rx_add = (next_u64() % 12) as usize;
            for _ in 0..rx_add {
                if rx.add_rx(0x8000_0000 + u64::from(next_rx_id) * 2048, next_rx_id, tick) {
                    next_rx_id += 1;
                }
            }

            // Enqueue mixed plain / checksum / TSO TX frames when link is up.
            if link_up {
                let tx_add = (next_u64() % 10) as usize;
                for _ in 0..tx_add {
                    let kind = next_u64() % 3;
                    let added = match kind {
                        0 => tx.add_tx(0x9000_0000, 64 + (next_u64() % 1450) as u32, next_tx_id, tick).unwrap(),
                        1 => {
                            let off = TxOffload {
                                checksum_start: 34,
                                checksum_offset: if next_u64() & 1 == 0 { 16 } else { 6 },
                                segmentation: false,
                                ipv6: false,
                                header_bytes: 0,
                                mss: 0,
                            };
                            tx.add_tx_offload(0x9100_0000, 128 + (next_u64() % 1300) as u32, off, next_tx_id, tick).unwrap()
                        }
                        _ => {
                            let off = TxOffload {
                                checksum_start: 34,
                                checksum_offset: 16,
                                segmentation: true,
                                ipv6: false,
                                header_bytes: 54,
                                mss: 1460,
                            };
                            tx.add_tx_offload(0x9200_0000, 2000 + (next_u64() % 16000) as u32, off, next_tx_id, tick).unwrap()
                        }
                    };
                    if added {
                        next_tx_id += 1;
                    }
                }
            }

            // Simulated hardware completes a random prefix of held RX & TX descriptors.
            let rx_done_n = (next_u64() % 16) as usize;
            let mut idx = rx.next;
            for _ in 0..rx_done_n.min(rx.holding()) {
                let len = HEADER as u16 + (next_u64() % (RECEIVE_BYTES - HEADER) as u64) as u16;
                let err = if next_u64() % 31 == 0 { RXD_ERR_RXE } else { 0 };
                hw_complete_rx(rx.mem(), idx, 0, next_u64() as u32, RXD_STAT_DD | RXD_STAT_EOP | err, len, 0);
                idx = (idx + 1) % RING;
            }
            while let Some(d) = rx.pop_rx().unwrap() {
                let res = receive(&d).unwrap();
                if d.has_error() {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
                rx_completed += 1;
            }

            let tx_done_n = (next_u64() % 16) as usize;
            let mut cursor = tx.next;
            let mut completed_here = 0;
            while completed_here < tx_done_n {
                let Some(data_idx) = tx.next_data_slot(cursor) else { break };
                hw_complete_tx(tx.mem(), data_idx, TXD_STAT_DD);
                cursor = (data_idx + 1) % RING;
                completed_here += 1;
            }
            while let Some(d) = tx.pop_tx().unwrap() {
                transmit(&d).unwrap();
                tx_completed += 1;
            }
        }

        assert!(rx_completed > 1000, "exercised >1000 RX completions across ring wraps");
        assert!(tx_completed > 500, "exercised >500 TX completions across ring wraps");
        assert!(tx_dropped > 0, "exercised TX drain on link-down");

        // Final hostile corruption injection: missing EOP on next RX completion caught immediately.
        assert!(rx.add_rx(0xA000_0000, 99999, 501));
        hw_complete_rx(rx.mem(), rx.next, 0, 0, RXD_STAT_DD, 1500, 0);
        let hostile = rx.pop_rx().unwrap().unwrap();
        assert_eq!(receive(&hostile), Err(Broken::Continues));
    }
}
