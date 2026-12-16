//! xHCI 1.2 registers, capabilities, USBLEGSUP/Protocol walker, PORTSC helpers,
//! route-string math, and 32-byte / 64-byte Slot & Endpoint Context encoders.
#![forbid(unsafe_code)]

// ---------------------------------------------------------------------------
// Capability Registers (xHCI 1.2 §5.3)
// ---------------------------------------------------------------------------

pub const CAP_CAPLENGTH: usize = 0x00;
pub const CAP_HCSPARAMS1: usize = 0x04;
pub const CAP_HCSPARAMS2: usize = 0x08;
pub const CAP_HCCPARAMS1: usize = 0x10;
pub const CAP_DBOFF: usize = 0x14;
pub const CAP_RTSOFF: usize = 0x18;

// ---------------------------------------------------------------------------
// Operational Registers (xHCI 1.2 §5.4)
// ---------------------------------------------------------------------------

pub const OP_USBCMD: usize = 0x00;
pub const OP_USBSTS: usize = 0x04;
pub const OP_PAGESIZE: usize = 0x08;
pub const OP_DNCTRL: usize = 0x14;
pub const OP_CRCR: usize = 0x18;
pub const OP_DCBAAP: usize = 0x30;
pub const OP_CONFIG: usize = 0x38;
pub const OP_PORTS_BASE: usize = 0x400;
pub const OP_PORT_STRIDE: usize = 0x10;

pub const USBCMD_RS: u32 = 1 << 0;
pub const USBCMD_HCRST: u32 = 1 << 1;
pub const USBCMD_INTE: u32 = 1 << 2;
pub const USBCMD_HSEE: u32 = 1 << 3;

pub const USBSTS_HCH: u32 = 1 << 0;
pub const USBSTS_HSE: u32 = 1 << 2;
pub const USBSTS_EINT: u32 = 1 << 3;
pub const USBSTS_PCD: u32 = 1 << 4;
pub const USBSTS_CNR: u32 = 1 << 11;
pub const USBSTS_HCE: u32 = 1 << 12;

/// Command Ring Control Register: Ring Cycle State (RCS).
pub const CRCR_RCS: u64 = 1 << 0;

// ---------------------------------------------------------------------------
// Port Status and Control Register — PORTSC (xHCI 1.2 §5.4.8)
// ---------------------------------------------------------------------------

pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_CSC: u32 = 1 << 17;
pub const PORTSC_PEC: u32 = 1 << 18;
pub const PORTSC_WRC: u32 = 1 << 19;
pub const PORTSC_OCC: u32 = 1 << 20;
pub const PORTSC_PRC: u32 = 1 << 21;
pub const PORTSC_PLC: u32 = 1 << 22;
pub const PORTSC_CEC: u32 = 1 << 23;
pub const PORTSC_WPR: u32 = 1 << 31;

/// All RW1C status-change bits in PORTSC.
pub const PORTSC_CHANGE_BITS: u32 = PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;

/// Bits preserved across read-modify-write PORTSC updates:
/// - PP (bit 9): Port Power
/// - PIC (bits 15:14): Port Indicator Control
/// - WCE / WDE / WOE (bits 27:25): Wake enable bits
///
/// Explicitly excludes RW1CS `PED` (bit 1), `PR` (bit 4), `LWS` (bit 16),
/// `WPR` (bit 31), and all RW1C change bits so writing back never disables a
/// port or drops an unacknowledged change event.
pub const PORTSC_PRESERVE: u32 = PORTSC_PP | (0x3 << 14) | (1 << 25) | (1 << 26) | (1 << 27);

/// Port Link State (PLS, PORTSC bits 8:5) values.
pub const PLS_U0: u8 = 0;
pub const PLS_RX_DETECT: u8 = 5;
pub const PLS_INACTIVE: u8 = 6;
pub const PLS_COMPLIANCE: u8 = 10;

// ---------------------------------------------------------------------------
// Runtime Registers & Interrupter 0 (xHCI 1.2 §5.5)
// ---------------------------------------------------------------------------

pub const RT_INTR0_BASE: usize = 0x20;
pub const INTR_IMAN: usize = 0x00;
pub const INTR_IMOD: usize = 0x04;
pub const INTR_ERSTSZ: usize = 0x08;
pub const INTR_ERSTBA: usize = 0x10;
pub const INTR_ERDP: usize = 0x18;

pub const IMAN_IP: u32 = 1 << 0;
pub const IMAN_IE: u32 = 1 << 1;

/// Interrupter Moderation Interval = 400 (400 * 250 ns = 100 us), counter = 0.
pub const INTR_IMOD_DEFAULT: u32 = 400;

/// Event Ring Dequeue Pointer: Event Handler Busy (RW1C).
pub const ERDP_EHB: u64 = 1 << 3;

// ---------------------------------------------------------------------------
// Extended Capabilities (xHCI 1.2 §7)
// ---------------------------------------------------------------------------

pub const EXT_CAP_LEGACY: u8 = 1;
pub const EXT_CAP_PROTOCOL: u8 = 2;

pub const USBLEGSUP_BIOS_OWNED: u32 = 1 << 16;
pub const USBLEGSUP_OS_OWNED: u32 = 1 << 24;
pub const USBLEGCTLSTS_SMI_ENABLES: u32 = (1 << 0) | (1 << 4) | (1 << 13) | (1 << 14) | (1 << 15);
pub const USBLEGCTLSTS_RW1C_STATUS: u32 = (1 << 29) | (1 << 30) | (1 << 31);

// ---------------------------------------------------------------------------
// Endpoint Context & Slot Context Constants (xHCI 1.2 §6.2.2 & §6.2.3)
// ---------------------------------------------------------------------------

pub const EP_TYPE_ISOCH_OUT: u8 = 1;
pub const EP_TYPE_CONTROL: u8 = 4;
pub const EP_TYPE_ISOCH_IN: u8 = 5;
pub const EP_TYPE_INTERRUPT_IN: u8 = 7;

/// Slot Context DW0 bit 25: Multi-TT (MTT).
pub const SLOT_DW0_MTT: u32 = 1 << 25;
/// Slot Context DW0 bit 26: Hub.
pub const SLOT_DW0_HUB: u32 = 1 << 26;

/// Maximum USB hub tier depth encoded in the 20-bit Route String (5 nibbles).
pub const MAX_HUB_DEPTH: u8 = 5;

/// Standard xHCI Port Speed ID Values (PSIV, xHCI 1.2 §7.2.2.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbSpeed {
    Full = 1,
    Low = 2,
    High = 3,
    Super = 4,
    SuperPlus = 5,
}

impl UsbSpeed {
    pub const fn from_portsc(portsc: u32) -> Option<Self> {
        match (portsc >> 10) & 0xF {
            1 => Some(Self::Full),
            2 => Some(Self::Low),
            3 => Some(Self::High),
            4 => Some(Self::Super),
            5 => Some(Self::SuperPlus),
            _ => None,
        }
    }

    pub const fn default_ep0_mps(self) -> u16 {
        match self {
            Self::Low | Self::Full => 8,
            Self::High => 64,
            Self::Super | Self::SuperPlus => 512,
        }
    }

    pub const fn is_superspeed(self) -> bool {
        matches!(self, Self::Super | Self::SuperPlus)
    }

    /// Whether a device at this speed requires a High-Speed Hub Transaction
    /// Translator (TT) when connected downstream of a High-Speed hub.
    pub const fn needs_split_tt(self) -> bool {
        matches!(self, Self::Low | Self::Full)
    }
}

/// Extract the 10-bit `Max Scratchpad Buffers` count from `HCSPARAMS2` (xHCI 1.2 §5.3.4):
/// - Bits 25:21 = `Max Scratchpad Buffers Hi` (bits 9:5)
/// - Bits 31:27 = `Max Scratchpad Buffers Lo` (bits 4:0)
///
/// Range: `0..=1023`.
pub const fn hcsparams2_max_scratchpads(hcs2: u32) -> u16 {
    let hi = (hcs2 >> 21) & 0x1F;
    let lo = (hcs2 >> 27) & 0x1F;
    ((hi << 5) | lo) as u16
}

/// Decoded and BAR-bounds-checked xHCI Capability Registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapParams {
    pub cap_length: usize,
    pub hci_version: u16,
    pub max_slots: u8,
    pub max_ports: u8,
    pub max_scratchpad_bufs: u16,
    pub context_64: bool,
    pub xecp_offset: usize,
    pub dboff: usize,
    pub rtsoff: usize,
}

impl CapParams {
    pub fn parse(caplen_ver: u32, hcs1: u32, hcs2: u32, hcc1: u32, dboff_raw: u32, rtsoff_raw: u32, bar_len: usize) -> Option<Self> {
        let cap_length = (caplen_ver & 0xFF) as usize;
        let hci_version = (caplen_ver >> 16) as u16;
        let max_slots = (hcs1 & 0xFF) as u8;
        let max_ports = ((hcs1 >> 24) & 0xFF) as u8;

        if cap_length < 0x20 || cap_length >= bar_len || !cap_length.is_multiple_of(4) || max_slots == 0 || max_ports == 0 {
            return None;
        }

        let max_scratchpad_bufs = hcsparams2_max_scratchpads(hcs2);
        let context_64 = (hcc1 & (1 << 2)) != 0;
        let xecp_offset = (((hcc1 >> 16) & 0xFFFF) as usize) << 2;
        let dboff = (dboff_raw & !0x3) as usize;
        let rtsoff = (rtsoff_raw & !0x1F) as usize;

        let op_end = cap_length.checked_add(OP_PORTS_BASE)?.checked_add((max_ports as usize) * OP_PORT_STRIDE)?;
        let rt_end = rtsoff.checked_add(RT_INTR0_BASE + 0x20)?;
        let db_end = dboff.checked_add((max_slots as usize + 1) * 4)?;

        if op_end > bar_len || rt_end > bar_len || db_end > bar_len {
            return None;
        }

        Some(Self { cap_length, hci_version, max_slots, max_ports, max_scratchpad_bufs, context_64, xecp_offset, dboff, rtsoff })
    }

    pub const fn ctx_size(&self) -> usize {
        if self.context_64 { 64 } else { 32 }
    }

    pub const fn op(&self, reg: usize) -> usize {
        self.cap_length + reg
    }

    pub const fn portsc(&self, port_idx: usize) -> usize {
        self.cap_length + OP_PORTS_BASE + port_idx * OP_PORT_STRIDE
    }

    pub const fn intr0(&self, reg: usize) -> usize {
        self.rtsoff + RT_INTR0_BASE + reg
    }

    pub const fn doorbell(&self, slot_id: u8) -> usize {
        self.dboff + (slot_id as usize) * 4
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtCap {
    pub id: u8,
    pub offset: usize,
    pub header: u32,
}

/// Bounded, bounds-checked walker over the xHCI Extended Capabilities list.
pub fn walk_ext_caps(start_offset: usize, bar_len: usize, mut read32: impl FnMut(usize) -> u32, mut visit: impl FnMut(ExtCap)) {
    let mut off = start_offset;
    for _ in 0..64 {
        if off == 0 || !off.is_multiple_of(4) || off.checked_add(4).is_none_or(|e| e > bar_len) {
            break;
        }
        let hdr = read32(off);
        if hdr == 0 || hdr == u32::MAX {
            break;
        }
        visit(ExtCap { id: (hdr & 0xFF) as u8, offset: off, header: hdr });
        let next_dwords = ((hdr >> 8) & 0xFF) as usize;
        if next_dwords == 0 {
            break;
        }
        let Some(next) = off.checked_add(next_dwords << 2) else {
            break;
        };
        if next <= off {
            break;
        }
        off = next;
    }
}

/// Parse an xHCI Supported Protocol Capability (ID = 2) into `(major_rev, first_port_1based, count)`.
pub const fn parse_protocol_cap(hdr: u32, dw2: u32) -> Option<(u8, u8, u8)> {
    let major = ((hdr >> 24) & 0xFF) as u8;
    let first = (dw2 & 0xFF) as u8;
    let count = ((dw2 >> 8) & 0xFF) as u8;
    if first >= 1 && count > 0 { Some((major, first, count)) } else { None }
}

pub const fn portsc_clear_changes(portsc: u32, change_bits: u32) -> u32 {
    (portsc & PORTSC_PRESERVE) | (change_bits & PORTSC_CHANGE_BITS)
}

pub const fn portsc_start_reset(portsc: u32) -> u32 {
    (portsc & PORTSC_PRESERVE) | PORTSC_PR
}

pub const fn portsc_start_warm_reset(portsc: u32) -> u32 {
    (portsc & PORTSC_PRESERVE) | PORTSC_WPR
}

pub const fn portsc_power_on(portsc: u32) -> u32 {
    (portsc & PORTSC_PRESERVE) | PORTSC_PP
}

pub const fn portsc_needs_warm_reset(portsc: u32, is_usb3: bool) -> bool {
    let pls = ((portsc >> 5) & 0xF) as u8;
    is_usb3 && matches!(pls, PLS_INACTIVE | PLS_COMPLIANCE)
}

pub const fn usblegctlsts_disable_smi(cur: u32) -> u32 {
    (cur & !USBLEGCTLSTS_SMI_ENABLES) | USBLEGCTLSTS_RW1C_STATUS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortAction {
    Ignore,
    WarmReset,
    Reset,
    Enumerate(UsbSpeed),
}

/// Classify the initial action for a root hub port from its `PORTSC` register.
pub const fn classify_root_port(portsc: u32, is_usb3: bool) -> PortAction {
    if portsc_needs_warm_reset(portsc, is_usb3) {
        return PortAction::WarmReset;
    }
    if portsc & PORTSC_CCS == 0 {
        return PortAction::Ignore;
    }
    if let Some(speed) = UsbSpeed::from_portsc(portsc)
        && speed.is_superspeed()
        && portsc & PORTSC_PED != 0
    {
        return PortAction::Enumerate(speed);
    }
    PortAction::Reset
}

/// Convert USB endpoint `bInterval` to xHCI Endpoint Context `Interval` (`125 us * 2^interval`).
///
/// Per xHCI 1.2 §6.2.3.6:
/// - Low/Full-Speed Interrupt: `bInterval` is in 1 ms frames (1..=255), converted to
///   `floor(log2(bInterval * 8))` clamped to `3..=10` (1 ms..128 ms).
/// - High/Super-Speed Interrupt: `bInterval` is `1..=16`, converted to `bInterval - 1` (`0..=15`).
pub const fn xhci_interrupt_interval(speed: UsbSpeed, b_interval: u8) -> u8 {
    match speed {
        UsbSpeed::Low | UsbSpeed::Full => {
            let frames = if b_interval == 0 { 8 } else { b_interval as u32 };
            let microframes = frames * 8;
            let exp = 31u32.saturating_sub(microframes.leading_zeros());
            if exp < 3 {
                3
            } else if exp > 10 {
                10
            } else {
                exp as u8
            }
        }
        UsbSpeed::High | UsbSpeed::Super | UsbSpeed::SuperPlus => {
            let clamped = if b_interval == 0 {
                1
            } else if b_interval > 16 {
                16
            } else {
                b_interval
            };
            clamped - 1
        }
    }
}

/// Map a USB endpoint address (`bEndpointAddress`) to its xHCI Device Context Index (DCI `1..=31`).
pub const fn endpoint_dci(ep_addr: u8) -> Option<u8> {
    let num = ep_addr & 0x0F;
    if num == 0 {
        return Some(1);
    }
    let dir_in = (ep_addr & 0x80) != 0;
    let dci = num * 2 + if dir_in { 1 } else { 0 };
    if dci <= 31 { Some(dci) } else { None }
}

pub const fn output_ctx_offset(ctx_size: usize, dci: u8) -> usize {
    (dci as usize) * ctx_size
}

pub const fn input_ctx_offset(ctx_size: usize, dci: u8) -> usize {
    (1 + dci as usize) * ctx_size
}

/// Extend an xHCI 20-bit Route String for a downstream device on `port` (1-based)
/// at tier `hub_depth` (`1..=5`, where `1` is directly downstream of a root-attached hub).
///
/// Per xHCI 1.2 §6.2.2, port numbers > 15 saturate to 15.
pub const fn extend_route_string(parent_route: u32, hub_depth: u8, port: u8) -> Option<u32> {
    if hub_depth == 0 || hub_depth > MAX_HUB_DEPTH || port == 0 {
        return None;
    }
    let nibble = if port > 15 { 15u32 } else { port as u32 };
    let shift = 4 * (hub_depth - 1);
    Some((parent_route & 0xF_FFFF) | (nibble << shift))
}

/// Encode an initial xHCI Slot Context (DW0..DW3) for `Address Device` (xHCI 1.2 §6.2.2).
///
/// Transaction Translator (TT) fields (`TT Hub Slot ID`, `TT Port Number`, and `MTT`)
/// are populated ONLY when `speed` is Low-Speed or Full-Speed AND `tt_hub_slot != 0`
/// (i.e. connected downstream of a High-Speed USB 2.0 hub). For High-Speed, SuperSpeed,
/// or root-port-attached devices, these fields are guaranteed to be `0` per spec.
pub const fn encode_slot_ctx(route: u32, speed: UsbSpeed, root_port: u8, tt_hub_slot: u8, tt_port: u8, tt_mtt: bool) -> [u32; 4] {
    let use_tt = speed.needs_split_tt() && tt_hub_slot != 0;
    let mtt_bit = if use_tt && tt_mtt { SLOT_DW0_MTT } else { 0 };
    let dw0 = (route & 0xF_FFFF) | ((speed as u32) << 20) | mtt_bit | (1 << 27);
    let dw1 = (root_port as u32) << 16;
    let dw2 = if use_tt { (tt_hub_slot as u32) | ((tt_port as u32) << 8) } else { 0 };
    [dw0, dw1, dw2, 0]
}

/// Update an existing Slot Context (copied from the Output Device Context) with
/// USB Hub fields before issuing `Configure Endpoint` (xHCI 1.2 §6.2.2.2).
///
/// - Sets `Hub = 1` (DW0 bit 26), `Context Entries = max_dci` (DW0 bits 31:27),
///   and `Number of Ports = num_ports` (DW1 bits 31:24).
/// - For High-Speed hubs ONLY: sets `TTT` (DW2 bits 17:16) and `MTT` (DW0 bit 25)
///   when Multi-TT is enabled.
/// - For non-High-Speed hubs (Full-Speed or SuperSpeed): forces `TTT = 0` and
///   preserves any upstream `MTT` bit (which is `0` for SuperSpeed and inherited
///   for a Full-Speed hub behind an MTT High-Speed hub).
pub const fn apply_hub_slot_ctx(slot: &mut [u32; 4], speed: UsbSpeed, num_ports: u8, tt_think_time: u8, mtt: bool, max_dci: u8) {
    let entries = if max_dci == 0 { 1 } else { max_dci & 0x1F };
    let mut dw0 = (slot[0] & !(0x1F << 27)) | SLOT_DW0_HUB | ((entries as u32) << 27);
    if matches!(speed, UsbSpeed::High) {
        if mtt {
            dw0 |= SLOT_DW0_MTT;
        } else {
            dw0 &= !SLOT_DW0_MTT;
        }
    }
    slot[0] = dw0;
    slot[1] = (slot[1] & !(0xFF << 24)) | ((num_ports as u32) << 24);
    let ttt = if matches!(speed, UsbSpeed::High) { ((tt_think_time & 0x3) as u32) << 16 } else { 0 };
    slot[2] = (slot[2] & !(0x3 << 16)) | ttt;
}

/// Convert USB Isochronous endpoint `bInterval` to xHCI Endpoint Context
/// `Interval` (`125 us * 2^interval`, xHCI 1.2 §6.2.3.6 Table 6-12).
///
/// - Full-Speed Isoch: `bInterval` is `1..=16` (`2^(bInterval-1)` ms frames) ->
///   `bInterval + 2` in `3..=18`.
/// - High/Super-Speed Isoch: `bInterval` is `1..=16` (`2^(bInterval-1)` microframes) ->
///   `bInterval - 1` in `0..=15`.
pub const fn xhci_isoch_interval(speed: UsbSpeed, b_interval: u8) -> u8 {
    let clamped = if b_interval == 0 {
        1
    } else if b_interval > 16 {
        16
    } else {
        b_interval
    };
    match speed {
        UsbSpeed::Low | UsbSpeed::Full => clamped + 2,
        UsbSpeed::High | UsbSpeed::Super | UsbSpeed::SuperPlus => clamped - 1,
    }
}

/// Periodic USB microframe bandwidth reservation tracker (bytes per 125 us microframe).
///
/// USB 2.0 High-Speed allows ~80% periodic bandwidth (~6144 B/microframe max;
/// UVC typically uses up to 3072 B/microframe); USB 3.x SuperSpeed allows
/// up to 49,152 B/microframe. Enforcing explicit reservations prevents
/// over-subscribing periodic endpoints on shared host controllers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeriodicBandwidthTracker {
    reserved_b_per_uframe: u32,
}

impl PeriodicBandwidthTracker {
    /// Conservative HS/SS periodic bandwidth cap per 125 us microframe.
    pub const MAX_HS_BYTES_PER_UFRAME: u32 = 4915;
    pub const MAX_SS_BYTES_PER_UFRAME: u32 = 49_152;

    pub const fn new() -> Self {
        Self { reserved_b_per_uframe: 0 }
    }

    pub const fn reserved(&self) -> u32 {
        self.reserved_b_per_uframe
    }

    /// Compute average bytes per 125 us microframe for an ESIT payload and xHCI `interval`.
    pub const fn uframe_cost(bytes_per_interval: u32, xhci_interval: u8) -> u32 {
        let shift = if xhci_interval > 15 { 15 } else { xhci_interval };
        let period_uframes = 1u32 << shift;
        let cost = bytes_per_interval.saturating_add(period_uframes - 1) / period_uframes;
        if cost == 0 && bytes_per_interval > 0 { 1 } else { cost }
    }

    /// Attempt to reserve periodic bandwidth for an endpoint at `speed`.
    pub fn try_reserve(&mut self, speed: UsbSpeed, bytes_per_interval: u32, xhci_interval: u8) -> Option<u32> {
        let cap = if speed.is_superspeed() { Self::MAX_SS_BYTES_PER_UFRAME } else { Self::MAX_HS_BYTES_PER_UFRAME };
        let cost = Self::uframe_cost(bytes_per_interval, xhci_interval);
        let next = self.reserved_b_per_uframe.checked_add(cost)?;
        if next > cap {
            return None;
        }
        self.reserved_b_per_uframe = next;
        Some(cost)
    }

    /// Release a previously reserved microframe bandwidth cost.
    pub fn release(&mut self, cost: u32) {
        self.reserved_b_per_uframe = self.reserved_b_per_uframe.saturating_sub(cost);
    }
}

/// Encode an xHCI Endpoint Context (DW0..DW4) (xHCI 1.2 §6.2.3).
///
/// Per xHCI 1.2 §6.2.3.1, `CErr` MUST be `0` for Isochronous endpoints
/// (`EP_TYPE_ISOCH_IN` / `EP_TYPE_ISOCH_OUT`) and `3` for Control/Interrupt/Bulk.
/// If `bytes_per_interval` is non-zero (e.g., from a SuperSpeed Endpoint Companion
/// Descriptor), it is used directly as `Max ESIT Payload Lo`; otherwise
/// `mps * (max_burst + 1)` is used for periodic endpoints and `0` for control endpoints.
pub const fn encode_ep_ctx(ep_type: u8, mps: u16, max_burst: u8, interval: u8, dq: u64, dcs: bool, bytes_per_interval: u16) -> [u32; 5] {
    let dw0 = (interval as u32) << 16;
    let is_isoch = ep_type == EP_TYPE_ISOCH_IN || ep_type == EP_TYPE_ISOCH_OUT;
    let cerr = if is_isoch { 0u32 } else { 3u32 << 1 };
    let dw1 = cerr | (((ep_type & 0x7) as u32) << 3) | ((max_burst as u32) << 8) | ((mps as u32) << 16);
    let tr_dp = (dq & !0xF) | (dcs as u64);
    let (avg_trb_len, max_esit) = if ep_type == EP_TYPE_CONTROL {
        (8u16, 0u16)
    } else {
        let esit = if bytes_per_interval != 0 { bytes_per_interval } else { mps.saturating_mul((max_burst as u16) + 1) };
        let avg = if is_isoch {
            if esit < 8 { 8 } else { esit }
        } else if mps < 8 {
            8
        } else {
            mps
        };
        (avg, esit)
    };
    let dw4 = (avg_trb_len as u32) | ((max_esit as u32) << 16);
    [dw0, dw1, tr_dp as u32, (tr_dp >> 32) as u32, dw4]
}
