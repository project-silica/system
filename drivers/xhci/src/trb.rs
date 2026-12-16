//! xHCI 1.2 TRB encoding/decoding and pure ring state machines (Command, Transfer, Event).
#![forbid(unsafe_code)]

use crate::regs::ERDP_EHB;

// ---------------------------------------------------------------------------
// TRB Types (xHCI 1.2 §6.4.6 Table 6-91)
// ---------------------------------------------------------------------------

pub const TRB_NORMAL: u8 = 1;
pub const TRB_SETUP: u8 = 2;
pub const TRB_DATA: u8 = 3;
pub const TRB_STATUS: u8 = 4;
pub const TRB_ISOCH: u8 = 5;
pub const TRB_LINK: u8 = 6;
pub const TRB_ENABLE_SLOT: u8 = 9;
pub const TRB_DISABLE_SLOT: u8 = 10;
pub const TRB_ADDRESS_DEVICE: u8 = 11;
pub const TRB_CONFIGURE_EP: u8 = 12;
pub const TRB_EVALUATE_CTX: u8 = 13;
pub const TRB_RESET_EP: u8 = 14;
pub const TRB_SET_TR_DEQUEUE: u8 = 16;
pub const TRB_NOOP_CMD: u8 = 23;
pub const TRB_TRANSFER_EVENT: u8 = 32;
pub const TRB_CMD_COMPLETION: u8 = 33;
pub const TRB_PORT_STATUS_CHANGE: u8 = 34;

// ---------------------------------------------------------------------------
// TRB Control Flags & Transfer Types
// ---------------------------------------------------------------------------

pub const TRB_FLAG_CYCLE: u32 = 1 << 0;
pub const TRB_FLAG_TC: u32 = 1 << 1;
pub const TRB_FLAG_ISP: u32 = 1 << 2;
pub const TRB_FLAG_IOC: u32 = 1 << 5;
pub const TRB_FLAG_IDT: u32 = 1 << 6;
pub const TRB_FLAG_BEI: u32 = 1 << 9;
pub const TRB_FLAG_DIR_IN: u32 = 1 << 16;
/// Isoch TRB `SIA` (Start Isoch ASAP, xHCI 1.2 §6.4.1.3 bit 31).
pub const TRB_FLAG_SIA: u32 = 1 << 31;

/// `Set TR Dequeue Pointer` parameter bit 0: Dequeue Cycle State (DCS).
pub const TRB_DEQUEUE_DCS: u64 = 1 << 0;

/// Setup Stage TRB Transfer Type (TRT, bits 17:16).
pub const TRT_NO_DATA: u32 = 0;
pub const TRT_OUT_DATA: u32 = 2;
pub const TRT_IN_DATA: u32 = 3;

// ---------------------------------------------------------------------------
// Completion Codes (xHCI 1.2 §6.4.5 Table 6-90)
// ---------------------------------------------------------------------------

pub const CC_SUCCESS: u8 = 1;
pub const CC_BABBLE: u8 = 3;
pub const CC_USB_TRANSACTION_ERROR: u8 = 4;
pub const CC_STALL: u8 = 6;
pub const CC_SHORT_PACKET: u8 = 13;
pub const CC_MISSED_SERVICE: u8 = 23;
pub const CC_RING_OVERRUN: u8 = 24;
pub const CC_RING_UNDERRUN: u8 = 25;
pub const CC_STOPPED: u8 = 26;
pub const CC_STOPPED_LEN_INVALID: u8 = 27;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

impl Trb {
    pub const fn new(param: u64, status: u32, control: u32) -> Self {
        Self { param, status, control }
    }

    pub const fn from_words(w: [u32; 4]) -> Self {
        Self { param: (w[0] as u64) | ((w[1] as u64) << 32), status: w[2], control: w[3] }
    }

    pub const fn to_words(self) -> [u32; 4] {
        [self.param as u32, (self.param >> 32) as u32, self.status, self.control]
    }

    pub const fn cycle(self) -> bool {
        (self.control & TRB_FLAG_CYCLE) != 0
    }

    pub const fn trb_type(self) -> u8 {
        ((self.control >> 10) & 0x3F) as u8
    }

    pub const fn with_cycle(mut self, cycle: bool) -> Self {
        self.control = (self.control & !TRB_FLAG_CYCLE) | (cycle as u32);
        self
    }

    pub const fn cmd(ty: u8, param: u64, slot: u8, dci: u8, flags: u32) -> Self {
        let control = ((ty as u32) << 10) | (((dci & 0x1F) as u32) << 16) | ((slot as u32) << 24) | flags;
        Self::new(param, 0, control)
    }

    /// Encode a `Reset Endpoint` Command TRB (`TSP = 0`, xHCI 1.2 §6.4.3.7).
    pub const fn reset_ep(slot_id: u8, dci: u8) -> Self {
        Self::cmd(TRB_RESET_EP, 0, slot_id, dci, 0)
    }

    /// Encode a `Set TR Dequeue Pointer` Command TRB (xHCI 1.2 §6.4.3.9).
    ///
    /// Bit 0 (`DCS` = Dequeue Cycle State) MUST match the ring's current producer
    /// cycle bit; omitting `DCS` causes real xHCI silicon to ignore subsequent TRBs.
    pub const fn set_tr_dequeue(dq_addr: u64, dcs: bool, slot_id: u8, dci: u8) -> Self {
        let param = (dq_addr & !0xF) | if dcs { TRB_DEQUEUE_DCS } else { 0 };
        Self::cmd(TRB_SET_TR_DEQUEUE, param, slot_id, dci, 0)
    }

    pub const fn normal(buf_addr: u64, len: u32, ioc: bool, isp: bool) -> Self {
        let flags = ((TRB_NORMAL as u32) << 10) | if ioc { TRB_FLAG_IOC } else { 0 } | if isp { TRB_FLAG_ISP } else { 0 };
        Self::new(buf_addr, len & 0x1_FFFF, flags)
    }

    /// Encode an Isochronous Transfer TRB (xHCI 1.2 §6.4.1.3 Table 6-12).
    ///
    /// - `tbc`: Transfer Burst Count (`0..=3`, bursts minus 1) in bits 8:7.
    /// - `tlbpc`: Transfer Last Burst Packet Count (`0..=15`) in bits 19:16.
    /// - `frame_id`: `None` schedules on the next available service interval
    ///   (`SIA = 1`); `Some(fid)` schedules at explicit `frame_id` (`bits 30:20`).
    pub const fn isoch(buf_addr: u64, len: u32, tbc: u8, tlbpc: u8, ioc: bool, isp: bool, frame_id: Option<u16>) -> Self {
        let sched = match frame_id {
            None => TRB_FLAG_SIA,
            Some(fid) => ((fid as u32) & 0x7FF) << 20,
        };
        let control = ((TRB_ISOCH as u32) << 10)
            | (((tbc & 0x3) as u32) << 7)
            | (((tlbpc & 0xF) as u32) << 16)
            | if ioc { TRB_FLAG_IOC } else { 0 }
            | if isp { TRB_FLAG_ISP } else { 0 }
            | sched;
        Self::new(buf_addr, len & 0x1_FFFF, control)
    }

    pub const fn setup(pkt: [u8; 8], trt: u32) -> Self {
        let control = ((TRB_SETUP as u32) << 10) | TRB_FLAG_IDT | ((trt & 3) << 16);
        Self::new(u64::from_le_bytes(pkt), 8, control)
    }

    pub const fn data_stage(buf_addr: u64, len: u32, dir_in: bool) -> Self {
        let dir = if dir_in { TRB_FLAG_DIR_IN | TRB_FLAG_ISP } else { 0 };
        Self::new(buf_addr, len & 0x1_FFFF, ((TRB_DATA as u32) << 10) | dir)
    }

    pub const fn status_stage(dir_in: bool) -> Self {
        let dir = if dir_in { TRB_FLAG_DIR_IN } else { 0 };
        Self::new(0, 0, ((TRB_STATUS as u32) << 10) | TRB_FLAG_IOC | dir)
    }

    pub const fn link(ring_base: u64, cycle: bool) -> Self {
        let control = ((TRB_LINK as u32) << 10) | TRB_FLAG_TC | (cycle as u32);
        Self::new(ring_base & !0xF, 0, control)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventTrb {
    Transfer { trb_ptr: u64, residual: u32, completion_code: u8, dci: u8, slot_id: u8 },
    CommandCompletion { cmd_trb_ptr: u64, completion_code: u8, slot_id: u8 },
    PortStatusChange { port_id: u8, completion_code: u8 },
    Other { trb_type: u8, completion_code: u8 },
}

impl EventTrb {
    pub const fn decode(trb: Trb) -> Self {
        let completion_code = ((trb.status >> 24) & 0xFF) as u8;
        match trb.trb_type() {
            TRB_TRANSFER_EVENT => Self::Transfer {
                trb_ptr: trb.param,
                residual: trb.status & 0xFF_FFFF,
                completion_code,
                dci: ((trb.control >> 16) & 0x1F) as u8,
                slot_id: ((trb.control >> 24) & 0xFF) as u8,
            },
            TRB_CMD_COMPLETION => {
                Self::CommandCompletion { cmd_trb_ptr: trb.param, completion_code, slot_id: ((trb.control >> 24) & 0xFF) as u8 }
            }
            TRB_PORT_STATUS_CHANGE => Self::PortStatusChange { port_id: ((trb.param >> 24) & 0xFF) as u8, completion_code },
            trb_type => Self::Other { trb_type, completion_code },
        }
    }
}

/// Pure producer ring state machine (Command Ring / Transfer Ring) with Link TRB wrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProducerRing {
    pub base_addr: u64,
    capacity: usize,
    enqueue: usize,
    pub cycle: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enqueued {
    pub index: usize,
    pub trb_addr: u64,
    pub trb: Trb,
    pub wrap_link: Option<(usize, Trb)>,
}

impl ProducerRing {
    pub const fn new(base_addr: u64, capacity: usize) -> Self {
        assert!(capacity >= 2);
        Self { base_addr, capacity, enqueue: 0, cycle: true }
    }

    pub const fn enqueue_addr(&self) -> u64 {
        self.base_addr + (self.enqueue as u64) * 16
    }

    pub fn reset(&mut self) {
        self.enqueue = 0;
        self.cycle = true;
    }

    pub fn push(&mut self, trb: Trb) -> Enqueued {
        let index = self.enqueue;
        let trb_addr = self.enqueue_addr();
        let stamped = trb.with_cycle(self.cycle);
        let link_idx = self.capacity - 1;

        let wrap_link = if index + 1 == link_idx {
            let link = Trb::link(self.base_addr, self.cycle);
            self.enqueue = 0;
            self.cycle = !self.cycle;
            Some((link_idx, link))
        } else {
            self.enqueue = index + 1;
            None
        };

        Enqueued { index, trb_addr, trb: stamped, wrap_link }
    }
}

/// Pure consumer ring state machine for a single-segment Event Ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRing {
    base_addr: u64,
    capacity: usize,
    dequeue: usize,
    cycle: bool,
}

impl EventRing {
    pub const fn new(base_addr: u64, capacity: usize) -> Self {
        assert!(capacity >= 1);
        Self { base_addr, capacity, dequeue: 0, cycle: true }
    }

    pub const fn dequeue_index(&self) -> usize {
        self.dequeue
    }

    pub const fn erdp_value(&self) -> u64 {
        ((self.base_addr + (self.dequeue as u64) * 16) & !0xF) | ERDP_EHB
    }

    pub const fn erst_entry(&self) -> [u32; 4] {
        [self.base_addr as u32, (self.base_addr >> 32) as u32, self.capacity as u32, 0]
    }

    pub fn try_pop(&mut self, trb: Trb) -> Option<EventTrb> {
        if trb.cycle() != self.cycle {
            return None;
        }
        self.dequeue += 1;
        if self.dequeue == self.capacity {
            self.dequeue = 0;
            self.cycle = !self.cycle;
        }
        Some(EventTrb::decode(trb))
    }
}
