#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_block::Status;
use silica_driver::{DeviceError, dma};
use silica_rt::mmio::Mmio;

pub const PAGE: u64 = 4096;
pub const MAX_IO_ENTRIES: u16 = 1024;
pub const MAX_INFLIGHT: u16 = 512;
pub const MIN_INFLIGHT_FLOOR: u16 = 16;
pub const MAX_TRANSFER: u64 = 512 * 1024;
pub const PRP_LIST_BYTES: usize = (MAX_TRANSFER / PAGE) as usize * 8;
pub const PRP_FRAME_BITS: u8 = 14;
pub const PRP_FALLBACK_FRAME_BITS: u8 = 12;
pub const PRP_POOL_ORDERS: [u8; 5] = [18, 17, 16, PRP_FRAME_BITS, PRP_FALLBACK_FRAME_BITS];

pub const VENDOR_KINGSTON: u16 = 0x2646;
pub const VENDOR_PHISON: u16 = 0x1987;

pub const RDY_SETTLE_DELAY_NS: u64 = 10_000_000;

pub const fn needs_rdy_settle_delay(vendor: u16, _device: u16) -> bool {
    vendor == VENDOR_PHISON || vendor == VENDOR_KINGSTON
}
pub const PRP_LISTS_PER_16K_FRAME: usize = (1 << PRP_FRAME_BITS) / PRP_LIST_BYTES;
pub const PRP_LISTS_PER_4K_FRAME: usize = (1 << PRP_FALLBACK_FRAME_BITS) / PRP_LIST_BYTES;

#[derive(Clone, Copy, Debug)]
pub struct Completion {
    pub result: u32,
    pub cid: u16,
    pub status: u16,
}

#[derive(Debug)]
pub struct Queue {
    pub id: u16,
    pub entries: u16,
    sq: Mmio,
    cq: Mmio,
    sq_bell: Mmio,
    cq_bell: Mmio,
    tail: u16,
    head: u16,
    cq_head: u16,
    phase: bool,
}

impl Queue {
    pub fn over(id: u16, entries: u16, sq: Mmio, cq: Mmio, sq_bell: Mmio, cq_bell: Mmio) -> Option<Queue> {
        let fits = entries >= 2 && sq.len() >= 64 * entries as usize && cq.len() >= 16 * entries as usize;
        let fits = fits && sq_bell.len() >= 4 && cq_bell.len() >= 4;
        fits.then_some(Queue { id, entries, sq, cq, sq_bell, cq_bell, tail: 0, head: 0, cq_head: 0, phase: true })
    }

    pub fn submitted(&self) -> u16 {
        if self.tail >= self.head { self.tail - self.head } else { self.entries - self.head + self.tail }
    }

    pub fn full(&self) -> bool {
        self.submitted() == self.entries - 1
    }

    pub fn cq_head(&self) -> u16 {
        self.cq_head
    }

    pub fn phase(&self) -> bool {
        self.phase
    }

    pub fn push(&mut self, command: &[u32; 16]) {
        let at = self.tail as usize * 64;
        for (i, word) in command.iter().enumerate() {
            self.sq.write32(at + 4 * i, *word);
        }
        self.tail += 1;
        if self.tail == self.entries {
            self.tail = 0;
        }
    }

    pub fn ring(&self) {
        dma::write_barrier();
        self.sq_bell.write32(0, self.tail as u32);
    }

    pub fn pop(&mut self) -> Result<Option<Completion>, DeviceError> {
        let at = self.cq_head as usize * 16;
        let dw3 = self.cq.read32(at + 12);
        if (dw3 & 1 << 16 != 0) != self.phase {
            return Ok(None);
        }
        dma::read_barrier();
        let result = self.cq.read32(at);
        let dw2 = self.cq.read32(at + 8);
        self.cq_head += 1;
        if self.cq_head == self.entries {
            self.cq_head = 0;
            self.phase = !self.phase;
        }
        let (sq_head, sq_id) = (dw2 as u16, (dw2 >> 16) as u16);
        if sq_id != self.id {
            return Err(DeviceError::Protocol("a completion names another submission queue"));
        }
        if sq_head >= self.entries {
            return Err(DeviceError::Protocol("a completion moves the submission queue head past its tail"));
        }
        let moved = if sq_head >= self.head { sq_head - self.head } else { self.entries - self.head + sq_head };
        if moved > self.submitted() {
            return Err(DeviceError::Protocol("a completion moves the submission queue head past its tail"));
        }
        self.head = sq_head;
        Ok(Some(Completion { result, cid: dw3 as u16, status: (dw3 >> 17) as u16 }))
    }

    pub fn release(&self) {
        self.cq_bell.write32(0, self.cq_head as u32);
    }
}

pub fn status(s: u16) -> Result<(), Status> {
    let (code, kind) = (s & 0xFF, s >> 8 & 7);
    match (kind, code) {
        (0, 0) => Ok(()),
        (0, 0x01 | 0x02 | 0x80) => Err(Status::Invalid),
        _ => Err(Status::Io),
    }
}

pub fn queue_entries(cap: u64, most: u16) -> u16 {
    ((cap & 0xFFFF) + 1).min(most as u64).max(2) as u16
}

pub const fn inflight_slots(io_entries: u16, max_inflight: u16) -> u16 {
    let avail = io_entries.saturating_sub(1);
    let cap = if avail < max_inflight { avail } else { max_inflight };
    if cap == 0 { 1 } else { cap }
}

pub const fn max_transfer_bytes(mdts: u8, limit: u64) -> u64 {
    if mdts == 0 || mdts >= 52 {
        return limit;
    }
    let ctrl = PAGE << mdts;
    if ctrl < limit { ctrl } else { limit }
}

pub const fn min_inflight_slots(io_entries: u16) -> u16 {
    inflight_slots(io_entries, MIN_INFLIGHT_FLOOR)
}

pub const fn prp_lists_per_frame(frame_bits: u8) -> usize {
    if frame_bits < 12 || frame_bits >= 32 {
        return 0;
    }
    (1usize << frame_bits) / PRP_LIST_BYTES
}

pub const fn prp_frames_needed(slots: u16, lists_per_frame: usize) -> usize {
    if lists_per_frame == 0 {
        return 0;
    }
    (slots as usize).div_ceil(lists_per_frame)
}

pub const fn prp_slot_location(slot: u16, lists_per_frame: usize) -> Option<(usize, usize)> {
    if lists_per_frame == 0 {
        return None;
    }
    let s = slot as usize;
    Some((s / lists_per_frame, (s % lists_per_frame) * PRP_LIST_BYTES))
}

pub const fn prp_scaled_slots(desired_slots: u16, allocated_frames: usize, lists_per_frame: usize, min_slots: u16) -> Option<u16> {
    let backed = allocated_frames.saturating_mul(lists_per_frame);
    let desired = desired_slots as usize;
    let effective = if backed < desired { backed } else { desired };
    if effective == 0 || effective < min_slots as usize {
        return None;
    }
    Some(effective as u16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownStatus {
    Pending,
    Complete,
    Aborted,
}

pub const fn shutdown_status(csts: u32) -> ShutdownStatus {
    if csts == u32::MAX || (csts & (1 << 1)) != 0 {
        ShutdownStatus::Aborted
    } else if (csts >> 2) & 3 == 2 {
        ShutdownStatus::Complete
    } else {
        ShutdownStatus::Pending
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrpPlan {
    Single { prp1: u64 },
    Double { prp1: u64, prp2: u64 },
    List { prp1: u64, first_list_page: u64, list_entries: usize },
}

pub fn plan_prps(address: u64, blocks: u32, max_blocks: u32, block_bits: u32, list_bytes: usize) -> Option<PrpPlan> {
    if blocks == 0 || blocks > max_blocks || address & 3 != 0 || block_bits >= 64 {
        return None;
    }
    let bytes = (blocks as u64).checked_shl(block_bits)?;
    let end = address.checked_add(bytes)?;
    let second = (address | (PAGE - 1)).checked_add(1)?;
    if end <= second {
        return Some(PrpPlan::Single { prp1: address });
    }
    if end <= second.checked_add(PAGE)? {
        return Some(PrpPlan::Double { prp1: address, prp2: second });
    }
    let list_entries = (end - second).div_ceil(PAGE);
    if list_entries > (list_bytes / 8) as u64 {
        return None;
    }
    Some(PrpPlan::List { prp1: address, first_list_page: second, list_entries: list_entries as usize })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub id: u32,
    pub block_bits: u32,
    pub blocks: u64,
    pub read_only: bool,
}

pub const NO_BLOCKS: &str = "it has no blocks";

pub fn namespace(m: &Mmio, nsid: u32) -> Result<Result<Namespace, &'static str>, DeviceError> {
    let blocks = m.read32(0) as u64 | (m.read32(4) as u64) << 32;
    if blocks == 0 {
        return Ok(Err(NO_BLOCKS));
    }
    let formats = m.read8(25) as u32;
    let flbas = m.read8(26) as u32;
    let format = (flbas & 0xF) | (flbas >> 5 & 3) << 4;
    if format > formats {
        return Err(DeviceError::Protocol("the namespace's format index names no format"));
    }
    let lbaf = m.read32(128 + 4 * format as usize);
    if lbaf & 0xFFFF != 0 {
        return Ok(Err("its format carries metadata"));
    }
    let block_bits = lbaf >> 16 & 0xFF;
    if !(9..=16).contains(&block_bits) {
        return Ok(Err("its blocks are not 512 bytes to 64 KiB"));
    }
    Ok(Ok(Namespace { id: nsid, block_bits, blocks, read_only: m.read8(99) & 1 != 0 }))
}

pub const MAX_NAMESPACES: usize = 1024;

pub fn active_list(m: &Mmio, namespaces: u32) -> Result<Vec<u32>, DeviceError> {
    let mut ids: Vec<u32> = Vec::new();
    for i in 0..MAX_NAMESPACES {
        let id = m.read32(4 * i);
        if id == 0 {
            break;
        }
        if id == u32::MAX || ids.last().is_some_and(|&last| id <= last) || (namespaces != 0 && id > namespaces) {
            return Err(DeviceError::Protocol("the active namespace list is not one"));
        }
        ids.try_reserve(1).map_err(|_| silica_rt::sys::Error::NoMemory)?;
        ids.push(id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_entries_clamps_to_mqes_and_max() {
        assert_eq!(queue_entries(0, MAX_IO_ENTRIES), 2);
        assert_eq!(queue_entries(1, MAX_IO_ENTRIES), 2);
        assert_eq!(queue_entries(63, MAX_IO_ENTRIES), 64);
        assert_eq!(queue_entries(255, MAX_IO_ENTRIES), 256);
        assert_eq!(queue_entries(1023, MAX_IO_ENTRIES), 1024);
        assert_eq!(queue_entries(2047, MAX_IO_ENTRIES), 1024);
        assert_eq!(queue_entries(0xFFFF, MAX_IO_ENTRIES), 1024);
        assert_eq!(queue_entries((0xDEAD_BEEFu64 << 32) | 127, MAX_IO_ENTRIES), 128);
    }

    #[test]
    fn inflight_slots_bounded_by_queue_and_cap() {
        assert_eq!(inflight_slots(2, MAX_INFLIGHT), 1);
        assert_eq!(inflight_slots(64, MAX_INFLIGHT), 63);
        assert_eq!(inflight_slots(256, MAX_INFLIGHT), 255);
        assert_eq!(inflight_slots(513, MAX_INFLIGHT), 512);
        assert_eq!(inflight_slots(1024, MAX_INFLIGHT), 512);
    }

    #[test]
    fn mdts_clamps_max_transfer() {
        assert_eq!(max_transfer_bytes(0, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(1, MAX_TRANSFER), 8 * 1024);
        assert_eq!(max_transfer_bytes(5, MAX_TRANSFER), 128 * 1024);
        assert_eq!(max_transfer_bytes(7, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(8, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(31, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(52, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(255, MAX_TRANSFER), 512 * 1024);
    }

    #[test]
    fn prp_list_geometry_fits_512k_without_crossing_page() {
        assert_eq!(MAX_TRANSFER, 512 * 1024);
        assert_eq!(PRP_LIST_BYTES, 1024);
        assert_eq!(PAGE as usize % PRP_LIST_BYTES, 0);
        assert_eq!(PRP_LISTS_PER_4K_FRAME, 4);
        assert_eq!(PRP_LISTS_PER_16K_FRAME, 16);
        assert_eq!(prp_lists_per_frame(PRP_FALLBACK_FRAME_BITS), 4);
        assert_eq!(prp_lists_per_frame(PRP_FRAME_BITS), 16);
        assert_eq!(prp_lists_per_frame(11), 0);
        assert_eq!(prp_frames_needed(MAX_INFLIGHT, PRP_LISTS_PER_16K_FRAME), 32);
        assert_eq!(prp_frames_needed(MAX_INFLIGHT, PRP_LISTS_PER_4K_FRAME), 128);
    }

    #[test]
    fn prp_slot_location_o1_indexing_and_page_bounds() {
        assert_eq!(prp_slot_location(0, 0), None);

        for slot in 0..MAX_INFLIGHT {
            let (frame, off) = prp_slot_location(slot, PRP_LISTS_PER_16K_FRAME).unwrap();
            assert_eq!(frame, slot as usize / 16);
            assert_eq!(off, (slot as usize % 16) * PRP_LIST_BYTES);
            assert!(frame < 32);
            assert!(off + PRP_LIST_BYTES <= (1 << PRP_FRAME_BITS));
            assert_eq!(off / PAGE as usize, (off + PRP_LIST_BYTES - 1) / PAGE as usize);
        }

        for slot in 0..MAX_INFLIGHT {
            let (frame, off) = prp_slot_location(slot, PRP_LISTS_PER_4K_FRAME).unwrap();
            assert_eq!(frame, slot as usize / 4);
            assert_eq!(off, (slot as usize % 4) * PRP_LIST_BYTES);
            assert!(frame < 128);
            assert!(off + PRP_LIST_BYTES <= PAGE as usize);
        }
    }

    #[test]
    fn prp_pool_graceful_slot_scaling() {
        assert_eq!(min_inflight_slots(1024), 16);
        assert_eq!(min_inflight_slots(64), 16);
        assert_eq!(min_inflight_slots(17), 16);
        assert_eq!(min_inflight_slots(8), 7);
        assert_eq!(min_inflight_slots(2), 1);

        assert_eq!(prp_scaled_slots(512, 32, PRP_LISTS_PER_16K_FRAME, 16), Some(512));
        assert_eq!(prp_scaled_slots(512, 10, PRP_LISTS_PER_16K_FRAME, 16), Some(160));
        assert_eq!(prp_scaled_slots(512, 1, PRP_LISTS_PER_16K_FRAME, 16), Some(16));
        assert_eq!(prp_scaled_slots(512, 0, PRP_LISTS_PER_16K_FRAME, 16), None);

        assert_eq!(prp_scaled_slots(512, 4, PRP_LISTS_PER_4K_FRAME, 16), Some(16));
        assert_eq!(prp_scaled_slots(512, 3, PRP_LISTS_PER_4K_FRAME, 16), None);
        assert_eq!(prp_scaled_slots(7, 2, PRP_LISTS_PER_4K_FRAME, 7), Some(7));
    }

    #[test]
    fn shutdown_status_aborts_on_hot_unplug_and_fatal() {
        assert_eq!(shutdown_status(0), ShutdownStatus::Pending);
        assert_eq!(shutdown_status(1 << 2), ShutdownStatus::Pending);
        assert_eq!(shutdown_status(2 << 2), ShutdownStatus::Complete);
        assert_eq!(shutdown_status(1 | (2 << 2)), ShutdownStatus::Complete);
        assert_eq!(shutdown_status(u32::MAX), ShutdownStatus::Aborted);
        assert_eq!(shutdown_status(1 << 1), ShutdownStatus::Aborted);
        assert_eq!(shutdown_status((1 << 1) | (2 << 2)), ShutdownStatus::Aborted);
    }

    #[test]
    fn plan_prps_handles_single_double_and_512k_list() {
        let max_blocks_512 = (MAX_TRANSFER >> 9) as u32;
        let max_blocks_4k = (MAX_TRANSFER >> 12) as u32;

        assert_eq!(plan_prps(0x1000, 0, max_blocks_4k, 12, PRP_LIST_BYTES), None);
        assert_eq!(plan_prps(0x1000, max_blocks_4k + 1, max_blocks_4k, 12, PRP_LIST_BYTES), None);
        assert_eq!(plan_prps(0x1002, 1, max_blocks_512, 9, PRP_LIST_BYTES), None);
        assert_eq!(plan_prps(u64::MAX - 3, 1, max_blocks_512, 9, PRP_LIST_BYTES), None);

        assert_eq!(plan_prps(0x1000, 1, max_blocks_4k, 12, PRP_LIST_BYTES), Some(PrpPlan::Single { prp1: 0x1000 }));
        assert_eq!(plan_prps(0x1200, 7, max_blocks_512, 9, PRP_LIST_BYTES), Some(PrpPlan::Single { prp1: 0x1200 }));

        assert_eq!(plan_prps(0x1000, 2, max_blocks_4k, 12, PRP_LIST_BYTES), Some(PrpPlan::Double { prp1: 0x1000, prp2: 0x2000 }));
        assert_eq!(plan_prps(0x1200, 1, max_blocks_4k, 12, PRP_LIST_BYTES), Some(PrpPlan::Double { prp1: 0x1200, prp2: 0x2000 }));

        assert_eq!(
            plan_prps(0x10000, max_blocks_4k, max_blocks_4k, 12, PRP_LIST_BYTES),
            Some(PrpPlan::List { prp1: 0x10000, first_list_page: 0x11000, list_entries: 127 })
        );

        assert_eq!(
            plan_prps(0x10200, max_blocks_512, max_blocks_512, 9, PRP_LIST_BYTES),
            Some(PrpPlan::List { prp1: 0x10200, first_list_page: 0x11000, list_entries: 128 })
        );

        assert_eq!(plan_prps(0x10200, max_blocks_512, max_blocks_512, 9, 127 * 8), None);
    }

    #[test]
    fn phison_kingston_rdy_settle_quirk() {
        assert!(needs_rdy_settle_delay(VENDOR_KINGSTON, 0x5008));
        assert!(needs_rdy_settle_delay(VENDOR_PHISON, 0x5008));
        assert!(!needs_rdy_settle_delay(0x1B36, 0x0010));
        assert!(!needs_rdy_settle_delay(0x8086, 0x0A54));
    }

    #[test]
    fn status_maps_nvme_codes() {
        assert_eq!(status(0), Ok(()));
        assert_eq!(status(0x01), Err(Status::Invalid));
        assert_eq!(status(0x02), Err(Status::Invalid));
        assert_eq!(status(0x80), Err(Status::Invalid));
        assert_eq!(status((2 << 8) | 0x81), Err(Status::Io));
    }
}
