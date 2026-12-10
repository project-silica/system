//! What the NVMe driver reads from its controller, as a library: the queue
//! pair (whose completion entries the controller writes), the Identify data
//! and the capabilities register. The driver (`main.rs`) puts them in DMA
//! memory and registers; the fuzz target (`fuzz/`) plays a hostile
//! controller against them in host memory. Nothing here allocates device
//! memory or makes a system call.
//!
//! The controller is not trusted: every completion's phase, queue,
//! submission queue head and command identifier is checked against what the
//! driver submitted before anything is done with it, and so is everything
//! Identify says.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_block::Status;
use silica_driver::{DeviceError, dma};
use silica_rt::mmio::Mmio;

/// Controller memory page size (4 KiB, `CAP.MPSMIN == 0`).
pub const PAGE: u64 = 4096;
/// Maximum I/O queue entries requested (clamped to `CAP.MQES + 1`).
pub const MAX_IO_ENTRIES: u16 = 1024;
/// Maximum concurrent in-flight I/O commands (and PRP list slots),
/// clamped to `io_entries - 1`. Backed by a pool of small 16 KiB (order-14)
/// or 4 KiB (order-12) DMA frames rather than one huge contiguous allocation.
pub const MAX_INFLIGHT: u16 = 512;
/// Minimum floor of concurrent in-flight slots when scaling down under a tight
/// or fragmented memory budget (`min(io_entries - 1, MIN_INFLIGHT_FLOOR)`).
pub const MIN_INFLIGHT_FLOOR: u16 = 16;
/// Maximum bytes moved by one I/O request (512 KiB, clamped to controller MDTS).
pub const MAX_TRANSFER: u64 = 512 * 1024;
/// Bytes per command's PRP list: 128 8-byte entries (`1 KiB`) cover up to
/// `1 + 128 = 129` pages (`512 KiB` even when unaligned) and divide `PAGE`
/// evenly so no PRP list slice ever crosses a 4 KiB page boundary.
pub const PRP_LIST_BYTES: usize = (MAX_TRANSFER / PAGE) as usize * 8;
/// Preferred DMA frame order for multi-frame PRP pools: 16 KiB (order-14),
/// holding 16 × 1 KiB PRP lists per frame (32 frames for 512 slots).
pub const PRP_FRAME_BITS: u8 = 14;
/// Fallback DMA frame order for multi-frame PRP pools: 4 KiB (order-12),
/// holding 4 × 1 KiB PRP lists per frame.
pub const PRP_FALLBACK_FRAME_BITS: u8 = 12;
/// Candidate DMA frame orders tried largest-first when backing a multi-frame
/// PRP pool (256 KiB -> 128 KiB -> 64 KiB -> 16 KiB -> 4 KiB). Larger frames
/// minimize kernel Frame capabilities and VT-d IOTLB invalidations on hot-unplug
/// while preserving graceful fallback under tight or fragmented memory.
pub const PRP_POOL_ORDERS: [u8; 5] = [18, 17, 16, PRP_FRAME_BITS, PRP_FALLBACK_FRAME_BITS];

/// PCI vendor ID for Kingston NVMe SSDs (e.g. `2646:5008`, Phison E8 OEM).
pub const VENDOR_KINGSTON: u16 = 0x2646;
/// PCI vendor ID for Phison NVMe SSDs (e.g. `1987:5008`, PS5008-E8).
pub const VENDOR_PHISON: u16 = 0x1987;

/// Delay (10 ms) after writing `CC.EN` before polling `CSTS.RDY` on controllers
/// with the `DELAY_BEFORE_CHK_RDY` quirk (Phison E8 / Kingston `5008`), so a
/// fast first MMIO read cannot observe stale `CSTS.RDY` mid-transition.
pub const RDY_SETTLE_DELAY_NS: u64 = 10_000_000;

/// Returns `true` when `(vendor, device)` requires the `CC.EN` settle delay
/// before polling `CSTS.RDY` (Phison `1987:*` / Kingston `2646:*` controllers,
/// including `5008` PS5008-E8 SSDs).
pub const fn needs_rdy_settle_delay(vendor: u16, _device: u16) -> bool {
    vendor == VENDOR_PHISON || vendor == VENDOR_KINGSTON
}
/// Number of 1 KiB PRP lists per 16 KiB (order-14) DMA frame.
pub const PRP_LISTS_PER_16K_FRAME: usize = (1 << PRP_FRAME_BITS) / PRP_LIST_BYTES;
/// Number of 1 KiB PRP lists per 4 KiB (order-12) DMA frame.
pub const PRP_LISTS_PER_4K_FRAME: usize = (1 << PRP_FALLBACK_FRAME_BITS) / PRP_LIST_BYTES;

/// One completion queue entry, checked against its queue.
#[derive(Clone, Copy, Debug)]
pub struct Completion {
    /// Command specific (dword 0).
    pub result: u32,
    /// The command identifier the controller says it completed: the caller
    /// checks that it has such a command in progress.
    pub cid: u16,
    /// Status field without the phase: SC bits 0..8, SCT 8..11, CRD, M, DNR.
    pub status: u16,
}

/// A submission queue and the completion queue it reports to, of the same
/// size: `entries` entries of 64 and of 16 bytes.
#[derive(Debug)]
pub struct Queue {
    /// The queue pair's identifier (0: the admin queues).
    pub id: u16,
    /// Entries in each queue.
    pub entries: u16,
    sq: Mmio,
    cq: Mmio,
    sq_bell: Mmio,
    cq_bell: Mmio,
    /// Where the next command goes.
    tail: u16,
    /// The oldest command the controller has not yet taken, as it last said.
    head: u16,
    cq_head: u16,
    phase: bool,
}

impl Queue {
    /// The queue pair `id` of `entries` entries (at least 2) in `sq` and
    /// `cq` (zeroed, at least 64 and 16 bytes an entry), with its two
    /// doorbell registers. `None` when the sizes are not as required.
    pub fn over(id: u16, entries: u16, sq: Mmio, cq: Mmio, sq_bell: Mmio, cq_bell: Mmio) -> Option<Queue> {
        let fits = entries >= 2 && sq.len() >= 64 * entries as usize && cq.len() >= 16 * entries as usize;
        let fits = fits && sq_bell.len() >= 4 && cq_bell.len() >= 4;
        fits.then_some(Queue { id, entries, sq, cq, sq_bell, cq_bell, tail: 0, head: 0, cq_head: 0, phase: true })
    }

    /// Commands submitted that the controller has not yet said it took.
    pub fn submitted(&self) -> u16 {
        if self.tail >= self.head { self.tail - self.head } else { self.entries - self.head + self.tail }
    }

    /// Whether another command would overrun the controller's head.
    pub fn full(&self) -> bool {
        self.submitted() == self.entries - 1
    }

    /// Current completion queue head index (`0..entries`).
    pub fn cq_head(&self) -> u16 {
        self.cq_head
    }

    /// Expected Phase Tag bit (`P`) for the next completion at `cq_head`.
    pub fn phase(&self) -> bool {
        self.phase
    }

    /// Put `command` in the next free entry (the caller checked `full`).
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

    /// Tell the controller about every command pushed so far.
    pub fn ring(&self) {
        // The entries must be in memory before the controller hears of them.
        dma::write_barrier();
        self.sq_bell.write32(0, self.tail as u32);
    }

    /// The next completion, if the controller has posted one. A completion
    /// for another queue, or one that moves the submission head past what
    /// was submitted, is the controller breaking the protocol.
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

    /// Give the completions taken so far back to the controller.
    pub fn release(&self) {
        self.cq_bell.write32(0, self.cq_head as u32);
    }
}

/// A completion's status as the block protocol says it.
pub fn status(s: u16) -> Result<(), Status> {
    let (code, kind) = (s & 0xFF, s >> 8 & 7);
    match (kind, code) {
        (0, 0) => Ok(()),
        // Invalid opcode, invalid field, LBA out of range.
        (0, 0x01 | 0x02 | 0x80) => Err(Status::Invalid),
        _ => Err(Status::Io),
    }
}

/// The entries of an I/O queue pair: as many as the controller takes
/// (CAP.MQES, zero-based: up to 65536) up to `most`, and at least 2.
pub fn queue_entries(cap: u64, most: u16) -> u16 {
    ((cap & 0xFFFF) + 1).min(most as u64).max(2) as u16
}

/// Concurrent in-flight slots for an I/O queue of `io_entries` entries:
/// at most `io_entries - 1` (NVMe rings leave one slot empty) and at most
/// `max_inflight`, always at least 1.
pub const fn inflight_slots(io_entries: u16, max_inflight: u16) -> u16 {
    let avail = io_entries.saturating_sub(1);
    let cap = if avail < max_inflight { avail } else { max_inflight };
    if cap == 0 { 1 } else { cap }
}

/// Maximum transfer size in bytes, clamping `limit` to the controller's
/// Identify Controller `MDTS` (`PAGE << mdts` when `mdts != 0`; `mdts == 0`
/// means the controller reports no maximum data transfer size).
pub const fn max_transfer_bytes(mdts: u8, limit: u64) -> u64 {
    if mdts == 0 || mdts >= 52 {
        return limit;
    }
    let ctrl = PAGE << mdts;
    if ctrl < limit { ctrl } else { limit }
}

/// Minimum acceptable in-flight slot count when scaling down under a tight or
/// fragmented memory budget: `min(io_entries - 1, MIN_INFLIGHT_FLOOR)` (at least 1).
pub const fn min_inflight_slots(io_entries: u16) -> u16 {
    inflight_slots(io_entries, MIN_INFLIGHT_FLOOR)
}

/// Number of `PRP_LIST_BYTES` (1 KiB) PRP lists packed into one DMA frame of
/// `2^frame_bits` bytes. Returns 0 for invalid orders (`< 12` or `>= 32`).
pub const fn prp_lists_per_frame(frame_bits: u8) -> usize {
    if frame_bits < 12 || frame_bits >= 32 {
        return 0;
    }
    (1usize << frame_bits) / PRP_LIST_BYTES
}

/// Number of DMA frames of `lists_per_frame` lists each needed to back `slots`
/// concurrent commands.
pub const fn prp_frames_needed(slots: u16, lists_per_frame: usize) -> usize {
    if lists_per_frame == 0 {
        return 0;
    }
    (slots as usize).div_ceil(lists_per_frame)
}

/// O(1) `(frame_index, byte_offset)` of command `slot`'s 1 KiB PRP list inside
/// a multi-frame PRP pool where each DMA frame holds `lists_per_frame` lists.
///
/// Because `PRP_LIST_BYTES` (`1024`) divides `PAGE` (`4096`) evenly, no PRP
/// list ever crosses a 4 KiB page boundary for any `frame_bits >= 12`.
pub const fn prp_slot_location(slot: u16, lists_per_frame: usize) -> Option<(usize, usize)> {
    if lists_per_frame == 0 {
        return None;
    }
    let s = slot as usize;
    Some((s / lists_per_frame, (s % lists_per_frame) * PRP_LIST_BYTES))
}

/// Effective in-flight slot count after allocating `allocated_frames` PRP pool
/// frames of `lists_per_frame` lists each.
///
/// Caps `desired_slots` to `allocated_frames * lists_per_frame`, returning
/// `None` only when fewer than `min_slots` could be backed.
pub const fn prp_scaled_slots(desired_slots: u16, allocated_frames: usize, lists_per_frame: usize, min_slots: u16) -> Option<u16> {
    let backed = allocated_frames.saturating_mul(lists_per_frame);
    let desired = desired_slots as usize;
    let effective = if backed < desired { backed } else { desired };
    if effective == 0 || effective < min_slots as usize {
        return None;
    }
    Some(effective as u16)
}

/// Controller status (`CSTS`) classification while waiting for normal shutdown
/// (`CC.SHN = 01b`, NVMe 2.0 §3.1.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownStatus {
    /// Shutdown still in progress (`CSTS.SHST != 2`).
    Pending,
    /// Normal shutdown completed (`CSTS.SHST == 2`).
    Complete,
    /// Controller gone (`CSTS == u32::MAX`) or fatal (`CSTS.CFS == 1`): abort
    /// shutdown wait immediately instead of stalling up to 60 s.
    Aborted,
}

/// Classify a `CSTS` register read during normal shutdown.
pub const fn shutdown_status(csts: u32) -> ShutdownStatus {
    if csts == u32::MAX || (csts & (1 << 1)) != 0 {
        ShutdownStatus::Aborted
    } else if (csts >> 2) & 3 == 2 {
        ShutdownStatus::Complete
    } else {
        ShutdownStatus::Pending
    }
}

/// How a transfer's data pages map onto NVMe PRP1 and PRP2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrpPlan {
    /// Fits within one 4 KiB page (`PRP1 = address`, `PRP2 = 0`).
    Single { prp1: u64 },
    /// Spans two 4 KiB pages (`PRP1 = address`, `PRP2 = second_page`).
    Double { prp1: u64, prp2: u64 },
    /// Spans 3+ pages (`PRP1 = address`, PRP list holds `list_entries`
    /// contiguous page addresses starting at `first_list_page`).
    List { prp1: u64, first_list_page: u64, list_entries: usize },
}

/// Validate and compute the PRP layout for `blocks` blocks of `1 << block_bits`
/// bytes at device address `address`, bounded by `max_blocks` and a per-command
/// PRP list buffer of `list_bytes` bytes (8 bytes per entry).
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

/// A namespace this driver can serve, as Identify Namespace describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace {
    /// Its identifier.
    pub id: u32,
    /// Its block size, in bits (9 to 16).
    pub block_bits: u32,
    /// Its size in blocks (not 0).
    pub blocks: u64,
    /// Whether it is write protected.
    pub read_only: bool,
}

/// Why a namespace with no blocks (or an inactive one) is not served.
pub const NO_BLOCKS: &str = "it has no blocks";

/// Namespace `nsid` from its Identify Namespace data `m` (4 KiB):
/// `Ok(Err(why))` for one the driver cannot serve, `Err` for data no
/// controller should give.
pub fn namespace(m: &Mmio, nsid: u32) -> Result<Result<Namespace, &'static str>, DeviceError> {
    let blocks = m.read32(0) as u64 | (m.read32(4) as u64) << 32;
    if blocks == 0 {
        // Before NVMe 1.1 an inactive namespace reads as zeros.
        return Ok(Err(NO_BLOCKS));
    }
    let formats = m.read8(25) as u32; // NLBAF, zero-based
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

/// The most namespaces looked at: one page of Identify's active list.
pub const MAX_NAMESPACES: usize = 1024;

/// The active namespace identifiers from Identify's Active Namespace List
/// `m` (4 KiB), in increasing order: every one above 0 and at most
/// `namespaces` (Identify Controller's NN; 0: no limit), the list ending at
/// the first zero.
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
        // CAP.MQES is zero-based (bits 0..16).
        assert_eq!(queue_entries(0, MAX_IO_ENTRIES), 2);
        assert_eq!(queue_entries(1, MAX_IO_ENTRIES), 2);
        assert_eq!(queue_entries(63, MAX_IO_ENTRIES), 64);
        assert_eq!(queue_entries(255, MAX_IO_ENTRIES), 256);
        assert_eq!(queue_entries(1023, MAX_IO_ENTRIES), 1024);
        assert_eq!(queue_entries(2047, MAX_IO_ENTRIES), 1024);
        assert_eq!(queue_entries(0xFFFF, MAX_IO_ENTRIES), 1024);
        // Upper CAP bits must not affect MQES decoding.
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
        // MDTS == 0 means no controller limit -> driver's MAX_TRANSFER (512 KiB).
        assert_eq!(max_transfer_bytes(0, MAX_TRANSFER), 512 * 1024);
        // MDTS == 1 -> 4 KiB << 1 = 8 KiB (16 x 512B blocks).
        assert_eq!(max_transfer_bytes(1, MAX_TRANSFER), 8 * 1024);
        // MDTS == 5 -> 128 KiB.
        assert_eq!(max_transfer_bytes(5, MAX_TRANSFER), 128 * 1024);
        // MDTS == 7 -> 512 KiB.
        assert_eq!(max_transfer_bytes(7, MAX_TRANSFER), 512 * 1024);
        // MDTS >= 8 -> clamped to 512 KiB without overflow.
        assert_eq!(max_transfer_bytes(8, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(31, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(52, MAX_TRANSFER), 512 * 1024);
        assert_eq!(max_transfer_bytes(255, MAX_TRANSFER), 512 * 1024);
    }

    #[test]
    fn prp_list_geometry_fits_512k_without_crossing_page() {
        assert_eq!(MAX_TRANSFER, 512 * 1024);
        assert_eq!(PRP_LIST_BYTES, 1024);
        // Each 1 KiB PRP list divides a 4 KiB page evenly (4 lists/page),
        // so no command's PRP list ever crosses a 4 KiB page boundary.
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

        // 16 KiB frames (16 lists/frame, 32 frames for 512 slots).
        for slot in 0..MAX_INFLIGHT {
            let (frame, off) = prp_slot_location(slot, PRP_LISTS_PER_16K_FRAME).unwrap();
            assert_eq!(frame, slot as usize / 16);
            assert_eq!(off, (slot as usize % 16) * PRP_LIST_BYTES);
            assert!(frame < 32);
            assert!(off + PRP_LIST_BYTES <= (1 << PRP_FRAME_BITS));
            // Must never cross a 4 KiB page boundary.
            assert_eq!(off / PAGE as usize, (off + PRP_LIST_BYTES - 1) / PAGE as usize);
        }

        // 4 KiB fallback frames (4 lists/frame, 128 frames for 512 slots).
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

        // Full 32 x 16 KiB frames -> all 512 slots.
        assert_eq!(prp_scaled_slots(512, 32, PRP_LISTS_PER_16K_FRAME, 16), Some(512));
        // Tight memory: only 10 x 16 KiB frames allocated -> scales cleanly to 160 slots.
        assert_eq!(prp_scaled_slots(512, 10, PRP_LISTS_PER_16K_FRAME, 16), Some(160));
        // Single 16 KiB frame meets the 16-slot floor.
        assert_eq!(prp_scaled_slots(512, 1, PRP_LISTS_PER_16K_FRAME, 16), Some(16));
        // Zero frames fails.
        assert_eq!(prp_scaled_slots(512, 0, PRP_LISTS_PER_16K_FRAME, 16), None);

        // 4 KiB fallback: 4 frames = 16 slots meets floor; 3 frames = 12 slots fails floor of 16.
        assert_eq!(prp_scaled_slots(512, 4, PRP_LISTS_PER_4K_FRAME, 16), Some(16));
        assert_eq!(prp_scaled_slots(512, 3, PRP_LISTS_PER_4K_FRAME, 16), None);
        // Tiny queue (io_entries=8 -> desired=7, min=7): 2 x 4 KiB frames (8 lists) caps to desired=7.
        assert_eq!(prp_scaled_slots(7, 2, PRP_LISTS_PER_4K_FRAME, 7), Some(7));
    }

    #[test]
    fn shutdown_status_aborts_on_hot_unplug_and_fatal() {
        assert_eq!(shutdown_status(0), ShutdownStatus::Pending);
        assert_eq!(shutdown_status(1 << 2), ShutdownStatus::Pending); // SHST = 01b (in progress)
        assert_eq!(shutdown_status(2 << 2), ShutdownStatus::Complete); // SHST = 10b (complete)
        assert_eq!(shutdown_status(1 | (2 << 2)), ShutdownStatus::Complete); // RDY | SHST=10b
        assert_eq!(shutdown_status(u32::MAX), ShutdownStatus::Aborted); // hot-unplugged
        assert_eq!(shutdown_status(1 << 1), ShutdownStatus::Aborted); // CSTS.CFS = 1
        assert_eq!(shutdown_status((1 << 1) | (2 << 2)), ShutdownStatus::Aborted); // CFS takes priority
    }

    #[test]
    fn plan_prps_handles_single_double_and_512k_list() {
        let max_blocks_512 = (MAX_TRANSFER >> 9) as u32;
        let max_blocks_4k = (MAX_TRANSFER >> 12) as u32;

        // Invalid requests: zero blocks, > max_blocks, misaligned address, overflow.
        assert_eq!(plan_prps(0x1000, 0, max_blocks_4k, 12, PRP_LIST_BYTES), None);
        assert_eq!(plan_prps(0x1000, max_blocks_4k + 1, max_blocks_4k, 12, PRP_LIST_BYTES), None);
        assert_eq!(plan_prps(0x1002, 1, max_blocks_512, 9, PRP_LIST_BYTES), None);
        assert_eq!(plan_prps(u64::MAX - 3, 1, max_blocks_512, 9, PRP_LIST_BYTES), None);

        // Single page (aligned and unaligned within same page).
        assert_eq!(plan_prps(0x1000, 1, max_blocks_4k, 12, PRP_LIST_BYTES), Some(PrpPlan::Single { prp1: 0x1000 }));
        assert_eq!(plan_prps(0x1200, 7, max_blocks_512, 9, PRP_LIST_BYTES), Some(PrpPlan::Single { prp1: 0x1200 }));

        // Two pages (8 KiB aligned, or 4 KiB crossing page boundary).
        assert_eq!(plan_prps(0x1000, 2, max_blocks_4k, 12, PRP_LIST_BYTES), Some(PrpPlan::Double { prp1: 0x1000, prp2: 0x2000 }));
        assert_eq!(plan_prps(0x1200, 1, max_blocks_4k, 12, PRP_LIST_BYTES), Some(PrpPlan::Double { prp1: 0x1200, prp2: 0x2000 }));

        // Full 512 KiB aligned: 1 page in PRP1 + 127 pages in PRP list.
        assert_eq!(
            plan_prps(0x10000, max_blocks_4k, max_blocks_4k, 12, PRP_LIST_BYTES),
            Some(PrpPlan::List { prp1: 0x10000, first_list_page: 0x11000, list_entries: 127 })
        );

        // Full 512 KiB unaligned (+512 B into page): 1 page in PRP1 + 128 pages in PRP list (exact 1 KiB).
        assert_eq!(
            plan_prps(0x10200, max_blocks_512, max_blocks_512, 9, PRP_LIST_BYTES),
            Some(PrpPlan::List { prp1: 0x10200, first_list_page: 0x11000, list_entries: 128 })
        );

        // Exceeding list_bytes returns None instead of truncating.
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
        // Media/data integrity error (SCT=2, SC=0x81) -> Io.
        assert_eq!(status((2 << 8) | 0x81), Err(Status::Io));
    }
}
