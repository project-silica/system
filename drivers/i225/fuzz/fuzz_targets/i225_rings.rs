//! Coverage-guided fuzz target for the Intel I225/I226 (`i225`) core library.
//!
//! Exercises untrusted RX/TX descriptor write-backs across the 1024-entry rings,
//! TX offload Context Descriptor caching, link status decoding, MAC/NVM (`RAL0`/
//! `RAH0`/`EERD`) parsing, `SW_FW_SYNC` / `SWSM` lock state transitions, and
//! register encoders with strict invariant assertions and zero `unsafe` code.
#![no_main]

use core::cell::RefCell;
use i225::{
    Broken, DESC, DescMem, EEER, EITR_CNT_IGNR, HEADER, IPCNFG, IPCNFG_EEE_MASK, LinkSpeed, MdicStatus, RAH0, RAL0, RECEIVE_BYTES, RING,
    RXD_STAT_DD, RXD_STAT_EOP, RegIo, Ring, SW_FW_SYNC, SWSM, SWSM_SMBI, SWSM_SWESMBI, TXD_STAT_DD, TxOffload, check_reg, decode_link,
    disable_eee, eerd_poll, encode_dctl, encode_eitr, mdic_decode, mdic_poll, msix_layout, parse_nvm_mac, read_or_init_mac, receive,
    sw_fw_can_acquire, transmit, try_acquire_swfw_sync, try_release_swfw_sync,
};
use libfuzzer_sys::fuzz_target;
use std::collections::VecDeque;

struct FuzzMem {
    bytes: RefCell<Vec<u8>>,
}

impl FuzzMem {
    fn new(len: usize) -> Self {
        Self { bytes: RefCell::new(vec![0u8; len]) }
    }
    fn write8(&self, offset: usize, value: u8) {
        self.bytes.borrow_mut()[offset] = value;
    }
}

impl DescMem for FuzzMem {
    fn len(&self) -> usize {
        self.bytes.borrow().len()
    }
    fn read16(&self, offset: usize) -> u16 {
        let b = self.bytes.borrow();
        u16::from_le_bytes([b[offset], b[offset + 1]])
    }
    fn read32(&self, offset: usize) -> u32 {
        let b = self.bytes.borrow();
        u32::from_le_bytes([b[offset], b[offset + 1], b[offset + 2], b[offset + 3]])
    }
    fn write32(&self, offset: usize, value: u32) {
        self.bytes.borrow_mut()[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn write64(&self, offset: usize, value: u64) {
        self.bytes.borrow_mut()[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
}

/// Compact sparse register bank covering `RAL0`/`RAH0`, `SWSM`/`SW_FW_SYNC`,
/// and `EEER`/`IPCNFG` without allocating 128 KiB per fuzz input.
struct FuzzRegs {
    ral0: RefCell<u32>,
    rah0: RefCell<u32>,
    swsm: RefCell<u32>,
    swfw: RefCell<u32>,
    eeer: RefCell<u32>,
    ipcnfg: RefCell<u32>,
    zero_swsm: bool,
}

impl FuzzRegs {
    fn new(ral0: u32, rah0: u32, swsm: u32, swfw: u32, eeer: u32, ipcnfg: u32, zero_swsm: bool) -> Self {
        Self {
            ral0: RefCell::new(ral0),
            rah0: RefCell::new(rah0),
            swsm: RefCell::new(swsm),
            swfw: RefCell::new(swfw),
            eeer: RefCell::new(eeer),
            ipcnfg: RefCell::new(ipcnfg),
            zero_swsm,
        }
    }
}

impl RegIo for FuzzRegs {
    fn read32(&self, offset: usize) -> u32 {
        match offset {
            RAL0 => *self.ral0.borrow(),
            RAH0 => *self.rah0.borrow(),
            SWSM => {
                if self.zero_swsm {
                    0
                } else {
                    *self.swsm.borrow()
                }
            }
            SW_FW_SYNC => *self.swfw.borrow(),
            EEER => *self.eeer.borrow(),
            IPCNFG => *self.ipcnfg.borrow(),
            _ => 0,
        }
    }
    fn write32(&self, offset: usize, value: u32) {
        match offset {
            RAL0 => *self.ral0.borrow_mut() = value,
            RAH0 => *self.rah0.borrow_mut() = value,
            SWSM => {
                if !self.zero_swsm {
                    *self.swsm.borrow_mut() = value;
                }
            }
            SW_FW_SYNC => *self.swfw.borrow_mut() = value,
            EEER => *self.eeer.borrow_mut() = value,
            IPCNFG => *self.ipcnfg.borrow_mut() = value,
            _ => {}
        }
    }
}

fn take_u32(it: &mut core::slice::Iter<'_, u8>) -> u32 {
    let b0 = *it.next().unwrap_or(&0);
    let b1 = *it.next().unwrap_or(&0);
    let b2 = *it.next().unwrap_or(&0);
    let b3 = *it.next().unwrap_or(&0);
    u32::from_le_bytes([b0, b1, b2, b3])
}

fuzz_target!(|data: &[u8]| {
    let mut it = data.iter();

    // 1. Link status, EERD, MDIC, and register encoding invariants.
    let status = take_u32(&mut it);
    assert_eq!(check_reg(status).is_err(), status == u32::MAX);
    match decode_link(status) {
        Err(Broken::DeviceGone) => assert_eq!(status, u32::MAX),
        Err(_) => unreachable!("decode_link only returns DeviceGone"),
        Ok(ls) => {
            if ls.up {
                assert_ne!(ls.speed, LinkSpeed::Down);
                assert!(ls.speed.mbps() >= 10);
            } else {
                assert_eq!(ls.speed, LinkSpeed::Down);
                assert!(!ls.full_duplex);
            }
        }
    }

    let eerd_word = take_u32(&mut it);
    assert_eq!(eerd_poll(eerd_word).is_err(), eerd_word == u32::MAX);
    let mdic_word = take_u32(&mut it);
    assert_eq!(mdic_decode(mdic_word) == MdicStatus::DeviceGone, mdic_word == u32::MAX);
    if mdic_word == u32::MAX {
        assert_eq!(mdic_poll(mdic_word), Err(Broken::DeviceGone));
    }

    let us = (status & 0xFFFF) as u16;
    let eitr_val = encode_eitr(us);
    if us == 0 {
        assert_eq!(eitr_val, 0);
    } else {
        assert_ne!(eitr_val & EITR_CNT_IGNR, 0);
    }
    let _ = encode_dctl(status as u8, (status >> 8) as u8, (status >> 16) as u8, (status & 1) != 0);
    let msix = msix_layout((status & 0xF).max(1));
    if msix.multi_vector {
        assert_eq!(msix.eitr_value(2), 0);
        assert_ne!(msix.eitr_value(0) & EITR_CNT_IGNR, 0);
    }

    // 2. MAC / NVM parsing, EEE disable, and SW_FW_SYNC state transitions.
    let ral = take_u32(&mut it);
    let rah = take_u32(&mut it);
    let swsm = take_u32(&mut it);
    let swfw = take_u32(&mut it);
    let mask = take_u32(&mut it) & 0xFFFF;
    let dev_id = take_u32(&mut it);

    if let Some(mac) = parse_nvm_mac(ral as u16, (ral >> 16) as u16, rah as u16) {
        assert_ne!(mac, 0);
        assert_ne!(mac, 0xFFFF_FFFF_FFFF);
        assert_eq!(mac & 1, 0, "NVM MAC must be unicast");
    }

    match sw_fw_can_acquire(swfw, mask) {
        Err(Broken::DeviceGone) => assert_eq!(swfw, u32::MAX),
        Err(_) => unreachable!(),
        Ok(can) => assert_eq!(can, (swfw & (mask | (mask << 16))) == 0),
    }

    let regs = FuzzRegs::new(ral, rah, swsm, swfw, status, eerd_word, (dev_id & 1) != 0);
    match read_or_init_mac(&regs, dev_id) {
        Err(Broken::DeviceGone) => assert!(ral == u32::MAX && rah == u32::MAX),
        Err(_) => unreachable!(),
        Ok((mac, _)) => {
            assert_ne!(mac, 0);
            assert_ne!(mac, 0xFFFF_FFFF_FFFF);
            assert_eq!(mac & 1, 0, "MAC must be unicast");
        }
    }
    if eerd_word != u32::MAX {
        assert_eq!(disable_eee(&regs), Ok(()));
        assert_eq!(regs.read32(EEER), 0);
        assert_eq!(regs.read32(IPCNFG) & IPCNFG_EEE_MASK, 0);
    }
    if let Ok(true) = try_acquire_swfw_sync(&regs, mask) {
        assert_eq!(regs.read32(SWSM) & (SWSM_SMBI | SWSM_SWESMBI), 0, "SWSM.SMBI and SWESMBI must be released");
        assert_eq!(regs.read32(SW_FW_SYNC) & mask, mask, "acquired SW bits must be set");
        if mask != 0 {
            assert_eq!(try_acquire_swfw_sync(&regs, mask), Ok(false), "re-acquire must conflict");
        }
        assert_eq!(try_release_swfw_sync(&regs, mask), Ok(true));
        assert_eq!(regs.read32(SWSM) & (SWSM_SMBI | SWSM_SWESMBI), 0, "SWSM must be released after release");
        assert_eq!(regs.read32(SW_FW_SYNC) & mask, 0, "released SW bits must be cleared");
    }

    // 3. RX and TX 1024-entry rings with TX Context Descriptor caching and hostile write-backs.
    let mut rx: Ring<u32, FuzzMem> = Ring::over(FuzzMem::new(RING * DESC)).expect("RX ring fits");
    let mut tx: Ring<u32, FuzzMem> = Ring::over(FuzzMem::new(RING * DESC)).expect("TX ring fits");

    let mut rx_given: VecDeque<u32> = VecDeque::new();
    let mut rx_ticket = 0u32;
    let mut rx_written = 0usize;
    let mut rx_hostile = false;

    let mut tx_given: VecDeque<u32> = VecDeque::new();
    let mut tx_ticket = 0u32;
    let mut tx_hostile = false;

    let offloads = [
        TxOffload { checksum_start: 34, checksum_offset: 16, segmentation: true, ipv6: false, header_bytes: 54, mss: 1460 },
        TxOffload { checksum_start: 34, checksum_offset: 16, segmentation: false, ipv6: false, header_bytes: 0, mss: 0 },
        TxOffload { checksum_start: 34, checksum_offset: 6, segmentation: false, ipv6: false, header_bytes: 0, mss: 0 },
        TxOffload { checksum_start: 54, checksum_offset: 16, segmentation: false, ipv6: true, header_bytes: 0, mss: 0 },
        TxOffload { checksum_start: 54, checksum_offset: 16, segmentation: true, ipv6: true, header_bytes: 74, mss: 1440 },
    ];

    while let Some(&op) = it.next() {
        let count = usize::from(op >> 3).min(16) + 1;
        match op & 7 {
            // Enqueue RX buffers.
            0 => {
                for _ in 0..count {
                    let full = rx.holding() == RING - 1;
                    let added = rx.add_rx(0x1000_0000 + u64::from(rx_ticket) * 2048, rx_ticket, u64::from(rx_ticket));
                    assert_eq!(added, !full);
                    if added {
                        rx_given.push_back(rx_ticket);
                        rx_ticket = rx_ticket.wrapping_add(1);
                    }
                }
            }
            // Honest RX completion write-back.
            1 => {
                for _ in 0..count {
                    if rx_written >= rx_given.len() {
                        break;
                    }
                    let slot = (rx.next + rx_written) % RING;
                    let len = (HEADER as u16 + u16::from(*it.next().unwrap_or(&0)) * 8).min(RECEIVE_BYTES as u16);
                    let o = slot * DESC;
                    rx.mem().write32(o + 12, u32::from(len));
                    rx.mem().write32(o + 8, RXD_STAT_DD | RXD_STAT_EOP);
                    rx_written += 1;
                }
            }
            // Pop RX completions & validate.
            2 => {
                for _ in 0..count {
                    match rx.pop_rx() {
                        Ok(None) => break,
                        Ok(Some(d)) => {
                            let expected = rx_given.pop_front().expect("popped RX without enqueued ticket");
                            assert_eq!(d.ticket, expected, "RX FIFO violated");
                            rx_written = rx_written.saturating_sub(1);
                            match receive(&d) {
                                Ok(Ok(len)) => {
                                    assert!((HEADER..=RECEIVE_BYTES).contains(&len));
                                    assert_eq!(len, u32::from(d.length));
                                    assert_ne!(d.staterr & RXD_STAT_DD, 0);
                                    assert_ne!(d.staterr & RXD_STAT_EOP, 0);
                                    assert!(!d.has_error());
                                }
                                Ok(Err(())) => assert!(rx_hostile, "honest RX reported as I/O error"),
                                Err(_) => assert!(rx_hostile, "honest RX rejected as Broken"),
                            }
                        }
                        Err(_) => {
                            assert!(rx_hostile, "honest RX pop failed");
                            break;
                        }
                    }
                }
            }
            // Hostile RX ring corruption.
            3 => {
                let (Some(&lo), Some(&hi), Some(&val)) = (it.next(), it.next(), it.next()) else { break };
                let at = usize::from(u16::from_le_bytes([lo, hi])) % (RING * DESC);
                rx.mem().write8(at, val);
                rx_hostile = true;
            }
            // Enqueue TX plain or offload (verifying Context Descriptor cache hit = +1 vs miss = +2).
            4 => {
                for _ in 0..count {
                    let sel = *it.next().unwrap_or(&0);
                    let before = tx.holding();
                    let res = if sel & 1 == 0 {
                        let len = 64 + u32::from(sel) * 4;
                        tx.add_tx(0x2000_0000, len, tx_ticket, u64::from(tx_ticket))
                    } else {
                        let off = offloads[((sel >> 1) as usize) % offloads.len()];
                        let len = if off.segmentation { 2048 + u32::from(sel) * 16 } else { 128 + u32::from(sel) * 4 };
                        let expected_delta = if tx.last_ctx() == Some(off) { 1 } else { 2 };
                        let r = tx.add_tx_offload(0x2000_0000, len, off, tx_ticket, u64::from(tx_ticket));
                        if r == Ok(true) {
                            assert_eq!(tx.holding() - before, expected_delta, "TX context cache slot delta mismatch");
                            assert_eq!(tx.last_ctx(), Some(off));
                        }
                        r
                    };
                    if res == Ok(true) {
                        tx_given.push_back(tx_ticket);
                        tx_ticket = tx_ticket.wrapping_add(1);
                    }
                }
            }
            // Honest TX completion + pop.
            5 => {
                let mut cursor = tx.next;
                for _ in 0..count {
                    let Some(data_idx) = tx.next_data_slot(cursor) else { break };
                    tx.mem().write32(data_idx * DESC + 12, TXD_STAT_DD);
                    cursor = (data_idx + 1) % RING;
                }
                for _ in 0..count {
                    match tx.pop_tx() {
                        Ok(None) => break,
                        Ok(Some(d)) => {
                            let expected = tx_given.pop_front().expect("popped TX without enqueued ticket");
                            assert_eq!(d.ticket, expected, "TX FIFO violated");
                            if transmit(&d).is_err() {
                                assert!(tx_hostile, "honest TX failed transmit validation");
                            }
                        }
                        Err(_) => {
                            assert!(tx_hostile, "honest TX pop failed");
                            break;
                        }
                    }
                }
            }
            // Hostile TX ring corruption.
            6 => {
                let (Some(&lo), Some(&hi), Some(&val)) = (it.next(), it.next(), it.next()) else { break };
                let at = usize::from(u16::from_le_bytes([lo, hi])) % (RING * DESC);
                tx.mem().write8(at, val);
                tx_hostile = true;
            }
            // Link-down TX drain: verifies FIFO drain and TX context cache reset.
            _ => {
                let mut drained = Vec::new();
                tx.drain(|t| drained.push(t));
                assert_eq!(drained.len(), tx_given.len());
                for t in drained {
                    assert_eq!(Some(t), tx_given.pop_front());
                }
                assert!(tx.is_empty());
                assert_eq!(tx.last_ctx(), None, "drain must invalidate cached TX offload context");
                tx_hostile = false;
            }
        }
        assert!(rx.holding() < RING);
        assert!(tx.holding() < RING);
        assert_eq!(rx.holding(), rx_given.len());
    }
});
