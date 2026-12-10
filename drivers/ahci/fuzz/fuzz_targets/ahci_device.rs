//! Any bytes from a hostile SATA AHCI controller: `parse_identify`,
//! `build_h2d_fis`, `build_ncq_h2d_fis`, `build_prdt`, `port_present`,
//! `negotiate_mode`, and `PortQueue` never panic and enforce sector-size,
//! PRDT, and SATA NCQ/Flush serialization bounds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(info) = ahci::parse_identify(data) {
        assert!(info.blocks > 0);
        assert!(info.block_size.is_power_of_two());
        assert!((512..=65536).contains(&info.block_size));
        assert!((1..=ahci::MAX_SLOTS as u8).contains(&info.queue_depth));
        if !info.ncq {
            assert_eq!(info.queue_depth, 1);
        }
        for &b in &info.model {
            assert!((0x20..=0x7E).contains(&b));
        }
        let cap = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let mode = ahci::negotiate_mode(cap, &info);
        assert!((1..=ahci::MAX_SLOTS).contains(&mode.max_slots));
        if mode.ncq {
            assert!(mode.max_slots >= 2);
            assert!(ahci::cap_sncq(cap) && info.ncq);
        } else {
            assert_eq!(mode.max_slots, 1);
        }
    }
    if data.len() >= 16 {
        let ssts = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let _ = ahci::port_present(ssts);
        let addr = u64::from_le_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]);
        let bytes = u64::from_le_bytes([data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]]);
        let mut prdts = [ahci::PrdtEntry { dba: 0, dbau: 0, dbc: 0 }; ahci::MAX_PRDT];
        if let Some(n) = ahci::build_prdt(addr, bytes, &mut prdts) {
            assert!((1..=ahci::MAX_PRDT).contains(&n));
            assert!(prdts[n - 1].dbc & (1 << 31) != 0);
        }
        let fis = ahci::build_h2d_fis(data[0], addr, bytes as u16);
        assert_eq!(fis[0], ahci::FIS_TYPE_REG_H2D);
        let ncq_fis = ahci::build_ncq_h2d_fis(data[0], addr, bytes as u16, data[1]);
        assert_eq!(ncq_fis[0], ahci::FIS_TYPE_REG_H2D);
        assert_eq!(ncq_fis[7], 1 << 6);
        assert_eq!(ncq_fis[12] & 0x7, 0);
        let _ = ahci::is_port_error(ssts, addr as u32, bytes as u32);
        let _ = ahci::port_device_detected(ssts);
        let _ = ahci::cap_sss(ssts);
        let _ = ahci::cap2_boh(ssts);
        let bohc = addr as u32;
        let bohc_req = ahci::bohc_request_os_ownership(bohc);
        assert_ne!(bohc_req & ahci::BOHC_OOS, 0);
        if ahci::bohc_handoff_complete(bohc) {
            assert!(!ahci::bohc_bios_owned(bohc) && !ahci::bohc_bios_busy(bohc));
        }
        let sig = bytes as u32;
        assert!(!(ahci::is_ata_signature(sig) && ahci::is_non_ata_signature(sig)));
        assert_eq!(ahci::is_ata_signature(sig), sig == ahci::SATA_SIG_ATA);
        let cmd = (bytes >> 32) as u32;
        match ahci::next_stop_port_step(cmd) {
            ahci::StopPortStep::ClearSt(next) => {
                assert_eq!(next & ahci::PX_CMD_ST, 0);
                // AHCI §10.1.2: FRE must never be cleared in the same write as ST.
                assert_eq!(next & ahci::PX_CMD_FRE, cmd & ahci::PX_CMD_FRE);
            }
            ahci::StopPortStep::WaitCr => {
                assert_eq!(cmd & ahci::PX_CMD_ST, 0);
                assert_ne!(cmd & ahci::PX_CMD_CR, 0);
            }
            ahci::StopPortStep::ClearFre(next) => {
                assert_eq!(cmd & (ahci::PX_CMD_ST | ahci::PX_CMD_CR), 0);
                assert_eq!(next & ahci::PX_CMD_FRE, 0);
            }
            ahci::StopPortStep::WaitFr => {
                assert_eq!(cmd & (ahci::PX_CMD_ST | ahci::PX_CMD_CR | ahci::PX_CMD_FRE), 0);
                assert_ne!(cmd & ahci::PX_CMD_FR, 0);
            }
            ahci::StopPortStep::Idle => {
                assert_eq!(cmd & (ahci::PX_CMD_ST | ahci::PX_CMD_CR | ahci::PX_CMD_FRE | ahci::PX_CMD_FR), 0);
            }
        }

        let mode = ahci::PortMode { ncq: data[0] & 1 != 0, max_slots: ((data[1] as usize) % ahci::MAX_SLOTS) + 1 };
        let mut q = ahci::PortQueue::new(mode);
        if !q.ncq_enabled() {
            assert_eq!(q.max_slots(), 1);
        }
        for &op in &data[2..data.len().min(66)] {
            match op & 0x3 {
                0 => {
                    if let Some((slot, kind)) = q.alloc_io() {
                        assert!(slot < q.max_slots());
                        q.mark_pending(slot, kind);
                    }
                }
                1 => {
                    if let Some(ahci::FlushAction::IssueNow(slot)) = q.alloc_flush() {
                        assert!(slot < q.max_slots());
                        q.mark_pending(slot, ahci::CmdKind::NonQueued);
                    }
                }
                2 => {
                    let (sact, ci) = q.take_doorbells();
                    assert!(sact == 0 || sact == ci);
                }
                _ => {
                    let mask = u32::from(op) * 0x0101_0101;
                    let (_, release) = q.complete(mask, mask >> 4);
                    if let Some(slot) = release {
                        q.mark_pending(slot, ahci::CmdKind::NonQueued);
                    }
                }
            }
            if q.ncq_enabled() {
                assert!(q.ncq_active() == 0 || q.non_queued_active() == 0);
            } else {
                assert!(q.active_mask().count_ones() <= 1);
            }
        }
    }
});
