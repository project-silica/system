//! Any bytes from a hostile SATA AHCI controller: `parse_identify`,
//! `build_h2d_fis`, `build_prdt`, and `port_present` never panic and enforce
//! sector-size and PRDT bounds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(info) = ahci::parse_identify(data) {
        assert!(info.blocks > 0);
        assert!(info.block_size.is_power_of_two());
        assert!((512..=65536).contains(&info.block_size));
        for &b in &info.model {
            assert!((0x20..=0x7E).contains(&b));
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
    }
});
