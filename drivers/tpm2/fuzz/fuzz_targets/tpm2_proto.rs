//! Any bytes returned by a hostile TPM 2.0 device over CRB MMIO: response
//! decoders never panic, enforce declared length bounds, and command builders
//! stay within their fixed buffers.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(hdr) = tpm2::parse_header(data) {
        assert!(hdr.size >= 10 && (hdr.size as usize) <= data.len());
    }
    let _ = tpm2::parse_get_property(data);
    if let Some(rnd) = tpm2::parse_get_random(data) {
        assert!(rnd.len() + 12 <= data.len());
    }
    let _ = tpm2::parse_pcr_read(data);

    if let Some((&pcr, rest)) = data.split_first() {
        let mut c1 = [0u8; 12];
        assert_eq!(tpm2::cmd_startup(&mut c1), 12);
        let mut c2 = [0u8; 22];
        assert_eq!(tpm2::cmd_get_property(u32::from(pcr), &mut c2), 22);
        let mut c3 = [0u8; 12];
        assert_eq!(tpm2::cmd_get_random(u16::from(pcr), &mut c3), 12);
        let mut c4 = [0u8; 20];
        let _ = tpm2::cmd_pcr_read(u32::from(pcr), &mut c4);
        if rest.len() >= 32 {
            let dig: &[u8; 32] = rest[..32].try_into().unwrap();
            let mut c5 = [0u8; 65];
            let _ = tpm2::cmd_pcr_extend(u32::from(pcr), dig, &mut c5);
        }
    }
});
