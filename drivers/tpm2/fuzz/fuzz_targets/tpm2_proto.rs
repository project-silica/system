//! Any bytes a hostile TPM returns: no response parser panics or reads
//! past them, and no command outgrows its buffer whatever a client asks.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_formats::tpm2 as cmd;

fuzz_target!(|data: &[u8]| {
    if let Ok(random) = cmd::parse_get_random(data) {
        assert!(random.len() + 12 <= data.len());
    }
    let _ = cmd::parse_get_property(data);
    let _ = cmd::parse_pcr_read(data);
    if let Ok((_, public)) = cmd::parse_create_primary(data) {
        let _ = cmd::ecc_point(public);
    }
    let _ = cmd::ecc_point(data);
    let _ = cmd::parse_start_session(data);
    let _ = cmd::parse_policy_get_digest(data);
    if let Ok((private, public)) = cmd::parse_create(data) {
        assert!(private.len() + public.len() + 14 <= data.len());
        let _ = cmd::load(1, private, public).finish();
    }
    let _ = cmd::parse_load(data);
    let _ = cmd::parse_unseal(data);
    if let Ok(q) = cmd::parse_quote(data) {
        assert!(q.attest.len() + q.r.len() + q.s.len() <= data.len());
    }
    if let Ok((_, n)) = cmd::parse_handles(data) {
        assert!(n <= 8);
    }
    if let Some((&b, rest)) = data.split_first() {
        let mask = u32::from(b) | u32::from(b) << 16;
        let _ = cmd::get_random(u16::from(b)).finish();
        let _ = cmd::pcr_read(u32::from(b) % cmd::PCRS).finish();
        let _ = cmd::policy_pcr(u32::from(b), mask).finish();
        let _ = cmd::quote(u32::from(b), rest, mask).finish();
        let _ = cmd::create_sealed(u32::from(b), &[b; 32], rest).finish();
        let _ = cmd::load(u32::from(b), rest, rest).finish();
    }
});
