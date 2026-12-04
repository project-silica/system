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
    // Sealing and unsealing against a TPM that answers whatever the input
    // says (each answer after its length), and a blob that is the input:
    // the loader does this with a secret at stake, before any kernel.
    let mut tpm = cmd::Tpm::new(Replay(data));
    let mut blob = [0u8; cmd::MAX];
    if let Ok(n) = tpm.seal(1 << 7, b"a secret", &[0; 16], &mut blob) {
        assert!((12..=cmd::MAX).contains(&n) && blob[..4] == cmd::BLOB_MAGIC);
    }
    let mut secret = [0u8; cmd::SECRET_MAX];
    for blob in [data, &blob[..]] {
        if let Ok(n) = cmd::Tpm::new(Replay(data)).unseal(blob, &[0; 16], &mut secret) {
            assert!(n <= cmd::SECRET_MAX);
        }
    }
});

/// A TPM whose answers are the input's.
struct Replay<'a>(&'a [u8]);

impl cmd::Transport for Replay<'_> {
    fn run(&mut self, _command: &[u8], answer: &mut [u8; cmd::MAX]) -> Result<usize, cmd::Error> {
        let (n, rest) = self.0.split_first_chunk::<2>().ok_or(cmd::Error::Malformed)?;
        let (bytes, rest) = rest.split_at_checked(u16::from_le_bytes(*n) as usize % (cmd::MAX + 1)).ok_or(cmd::Error::Malformed)?;
        self.0 = rest;
        answer[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }
}
