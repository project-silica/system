//! Any bytes as a program sent to the service manager (`update`): the
//! loader's checks (`silica_proc::check_image`) never panic, and what they
//! accept is what `spawn` may load: at least one segment, each in whole
//! pages below the start-up record, no two sharing a page.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|image: &[u8]| {
    // Exercise per-spawn seed derivation and CPU placement invariants on the
    // same untrusted input bytes alongside ELF image validation.
    if let Some((boot, rest)) = image.split_first_chunk::<32>() {
        let name = core::str::from_utf8(rest.get(..rest.len().min(32)).unwrap_or(&[])).unwrap_or("svc");
        let s0 = silica_proc::seed(boot, name, 0);
        let s1 = silica_proc::seed(boot, name, 1);
        assert_eq!(s0, silica_proc::seed(boot, name, 0), "seed must be deterministic");
        assert_ne!(s0, s1, "distinct start generations must derive distinct seeds");
        let cpus = (boot[0] as usize % 16) + 1;
        let wanted: Vec<_> = rest
            .iter()
            .take(16)
            .map(|&b| if b & 1 == 0 { silica_proc::Placement::Any } else { silica_proc::Placement::Fixed(u32::from(b >> 1)) })
            .collect();
        let placed = silica_proc::place(&wanted, cpus);
        assert_eq!(placed.len(), wanted.len());
        for &(cpu, _) in &placed {
            assert!(cpu < cpus, "placed CPU out of range");
        }
    }

    let Ok(pages) = silica_proc::check_image(image) else { return };
    assert!(!pages.is_empty() && pages.len() <= silica_proc::MAX_SEGMENTS);
    for (i, &(start, end)) in pages.iter().enumerate() {
        assert!(start <= end && end <= silica_proc::INFO_VADDR as u64, "a segment outside the program's addresses");
        assert!(start % 4096 == 0 && end % 4096 == 0, "a segment not in whole pages");
        for &(s, e) in &pages[..i] {
            assert!(start == end || s == e || end <= s || e <= start, "two segments share a page");
        }
    }
});
