//! Arbitrary bytes as an application manifest (`silica-app.toml`): must never
//! panic, must enforce every security invariant (memory bounds, path hygiene,
//! capability allowlist, reserved IDs), and any accepted manifest must
//! round-trip identically through `to_toml()`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_pkg::app::{AppCap, AppManifest, MAX_CAPS, MAX_MANIFEST_BYTES, MAX_MEMORY_BITS, MIN_MEMORY_BITS};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(cap) = AppCap::parse(s) {
            assert!(!cap.is_system());
        }
    }
    let Ok(manifest) = AppManifest::parse_bytes(data) else { return };
    assert!(data.len() <= MAX_MANIFEST_BYTES);
    assert!((1..=32).contains(&manifest.id.len()));
    assert!(manifest.caps.iter().all(|c| !c.is_system()));
    assert!((1..=48).contains(&manifest.name.len()));
    assert!((1..=16).contains(&manifest.version.len()));
    assert!((MIN_MEMORY_BITS..=MAX_MEMORY_BITS).contains(&manifest.memory_bits));
    assert!(manifest.caps.len() <= MAX_CAPS);
    assert!(manifest.bin.split('/').all(|c| silica_fs::valid_name(c).is_ok()));

    let serialized = manifest.to_toml();
    assert!(serialized.len() <= MAX_MANIFEST_BYTES);
    assert_eq!(AppManifest::parse(&serialized), Ok(manifest));
});
