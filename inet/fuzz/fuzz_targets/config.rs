//! The network stack's settings (`silica_inet::config::parse`): an owner's
//! `net.config` file, or a test image's boot options, of any bytes. It
//! either says why it refuses them or gives settings whose lease never ends
//! and whose prefix and port are in range; it never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else { return };
    if let Ok(s) = silica_inet::config::parse(text) {
        if let Some(l) = s.lease {
            assert!((1..=32).contains(&l.prefix));
            assert_eq!((l.seconds, l.renew_at, l.rebind_at, l.expires_at), (u32::MAX, u64::MAX, u64::MAX, u64::MAX));
        }
        if let Some((_, port)) = s.ntp {
            assert_ne!(port, 0);
        }
    }
});
