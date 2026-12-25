#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_inet::dns;

fuzz_target!(|data: &[u8]| {
    let txid = if data.len() >= 2 { u16::from_be_bytes([data[0], data[1]]) } else { 0 };
    if let Ok(resp) = dns::parse_response(data, txid) {
        assert!(resp.count >= 1 && resp.count <= dns::MAX_ADDRS);
        assert_eq!(resp.addrs().len(), resp.count);
        assert_eq!(dns::parse_response(data, txid.wrapping_add(1)), Err(dns::ResponseError::Malformed));
    }

    if let Ok(name) = core::str::from_utf8(data) {
        let valid = dns::validate_name(name);
        let mut buf = [0u8; dns::MAX_QUERY];
        let built = dns::build_query(&mut buf, txid, name);
        assert_eq!(valid, built.is_some());
        if let Some(n) = built {
            assert!(n >= dns::HEADER + 6 && n <= dns::MAX_QUERY);
            assert_eq!(dns::parse_response(&buf[..n], txid), Err(dns::ResponseError::Malformed));
        }
    }
});
