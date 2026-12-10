//! Fuzz target for the RFC 1035 DNS wire codec (`silica_inet::dns`):
//! exercises `parse_response` (including pointer decompression & cycle checks),
//! `validate_name`, and `build_query` against arbitrary untrusted bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_inet::dns;

fuzz_target!(|data: &[u8]| {
    // Use the packet's own leading 2 bytes as expected_txid so libFuzzer
    // immediately explores deep past txid verification, plus a mismatched txid.
    let txid = if data.len() >= 2 { u16::from_be_bytes([data[0], data[1]]) } else { 0 };
    if let Ok(resp) = dns::parse_response(data, txid) {
        assert!(resp.count >= 1 && resp.count <= dns::MAX_ADDRS);
        assert_eq!(resp.addrs().len(), resp.count);
        assert_eq!(dns::parse_response(data, txid.wrapping_add(1)), Err(dns::ResponseError::Malformed));
    }

    // Exercise hostname validation and query building on arbitrary UTF-8.
    if let Ok(name) = core::str::from_utf8(data) {
        let valid = dns::validate_name(name);
        let mut buf = [0u8; dns::MAX_QUERY];
        let built = dns::build_query(&mut buf, txid, name);
        assert_eq!(valid, built.is_some());
        if let Some(n) = built {
            assert!(n >= dns::HEADER + 6 && n <= dns::MAX_QUERY);
            // A freshly built query has QR=0, so parse_response must reject it.
            assert_eq!(dns::parse_response(&buf[..n], txid), Err(dns::ResponseError::Malformed));
        }
    }
});
