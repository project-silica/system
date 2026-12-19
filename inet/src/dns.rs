//! DNS over UDP (RFC 1035) IPv4 `A` record query builder and response parser.
//!
//! Every parser operates on an untrusted byte slice with zero allocation and
//! strict bounds/loop protection: compression pointers must point strictly
//! backwards past the 12-byte header, pointer hops are bounded to
//! [`MAX_POINTER_HOPS`], and total decompressed wire name length is capped at
//! 255 bytes.

use crate::{IpAddr, Ipv4, Ipv6, be16, be32};

/// Standard DNS server UDP port.
pub const PORT: u16 = 53;
/// RFC 1035 fixed message header length in bytes.
pub const HEADER: usize = 12;
/// Maximum ASCII hostname length (encodes to at most 255 wire bytes).
pub const MAX_NAME: usize = 253;
/// Maximum single label length in bytes.
pub const MAX_LABEL: usize = 63;
/// Maximum IPv4 `A` records returned from a single DNS response.
pub const MAX_ADDRS: usize = 8;
/// Maximum DNS-over-UDP query size (RFC 1035 §2.3.4).
pub const MAX_QUERY: usize = 512;

pub const MAX_POINTER_HOPS: usize = 16;
const MAX_WIRE_NAME: usize = 255;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
const CLASS_IN: u16 = 1;
/// Advertised EDNS0 UDP payload size (RFC 6891 / DNS Flag Day 2020 safe MTU).
pub const EDNS_UDP_SIZE: u16 = 1232;

const FLAG_QR: u16 = 0x8000;
const OPCODE_MASK: u16 = 0x7800;
const FLAG_TC: u16 = 0x0200;
const RCODE_MASK: u16 = 0x000F;
const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;

/// Why a DNS response was rejected or produced no addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseError {
    /// Truncated packet, mismatched txid, invalid header flags, or malformed
    /// wire names/records (including cyclic or out-of-bounds pointers).
    Malformed,
    /// Domain does not exist (`NXDOMAIN`) or `NOERROR` with zero IPv4 `A` records.
    NotFound,
    /// Server reported failure (`SERVFAIL`, `REFUSED`, or other non-zero RCODE).
    ServerFailure,
}

/// Decoded dual-stack (`A` and/or `AAAA`) records and minimum TTL from a DNS response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpResponse {
    pub addrs: [IpAddr; MAX_ADDRS],
    pub count: usize,
    pub ttl_s: u32,
    /// `true` when the DNS server set `TC=1` (caller should retry over TCP port 53).
    pub truncated: bool,
}

impl IpResponse {
    pub fn addrs(&self) -> &[IpAddr] {
        &self.addrs[..self.count]
    }
}

/// Decoded IPv4 `A` records and minimum TTL from a DNS response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    pub addrs: [Ipv4; MAX_ADDRS],
    pub count: usize,
    pub ttl_s: u32,
}

impl Response {
    /// The resolved IPv4 addresses (1 to [`MAX_ADDRS`]).
    pub fn addrs(&self) -> &[Ipv4] {
        &self.addrs[..self.count]
    }
}

/// Strict RFC 1035 / RFC 1123 ASCII hostname validation.
///
/// Requires `1..=253` bytes, dot-separated labels of `1..=63` bytes composed
/// only of `[A-Za-z0-9-]`, with no empty labels (`..`, leading/trailing `.`),
/// no leading or trailing `-` in any label, and no control characters.
pub fn validate_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME {
        return false;
    }
    for label in bytes.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return false;
        }
        if label[0] == b'-' || label[label.len() - 1] == b'-' {
            return false;
        }
        if !label.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    true
}

/// Build an RFC 1035 standard recursive IPv4 `A` query for `name` with `txid`.
///
/// Returns the encoded length on success, or `None` if `name` fails
/// [`validate_name`] or `out` is too short.
pub fn build_query(out: &mut [u8], txid: u16, name: &str) -> Option<usize> {
    build_query_type(out, txid, name, TYPE_A, false)
}

/// Build a DNS query of record type `qtype` (`TYPE_A` or `TYPE_AAAA`),
/// optionally appending an EDNS0 OPT pseudo-record (`EDNS_UDP_SIZE = 1232`).
pub fn build_query_type(out: &mut [u8], txid: u16, name: &str, qtype: u16, edns0: bool) -> Option<usize> {
    if !validate_name(name) {
        return None;
    }
    let opt_len = if edns0 { 11 } else { 0 };
    let total = HEADER + name.len() + 2 + 4 + opt_len;
    let buf = out.get_mut(..total)?;
    buf[0..2].copy_from_slice(&txid.to_be_bytes());
    buf[2..4].copy_from_slice(&[0x01, 0x00]); // QR=0, OPCODE=0, RD=1
    buf[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf[6..10].fill(0);
    buf[10..12].copy_from_slice(&(u16::from(edns0)).to_be_bytes()); // ARCOUNT=0 or 1
    let mut pos = HEADER;
    for label in name.as_bytes().split(|&b| b == b'.') {
        buf[pos] = label.len() as u8;
        pos += 1;
        buf[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    buf[pos] = 0;
    pos += 1;
    buf[pos..pos + 2].copy_from_slice(&qtype.to_be_bytes());
    buf[pos + 2..pos + 4].copy_from_slice(&CLASS_IN.to_be_bytes());
    pos += 4;
    if edns0 {
        // Root name (0), TYPE=OPT(41), CLASS=UDP payload size(1232), TTL=0, RDLEN=0.
        buf[pos] = 0;
        buf[pos + 1..pos + 3].copy_from_slice(&TYPE_OPT.to_be_bytes());
        buf[pos + 3..pos + 5].copy_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
        buf[pos + 5..pos + 11].fill(0);
        pos += 11;
    }
    Some(pos)
}

/// Validate and skip an RFC 1035 domain name starting at `offset`, returning
/// the byte offset immediately after the name in the main packet stream.
///
/// Enforces strict compression-loop protection:
/// - Only standard labels (`0x00..=0x3F`) and compression pointers (`0xC0..=0xFF`)
///   are accepted (reserved `0x40`/`0x80` label bits are rejected).
/// - Compression pointers must target a prior byte at or after [`HEADER`]
///   (`HEADER <= target < cur`), making self-pointers, forward pointers, and
///   cycles structurally impossible.
/// - Pointer hops are bounded to [`MAX_POINTER_HOPS`] (16).
/// - Total decompressed wire length is bounded to [`MAX_WIRE_NAME`] (255).
fn skip_name(pkt: &[u8], offset: usize) -> Option<usize> {
    let mut cur = offset;
    let mut after_first_ptr: Option<usize> = None;
    let mut hops = 0usize;
    let mut wire_len = 0usize;

    loop {
        let len_byte = *pkt.get(cur)?;
        match len_byte & 0xC0 {
            0x00 => {
                if len_byte == 0 {
                    wire_len += 1;
                    if wire_len > MAX_WIRE_NAME {
                        return None;
                    }
                    return Some(after_first_ptr.unwrap_or(cur + 1));
                }
                let label_len = len_byte as usize;
                let next = cur.checked_add(1 + label_len)?;
                if next > pkt.len() {
                    return None;
                }
                wire_len += 1 + label_len;
                if wire_len >= MAX_WIRE_NAME {
                    return None;
                }
                cur = next;
            }
            0xC0 => {
                let lo = *pkt.get(cur + 1)?;
                let target = (((len_byte & 0x3F) as usize) << 8) | (lo as usize);
                // Strictly backward pointer past the 12-byte header: prevents
                // self-loops, mutual cycles, forward jumps, and header reads.
                if target < HEADER || target >= cur || target >= pkt.len() {
                    return None;
                }
                hops += 1;
                if hops > MAX_POINTER_HOPS {
                    return None;
                }
                if after_first_ptr.is_none() {
                    after_first_ptr = Some(cur + 2);
                }
                cur = target;
            }
            _ => return None,
        }
    }
}

/// Parse an untrusted DNS response packet for `expected_txid`, extracting up
/// to [`MAX_ADDRS`] IPv4 `A` records and their minimum TTL.
pub fn parse_response(pkt: &[u8], expected_txid: u16) -> Result<Response, ResponseError> {
    if pkt.len() < HEADER {
        return Err(ResponseError::Malformed);
    }
    if be16(pkt, 0) != expected_txid {
        return Err(ResponseError::Malformed);
    }
    let flags = be16(pkt, 2);
    if flags & FLAG_QR == 0 || flags & OPCODE_MASK != 0 {
        return Err(ResponseError::Malformed);
    }
    match flags & RCODE_MASK {
        RCODE_NOERROR => {}
        RCODE_NXDOMAIN => return Err(ResponseError::NotFound),
        _ => return Err(ResponseError::ServerFailure),
    }

    let qdcount = be16(pkt, 4) as usize;
    let ancount = be16(pkt, 6) as usize;
    let mut pos = HEADER;

    for _ in 0..qdcount {
        pos = skip_name(pkt, pos).ok_or(ResponseError::Malformed)?;
        pos = pos.checked_add(4).filter(|&end| end <= pkt.len()).ok_or(ResponseError::Malformed)?;
    }

    let mut addrs = [Ipv4::UNSPECIFIED; MAX_ADDRS];
    let mut count = 0usize;
    let mut min_ttl = u32::MAX;

    for _ in 0..ancount {
        pos = skip_name(pkt, pos).ok_or(ResponseError::Malformed)?;
        let header_end = pos.checked_add(10).filter(|&end| end <= pkt.len()).ok_or(ResponseError::Malformed)?;
        let rtype = be16(pkt, pos);
        let rclass = be16(pkt, pos + 2);
        let raw_ttl = be32(pkt, pos + 4);
        let rdlen = be16(pkt, pos + 8) as usize;
        pos = header_end;
        let rdata_end = pos.checked_add(rdlen).filter(|&end| end <= pkt.len()).ok_or(ResponseError::Malformed)?;

        if rtype == TYPE_A && rclass == CLASS_IN {
            if rdlen != 4 {
                return Err(ResponseError::Malformed);
            }
            if count < MAX_ADDRS {
                addrs[count] = Ipv4([pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]]);
                count += 1;
                // RFC 2181 §8: TTL with MSB set is treated as 0.
                let ttl = if raw_ttl & 0x8000_0000 != 0 { 0 } else { raw_ttl };
                min_ttl = min_ttl.min(ttl);
            }
        }
        pos = rdata_end;
    }

    if count == 0 {
        return Err(ResponseError::NotFound);
    }
    Ok(Response { addrs, count, ttl_s: min_ttl })
}

/// Parse an untrusted DNS response for `expected_txid`, extracting `A` and/or
/// `AAAA` records (`want_v4`, `want_v6`), minimum TTL, and the `TC` truncation bit.
pub fn parse_response_ip(pkt: &[u8], expected_txid: u16, want_v4: bool, want_v6: bool) -> Result<IpResponse, ResponseError> {
    if pkt.len() < HEADER {
        return Err(ResponseError::Malformed);
    }
    if be16(pkt, 0) != expected_txid {
        return Err(ResponseError::Malformed);
    }
    let flags = be16(pkt, 2);
    if flags & FLAG_QR == 0 || flags & OPCODE_MASK != 0 {
        return Err(ResponseError::Malformed);
    }
    let truncated = (flags & FLAG_TC) != 0;
    match flags & RCODE_MASK {
        RCODE_NOERROR => {}
        RCODE_NXDOMAIN => return Err(ResponseError::NotFound),
        _ => return Err(ResponseError::ServerFailure),
    }

    let qdcount = be16(pkt, 4) as usize;
    let ancount = be16(pkt, 6) as usize;
    let mut pos = HEADER;

    for _ in 0..qdcount {
        pos = skip_name(pkt, pos).ok_or(ResponseError::Malformed)?;
        pos = pos.checked_add(4).filter(|&end| end <= pkt.len()).ok_or(ResponseError::Malformed)?;
    }

    let mut addrs = [IpAddr::V4(Ipv4::UNSPECIFIED); MAX_ADDRS];
    let mut count = 0usize;
    let mut min_ttl = u32::MAX;

    for _ in 0..ancount {
        let Some(after_name) = skip_name(pkt, pos) else {
            if truncated {
                break;
            }
            return Err(ResponseError::Malformed);
        };
        pos = after_name;
        let Some(header_end) = pos.checked_add(10).filter(|&end| end <= pkt.len()) else {
            if truncated {
                break;
            }
            return Err(ResponseError::Malformed);
        };
        let rtype = be16(pkt, pos);
        let rclass = be16(pkt, pos + 2);
        let raw_ttl = be32(pkt, pos + 4);
        let rdlen = be16(pkt, pos + 8) as usize;
        pos = header_end;
        let Some(rdata_end) = pos.checked_add(rdlen).filter(|&end| end <= pkt.len()) else {
            if truncated {
                break;
            }
            return Err(ResponseError::Malformed);
        };

        if rclass == CLASS_IN {
            if want_v4 && rtype == TYPE_A {
                if rdlen != 4 {
                    return Err(ResponseError::Malformed);
                }
                if count < MAX_ADDRS {
                    addrs[count] = IpAddr::V4(Ipv4([pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]]));
                    count += 1;
                    let ttl = if raw_ttl & 0x8000_0000 != 0 { 0 } else { raw_ttl };
                    min_ttl = min_ttl.min(ttl);
                }
            } else if want_v6 && rtype == TYPE_AAAA {
                if rdlen != 16 {
                    return Err(ResponseError::Malformed);
                }
                if count < MAX_ADDRS {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&pkt[pos..pos + 16]);
                    addrs[count] = IpAddr::V6(Ipv6(b));
                    count += 1;
                    let ttl = if raw_ttl & 0x8000_0000 != 0 { 0 } else { raw_ttl };
                    min_ttl = min_ttl.min(ttl);
                }
            }
        }
        pos = rdata_end;
    }

    if count == 0 && !truncated {
        return Err(ResponseError::NotFound);
    }
    Ok(IpResponse { addrs, count, ttl_s: if count == 0 { 0 } else { min_ttl }, truncated })
}

/// Parse an untrusted DNS response for `expected_txid` and arbitrary `want_qtype`
/// (e.g. `HTTPS = 65`, `SVCB = 64`, `TXT = 16`, `SRV = 33`, `CNAME = 5`, `PTR = 12`).
///
/// Packs matching answer records into `out` as consecutive entries:
/// `[rtype: u16 LE, rclass: u16 LE, ttl_s: u32 LE, rdlen: u16 LE, rdata[rdlen]]`.
/// Returns `(bytes_written, count, min_ttl_s, truncated)`.
pub fn parse_response_rr(
    pkt: &[u8],
    expected_txid: u16,
    want_qtype: u16,
    out: &mut [u8],
) -> Result<(usize, u32, u32, bool), ResponseError> {
    if pkt.len() < HEADER || be16(pkt, 0) != expected_txid {
        return Err(ResponseError::Malformed);
    }
    let flags = be16(pkt, 2);
    if flags & FLAG_QR == 0 || flags & OPCODE_MASK != 0 {
        return Err(ResponseError::Malformed);
    }
    let truncated = (flags & FLAG_TC) != 0;
    match flags & RCODE_MASK {
        RCODE_NOERROR => {}
        RCODE_NXDOMAIN => return Err(ResponseError::NotFound),
        _ => return Err(ResponseError::ServerFailure),
    }
    let qdcount = be16(pkt, 4) as usize;
    let ancount = be16(pkt, 6) as usize;
    let mut pos = HEADER;
    for _ in 0..qdcount {
        pos = skip_name(pkt, pos).ok_or(ResponseError::Malformed)?;
        pos = pos.checked_add(4).filter(|&end| end <= pkt.len()).ok_or(ResponseError::Malformed)?;
    }
    let mut written = 0usize;
    let mut count = 0u32;
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        let Some(after_name) = skip_name(pkt, pos) else {
            if truncated {
                break;
            }
            return Err(ResponseError::Malformed);
        };
        pos = after_name;
        let Some(header_end) = pos.checked_add(10).filter(|&end| end <= pkt.len()) else {
            if truncated {
                break;
            }
            return Err(ResponseError::Malformed);
        };
        let rtype = be16(pkt, pos);
        let rclass = be16(pkt, pos + 2);
        let raw_ttl = be32(pkt, pos + 4);
        let rdlen = be16(pkt, pos + 8) as usize;
        pos = header_end;
        let Some(rdata_end) = pos.checked_add(rdlen).filter(|&end| end <= pkt.len()) else {
            if truncated {
                break;
            }
            return Err(ResponseError::Malformed);
        };
        if rclass == CLASS_IN && (want_qtype == 255 || rtype == want_qtype) {
            let need = 10 + rdlen;
            if written.checked_add(need).is_some_and(|e| e <= out.len()) {
                let ttl = if raw_ttl & 0x8000_0000 != 0 { 0 } else { raw_ttl };
                out[written..written + 2].copy_from_slice(&rtype.to_le_bytes());
                out[written + 2..written + 4].copy_from_slice(&rclass.to_le_bytes());
                out[written + 4..written + 8].copy_from_slice(&ttl.to_le_bytes());
                out[written + 8..written + 10].copy_from_slice(&(rdlen as u16).to_le_bytes());
                out[written + 10..written + need].copy_from_slice(&pkt[pos..rdata_end]);
                written += need;
                count += 1;
                min_ttl = min_ttl.min(ttl);
            }
        }
        pos = rdata_end;
    }
    if count == 0 && !truncated {
        return Err(ResponseError::NotFound);
    }
    Ok((written, count, if count == 0 { 0 } else { min_ttl }, truncated))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn make_header(txid: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&qd.to_be_bytes());
        out.extend_from_slice(&an.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }

    fn push_question(pkt: &mut Vec<u8>, name: &str) {
        for label in name.as_bytes().split(|&b| b == b'.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label);
        }
        pkt.push(0);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
    }

    fn push_a_ptr(pkt: &mut Vec<u8>, ptr: u16, ttl: u32, ip: [u8; 4]) {
        pkt.extend_from_slice(&(0xC000u16 | ptr).to_be_bytes());
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip);
    }

    #[test]
    fn validate_name_rules() {
        assert!(validate_name("a"));
        assert!(validate_name("localhost"));
        assert!(validate_name("example.com"));
        assert!(validate_name("a-1.b-2.example.org"));
        // Exact 63-char label and exact 253-char name.
        let l63 = "a".repeat(63);
        assert!(validate_name(&l63));
        let max_name = std::format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(max_name.len(), 253);
        assert!(validate_name(&max_name));

        // Invalid names.
        for bad in [
            "",
            ".",
            "..",
            ".example.com",
            "example.com.",
            "example..com",
            "-example.com",
            "example-.com",
            "ex_ample.com",
            "exam ple.com",
            "example.com\n",
            "example.com\0",
        ] {
            assert!(!validate_name(bad), "expected invalid: {bad:?}");
        }
        assert!(!validate_name(&"a".repeat(64)), "64-byte label must fail");
        let over_name = std::format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62));
        assert_eq!(over_name.len(), 254);
        assert!(!validate_name(&over_name), "254-byte name must fail");
    }

    #[test]
    fn build_query_wire_format() {
        let mut buf = [0u8; MAX_QUERY];
        let n = build_query(&mut buf, 0x1234, "www.example.com").unwrap();
        assert_eq!(n, 12 + 17 + 4);
        assert_eq!(&buf[0..12], &[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&buf[12..29], b"\x03www\x07example\x03com\x00");
        assert_eq!(&buf[29..33], &[0x00, 0x01, 0x00, 0x01]);
        assert!(build_query(&mut buf[..n - 1], 0x1234, "www.example.com").is_none());
        assert!(build_query(&mut buf, 0x1234, "bad..name").is_none());
    }

    #[test]
    fn parse_single_and_multi_a_records() {
        let mut pkt = make_header(0xABCD, 0x8180, 1, 2);
        push_question(&mut pkt, "example.com");
        push_a_ptr(&mut pkt, 12, 300, [93, 184, 216, 34]);
        push_a_ptr(&mut pkt, 12, 120, [93, 184, 216, 35]);

        let resp = parse_response(&pkt, 0xABCD).unwrap();
        assert_eq!(resp.addrs(), &[Ipv4([93, 184, 216, 34]), Ipv4([93, 184, 216, 35])]);
        assert_eq!(resp.ttl_s, 120);
    }

    #[test]
    fn parse_cname_plus_chained_compression_a() {
        // Question at offset 12: "\x03www\x07example\x03com\x00" (17 bytes, "example.com" at offset 16).
        let mut pkt = make_header(0x4242, 0x8180, 1, 2);
        push_question(&mut pkt, "www.example.com");
        // Answer 1: CNAME pointing to 12, RDATA = "\x04real" + ptr(16) -> starts at `cname_rdata`.
        pkt.extend_from_slice(&0xC00Cu16.to_be_bytes());
        pkt.extend_from_slice(&5u16.to_be_bytes()); // CNAME
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&600u32.to_be_bytes());
        pkt.extend_from_slice(&7u16.to_be_bytes()); // 1+4+2
        let cname_rdata = pkt.len() as u16;
        pkt.extend_from_slice(b"\x04real");
        pkt.extend_from_slice(&0xC010u16.to_be_bytes()); // ptr -> offset 16 ("example.com")
        // Answer 2: A record whose NAME points to `cname_rdata` (2-hop pointer chain!).
        push_a_ptr(&mut pkt, cname_rdata, 45, [10, 0, 2, 99]);

        let resp = parse_response(&pkt, 0x4242).unwrap();
        assert_eq!(resp.addrs(), &[Ipv4([10, 0, 2, 99])]);
        assert_eq!(resp.ttl_s, 45);
    }

    #[test]
    fn parse_caps_at_max_addrs() {
        let mut pkt = make_header(0x0001, 0x8180, 1, 10);
        push_question(&mut pkt, "many.example");
        for i in 0..10u8 {
            push_a_ptr(&mut pkt, 12, 60 + u32::from(i), [10, 0, 0, i + 1]);
        }
        let resp = parse_response(&pkt, 0x0001).unwrap();
        assert_eq!(resp.count, MAX_ADDRS);
        assert_eq!(resp.addrs[0], Ipv4([10, 0, 0, 1]));
        assert_eq!(resp.addrs[7], Ipv4([10, 0, 0, 8]));
        assert_eq!(resp.ttl_s, 60);
    }

    #[test]
    fn rejects_cyclic_and_hostile_compression_pointers() {
        // Self-pointer at offset 12 -> 0xC0 0x0C.
        let mut self_loop = make_header(0x1111, 0x8180, 1, 0);
        self_loop.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert_eq!(parse_response(&self_loop, 0x1111), Err(ResponseError::Malformed));

        // 2-node mutual cycle: offset 12 -> 14, offset 14 -> 12.
        let mut cycle = make_header(0x1111, 0x8180, 1, 0);
        cycle.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0, 1, 0, 1]);
        assert_eq!(parse_response(&cycle, 0x1111), Err(ResponseError::Malformed));

        // Pointer into header (offset 0).
        let mut hdr_ptr = make_header(0x1111, 0x8180, 1, 0);
        hdr_ptr.extend_from_slice(&[0xC0, 0x00, 0, 1, 0, 1]);
        assert_eq!(parse_response(&hdr_ptr, 0x1111), Err(ResponseError::Malformed));

        // Pointer past packet end.
        let mut oob_ptr = make_header(0x1111, 0x8180, 1, 0);
        oob_ptr.extend_from_slice(&[0xC0, 0xFE, 0, 1, 0, 1]);
        assert_eq!(parse_response(&oob_ptr, 0x1111), Err(ResponseError::Malformed));

        // Chain exceeding MAX_POINTER_HOPS (17 hops).
        let mut deep = make_header(0x1111, 0x8180, 0, 1);
        deep.extend_from_slice(b"\x01a\x00"); // offset 12
        let mut prev = 12u16;
        for _ in 0..=MAX_POINTER_HOPS {
            let cur = deep.len() as u16;
            deep.extend_from_slice(&(0xC000u16 | prev).to_be_bytes());
            prev = cur;
        }
        // Start answer name directly at offset 12? Instead put the answer name at the end pointing to `prev`.
        // Build with 1 question that starts with the 17-hop chain:
        let mut deep2 = make_header(0x1111, 0x8180, 1, 1);
        // Question 0 at 12: "\x01a\x00" + QTYPE + QCLASS
        deep2.extend_from_slice(b"\x01a\x00\x00\x01\x00\x01");
        // Dummy CNAME records chaining pointers backward 17 times
        let mut target = 12u16;
        for _ in 0..MAX_POINTER_HOPS {
            let next = deep2.len() as u16;
            deep2.extend_from_slice(&(0xC000u16 | target).to_be_bytes());
            target = next;
        }
        // Replace header to have qd=0, an=1 starting at offset 12? Even simpler: call skip_name directly!
        assert_eq!(skip_name(&deep, prev as usize), None, "17 pointer hops must be rejected");
    }

    #[test]
    fn rejects_wrong_txid_rcodes_and_truncation() {
        let mut pkt = make_header(0x9999, 0x8180, 1, 1);
        push_question(&mut pkt, "a.b");
        push_a_ptr(&mut pkt, 12, 60, [1, 2, 3, 4]);

        // Wrong txid.
        assert_eq!(parse_response(&pkt, 0x8888), Err(ResponseError::Malformed));
        // QR=0 (query, not response).
        let mut qr0 = pkt.clone();
        qr0[2] &= !0x80;
        assert_eq!(parse_response(&qr0, 0x9999), Err(ResponseError::Malformed));
        // Non-zero OPCODE.
        let mut op = pkt.clone();
        op[2] |= 0x08;
        assert_eq!(parse_response(&op, 0x9999), Err(ResponseError::Malformed));
        // NXDOMAIN (RCODE 3).
        let mut nx = make_header(0x9999, 0x8183, 1, 0);
        push_question(&mut nx, "nope.invalid");
        assert_eq!(parse_response(&nx, 0x9999), Err(ResponseError::NotFound));
        // SERVFAIL (RCODE 2) and REFUSED (RCODE 5).
        assert_eq!(parse_response(&make_header(0x9999, 0x8182, 0, 0), 0x9999), Err(ResponseError::ServerFailure));
        assert_eq!(parse_response(&make_header(0x9999, 0x8185, 0, 0), 0x9999), Err(ResponseError::ServerFailure));
        // NOERROR with 0 A records.
        let mut empty = make_header(0x9999, 0x8180, 1, 0);
        push_question(&mut empty, "aaaa-only.example");
        assert_eq!(parse_response(&empty, 0x9999), Err(ResponseError::NotFound));
        // Every prefix shorter than full packet is truncated -> Malformed.
        for cut in 0..pkt.len() {
            assert_eq!(parse_response(&pkt[..cut], 0x9999), Err(ResponseError::Malformed), "cut at {cut}");
        }
    }

    #[test]
    fn parse_https_and_txt_rrsets() {
        let mut pkt = make_header(0x4242, 0x8180, 1, 2);
        push_question(&mut pkt, "example.com");
        // RR 1: HTTPS (type 65), class IN, ttl 300, rdata [0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3']
        let https_rdata: &[u8] = &[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3'];
        pkt.extend_from_slice(&[0xC0, 12]);
        pkt.extend_from_slice(&TYPE_HTTPS.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&(https_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(https_rdata);
        // RR 2: TXT (type 16), class IN, ttl 120
        let txt_rdata: &[u8] = &[5, b'h', b'e', b'l', b'l', b'o'];
        pkt.extend_from_slice(&[0xC0, 12]);
        pkt.extend_from_slice(&TYPE_TXT.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(txt_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(txt_rdata);

        let mut out = [0u8; 128];
        let (n, count, ttl, tc) = parse_response_rr(&pkt, 0x4242, TYPE_HTTPS, &mut out).unwrap();
        assert_eq!((count, ttl, tc), (1, 300, false));
        assert_eq!(n, 10 + https_rdata.len());
        assert_eq!(u16::from_le_bytes([out[0], out[1]]), TYPE_HTTPS);
        assert_eq!(&out[10..n], https_rdata);

        let (n2, count2, ttl2, _) = parse_response_rr(&pkt, 0x4242, TYPE_TXT, &mut out).unwrap();
        assert_eq!((count2, ttl2), (1, 120));
        assert_eq!(&out[10..n2], txt_rdata);
    }
}
