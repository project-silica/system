//! IPv6 packet parser and builder (RFC 8200).
//!
//! Zero-allocation, `#![deny(unsafe_code)]`, with bounded extension header
//! walking (up to `MAX_EXT_HEADERS`) and strict payload length checks.
//! Fragmented IPv6 packets are refused cleanly (`Malformed::Unsupported`).

use crate::{Ipv6, Malformed, be16};

/// Fixed IPv6 header length in bytes.
pub const HEADER: usize = 40;
/// Minimum IPv6 link MTU (RFC 8200 §5).
pub const MIN_MTU: u16 = 1280;
/// Default hop limit for outgoing packets.
pub const DEFAULT_HOP_LIMIT: u8 = 64;
/// Hop limit required by NDP (RFC 4861).
pub const NDP_HOP_LIMIT: u8 = 255;

pub const HOPOPT: u8 = 0;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ROUTING: u8 = 43;
pub const FRAGMENT: u8 = 44;
pub const ICMPV6: u8 = 58;
pub const NO_NEXT: u8 = 59;
pub const DSTOPTS: u8 = 60;

/// Maximum extension headers skipped before refusing a hostile chain.
const MAX_EXT_HEADERS: usize = 8;

/// A parsed IPv6 packet with its resolved upper-layer protocol and payload.
#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub src: Ipv6,
    pub dst: Ipv6,
    pub next_header: u8,
    pub hop_limit: u8,
    pub payload: &'a [u8],
}

/// Parse an IPv6 packet from an Ethernet payload slice.
pub fn parse(p: &[u8]) -> Result<Packet<'_>, Malformed> {
    if p.len() < HEADER {
        return Err(Malformed::Truncated);
    }
    if p[0] >> 4 != 6 {
        return Err(Malformed::BadHeader);
    }
    let payload_len = be16(p, 4) as usize;
    let total = HEADER.checked_add(payload_len).ok_or(Malformed::BadHeader)?;
    if p.len() < total {
        return Err(Malformed::Truncated);
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&p[8..24]);
    dst.copy_from_slice(&p[24..40]);
    let hop_limit = p[7];
    let mut next = p[6];
    let mut body = &p[HEADER..total];

    let mut hops = 0usize;
    loop {
        match next {
            HOPOPT | ROUTING | DSTOPTS => {
                hops += 1;
                if hops > MAX_EXT_HEADERS {
                    return Err(Malformed::BadHeader);
                }
                if body.len() < 8 {
                    return Err(Malformed::Truncated);
                }
                let ext_next = body[0];
                let ext_len = (body[1] as usize + 1) * 8;
                if ext_len > body.len() {
                    return Err(Malformed::Truncated);
                }
                // Routing header with segments_left > 0 (source routing) is refused.
                if next == ROUTING && body[3] != 0 {
                    return Err(Malformed::BadHeader);
                }
                next = ext_next;
                body = &body[ext_len..];
            }
            FRAGMENT => return Err(Malformed::Fragment),
            _ => {
                return Ok(Packet { src: Ipv6(src), dst: Ipv6(dst), next_header: next, hop_limit, payload: body });
            }
        }
    }
}

/// Write a fixed 40-byte IPv6 header into `out` and return the payload slice.
pub fn header(out: &mut [u8], src: Ipv6, dst: Ipv6, next_header: u8, hop_limit: u8, payload_len: usize) -> Option<&mut [u8]> {
    let total = HEADER.checked_add(payload_len)?;
    let buf = out.get_mut(..total)?;
    header_only(&mut buf[..HEADER], src, dst, next_header, hop_limit, payload_len)?;
    Some(&mut buf[HEADER..total])
}

/// Write a fixed 40-byte IPv6 header alone into the first 40 bytes of `out`
/// for a payload of `payload_len` bytes written elsewhere (used by TX offload).
pub fn header_only(out: &mut [u8], src: Ipv6, dst: Ipv6, next_header: u8, hop_limit: u8, payload_len: usize) -> Option<()> {
    let plen = u16::try_from(payload_len).ok()?;
    let h = out.get_mut(..HEADER)?;
    h[0..4].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version 6, traffic class 0, flow label 0
    h[4..6].copy_from_slice(&plen.to_be_bytes());
    h[6] = next_header;
    h[7] = hop_limit;
    h[8..24].copy_from_slice(&src.0);
    h[24..40].copy_from_slice(&dst.0);
    Some(())
}

/// Build an IPv6 packet with `payload` copied in; returns total byte length.
pub fn build(out: &mut [u8], src: Ipv6, dst: Ipv6, next_header: u8, hop_limit: u8, payload: &[u8]) -> Option<usize> {
    let dst_payload = header(out, src, dst, next_header, hop_limit, payload.len())?;
    dst_payload.copy_from_slice(payload);
    Some(HEADER + payload.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_round_trips_and_skips_safe_extension_headers() {
        let mut buf = [0u8; 128];
        let n = build(&mut buf, Ipv6::LOOPBACK, Ipv6::ALL_NODES_LINK_LOCAL, ICMPV6, NDP_HOP_LIMIT, b"hello").unwrap();
        let pkt = parse(&buf[..n]).unwrap();
        assert_eq!(pkt.src, Ipv6::LOOPBACK);
        assert_eq!(pkt.dst, Ipv6::ALL_NODES_LINK_LOCAL);
        assert_eq!(pkt.next_header, ICMPV6);
        assert_eq!(pkt.hop_limit, NDP_HOP_LIMIT);
        assert_eq!(pkt.payload, b"hello");

        // Extension header (Hop-by-Hop 8 bytes -> UDP).
        let mut ext_payload = [0u8; 16];
        ext_payload[0] = UDP;
        ext_payload[1] = 0; // (0 + 1) * 8 = 8 bytes
        ext_payload[8..16].copy_from_slice(b"12345678");
        let n = build(&mut buf, Ipv6::LOOPBACK, Ipv6::LOOPBACK, HOPOPT, 64, &ext_payload).unwrap();
        let pkt = parse(&buf[..n]).unwrap();
        assert_eq!(pkt.next_header, UDP);
        assert_eq!(pkt.payload, b"12345678");

        // Fragment header refused.
        let n = build(&mut buf, Ipv6::LOOPBACK, Ipv6::LOOPBACK, FRAGMENT, 64, &[0u8; 8]).unwrap();
        assert_eq!(parse(&buf[..n]).unwrap_err(), Malformed::Fragment);

        // Wrong version refused.
        buf[0] = 0x45;
        assert_eq!(parse(&buf[..n]).unwrap_err(), Malformed::BadHeader);
    }
}
