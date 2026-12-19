//! ICMPv6 & Neighbor Discovery Protocol (RFC 4443, RFC 4861, RFC 8106 RDNSS).
//!
//! Zero-allocation parsers and builders for Echo Request/Reply, Router
//! Solicitation, Router Advertisement (Prefix Info + RDNSS + MTU + SLLAO),
//! Neighbor Solicitation, and Neighbor Advertisement.

use crate::checksum::Sum;
use crate::{Ipv6, Mac, Malformed, be16, be32, ipv6};

pub const PACKET_TOO_BIG: u8 = 2;
pub const ECHO_REQUEST: u8 = 128;
pub const ECHO_REPLY: u8 = 129;
pub const ROUTER_SOLICITATION: u8 = 133;
pub const ROUTER_ADVERTISEMENT: u8 = 134;
pub const NEIGHBOR_SOLICITATION: u8 = 135;
pub const NEIGHBOR_ADVERTISEMENT: u8 = 136;

pub const OPT_SOURCE_LINK_ADDR: u8 = 1;
pub const OPT_TARGET_LINK_ADDR: u8 = 2;
pub const OPT_PREFIX_INFO: u8 = 3;
pub const OPT_MTU: u8 = 5;
pub const OPT_RDNSS: u8 = 25;

pub const NA_ROUTER: u8 = 0x80;
pub const NA_SOLICITED: u8 = 0x40;
pub const NA_OVERRIDE: u8 = 0x20;

pub const RA_MANAGED: u8 = 0x80;
pub const RA_OTHER: u8 = 0x40;

pub const PREFIX_ON_LINK: u8 = 0x80;
pub const PREFIX_AUTONOMOUS: u8 = 0x40;

/// Maximum prefixes extracted from one Router Advertisement.
pub const MAX_RA_PREFIXES: usize = 4;
/// Maximum RDNSS IPv6 DNS servers extracted from one Router Advertisement.
pub const MAX_RA_DNS: usize = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrefixInfo {
    pub prefix: Ipv6,
    pub prefix_len: u8,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_lifetime_s: u32,
    pub preferred_lifetime_s: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouterAdv {
    pub cur_hop_limit: u8,
    pub managed: bool,
    pub other: bool,
    pub router_lifetime_s: u16,
    pub src_mac: Option<Mac>,
    pub mtu: Option<u32>,
    pub prefixes: [PrefixInfo; MAX_RA_PREFIXES],
    pub prefix_count: usize,
    pub dns: [Ipv6; MAX_RA_DNS],
    pub dns_count: usize,
    pub dns_lifetime_s: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotedV6 {
    pub proto: u8,
    pub src: Ipv6,
    pub dst: Ipv6,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_seq: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    PacketTooBig { mtu: u32, quoted: &'a [u8] },
    EchoRequest { id: u16, seq: u16, data: &'a [u8] },
    EchoReply { id: u16, seq: u16, data: &'a [u8] },
    NeighborSolicitation { target: Ipv6, src_mac: Option<Mac> },
    NeighborAdvertisement { target: Ipv6, router: bool, solicited: bool, override_flag: bool, target_mac: Option<Mac> },
    RouterAdvertisement(RouterAdv),
    Other { kind: u8, code: u8 },
}

fn read_ipv6(p: &[u8], at: usize) -> Ipv6 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&p[at..at + 16]);
    Ipv6(b)
}

fn read_mac(p: &[u8], at: usize) -> Mac {
    let mut b = [0u8; 6];
    b.copy_from_slice(&p[at..at + 6]);
    Mac(b)
}

/// Parse an ICMPv6 packet, verifying the mandatory IPv6 pseudo-header checksum.
pub fn parse(p: &[u8], src: Ipv6, dst: Ipv6) -> Result<Message<'_>, Malformed> {
    if p.len() < 4 {
        return Err(Malformed::Truncated);
    }
    if Sum::new().pseudo_v6(src, dst, ipv6::ICMPV6, p.len() as u32).bytes(p).finish() != 0 {
        return Err(Malformed::BadChecksum);
    }
    let kind = p[0];
    let code = p[1];
    match kind {
        PACKET_TOO_BIG => {
            if code != 0 || p.len() < 8 {
                return Err(Malformed::Truncated);
            }
            Ok(Message::PacketTooBig { mtu: be32(p, 4), quoted: &p[8..] })
        }
        ECHO_REQUEST | ECHO_REPLY => {
            if code != 0 {
                return Err(Malformed::BadHeader);
            }
            if p.len() < 8 {
                return Err(Malformed::Truncated);
            }
            let id = be16(p, 4);
            let seq = be16(p, 6);
            let data = &p[8..];
            Ok(if kind == ECHO_REQUEST { Message::EchoRequest { id, seq, data } } else { Message::EchoReply { id, seq, data } })
        }
        NEIGHBOR_SOLICITATION => {
            if code != 0 || p.len() < 24 {
                return Err(Malformed::Truncated);
            }
            let target = read_ipv6(p, 8);
            if target.is_multicast() {
                return Err(Malformed::BadHeader);
            }
            let mut src_mac = None;
            let mut off = 24;
            while off < p.len() {
                if off + 2 > p.len() {
                    return Err(Malformed::Truncated);
                }
                let opt_type = p[off];
                let opt_len = (p[off + 1] as usize) * 8;
                if opt_len == 0 || off + opt_len > p.len() {
                    return Err(Malformed::BadHeader);
                }
                if opt_type == OPT_SOURCE_LINK_ADDR && opt_len >= 8 {
                    src_mac = Some(read_mac(p, off + 2));
                }
                off += opt_len;
            }
            Ok(Message::NeighborSolicitation { target, src_mac })
        }
        NEIGHBOR_ADVERTISEMENT => {
            if code != 0 || p.len() < 24 {
                return Err(Malformed::Truncated);
            }
            let flags = p[4];
            let target = read_ipv6(p, 8);
            if target.is_multicast() {
                return Err(Malformed::BadHeader);
            }
            let mut target_mac = None;
            let mut off = 24;
            while off < p.len() {
                if off + 2 > p.len() {
                    return Err(Malformed::Truncated);
                }
                let opt_type = p[off];
                let opt_len = (p[off + 1] as usize) * 8;
                if opt_len == 0 || off + opt_len > p.len() {
                    return Err(Malformed::BadHeader);
                }
                if opt_type == OPT_TARGET_LINK_ADDR && opt_len >= 8 {
                    target_mac = Some(read_mac(p, off + 2));
                }
                off += opt_len;
            }
            Ok(Message::NeighborAdvertisement {
                target,
                router: flags & NA_ROUTER != 0,
                solicited: flags & NA_SOLICITED != 0,
                override_flag: flags & NA_OVERRIDE != 0,
                target_mac,
            })
        }
        ROUTER_ADVERTISEMENT => {
            if code != 0 || p.len() < 16 {
                return Err(Malformed::Truncated);
            }
            let mut ra = RouterAdv {
                cur_hop_limit: p[4],
                managed: p[5] & RA_MANAGED != 0,
                other: p[5] & RA_OTHER != 0,
                router_lifetime_s: be16(p, 6),
                src_mac: None,
                mtu: None,
                prefixes: [PrefixInfo::default(); MAX_RA_PREFIXES],
                prefix_count: 0,
                dns: [Ipv6::UNSPECIFIED; MAX_RA_DNS],
                dns_count: 0,
                dns_lifetime_s: 0,
            };
            let mut off = 16;
            while off < p.len() {
                if off + 2 > p.len() {
                    return Err(Malformed::Truncated);
                }
                let opt_type = p[off];
                let opt_len = (p[off + 1] as usize) * 8;
                if opt_len == 0 || off + opt_len > p.len() {
                    return Err(Malformed::BadHeader);
                }
                match opt_type {
                    OPT_SOURCE_LINK_ADDR if opt_len >= 8 => {
                        ra.src_mac = Some(read_mac(p, off + 2));
                    }
                    OPT_MTU if opt_len >= 8 => {
                        ra.mtu = Some(be32(p, off + 4));
                    }
                    OPT_PREFIX_INFO if opt_len == 32 => {
                        if ra.prefix_count < MAX_RA_PREFIXES {
                            let flags = p[off + 3];
                            ra.prefixes[ra.prefix_count] = PrefixInfo {
                                prefix: read_ipv6(p, off + 16),
                                prefix_len: p[off + 2],
                                on_link: flags & PREFIX_ON_LINK != 0,
                                autonomous: flags & PREFIX_AUTONOMOUS != 0,
                                valid_lifetime_s: be32(p, off + 4),
                                preferred_lifetime_s: be32(p, off + 8),
                            };
                            ra.prefix_count += 1;
                        }
                    }
                    OPT_RDNSS if opt_len >= 24 && (opt_len - 8).is_multiple_of(16) => {
                        let lifetime = be32(p, off + 4);
                        if lifetime > 0 {
                            ra.dns_lifetime_s = ra.dns_lifetime_s.max(lifetime);
                            let mut pos = off + 8;
                            while pos + 16 <= off + opt_len && ra.dns_count < MAX_RA_DNS {
                                let addr = read_ipv6(p, pos);
                                if !addr.is_unspecified() && !addr.is_multicast() {
                                    ra.dns[ra.dns_count] = addr;
                                    ra.dns_count += 1;
                                }
                                pos += 16;
                            }
                        }
                    }
                    _ => {}
                }
                off += opt_len;
            }
            Ok(Message::RouterAdvertisement(ra))
        }
        _ => Ok(Message::Other { kind, code }),
    }
}

fn finalize(buf: &mut [u8], src: Ipv6, dst: Ipv6) -> usize {
    buf[2..4].fill(0);
    let csum = Sum::new().pseudo_v6(src, dst, ipv6::ICMPV6, buf.len() as u32).bytes(buf).finish();
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf.len()
}

pub fn build_echo(out: &mut [u8], src: Ipv6, dst: Ipv6, reply: bool, id: u16, seq: u16, data: &[u8]) -> Option<usize> {
    let len = 8 + data.len();
    let buf = out.get_mut(..len)?;
    buf[0] = if reply { ECHO_REPLY } else { ECHO_REQUEST };
    buf[1] = 0;
    buf[4..6].copy_from_slice(&id.to_be_bytes());
    buf[6..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..].copy_from_slice(data);
    Some(finalize(buf, src, dst))
}

pub fn build_router_solicitation(out: &mut [u8], src: Ipv6, src_mac: Option<Mac>) -> Option<usize> {
    let len = if src_mac.is_some() { 16 } else { 8 };
    let buf = out.get_mut(..len)?;
    buf.fill(0);
    buf[0] = ROUTER_SOLICITATION;
    if let Some(mac) = src_mac {
        buf[8] = OPT_SOURCE_LINK_ADDR;
        buf[9] = 1;
        buf[10..16].copy_from_slice(&mac.0);
    }
    Some(finalize(buf, src, Ipv6::ALL_ROUTERS_LINK_LOCAL))
}

pub fn build_neighbor_solicitation(out: &mut [u8], src: Ipv6, dst: Ipv6, target: Ipv6, src_mac: Option<Mac>) -> Option<usize> {
    let include_opt = src_mac.is_some() && !src.is_unspecified();
    let len = if include_opt { 32 } else { 24 };
    let buf = out.get_mut(..len)?;
    buf.fill(0);
    buf[0] = NEIGHBOR_SOLICITATION;
    buf[8..24].copy_from_slice(&target.0);
    if include_opt && let Some(mac) = src_mac {
        buf[24] = OPT_SOURCE_LINK_ADDR;
        buf[25] = 1;
        buf[26..32].copy_from_slice(&mac.0);
    }
    Some(finalize(buf, src, dst))
}

pub fn build_neighbor_advertisement(
    out: &mut [u8],
    src: Ipv6,
    dst: Ipv6,
    target: Ipv6,
    flags: u8,
    target_mac: Option<Mac>,
) -> Option<usize> {
    let len = if target_mac.is_some() { 32 } else { 24 };
    let buf = out.get_mut(..len)?;
    buf.fill(0);
    buf[0] = NEIGHBOR_ADVERTISEMENT;
    buf[4] = flags;
    buf[8..24].copy_from_slice(&target.0);
    if let Some(mac) = target_mac {
        buf[24] = OPT_TARGET_LINK_ADDR;
        buf[25] = 1;
        buf[26..32].copy_from_slice(&mac.0);
    }
    Some(finalize(buf, src, dst))
}

/// Extract the quoted IPv6 TCP or UDP 4-tuple (plus TCP sequence number when
/// `proto == ipv6::TCP`) from an ICMPv6 Type 2 Packet Too Big payload (RFC 4443 / RFC 8201).
pub fn parse_quoted_v6(quoted: &[u8]) -> Option<QuotedV6> {
    if quoted.len() < ipv6::HEADER + 4 || (quoted[0] >> 4) != 6 {
        return None;
    }
    let proto = quoted[6];
    let src = read_ipv6(quoted, 8);
    let dst = read_ipv6(quoted, 24);
    let l4 = &quoted[ipv6::HEADER..];
    match proto {
        ipv6::TCP => {
            if l4.len() < 8 {
                return None;
            }
            Some(QuotedV6 { proto, src, dst, src_port: be16(l4, 0), dst_port: be16(l4, 2), tcp_seq: be32(l4, 4) })
        }
        ipv6::UDP => Some(QuotedV6 { proto, src, dst, src_port: be16(l4, 0), dst_port: be16(l4, 2), tcp_seq: 0 }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmpv6_echo_ns_na_ra_roundtrip() {
        let mut buf = [0u8; 128];
        let a = Ipv6::link_local_from_mac(Mac([0x52, 0x54, 0, 1, 2, 3]));
        let b = Ipv6::link_local_from_mac(Mac([0x52, 0x54, 0, 4, 5, 6]));
        let n = build_echo(&mut buf, a, b, false, 7, 9, b"ping6").unwrap();
        assert_eq!(parse(&buf[..n], a, b).unwrap(), Message::EchoRequest { id: 7, seq: 9, data: b"ping6" });
        assert_eq!(parse(&buf[..n], a, Ipv6::LOOPBACK).unwrap_err(), Malformed::BadChecksum);

        let n = build_neighbor_solicitation(&mut buf, a, b.solicited_node(), b, Some(Mac([1, 2, 3, 4, 5, 6]))).unwrap();
        assert_eq!(
            parse(&buf[..n], a, b.solicited_node()).unwrap(),
            Message::NeighborSolicitation { target: b, src_mac: Some(Mac([1, 2, 3, 4, 5, 6])) }
        );

        let n = build_neighbor_advertisement(&mut buf, b, a, b, NA_SOLICITED | NA_OVERRIDE, Some(Mac([6, 5, 4, 3, 2, 1]))).unwrap();
        assert_eq!(
            parse(&buf[..n], b, a).unwrap(),
            Message::NeighborAdvertisement {
                target: b,
                router: false,
                solicited: true,
                override_flag: true,
                target_mac: Some(Mac([6, 5, 4, 3, 2, 1])),
            }
        );

        // Synthetic Router Advertisement with Prefix Info + RDNSS + SLLAO.
        let mut ra = [0u8; 16 + 8 + 32 + 24];
        ra[0] = ROUTER_ADVERTISEMENT;
        ra[4] = 64;
        ra[5] = RA_OTHER;
        ra[6..8].copy_from_slice(&1800u16.to_be_bytes());
        // SLLAO (8 bytes at 16)
        ra[16] = OPT_SOURCE_LINK_ADDR;
        ra[17] = 1;
        ra[18..24].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        // Prefix Info (32 bytes at 24)
        ra[24] = OPT_PREFIX_INFO;
        ra[25] = 4;
        ra[26] = 64;
        ra[27] = PREFIX_ON_LINK | PREFIX_AUTONOMOUS;
        ra[28..32].copy_from_slice(&86400u32.to_be_bytes());
        ra[32..36].copy_from_slice(&14400u32.to_be_bytes());
        ra[40..48].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1]);
        // RDNSS (24 bytes at 56)
        ra[56] = OPT_RDNSS;
        ra[57] = 3;
        ra[60..64].copy_from_slice(&3600u32.to_be_bytes());
        ra[64..80].copy_from_slice(&[0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88]);
        let n = finalize(&mut ra, b, Ipv6::ALL_NODES_LINK_LOCAL);
        let Message::RouterAdvertisement(parsed) = parse(&ra[..n], b, Ipv6::ALL_NODES_LINK_LOCAL).unwrap() else {
            panic!("expected RA");
        };
        assert_eq!(parsed.router_lifetime_s, 1800);
        assert!(parsed.other && !parsed.managed);
        assert_eq!(parsed.src_mac, Some(Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])));
        assert_eq!(parsed.prefix_count, 1);
        assert_eq!(parsed.prefixes[0].prefix_len, 64);
        assert_eq!(parsed.dns_count, 1);
        assert_eq!(parsed.dns[0].0[0..4], [0x20, 0x01, 0x48, 0x60]);
    }

    #[test]
    fn icmpv6_packet_too_big_parses_tcp_and_udp() {
        let src = Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let dst = Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut msg = [0u8; 8 + ipv6::HEADER + 8];
        msg[0] = PACKET_TOO_BIG;
        msg[4..8].copy_from_slice(&1280u32.to_be_bytes());
        msg[8] = 0x60;
        msg[8 + 6] = ipv6::TCP;
        msg[8 + 8..8 + 24].copy_from_slice(&src.0);
        msg[8 + 24..8 + 40].copy_from_slice(&dst.0);
        msg[8 + 40..8 + 42].copy_from_slice(&51234u16.to_be_bytes());
        msg[8 + 42..8 + 44].copy_from_slice(&443u16.to_be_bytes());
        msg[8 + 44..8 + 48].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        let n = finalize(&mut msg, dst, src);
        let Message::PacketTooBig { mtu, quoted } = parse(&msg[..n], dst, src).unwrap() else {
            panic!("expected PacketTooBig");
        };
        assert_eq!(mtu, 1280);
        let q = parse_quoted_v6(quoted).unwrap();
        assert_eq!(q, QuotedV6 { proto: ipv6::TCP, src, dst, src_port: 51234, dst_port: 443, tcp_seq: 0xDEAD_BEEF });

        // UDP variant
        msg[2..4].fill(0);
        msg[8 + 6] = ipv6::UDP;
        let n2 = finalize(&mut msg, dst, src);
        let Message::PacketTooBig { mtu: mtu2, quoted: q2 } = parse(&msg[..n2], dst, src).unwrap() else {
            panic!("expected UDP PacketTooBig");
        };
        assert_eq!(mtu2, 1280);
        let uq = parse_quoted_v6(q2).unwrap();
        assert_eq!(uq, QuotedV6 { proto: ipv6::UDP, src, dst, src_port: 51234, dst_port: 443, tcp_seq: 0 });
    }
}
