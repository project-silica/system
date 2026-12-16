//! DHCPv6 client wire format (RFC 8415): Solicit, Advertise, Request, Reply,
//! and Information-Request (stateless DNS discovery).
//!
//! Zero-allocation, `#![deny(unsafe_code)]`, strictly bounds-checked.

use crate::icmpv6::MAX_RA_DNS;
use crate::{Ipv6, Mac, Malformed, be16, be32};

pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;

pub const MSG_SOLICIT: u8 = 1;
pub const MSG_ADVERTISE: u8 = 2;
pub const MSG_REQUEST: u8 = 3;
pub const MSG_REPLY: u8 = 7;
pub const MSG_INFO_REQUEST: u8 = 11;

pub const OPT_CLIENTID: u16 = 1;
pub const OPT_SERVERID: u16 = 2;
pub const OPT_IA_NA: u16 = 3;
pub const OPT_IAADDR: u16 = 5;
pub const OPT_ORO: u16 = 6;
pub const OPT_ELAPSED_TIME: u16 = 8;
pub const OPT_DNS_SERVERS: u16 = 23;

pub const MAX_DUID: usize = 32;

/// Build a 10-byte DUID-LL (`type = 3`, `hw = Ethernet(1)`, `mac`).
pub fn duid_ll(mac: Mac) -> [u8; 10] {
    [0, 3, 0, 1, mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5]]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub msg_type: u8,
    pub xid: [u8; 3],
    pub server_duid: [u8; MAX_DUID],
    pub server_duid_len: usize,
    pub addr: Option<(Ipv6, u32)>,
    pub dns: [Ipv6; MAX_RA_DNS],
    pub dns_count: usize,
}

fn put_opt(buf: &mut [u8], pos: &mut usize, code: u16, data: &[u8]) -> Option<()> {
    let end = pos.checked_add(4)?.checked_add(data.len())?;
    let dst = buf.get_mut(*pos..end)?;
    dst[0..2].copy_from_slice(&code.to_be_bytes());
    dst[2..4].copy_from_slice(&(data.len() as u16).to_be_bytes());
    dst[4..].copy_from_slice(data);
    *pos = end;
    Some(())
}

/// Build a DHCPv6 Solicit or Information-Request message.
pub fn build_solicit(out: &mut [u8], msg_type: u8, xid: [u8; 3], mac: Mac, iaid: u32) -> Option<usize> {
    if out.len() < 4 {
        return None;
    }
    out[0] = msg_type;
    out[1..4].copy_from_slice(&xid);
    let mut pos = 4;
    let duid = duid_ll(mac);
    put_opt(out, &mut pos, OPT_CLIENTID, &duid)?;
    put_opt(out, &mut pos, OPT_ELAPSED_TIME, &[0, 0])?;
    put_opt(out, &mut pos, OPT_ORO, &OPT_DNS_SERVERS.to_be_bytes())?;
    if msg_type == MSG_SOLICIT {
        let mut ia = [0u8; 12];
        ia[0..4].copy_from_slice(&iaid.to_be_bytes());
        put_opt(out, &mut pos, OPT_IA_NA, &ia)?;
    }
    Some(pos)
}

/// Build a DHCPv6 Request echoing the server DUID and offered IA_NA address.
pub fn build_request(out: &mut [u8], xid: [u8; 3], mac: Mac, server_duid: &[u8], iaid: u32, addr: Ipv6) -> Option<usize> {
    if out.len() < 4 {
        return None;
    }
    out[0] = MSG_REQUEST;
    out[1..4].copy_from_slice(&xid);
    let mut pos = 4;
    let duid = duid_ll(mac);
    put_opt(out, &mut pos, OPT_CLIENTID, &duid)?;
    put_opt(out, &mut pos, OPT_SERVERID, server_duid)?;
    put_opt(out, &mut pos, OPT_ELAPSED_TIME, &[0, 0])?;
    put_opt(out, &mut pos, OPT_ORO, &OPT_DNS_SERVERS.to_be_bytes())?;
    // IA_NA (12 B) + IAADDR sub-option (4 B hdr + 24 B body = 28 B) = 40 B.
    let mut ia = [0u8; 40];
    ia[0..4].copy_from_slice(&iaid.to_be_bytes());
    ia[12..14].copy_from_slice(&OPT_IAADDR.to_be_bytes());
    ia[14..16].copy_from_slice(&24u16.to_be_bytes());
    ia[16..32].copy_from_slice(&addr.0);
    put_opt(out, &mut pos, OPT_IA_NA, &ia)?;
    Some(pos)
}

/// Parse an untrusted DHCPv6 Advertise or Reply message.
pub fn parse_reply(pkt: &[u8], expected_xid: [u8; 3], expected_mac: Mac) -> Result<Reply, Malformed> {
    if pkt.len() < 4 {
        return Err(Malformed::Truncated);
    }
    let msg_type = pkt[0];
    if msg_type != MSG_ADVERTISE && msg_type != MSG_REPLY {
        return Err(Malformed::BadHeader);
    }
    if pkt[1..4] != expected_xid {
        return Err(Malformed::BadHeader);
    }
    let expected_duid = duid_ll(expected_mac);
    let mut client_ok = false;
    let mut reply = Reply {
        msg_type,
        xid: expected_xid,
        server_duid: [0; MAX_DUID],
        server_duid_len: 0,
        addr: None,
        dns: [Ipv6::UNSPECIFIED; MAX_RA_DNS],
        dns_count: 0,
    };

    let mut off = 4;
    while off < pkt.len() {
        if off + 4 > pkt.len() {
            return Err(Malformed::Truncated);
        }
        let code = be16(pkt, off);
        let len = be16(pkt, off + 2) as usize;
        let end = off.checked_add(4).and_then(|v| v.checked_add(len)).ok_or(Malformed::BadHeader)?;
        if end > pkt.len() {
            return Err(Malformed::Truncated);
        }
        let body = &pkt[off + 4..end];
        match code {
            OPT_CLIENTID => {
                if body == expected_duid {
                    client_ok = true;
                }
            }
            OPT_SERVERID => {
                if !body.is_empty() && body.len() <= MAX_DUID {
                    reply.server_duid[..body.len()].copy_from_slice(body);
                    reply.server_duid_len = body.len();
                }
            }
            OPT_IA_NA if body.len() >= 12 => {
                let mut sub = 12;
                while sub + 4 <= body.len() {
                    let sc = be16(body, sub);
                    let sl = be16(body, sub + 2) as usize;
                    let send = sub.checked_add(4).and_then(|v| v.checked_add(sl)).ok_or(Malformed::BadHeader)?;
                    if send > body.len() {
                        return Err(Malformed::Truncated);
                    }
                    if sc == OPT_IAADDR && sl >= 24 && reply.addr.is_none() {
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(&body[sub + 4..sub + 20]);
                        let valid_s = be32(body, sub + 24);
                        let addr = Ipv6(ip);
                        if !addr.is_unspecified() && !addr.is_multicast() && valid_s > 0 {
                            reply.addr = Some((addr, valid_s));
                        }
                    }
                    sub = send;
                }
            }
            OPT_DNS_SERVERS if len.is_multiple_of(16) => {
                let mut pos = 0;
                while pos + 16 <= body.len() && reply.dns_count < MAX_RA_DNS {
                    let mut ip = [0u8; 16];
                    ip.copy_from_slice(&body[pos..pos + 16]);
                    let addr = Ipv6(ip);
                    if !addr.is_unspecified() && !addr.is_multicast() {
                        reply.dns[reply.dns_count] = addr;
                        reply.dns_count += 1;
                    }
                    pos += 16;
                }
            }
            _ => {}
        }
        off = end;
    }

    if !client_ok || reply.server_duid_len == 0 {
        return Err(Malformed::BadHeader);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcpv6_solicit_request_and_reply_roundtrip() {
        let mac = Mac([0x52, 0x54, 0, 1, 2, 3]);
        let xid = [0x12, 0x34, 0x56];
        let mut buf = [0u8; 128];
        let n = build_solicit(&mut buf, MSG_SOLICIT, xid, mac, 1).unwrap();
        assert_eq!(buf[0], MSG_SOLICIT);
        assert!(n > 20);

        // Build a synthetic Reply with CLIENTID, SERVERID, IA_NA(IAADDR), DNS_SERVERS.
        let mut rep = [0u8; 256];
        rep[0] = MSG_REPLY;
        rep[1..4].copy_from_slice(&xid);
        let mut pos = 4;
        put_opt(&mut rep, &mut pos, OPT_CLIENTID, &duid_ll(mac)).unwrap();
        put_opt(&mut rep, &mut pos, OPT_SERVERID, &[0, 3, 0, 1, 9, 8, 7, 6, 5, 4]).unwrap();
        let mut ia = [0u8; 40];
        ia[12..14].copy_from_slice(&OPT_IAADDR.to_be_bytes());
        ia[14..16].copy_from_slice(&24u16.to_be_bytes());
        let offered = Ipv6([0xfd, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x42]);
        ia[16..32].copy_from_slice(&offered.0);
        ia[36..40].copy_from_slice(&3600u32.to_be_bytes());
        put_opt(&mut rep, &mut pos, OPT_IA_NA, &ia).unwrap();
        let dns = Ipv6([0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
        put_opt(&mut rep, &mut pos, OPT_DNS_SERVERS, &dns.0).unwrap();

        let parsed = parse_reply(&rep[..pos], xid, mac).unwrap();
        assert_eq!(parsed.addr, Some((offered, 3600)));
        assert_eq!(parsed.dns_count, 1);
        assert_eq!(parsed.dns[0], dns);

        let n = build_request(&mut buf, xid, mac, &parsed.server_duid[..parsed.server_duid_len], 1, offered).unwrap();
        assert_eq!(buf[0], MSG_REQUEST);
        assert!(n > 50);
    }
}
