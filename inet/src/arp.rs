//! ARP for IPv4 over Ethernet (RFC 826): who has an address, and who
//! answers for it. Only that pairing is spoken; any other hardware or
//! protocol type is a malformed packet here.

use crate::{Ipv4, Mac, Malformed, be16};

/// The packet's length (Ethernet hardware, IPv4 protocol).
pub const LEN: usize = 28;
/// A request: who has `target_ip`?
pub const REQUEST: u16 = 1;
/// A reply: `sender_ip` is at `sender_mac`.
pub const REPLY: u16 = 2;

/// An ARP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arp {
    pub op: u16,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4,
    pub target_mac: Mac,
    pub target_ip: Ipv4,
}

/// Read an ARP packet (an Ethernet frame's payload; padding after it is
/// ignored).
pub fn parse(p: &[u8]) -> Result<Arp, Malformed> {
    if p.len() < LEN {
        return Err(Malformed::Truncated);
    }
    // Ethernet (1), IPv4 (0x0800), six-byte and four-byte addresses.
    if be16(p, 0) != 1 || be16(p, 2) != 0x0800 || p[4] != 6 || p[5] != 4 {
        return Err(Malformed::BadHeader);
    }
    let op = be16(p, 6);
    if op != REQUEST && op != REPLY {
        return Err(Malformed::BadHeader);
    }
    let mac = |at: usize| {
        let mut m = [0u8; 6];
        m.copy_from_slice(&p[at..at + 6]);
        Mac(m)
    };
    let ip = |at: usize| Ipv4([p[at], p[at + 1], p[at + 2], p[at + 3]]);
    Ok(Arp { op, sender_mac: mac(8), sender_ip: ip(14), target_mac: mac(18), target_ip: ip(24) })
}

/// Write `a` into `out`; returns [`LEN`].
pub fn build(out: &mut [u8], a: &Arp) -> Option<usize> {
    let out = out.get_mut(..LEN)?;
    out[0..8].copy_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 0]);
    out[6..8].copy_from_slice(&a.op.to_be_bytes());
    out[8..14].copy_from_slice(&a.sender_mac.0);
    out[14..18].copy_from_slice(&a.sender_ip.0);
    out[18..24].copy_from_slice(&a.target_mac.0);
    out[24..28].copy_from_slice(&a.target_ip.0);
    Some(LEN)
}

/// Write an RFC 5227 §2.1.1 ARP probe (sender IP `0.0.0.0`, target IP `candidate`).
pub fn probe(out: &mut [u8], sender_mac: Mac, candidate: Ipv4) -> Option<usize> {
    build(out, &Arp { op: REQUEST, sender_mac, sender_ip: Ipv4([0, 0, 0, 0]), target_mac: Mac::ZERO, target_ip: candidate })
}

/// Write an RFC 5227 §2.3 ARP announcement (gratuitous ARP: sender IP == target IP == `ip`).
pub fn announce(out: &mut [u8], mac: Mac, ip: Ipv4) -> Option<usize> {
    build(out, &Arp { op: REQUEST, sender_mac: mac, sender_ip: ip, target_mac: Mac::ZERO, target_ip: ip })
}

/// Whether `pkt` signals an RFC 5227 §2.1.1 address conflict for `candidate`:
/// another host already owns `candidate` (`sender_ip == candidate`) or is
/// simultaneously probing for it (`sender_ip == 0.0.0.0 && target_ip == candidate`).
pub fn is_conflict(pkt: &Arp, our_mac: Mac, candidate: Ipv4) -> bool {
    if pkt.sender_mac == our_mac {
        return false;
    }
    pkt.sender_ip == candidate || (pkt.sender_ip == Ipv4([0, 0, 0, 0]) && pkt.target_ip == candidate)
}

/// RFC 5227 Duplicate Address Detection (DAD) state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DadState {
    Probing { sent: u8, next_at: u64 },
    Confirmed,
    Conflict { by: Mac },
}

/// Action requested by [`Dad::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DadAction {
    SendProbe,
    SendAnnounce,
}

/// Probes a candidate IPv4 address with [`Dad::PROBES`] ARP probes before
/// confirming it and sending an ARP announcement (RFC 5227).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dad {
    pub candidate: Ipv4,
    pub state: DadState,
}

impl Dad {
    pub const PROBES: u8 = 3;
    pub const INTERVAL_NS: u64 = 200_000_000; // 200 ms

    pub const fn new(candidate: Ipv4, now: u64) -> Self {
        Self { candidate, state: DadState::Probing { sent: 0, next_at: now } }
    }

    pub const fn deadline(&self) -> Option<u64> {
        match self.state {
            DadState::Probing { next_at, .. } => Some(next_at),
            DadState::Confirmed | DadState::Conflict { .. } => None,
        }
    }

    /// Inspect an incoming ARP packet; transitions to [`DadState::Conflict`] if
    /// another host claims or simultaneously probes `self.candidate`.
    pub fn on_arp(&mut self, pkt: &Arp, our_mac: Mac) -> bool {
        if is_conflict(pkt, our_mac, self.candidate) {
            self.state = DadState::Conflict { by: pkt.sender_mac };
            true
        } else {
            false
        }
    }

    /// Advance the probe timer at `now`.
    pub fn poll(&mut self, now: u64) -> Option<DadAction> {
        let DadState::Probing { sent, next_at } = self.state else { return None };
        if now < next_at {
            return None;
        }
        if sent < Self::PROBES {
            self.state = DadState::Probing { sent: sent + 1, next_at: now.saturating_add(Self::INTERVAL_NS) };
            Some(DadAction::SendProbe)
        } else {
            self.state = DadState::Confirmed;
            Some(DadAction::SendAnnounce)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dad_probes_and_detects_conflicts() {
        let me = Mac([0x52, 0x54, 0, 0, 0, 1]);
        let other = Mac([0x52, 0x54, 0, 0, 0, 2]);
        let ip = Ipv4([10, 0, 2, 15]);
        let mut dad = Dad::new(ip, 100);
        for k in 0..Dad::PROBES {
            assert_eq!(dad.poll(100 + u64::from(k) * Dad::INTERVAL_NS), Some(DadAction::SendProbe));
        }
        // Self-echoed probe is ignored.
        let mut raw = [0u8; LEN];
        probe(&mut raw, me, ip).unwrap();
        assert!(!dad.on_arp(&parse(&raw).unwrap(), me));
        assert_eq!(dad.poll(100 + u64::from(Dad::PROBES) * Dad::INTERVAL_NS), Some(DadAction::SendAnnounce));
        assert_eq!(dad.state, DadState::Confirmed);

        // Simultaneous probe from another host triggers conflict.
        let mut dad2 = Dad::new(ip, 0);
        probe(&mut raw, other, ip).unwrap();
        assert!(dad2.on_arp(&parse(&raw).unwrap(), me));
        assert_eq!(dad2.state, DadState::Conflict { by: other });

        // Reply from existing owner triggers conflict.
        let mut dad3 = Dad::new(ip, 0);
        announce(&mut raw, other, ip).unwrap();
        assert!(dad3.on_arp(&parse(&raw).unwrap(), me));
        assert_eq!(dad3.state, DadState::Conflict { by: other });
    }

    #[test]
    fn requests_and_replies_round_trip_and_other_kinds_are_refused() {
        let a = Arp {
            op: REQUEST,
            sender_mac: Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]),
            sender_ip: Ipv4([10, 0, 2, 15]),
            target_mac: Mac::ZERO,
            target_ip: Ipv4([10, 0, 2, 2]),
        };
        let mut b = [0u8; 46];
        assert_eq!(build(&mut b, &a), Some(LEN));
        assert_eq!(parse(&b).unwrap(), a, "padding after the packet is ignored");
        assert_eq!(parse(&b[..27]).unwrap_err(), Malformed::Truncated);
        let mut c = b;
        c[1] = 6; // token ring
        assert_eq!(parse(&c).unwrap_err(), Malformed::BadHeader);
        let mut c = b;
        c[7] = 3; // RARP request
        assert_eq!(parse(&c).unwrap_err(), Malformed::BadHeader);
        assert!(build(&mut b[..27], &a).is_none());
    }
}
