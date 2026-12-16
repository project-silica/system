//! IPv6 Neighbor Discovery cache & SLAAC state machine (RFC 4861 / RFC 4862).
//!
//! Zero-allocation bounded neighbor table (`NEIGHBORS = 64`) and stateless
//! address autoconfiguration (EUI-64 link-local, RS/RA, `/64` global address,
//! default router, and RDNSS servers).

use crate::icmpv6::{MAX_RA_DNS, RouterAdv};
use crate::{Ipv6, Mac};

const SECOND: u64 = 1_000_000_000;
const REACHABLE_TTL: u64 = 300 * SECOND;
const RS_INTERVAL: u64 = 4 * SECOND;
const MAX_RS: u8 = 3;
const NEIGHBORS: usize = 64;

#[derive(Clone, Copy, Default)]
struct Entry {
    ip: Ipv6,
    mac: Mac,
    expires: u64,
    used: bool,
}

/// Bounded IPv6 Neighbor Cache (64 entries).
pub struct NeighborCache {
    entries: [Entry; NEIGHBORS],
}

impl Default for NeighborCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NeighborCache {
    pub const fn new() -> Self {
        Self { entries: [Entry { ip: Ipv6::UNSPECIFIED, mac: Mac::ZERO, expires: 0, used: false }; NEIGHBORS] }
    }

    pub fn lookup(&self, ip: Ipv6, now: u64) -> Option<Mac> {
        if ip.is_multicast() {
            return Some(ip.multicast_mac());
        }
        self.entries.iter().find(|e| e.used && e.ip == ip && now < e.expires).map(|e| e.mac)
    }

    pub fn learn(&mut self, ip: Ipv6, mac: Mac, now: u64) {
        if ip.is_unspecified() || ip.is_multicast() || mac.is_group() || mac == Mac::ZERO {
            return;
        }
        let expires = now.saturating_add(REACHABLE_TTL);
        if let Some(e) = self.entries.iter_mut().find(|e| e.used && e.ip == ip) {
            e.mac = mac;
            e.expires = expires;
            return;
        }
        if let Some(e) = self.entries.iter_mut().find(|e| !e.used || now >= e.expires) {
            *e = Entry { ip, mac, expires, used: true };
            return;
        }
        // Evict the entry nearest expiration.
        if let Some(oldest) = self.entries.iter_mut().min_by_key(|e| e.expires) {
            *oldest = Entry { ip, mac, expires, used: true };
        }
    }

    pub fn clear(&mut self) {
        for e in &mut self.entries {
            e.used = false;
        }
    }
}

/// Active IPv6 SLAAC + DHCPv6 interface configuration.
#[derive(Clone, Copy, Debug)]
pub struct Ipv6State {
    pub mac: Mac,
    pub link_local: Ipv6,
    pub global: Option<Ipv6>,
    pub prefix_len: u8,
    pub router: Option<Ipv6>,
    pub router_expires: u64,
    pub global_expires: u64,
    pub dns: [Ipv6; MAX_RA_DNS],
    pub dns_count: usize,
    pub managed_dhcpv6: bool,
    pub other_dhcpv6: bool,
    pub mtu: u16,
    rs_sent: u8,
    next_rs: u64,
}

impl Ipv6State {
    pub fn new(mac: Mac, now: u64) -> Self {
        Self {
            mac,
            link_local: Ipv6::link_local_from_mac(mac),
            global: None,
            prefix_len: 0,
            router: None,
            router_expires: 0,
            global_expires: 0,
            dns: [Ipv6::UNSPECIFIED; MAX_RA_DNS],
            dns_count: 0,
            managed_dhcpv6: false,
            other_dhcpv6: false,
            mtu: 1500,
            rs_sent: 0,
            next_rs: now,
        }
    }

    /// Whether a Router Solicitation should be transmitted at `now`.
    pub fn poll_rs(&mut self, now: u64) -> bool {
        if self.router.is_some() || self.rs_sent >= MAX_RS || now < self.next_rs {
            return false;
        }
        self.rs_sent += 1;
        self.next_rs = now.saturating_add(RS_INTERVAL);
        true
    }

    /// Next SLAAC timer deadline (for `netd`'s event wait).
    pub fn deadline(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        if self.router.is_none() && self.rs_sent < MAX_RS {
            best = Some(self.next_rs);
        }
        if self.router.is_some() && self.router_expires != 0 {
            best = Some(best.map_or(self.router_expires, |b| b.min(self.router_expires)));
        }
        if self.global.is_some() && self.global_expires != 0 {
            best = Some(best.map_or(self.global_expires, |b| b.min(self.global_expires)));
        }
        best
    }

    /// Expire timed-out router or SLAAC addresses.
    pub fn tick(&mut self, now: u64) {
        if self.router.is_some() && self.router_expires != 0 && now >= self.router_expires {
            self.router = None;
            self.router_expires = 0;
            self.rs_sent = 0;
            self.next_rs = now;
        }
        if self.global.is_some() && self.global_expires != 0 && now >= self.global_expires {
            self.global = None;
            self.prefix_len = 0;
            self.global_expires = 0;
        }
    }

    /// Whether `addr` is one of this interface's unicast IPv6 addresses.
    pub fn is_mine(&self, addr: Ipv6) -> bool {
        addr == self.link_local || self.global == Some(addr)
    }

    /// Choose the best source IPv6 address for reaching `dst`.
    pub fn source_for(&self, dst: Ipv6) -> Ipv6 {
        if dst.is_loopback() {
            Ipv6::LOOPBACK
        } else if dst.is_link_local() {
            self.link_local
        } else {
            self.global.unwrap_or(self.link_local)
        }
    }

    /// Determine the next-hop IPv6 address for `dst` (either on-link `dst` or default router).
    pub fn next_hop(&self, dst: Ipv6) -> Option<Ipv6> {
        if dst.is_link_local() || dst.is_multicast() {
            return Some(dst);
        }
        if let Some(g) = self.global
            && self.prefix_len > 0
            && g.same_prefix(dst, self.prefix_len)
        {
            return Some(dst);
        }
        self.router
    }

    /// Apply a received Router Advertisement from `src` (must be link-local).
    pub fn on_ra(&mut self, src: Ipv6, ra: &RouterAdv, neighbors: &mut NeighborCache, now: u64) {
        if !src.is_link_local() {
            return;
        }
        if let Some(mac) = ra.src_mac {
            neighbors.learn(src, mac, now);
        }
        if ra.router_lifetime_s > 0 {
            self.router = Some(src);
            self.router_expires = now.saturating_add(u64::from(ra.router_lifetime_s) * SECOND);
        } else if self.router == Some(src) {
            self.router = None;
            self.router_expires = 0;
        }
        self.managed_dhcpv6 = ra.managed;
        self.other_dhcpv6 = ra.other;
        if let Some(mtu) = ra.mtu
            && (1280..=1500).contains(&mtu)
        {
            self.mtu = mtu as u16;
        }
        for p in ra.prefixes.iter().take(ra.prefix_count) {
            if p.autonomous && p.prefix_len == 64 && !p.prefix.is_link_local() && !p.prefix.is_multicast() && p.valid_lifetime_s > 0 {
                self.global = Some(Ipv6::slaac_from_prefix(p.prefix, self.mac));
                self.prefix_len = 64;
                self.global_expires = now.saturating_add(u64::from(p.valid_lifetime_s) * SECOND);
                break;
            }
        }
        if ra.dns_count > 0 {
            self.dns = ra.dns;
            self.dns_count = ra.dns_count;
        }
    }

    /// Install a DHCPv6-assigned global IPv6 address and/or DNS servers.
    pub fn apply_dhcpv6(&mut self, addr: Option<(Ipv6, u32)>, dns: &[Ipv6], now: u64) {
        if let Some((ip, valid_s)) = addr
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && valid_s > 0
        {
            self.global = Some(ip);
            if self.prefix_len == 0 {
                self.prefix_len = 128;
            }
            self.global_expires = now.saturating_add(u64::from(valid_s) * SECOND);
        }
        if !dns.is_empty() {
            let n = dns.len().min(MAX_RA_DNS);
            self.dns[..n].copy_from_slice(&dns[..n]);
            self.dns_count = n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icmpv6::PrefixInfo;

    #[test]
    fn slaac_installs_global_address_router_and_rdnss() {
        let mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let mut st = Ipv6State::new(mac, 100);
        let mut nc = NeighborCache::new();
        assert!(st.poll_rs(100));
        assert!(!st.poll_rs(200));

        let router = Ipv6::link_local_from_mac(Mac([0x52, 0x55, 0x00, 0x00, 0x00, 0x01]));
        let mut prefixes = [PrefixInfo::default(); 4];
        prefixes[0] = PrefixInfo {
            prefix: Ipv6([0xfd, 0x00, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime_s: 3600,
            preferred_lifetime_s: 1800,
        };
        let mut dns = [Ipv6::UNSPECIFIED; MAX_RA_DNS];
        dns[0] = Ipv6([0xfd, 0x00, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3]);
        let ra = RouterAdv {
            cur_hop_limit: 64,
            managed: false,
            other: false,
            router_lifetime_s: 1800,
            src_mac: Some(Mac([0x52, 0x55, 0, 0, 0, 1])),
            mtu: Some(1500),
            prefixes,
            prefix_count: 1,
            dns,
            dns_count: 1,
            dns_lifetime_s: 3600,
        };
        st.on_ra(router, &ra, &mut nc, 200);
        assert_eq!(st.router, Some(router));
        assert_eq!(nc.lookup(router, 300), Some(Mac([0x52, 0x55, 0, 0, 0, 1])));
        let g = st.global.expect("global SLAAC address");
        assert_eq!(&g.0[..8], &[0xfd, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(st.dns_count, 1);
        assert_eq!(st.next_hop(Ipv6([0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11])), Some(router));
    }
}
