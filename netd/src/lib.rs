#![no_std]
#![deny(unsafe_code)]

use silica_inet::IpAddr;
use silica_protocols::net::tcp::SockAddr;
use silica_protocols::scope;

pub mod udp_dns;

#[cfg(test)]
mod tests;

pub const DELEGATED_ID_BIT: u64 = 1 << 39;
const OWNER_ID_MASK: u64 = (1u64 << scope::SHIFT) - 1;

pub trait Lives {
    fn is_alive(&self) -> bool;
}

pub trait Ready: Lives {
    fn signal(&self);
}

pub trait World {
    type Ready: Ready;
    type Memory: Lives;
    fn random() -> u64;
}

pub trait Out {
    fn room(&self) -> bool;
    fn send(&mut self, local: IpAddr, remote: IpAddr, segment: &[u8], partial: bool, mss: u16);
    #[allow(clippy::too_many_arguments)]
    fn send_parts(&mut self, now: u64, local: IpAddr, remote: IpAddr, head: &[u8], p1: &[u8], p2: &[u8], mss: u16);
}

pub fn sock_to_ip(addr: &SockAddr) -> IpAddr {
    IpAddr::from_wire(addr.v6, addr.hi, addr.lo)
}

pub fn ip_to_sock(ip: IpAddr, port: u16) -> SockAddr {
    let (v6, hi, lo) = ip.to_wire();
    SockAddr { v6, hi, lo, port }
}

#[inline]
pub const fn owner_id(badge: u64) -> u64 {
    badge & OWNER_ID_MASK
}

pub const fn is_delegated(badge: u64) -> bool {
    owner_id(badge) >> 32 == DELEGATED_ID_BIT >> 32
}
