//! The network stack's wire formats: what arrives is parsed from bytes
//! nobody vouches for, and what leaves is built into a buffer.
//!
//! Every parser takes a whole frame or packet as `&[u8]` (the stack's own
//! copy, taken once from the memory a device wrote: the device may go on
//! writing there, so nothing is parsed in place) and either returns a view
//! whose every field lies inside it, or says why not ([`Malformed`]). It
//! checks lengths, versions and checksums; it does not decide what to do
//! with a packet that is well formed but unwanted (another host's address,
//! an option the stack does not use): that is the stack's.
//!
//! Every builder writes into a `&mut [u8]` it is given and returns how many
//! bytes it wrote, or `None` when the buffer is too short. Nothing here
//! allocates, and nothing is `unsafe`.
//!
//! Multi-byte fields are big-endian on the wire (network order) and are
//! converted at the edges: the views and builders speak host integers.
#![no_std]
#![deny(unsafe_code)]

pub mod arp;
pub mod checksum;
pub mod config;
pub mod dhcp;
pub mod dhcp_client;
pub mod dhcpv6;
pub mod dns;
pub mod ether;
pub mod icmp;
pub mod icmpv6;
pub mod ipv4;
pub mod ipv6;
pub mod ndp;
pub mod neighbours;
pub mod ntp;
pub mod tcp;
pub mod tcp_conn;
pub mod udp;

use core::fmt;

/// An Ethernet (MAC-48) address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Every station on the link.
    pub const BROADCAST: Mac = Mac([0xFF; 6]);
    /// No station (an ARP request's target hardware address).
    pub const ZERO: Mac = Mac([0; 6]);

    /// Whether frames to this address go to more than one station (the
    /// group bit, broadcast included).
    pub fn is_group(&self) -> bool {
        self.0[0] & 1 != 0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An IPv4 address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Ipv4(pub [u8; 4]);

impl Ipv4 {
    /// The unspecified address (a host that has none yet).
    pub const UNSPECIFIED: Ipv4 = Ipv4([0; 4]);
    /// The loopback address (`127.0.0.1`).
    pub const LOOPBACK: Ipv4 = Ipv4([127, 0, 0, 1]);
    /// The limited broadcast address.
    pub const BROADCAST: Ipv4 = Ipv4([0xFF; 4]);

    /// The address as a host integer.
    pub fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    /// The address with this host integer.
    pub fn from_u32(v: u32) -> Ipv4 {
        Ipv4(v.to_be_bytes())
    }

    /// Whether `other` is on the same subnet as this address, for a prefix
    /// of `prefix` bits (0 to 32).
    pub fn same_subnet(self, other: Ipv4, prefix: u8) -> bool {
        let mask = mask(prefix);
        self.to_u32() & mask == other.to_u32() & mask
    }

    /// Whether this is a multicast address (224.0.0.0/4).
    pub fn is_multicast(self) -> bool {
        self.0[0] & 0xF0 == 0xE0
    }

    /// Whether this is a loopback address (`127.0.0.0/8`).
    pub const fn is_loopback(self) -> bool {
        self.0[0] == 127
    }
}

/// An IPv6 address (RFC 4291).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Ipv6(pub [u8; 16]);

impl Ipv6 {
    /// The unspecified address (`::`).
    pub const UNSPECIFIED: Ipv6 = Ipv6([0; 16]);
    /// The loopback address (`::1`).
    pub const LOOPBACK: Ipv6 = Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    /// All-nodes link-local multicast (`ff02::1`).
    pub const ALL_NODES_LINK_LOCAL: Ipv6 = Ipv6([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    /// All-routers link-local multicast (`ff02::2`).
    pub const ALL_ROUTERS_LINK_LOCAL: Ipv6 = Ipv6([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    /// DHCPv6 all-relay-agents-and-servers multicast (`ff02::1:2`).
    pub const ALL_DHCP_RELAY_SERVERS: Ipv6 = Ipv6([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2]);

    /// Construct an IPv6 address from upper and lower big-endian 64-bit halves.
    pub const fn from_u64_pair(hi: u64, lo: u64) -> Ipv6 {
        let a = hi.to_be_bytes();
        let b = lo.to_be_bytes();
        Ipv6([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    /// Split into upper and lower big-endian 64-bit halves.
    pub const fn to_u64_pair(self) -> (u64, u64) {
        let b = self.0;
        let hi = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let lo = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        (hi, lo)
    }

    pub const fn is_unspecified(self) -> bool {
        let (hi, lo) = self.to_u64_pair();
        hi == 0 && lo == 0
    }

    pub const fn is_loopback(self) -> bool {
        let (hi, lo) = self.to_u64_pair();
        hi == 0 && lo == 1
    }

    pub const fn is_multicast(self) -> bool {
        self.0[0] == 0xFF
    }

    pub const fn is_link_local(self) -> bool {
        self.0[0] == 0xFE && (self.0[1] & 0xC0) == 0x80
    }

    /// Derive the EUI-64 link-local address (`fe80::...`) from an Ethernet MAC.
    pub const fn link_local_from_mac(mac: Mac) -> Ipv6 {
        let m = mac.0;
        Ipv6([0xFE, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 0x02, m[1], m[2], 0xFF, 0xFE, m[3], m[4], m[5]])
    }

    /// Combine a `/64` prefix with the modified EUI-64 interface identifier from `mac`.
    pub const fn slaac_from_prefix(prefix: Ipv6, mac: Mac) -> Ipv6 {
        let p = prefix.0;
        let m = mac.0;
        Ipv6([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], m[0] ^ 0x02, m[1], m[2], 0xFF, 0xFE, m[3], m[4], m[5]])
    }

    /// Solicited-node multicast address `ff02::1:ffXX:XXXX` for this unicast address.
    pub const fn solicited_node(self) -> Ipv6 {
        let b = self.0;
        Ipv6([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, b[13], b[14], b[15]])
    }

    /// Ethernet multicast MAC (`33:33:xx:xx:xx:xx`) for an IPv6 multicast address (RFC 2464).
    pub const fn multicast_mac(self) -> Mac {
        let b = self.0;
        Mac([0x33, 0x33, b[12], b[13], b[14], b[15]])
    }

    /// Whether `self` and `other` share the top `prefix` bits (`0..=128`).
    pub const fn same_prefix(self, other: Ipv6, prefix: u8) -> bool {
        let (a_hi, a_lo) = self.to_u64_pair();
        let (b_hi, b_lo) = other.to_u64_pair();
        if prefix == 0 {
            true
        } else if prefix < 64 {
            let m = u64::MAX << (64 - prefix);
            (a_hi & m) == (b_hi & m)
        } else if prefix == 64 {
            a_hi == b_hi
        } else if prefix < 128 {
            let m = u64::MAX << (128 - prefix);
            a_hi == b_hi && (a_lo & m) == (b_lo & m)
        } else {
            a_hi == b_hi && a_lo == b_lo
        }
    }
}

impl fmt::Display for Ipv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut g = [0u16; 8];
        for i in 0..8 {
            g[i] = u16::from_be_bytes([self.0[2 * i], self.0[2 * i + 1]]);
        }
        write!(f, "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}", g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7])
    }
}

impl fmt::Debug for Ipv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Dual-stack IP address (IPv4 or IPv6).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpAddr {
    V4(Ipv4),
    V6(Ipv6),
}

impl IpAddr {
    pub const fn is_v6(self) -> bool {
        matches!(self, IpAddr::V6(_))
    }

    pub const fn is_unspecified(self) -> bool {
        match self {
            IpAddr::V4(a) => a.0[0] == 0 && a.0[1] == 0 && a.0[2] == 0 && a.0[3] == 0,
            IpAddr::V6(a) => a.is_unspecified(),
        }
    }

    pub const fn is_loopback(self) -> bool {
        match self {
            IpAddr::V4(a) => a.is_loopback(),
            IpAddr::V6(a) => a.is_loopback(),
        }
    }

    pub const fn v4(self) -> Option<Ipv4> {
        match self {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        }
    }

    pub const fn v6(self) -> Option<Ipv6> {
        match self {
            IpAddr::V4(_) => None,
            IpAddr::V6(a) => Some(a),
        }
    }

    pub const fn to_wire(self) -> (bool, u64, u64) {
        match self {
            IpAddr::V4(a) => {
                let b = a.0;
                (false, u64::from_be_bytes([b[0], b[1], b[2], b[3], 0, 0, 0, 0]), 0)
            }
            IpAddr::V6(a) => {
                let (hi, lo) = a.to_u64_pair();
                (true, hi, lo)
            }
        }
    }

    pub const fn from_wire(v6: bool, hi: u64, lo: u64) -> IpAddr {
        if v6 {
            IpAddr::V6(Ipv6::from_u64_pair(hi, lo))
        } else {
            let b = hi.to_be_bytes();
            IpAddr::V4(Ipv4([b[0], b[1], b[2], b[3]]))
        }
    }
}

impl From<Ipv4> for IpAddr {
    fn from(a: Ipv4) -> Self {
        IpAddr::V4(a)
    }
}

impl From<Ipv6> for IpAddr {
    fn from(a: Ipv6) -> Self {
        IpAddr::V6(a)
    }
}

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpAddr::V4(a) => fmt::Display::fmt(a, f),
            IpAddr::V6(a) => fmt::Display::fmt(a, f),
        }
    }
}

impl fmt::Debug for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The netmask of a prefix of `prefix` bits (more than 32 counts as 32).
pub fn mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - p),
    }
}

/// The prefix length of a netmask, when it is one (ones, then zeros).
pub fn prefix_of(netmask: Ipv4) -> Option<u8> {
    let m = netmask.to_u32();
    let ones = m.leading_ones();
    (m.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
}

impl core::str::FromStr for Ipv4 {
    type Err = Malformed;

    /// A dotted quad, exactly: four decimal numbers to 255, no leading
    /// zeros, nothing else (`10.0.2.2`).
    fn from_str(s: &str) -> Result<Ipv4, Malformed> {
        let mut out = [0u8; 4];
        let mut parts = s.split('.');
        for b in out.iter_mut() {
            let p = parts.next().ok_or(Malformed::BadHeader)?;
            let ok = !p.is_empty() && p.len() <= 3 && p.bytes().all(|c| c.is_ascii_digit()) && (p.len() == 1 || !p.starts_with('0'));
            if !ok {
                return Err(Malformed::BadHeader);
            }
            *b = p.parse::<u8>().map_err(|_| Malformed::BadHeader)?;
        }
        if parts.next().is_some() {
            return Err(Malformed::BadHeader);
        }
        Ok(Ipv4(out))
    }
}

impl fmt::Display for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = self.0;
        write!(f, "{}.{}.{}.{}", a[0], a[1], a[2], a[3])
    }
}

impl fmt::Debug for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Why bytes were not taken as a packet of the kind asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// Shorter than its header, or than a length it states.
    Truncated,
    /// A version, kind or length field has a value the format forbids.
    BadHeader,
    /// The checksum does not match the bytes.
    BadChecksum,
    /// A fragment of a larger packet (this stack does not reassemble yet).
    Fragment,
    /// An option list that does not end where it must.
    BadOptions,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Malformed::Truncated => "truncated",
            Malformed::BadHeader => "bad header",
            Malformed::BadChecksum => "bad checksum",
            Malformed::Fragment => "a fragment",
            Malformed::BadOptions => "bad options",
        })
    }
}

/// A big-endian u16 at `at` (the caller checked the length).
pub(crate) fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// A big-endian u32 at `at` (the caller checked the length).
pub(crate) fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_dotted_quad_parses_and_nothing_else_does() {
        assert_eq!("10.0.2.2".parse::<Ipv4>(), Ok(Ipv4([10, 0, 2, 2])));
        assert_eq!("255.255.255.255".parse::<Ipv4>(), Ok(Ipv4::BROADCAST));
        for bad in ["", "10.0.2", "10.0.2.2.2", "256.0.0.1", "10.0.02.2", "10..2.2", "a.b.c.d", " 10.0.2.2", "10.0.2.2:123", "-1.0.0.0"] {
            assert!(bad.parse::<Ipv4>().is_err(), "{bad:?}");
        }
    }

    use super::*;

    #[test]
    fn masks_and_prefixes_round_trip() {
        assert_eq!(mask(0), 0);
        assert_eq!(mask(24), 0xFFFF_FF00);
        assert_eq!(mask(32), u32::MAX);
        assert_eq!(mask(40), u32::MAX);
        for p in 0..=32u8 {
            assert_eq!(prefix_of(Ipv4::from_u32(mask(p))), Some(p));
        }
        assert_eq!(prefix_of(Ipv4([255, 0, 255, 0])), None, "ones after a zero are not a netmask");
        assert!(Ipv4([10, 0, 2, 15]).same_subnet(Ipv4([10, 0, 2, 2]), 24));
        assert!(!Ipv4([10, 0, 2, 15]).same_subnet(Ipv4([10, 0, 3, 2]), 24));
    }
}
