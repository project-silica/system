#![no_std]
#![deny(unsafe_code)]

pub mod client;
pub mod dns;
pub mod service;
pub mod tcp;
pub mod udp;

include!(concat!(env!("OUT_DIR"), "/silica_net_device.rs"));

pub use silica_queue::{COMPLETION_BYTES, MEMORIES, QUEUE, REQUEST_BYTES};

pub const LINK: u64 = silica_queue::client::EVENTS | 1;
pub const HEADER: u32 = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Transmit = 0,
    Receive = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: Op,
    pub memory: u32,
    pub offset: u32,
    pub length: u32,
    pub tag: u64,
    pub offload: Offload,
}

pub const OFFLOAD_CHECKSUM: u32 = 1;
pub const OFFLOAD_TCP4_SEGMENT: u32 = 2;
pub const OFFLOAD_RX_CHECKSUM: u32 = 4;
pub const OFFLOAD_TCP6_SEGMENT: u32 = 8;

pub const RX_LEN_MASK: u32 = 0x00FF_FFFF;
pub const RX_FLAG_IP_CSUM_VALID: u32 = 1 << 24;
pub const RX_FLAG_L4_CSUM_VALID: u32 = 1 << 25;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offload {
    pub checksum: bool,
    pub segmentation: bool,
    pub ipv6: bool,
    pub checksum_start: u16,
    pub checksum_offset: u16,
    pub segment: u16,
    pub header_bytes: u16,
}

impl Offload {
    pub const NONE: Offload =
        Offload { checksum: false, segmentation: false, ipv6: false, checksum_start: 0, checksum_offset: 0, segment: 0, header_bytes: 0 };

    pub fn allowed(&self, length: u32, info: &device::Info) -> bool {
        if !self.checksum {
            return !self.segmentation && !self.ipv6 && length <= info.mtu.saturating_add(HEADER);
        }
        let start = u32::from(self.checksum_start);
        let checksum_fits =
            info.offloads & OFFLOAD_CHECKSUM != 0 && start >= HEADER && start + u32::from(self.checksum_offset) + 2 <= length;
        if !self.segmentation {
            return checksum_fits && length <= info.mtu.saturating_add(HEADER);
        }
        let seg_bit = if self.ipv6 { OFFLOAD_TCP6_SEGMENT } else { OFFLOAD_TCP4_SEGMENT };
        let min_headers = if self.ipv6 { HEADER + 60 } else { HEADER + 40 };
        let headers = u32::from(self.header_bytes);
        checksum_fits
            && info.offloads & seg_bit != 0
            && length <= info.segment_bytes
            && headers >= min_headers
            && headers < length
            && self.segment > 0
            && headers - HEADER + u32::from(self.segment) <= info.mtu
    }
}

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let mut r = [0u8; REQUEST_BYTES];
        r[0] = self.op as u8;
        r[1] = u8::from(self.offload.checksum) | u8::from(self.offload.segmentation) << 1 | u8::from(self.offload.ipv6) << 2;
        r[4..8].copy_from_slice(&self.memory.to_le_bytes());
        r[8..12].copy_from_slice(&self.offset.to_le_bytes());
        r[12..16].copy_from_slice(&self.length.to_le_bytes());
        r[16..18].copy_from_slice(&self.offload.checksum_start.to_le_bytes());
        r[18..20].copy_from_slice(&self.offload.checksum_offset.to_le_bytes());
        r[20..22].copy_from_slice(&self.offload.segment.to_le_bytes());
        r[22..24].copy_from_slice(&self.offload.header_bytes.to_le_bytes());
        r[24..32].copy_from_slice(&self.tag.to_le_bytes());
        r
    }

    pub fn decode(r: &[u8; REQUEST_BYTES]) -> Option<Request> {
        let word = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        let half = |at: usize| u16::from_le_bytes([r[at], r[at + 1]]);
        let op = match r[0] {
            0 => Op::Transmit,
            1 => Op::Receive,
            _ => return None,
        };
        if r[1] > 7 || (op == Op::Receive && r[1] != 0) {
            return None;
        }
        let offload = Offload {
            checksum: r[1] & 1 != 0,
            segmentation: r[1] & 2 != 0,
            ipv6: r[1] & 4 != 0,
            checksum_start: half(16),
            checksum_offset: half(18),
            segment: half(20),
            header_bytes: half(22),
        };
        Some(Request { op, memory: word(4), offset: word(8), length: word(12), tag: silica_queue::tag_of(r), offload })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Io = 1,
    Invalid = 2,
    Aborted = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u64,
    pub result: Result<u32, Status>,
}

impl From<silica_queue::Completion> for Completion {
    fn from(c: silica_queue::Completion) -> Completion {
        let result = match c.status {
            0 => Ok(c.value),
            1 => Err(Status::Io),
            2 => Err(Status::Invalid),
            _ => Err(Status::Aborted),
        };
        Completion { tag: c.tag, result }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_the_ring_and_garbage_is_not_a_request() {
        let q = Request { op: Op::Receive, memory: 3, offset: 2048, length: 1514, tag: 77, offload: Offload::NONE };
        assert_eq!(Request::decode(&q.encode()), Some(q));
        let mut raw = q.encode();
        raw[0] = 9;
        assert_eq!(Request::decode(&raw), None);
        let c = silica_queue::Completion { tag: 5, status: 0, value: 60 };
        assert_eq!(Completion::from(c), Completion { tag: 5, result: Ok(60) });
        let c = silica_queue::Completion { tag: 5, status: 77, value: 0 };
        assert_eq!(Completion::from(c).result, Err(Status::Aborted));
    }

    fn tso() -> Offload {
        Offload {
            checksum: true,
            segmentation: true,
            ipv6: false,
            checksum_start: 34,
            checksum_offset: 16,
            segment: 1448,
            header_bytes: 66,
        }
    }

    fn tso6() -> Offload {
        Offload { checksum: true, segmentation: true, ipv6: true, checksum_start: 54, checksum_offset: 16, segment: 1428, header_bytes: 86 }
    }

    fn info(offloads: u32) -> device::Info {
        device::Info { address: 0, mtu: 1500, link_up: true, receive_bytes: 1514, offloads, segment_bytes: 65535 }
    }

    #[test]
    fn a_transmit_carries_its_offloads_and_a_receive_none() {
        let t = Request { op: Op::Transmit, memory: 1, offset: 0, length: 60_000, tag: 9, offload: tso() };
        assert_eq!(Request::decode(&t.encode()), Some(t));
        let t6 = Request { op: Op::Transmit, memory: 1, offset: 0, length: 60_000, tag: 10, offload: tso6() };
        assert_eq!(Request::decode(&t6.encode()), Some(t6));
        let mut raw = t.encode();
        raw[1] = 8;
        assert_eq!(Request::decode(&raw), None, "an offload bit no version has");
        raw[0] = Op::Receive as u8;
        raw[1] = 1;
        assert_eq!(Request::decode(&raw), None, "a receive with an offload");
    }

    #[test]
    fn only_what_the_interface_offers_and_only_inside_the_frame() {
        let all = info(OFFLOAD_CHECKSUM | OFFLOAD_TCP4_SEGMENT | OFFLOAD_RX_CHECKSUM | OFFLOAD_TCP6_SEGMENT);
        assert!(Offload::NONE.allowed(1514, &info(0)));
        assert!(!Offload::NONE.allowed(1515, &all), "longer than the MTU without segmentation");
        let sum = Offload { segmentation: false, segment: 0, header_bytes: 0, ..tso() };
        assert!(sum.allowed(1514, &all));
        assert!(!sum.allowed(1514, &info(0)), "a checksum the interface does not do");
        assert!(!sum.allowed(51, &all), "its position past the frame's end");
        assert!(!Offload { checksum_start: 10, ..sum }.allowed(1514, &all), "a start inside the Ethernet header");
        assert!(tso().allowed(65535, &all));
        assert!(!tso().allowed(65536, &all), "longer than segment_bytes");
        assert!(!tso().allowed(65535, &info(OFFLOAD_CHECKSUM)), "segmentation the interface does not do");
        assert!(!Offload { checksum: false, ..tso() }.allowed(65535, &all), "segmentation without the checksum");
        assert!(!Offload { segment: 1449, ..tso() }.allowed(65535, &all), "pieces longer than the MTU");
        assert!(!Offload { segment: 0, ..tso() }.allowed(65535, &all));
        assert!(!Offload { header_bytes: 53, ..tso() }.allowed(65535, &all), "no room for IPv4 and TCP headers");
        assert!(!Offload { header_bytes: 66, ..tso() }.allowed(66, &all), "headers and no payload");
        let sum6 = Offload { segmentation: false, segment: 0, header_bytes: 0, ..tso6() };
        assert!(sum6.allowed(1514, &info(OFFLOAD_CHECKSUM)));
        assert!(!Offload { checksum: false, ..sum6 }.allowed(1514, &all), "ipv6 without checksum");
        assert!(tso6().allowed(65535, &all));
        assert!(!tso6().allowed(65535, &info(OFFLOAD_CHECKSUM | OFFLOAD_TCP4_SEGMENT)), "tso6 not advertised");
        assert!(!Offload { header_bytes: 73, ..tso6() }.allowed(65535, &all), "no room for IPv6 and TCP headers");
    }
}
