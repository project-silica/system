#![no_std]
#![deny(unsafe_code)]

pub mod client;
pub mod service;

include!(concat!(env!("OUT_DIR"), "/silica_block_device.rs"));
include!(concat!(env!("OUT_DIR"), "/silica_block_partitions.rs"));

pub use silica_queue::{COMPLETION_BYTES, COMPLETIONS_AT, MEMORIES, QUEUE, REQUEST_BYTES, RINGS_BITS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read = 0,
    Write = 1,
    Flush = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: Op,
    pub memory: u32,
    pub block: u64,
    pub offset: u32,
    pub blocks: u32,
    pub tag: u64,
}

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let mut r = [0u8; REQUEST_BYTES];
        r[0] = self.op as u8;
        r[4..8].copy_from_slice(&self.memory.to_le_bytes());
        r[8..16].copy_from_slice(&self.block.to_le_bytes());
        r[16..20].copy_from_slice(&self.offset.to_le_bytes());
        r[20..24].copy_from_slice(&self.blocks.to_le_bytes());
        r[24..32].copy_from_slice(&self.tag.to_le_bytes());
        r
    }

    pub fn decode(r: &[u8; REQUEST_BYTES]) -> Option<Request> {
        let word = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        let wide = |at: usize| word(at) as u64 | (word(at + 4) as u64) << 32;
        let op = match r[0] {
            0 => Op::Read,
            1 => Op::Write,
            2 => Op::Flush,
            _ => return None,
        };
        Some(Request { op, memory: word(4), block: wide(8), offset: word(16), blocks: word(20), tag: wide(24) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Io = 1,
    Invalid = 2,
    Aborted = 3,
    Lost = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u64,
    pub status: Result<(), Status>,
}

impl Completion {
    pub fn encode(&self) -> [u8; COMPLETION_BYTES] {
        silica_queue::Completion { tag: self.tag, status: self.status.map_or_else(|s| s as u32, |()| 0), value: 0 }.encode()
    }

    pub fn decode(r: &[u8; COMPLETION_BYTES]) -> Completion {
        Completion::from(silica_queue::Completion::decode(r))
    }
}

impl From<silica_queue::Completion> for Completion {
    fn from(c: silica_queue::Completion) -> Completion {
        let status = match c.status {
            0 => Ok(()),
            1 => Err(Status::Io),
            2 => Err(Status::Invalid),
            4 => Err(Status::Lost),
            _ => Err(Status::Aborted),
        };
        Completion { tag: c.tag, status }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_the_ring_and_garbage_is_not_a_request() {
        let q = Request { op: Op::Write, memory: 7, block: 0x1234_5678_9ABC, offset: 4096, blocks: 8, tag: u64::MAX - 1 };
        assert_eq!(Request::decode(&q.encode()), Some(q));
        let mut raw = q.encode();
        raw[0] = 3;
        assert_eq!(Request::decode(&raw), None);
        for status in [Ok(()), Err(Status::Io), Err(Status::Invalid), Err(Status::Aborted)] {
            let c = Completion { tag: 99, status };
            assert_eq!(Completion::decode(&c.encode()), c);
        }
        let mut raw = Completion { tag: 1, status: Ok(()) }.encode();
        raw[8] = 200;
        assert_eq!(Completion::decode(&raw).status, Err(Status::Aborted));
        assert!(silica_rt::ring::size(QUEUE, REQUEST_BYTES) <= COMPLETIONS_AT);
        assert!(COMPLETIONS_AT + silica_rt::ring::size(QUEUE, COMPLETION_BYTES) <= 1 << RINGS_BITS);
    }
}
