#![no_std]
#![deny(unsafe_code)]

pub mod client;
pub mod provider;

pub const QUEUE: u32 = 256;
pub const RINGS_BITS: u8 = 14;
pub const COMPLETIONS_AT: usize = 8320;
pub const REQUEST_BYTES: usize = 32;
pub const COMPLETION_BYTES: usize = 16;
pub const MEMORIES: u32 = 64;
pub const NO_MEMORY: u32 = u32::MAX;

pub const EVENT_SLOTS: usize = 8;
pub const EVENT_BYTES: usize = 32;
pub const EVENTS_AT: usize = (1 << RINGS_BITS) - EVENT_SLOTS * EVENT_BYTES;
const _: () = assert!(
    COMPLETIONS_AT >= silica_rt::ring::size(QUEUE, REQUEST_BYTES)
        && EVENTS_AT >= COMPLETIONS_AT + silica_rt::ring::size(QUEUE, COMPLETION_BYTES)
);

pub type Raw = [u8; REQUEST_BYTES];

pub fn tag_of(r: &Raw) -> u64 {
    u64::from_le_bytes([r[24], r[25], r[26], r[27], r[28], r[29], r[30], r[31]])
}

pub fn memory_of(r: &Raw) -> u32 {
    u32::from_le_bytes([r[4], r[5], r[6], r[7]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u64,
    pub status: u32,
    pub value: u32,
}

impl Completion {
    pub fn encode(&self) -> [u8; COMPLETION_BYTES] {
        let mut r = [0u8; COMPLETION_BYTES];
        r[0..8].copy_from_slice(&self.tag.to_le_bytes());
        r[8..12].copy_from_slice(&self.status.to_le_bytes());
        r[12..16].copy_from_slice(&self.value.to_le_bytes());
        r
    }

    pub fn decode(r: &[u8; COMPLETION_BYTES]) -> Completion {
        let word = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        Completion { tag: word(0) as u64 | (word(4) as u64) << 32, status: word(8), value: word(12) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Busy = 1,
    NotConnected = 2,
    BadMemory = 3,
    NoRoom = 4,
    InUse = 5,
    Outside = 6,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_completion_reads_back_as_written() {
        let c = Completion { tag: 0x0102_0304_0506_0708, status: 3, value: 1514 };
        assert_eq!(Completion::decode(&c.encode()), c);
    }
}
