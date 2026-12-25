#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_accel::crc32;
use silica_formats::gpt;
pub use silica_formats::gpt::Header;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub index: usize,
    pub first: u64,
    pub blocks: u64,
    pub kind: String,
    pub name: String,
}

pub fn guid(g: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

pub fn header_at(block: &[u8], disk_blocks: u64, at: u64) -> Result<Option<Header>, &'static str> {
    gpt::header_at(block, disk_blocks, at, crc32::update)
}

pub fn entries(h: &Header, bytes: &[u8], mut left_out: impl FnMut(usize, &'static str)) -> Result<Vec<Entry>, &'static str> {
    let mut parts: Vec<Entry> = Vec::new();
    for e in gpt::entries(h, bytes, crc32::update)? {
        let Some(blocks) = e.blocks(h) else {
            left_out(e.index, "it lies outside the disk's usable blocks");
            continue;
        };
        if parts.iter().any(|p| e.first < p.first + p.blocks && p.first <= e.last) {
            left_out(e.index, "it overlaps a partition before it");
            continue;
        }
        let units = e.name.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).take_while(|u| *u != 0);
        let name = char::decode_utf16(units).map(|c| c.unwrap_or('?')).collect();
        parts.push(Entry { index: e.index, first: e.first, blocks, kind: guid(e.kind), name });
    }
    Ok(parts)
}
