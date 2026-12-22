//! The GUID Partition Table (UEFI 2.10, section 5.3), as the partitions
//! service reads it from a disk: a library, so the fuzz target (`fuzz/`)
//! reads tables exactly as the service does. Nothing here does I/O.
//!
//! A disk's table is untrusted input. What a table is, the loader and this
//! service agree on: `silica_formats::gpt` reads it for both. Added here is
//! that an entry overlaps none taken before it: each partition is handed
//! out as a capability reaching its blocks alone, so two that overlap
//! would let one client reach another's data.
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_accel::crc32;
use silica_formats::gpt;
pub use silica_formats::gpt::Header;

/// A partition, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its index in the table.
    pub index: usize,
    /// Its first block and how many it has (at least one).
    pub first: u64,
    pub blocks: u64,
    /// Its type GUID, in text form.
    pub kind: String,
    /// Its name.
    pub name: String,
}

/// A GUID in its usual text form (the first three fields little-endian).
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

/// The header in `block`, read from block `at` of a disk of `disk_blocks`
/// blocks: [`gpt::header_at`].
pub fn header_at(block: &[u8], disk_blocks: u64, at: u64) -> Result<Option<Header>, &'static str> {
    gpt::header_at(block, disk_blocks, at, crc32::update)
}

/// The partitions in `bytes` (at least [`Header::entries_len`] of them, as
/// read from [`Header::entries_at`]), in table order. An entry that lies
/// outside the usable blocks, or overlaps one taken before it, is left
/// out and `left_out` told which and why; `Err` when the entries' checksum
/// is wrong.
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
