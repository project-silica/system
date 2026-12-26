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

pub struct Table {
    pub disk: String,
    pub entries: Vec<Entry>,
}

pub enum Told {
    LeftOut(usize, &'static str),
    BackupUsed(&'static str),
}

pub fn table(
    disk_blocks: u64,
    block_bytes: usize,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, &'static str>,
    mut told: impl FnMut(Told),
) -> Result<Option<Table>, &'static str> {
    let mut copy = |at: u64, told: &mut dyn FnMut(Told)| -> Result<Option<Table>, &'static str> {
        let Some(header) = header_at(&read(at, block_bytes)?, disk_blocks, at)? else { return Ok(None) };
        let bytes = read(header.entries_at, header.entries_len())?;
        let entries = entries(&header, &bytes, |i, why| told(Told::LeftOut(i, why)))?;
        Ok(Some(Table { disk: guid(&header.disk), entries }))
    };
    let primary = copy(1, &mut told);
    if let Ok(Some(_)) = primary {
        return primary;
    }
    let Ok(Some(backup)) = copy(disk_blocks.saturating_sub(1).max(1), &mut told) else { return primary };
    told(Told::BackupUsed(primary.err().unwrap_or("it has no primary GPT header")));
    Ok(Some(backup))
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use silica_formats::gpt::{ESP, Part, TABLE, usable, write_entries, write_header};

    const BLOCK: usize = 512;
    const BLOCKS: u64 = 256;
    const DISK: [u8; 16] = [0x04, 0x03, 0x02, 0x01, 0x06, 0x05, 0x08, 0x07, 9, 10, 11, 12, 13, 14, 15, 16];

    fn part(first: u64, last: u64, name: &str) -> Part<'_> {
        Part { kind: ESP, id: [1; 16], first, last, name }
    }

    fn formatted(parts: &[Part<'_>]) -> Vec<u8> {
        let mut disk = vec![0; BLOCK * BLOCKS as usize];
        write(&mut disk, parts, false);
        write(&mut disk, parts, true);
        disk
    }

    fn write(disk: &mut [u8], parts: &[Part<'_>], backup: bool) {
        let mut entries = [0; TABLE];
        write_entries(parts, &mut entries);
        let (header, table) = if backup { (BLOCKS as usize - 1, BLOCKS as usize - 33) } else { (1, 2) };
        write_header(&mut disk[header * BLOCK..][..BLOCK], BLOCKS, &DISK, &entries, backup);
        disk[table * BLOCK..][..TABLE].copy_from_slice(&entries);
    }

    fn read(disk: &[u8]) -> (Result<Option<Table>, &'static str>, Vec<String>) {
        let mut said = Vec::new();
        let block =
            |at: u64, bytes: usize| disk.get(at as usize * BLOCK..).and_then(|d| d.get(..bytes)).map(<[u8]>::to_vec).ok_or("a read failed");
        let found = table(BLOCKS, BLOCK, block, |told| {
            said.push(match told {
                Told::LeftOut(i, why) => format!("{i}: {why}"),
                Told::BackupUsed(why) => format!("backup: {why}"),
            });
        });
        (found, said)
    }

    fn names(disk: &[u8]) -> (Vec<String>, Vec<String>) {
        let (found, said) = read(disk);
        (found.unwrap().unwrap().entries.into_iter().map(|e| e.name).collect(), said)
    }

    #[test]
    fn a_disk_gives_its_partitions_with_the_names_and_identifiers_written_on_it() {
        let (first, last) = usable(BLOCK, BLOCKS).unwrap();
        let (found, said) = read(&formatted(&[part(first, first, "boot"), part(first + 1, last, "dados é 🦀")]));
        let found = found.unwrap().unwrap();
        assert_eq!(found.disk, "01020304-0506-0708-090a-0b0c0d0e0f10");
        let entry = |index, first, blocks, name: &str| Entry {
            index,
            first,
            blocks,
            kind: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b".into(),
            name: name.into(),
        };
        assert_eq!(found.entries, [entry(0, first, 1, "boot"), entry(1, first + 1, last - first, "dados é 🦀")]);
        assert!(said.is_empty(), "{said:?}");
    }

    #[test]
    fn a_partition_that_shares_a_block_with_one_before_it_is_left_out() {
        for (first, last) in [(60, 60), (50, 50), (40, 50), (60, 70), (40, 70), (52, 58), (50, 60)] {
            let (kept, said) = names(&formatted(&[part(50, 60, "a"), part(first, last, "b"), part(80, 90, "c")]));
            assert_eq!(kept, ["a", "c"], "{first}..={last}");
            assert_eq!(said, ["1: it overlaps a partition before it"], "{first}..={last}");
        }
        let (kept, said) = names(&formatted(&[part(50, 60, "a"), part(61, 70, "b"), part(40, 49, "c")]));
        assert_eq!((kept, said.len()), (vec!["a".into(), "b".into(), "c".into()], 0), "neighbours share nothing");
    }

    #[test]
    fn a_partition_outside_the_usable_blocks_is_left_out_and_takes_no_room() {
        let (low, high) = usable(BLOCK, BLOCKS).unwrap();
        for (first, last) in [(low - 1, 60), (60, high + 1), (0, u64::MAX), (u64::MAX, u64::MAX), (60, 59)] {
            let (kept, said) = names(&formatted(&[part(first, last, "bad"), part(50, 70, "good")]));
            assert_eq!(kept, ["good"], "{first}..={last}");
            assert_eq!(said, ["0: it lies outside the disk's usable blocks"], "{first}..={last}");
        }
    }

    #[test]
    fn a_name_that_is_not_text_is_still_a_name() {
        let mut entries = [0; TABLE];
        write_entries(&[part(50, 60, "abc")], &mut entries);
        entries[58..60].copy_from_slice(&0xD800u16.to_le_bytes());
        let mut block = [0; BLOCK];
        write_header(&mut block, BLOCKS, &DISK, &entries, false);
        let header = header_at(&block, BLOCKS, 1).unwrap().unwrap();
        assert_eq!(super::entries(&header, &entries, |_, _| {}).unwrap()[0].name, "a?c");
    }

    #[test]
    fn the_backup_is_used_only_when_the_primary_cannot_be_and_the_reason_is_told() {
        let mut disk = formatted(&[part(50, 60, "old")]);
        write(&mut disk, &[part(50, 60, "new")], false);
        assert_eq!(names(&disk), (vec!["new".into()], vec![]));
        for (at, why) in [
            (BLOCK, "backup: it has no primary GPT header"),
            (BLOCK + 56, "backup: its GPT header's checksum is wrong"),
            (2 * BLOCK, "backup: its GPT entries' checksum is wrong"),
        ] {
            let mut torn = disk.clone();
            torn[at] ^= 1;
            assert_eq!(names(&torn), (vec!["old".into()], vec![why.into()]));
        }
    }

    #[test]
    fn a_disk_without_a_table_has_no_partitions_and_a_damaged_one_says_why() {
        assert!(matches!(read(&vec![0; BLOCK * BLOCKS as usize]), (Ok(None), said) if said.is_empty()));
        let mut disk = formatted(&[part(50, 60, "a")]);
        disk[2 * BLOCK] ^= 1;
        disk[(BLOCKS as usize - 1) * BLOCK] ^= 1;
        assert_eq!(read(&disk).0.err(), Some("its GPT entries' checksum is wrong"), "no backup");
        disk[(BLOCKS as usize - 1) * BLOCK] ^= 1;
        disk[(BLOCKS as usize - 33) * BLOCK] ^= 1;
        assert_eq!(read(&disk).0.err(), Some("its GPT entries' checksum is wrong"), "a damaged backup");
        assert_eq!(read(&[]).0.err(), Some("a read failed"));
    }
}
