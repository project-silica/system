//! Volumes of other systems, behind [`silica_fs::Volume`]: FAT12/16/32
//! and exFAT read and written (the EFI system partition, removable
//! media), ext2/3/4 and ISO 9660 read (Linux's disks, install media).
//!
//! # Whatever is on the medium
//!
//! A medium is someone else's bytes: every offset, length, count and chain
//! read from it is checked against the medium before it is followed, no
//! loop runs longer than the medium is large, and nothing here can panic
//! on any content (`fuzz/`). A volume that is not what its format says is
//! [`Error::Corrupt`], never a guess. None of these formats authenticates
//! anything: what is read is what whoever last held the medium wrote, and
//! is to be treated so by whoever asks for it.
//!
//! # One process a volume
//!
//! Each volume is served by its own process with a capability to that
//! medium alone, so the worst a medium can do is to its own volume.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod exfat;
pub mod ext;
pub mod fat;
pub mod iso;
#[cfg(test)]
mod tests;

use alloc::boxed::Box;
pub use silica_fs::{Entry, Error, Kind, ROOT, Stat, Usage, Volume, valid_name};

/// What a volume lies on: bytes, read and written anywhere. A read sees
/// every write before it; `flush` returns when they are durable.
#[allow(clippy::len_without_is_empty)]
pub trait Media {
    /// Its length in bytes (a medium of none holds no volume: nothing asks).
    fn len(&self) -> u64;
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<(), Error>;
    fn write(&mut self, at: u64, data: &[u8]) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
}

/// Read `out.len()` bytes at `at`, which must lie on the medium: an
/// offset from the medium that does not is the medium's fault.
pub(crate) fn read_at<M: Media>(m: &mut M, at: u64, out: &mut [u8]) -> Result<(), Error> {
    match at.checked_add(out.len() as u64) {
        Some(end) if end <= m.len() => m.read(at, out),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn write_at<M: Media>(m: &mut M, at: u64, data: &[u8]) -> Result<(), Error> {
    match at.checked_add(data.len() as u64) {
        Some(end) if end <= m.len() => m.write(at, data),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub(crate) fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(crate) fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | u64::from(le32(b, at + 4)) << 32
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
pub(crate) fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// The date of a day counted from 1970-01-01: year, month, day.
pub(crate) fn date(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Which format a medium holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Fat,
    Exfat,
    Ext,
    Iso,
}

/// The format of the volume on `m`, by its signatures alone.
pub fn probe<M: Media>(m: &mut M) -> Result<Option<Format>, Error> {
    let mut b = [0u8; 2048];
    if m.len() >= 2048 {
        m.read(0, &mut b)?;
        if b[3..11] == *b"EXFAT   " {
            return Ok(Some(Format::Exfat));
        }
        if le16(&b, 1024 + 0x38) == 0xEF53 {
            return Ok(Some(Format::Ext));
        }
    }
    if m.len() >= 17 * 2048 {
        let mut d = [0u8; 8];
        m.read(16 * 2048, &mut d)?;
        if d[1..6] == *b"CD001" {
            return Ok(Some(Format::Iso));
        }
    }
    // FAT has no magic but the boot sector's last two bytes and a
    // plausible parameter block: asked last, and checked in full by
    // `fat::Fat::mount`.
    if m.len() >= 512 && b[510] == 0x55 && b[511] == 0xAA && (b[0] == 0xEB || b[0] == 0xE9) {
        return Ok(Some(Format::Fat));
    }
    Ok(None)
}

/// The volume on `m`, whichever of the formats it is. FAT and exFAT take
/// changes unless `read_only`; the others never do.
pub fn mount<M: Media + 'static>(mut m: M, read_only: bool) -> Result<(Format, Box<dyn Volume>), Error> {
    let format = probe(&mut m)?.ok_or(Error::Corrupt)?;
    let volume: Box<dyn Volume> = match format {
        Format::Fat => Box::new(fat::Fat::mount(m, read_only)?),
        Format::Exfat => Box::new(exfat::Exfat::mount(m, read_only)?),
        Format::Ext => Box::new(ext::Ext::mount(m)?),
        Format::Iso => Box::new(iso::Iso::mount(m)?),
    };
    Ok((format, volume))
}

/// Where an object of a volume without object numbers lies: the first
/// cluster of its directory and the index of its entry there.
pub(crate) type Loc = (u32, u32);

/// The numbers of a volume's objects, for formats that have none (FAT,
/// exFAT). A number is given to an entry when it is first looked up and
/// goes when the entry does; it is never given again, so a capability to
/// a file that was removed names nothing, whatever is made where the file
/// was. The table is this process's own and ends with it, which is why a
/// volume is served by one process from mount to unmount: capabilities
/// from before name nothing after.
///
/// It holds the [`Objects::MAX`] objects used last. When it is full the
/// quarter used longest ago goes: their numbers name nothing from then
/// on (a capability to one ends, as if the object had been removed, and
/// its holder opens it by name again), which is always safe because no
/// number is given twice. So what the table costs its process is fixed,
/// however many objects a client walks.
pub(crate) struct Objects {
    next: u64,
    used: core::cell::Cell<u64>,
    /// By number, which is the order they were given in: where it lies and
    /// when it was last asked for.
    by_id: alloc::vec::Vec<(u64, Loc, core::cell::Cell<u64>)>,
    /// By place.
    by_loc: alloc::vec::Vec<(Loc, u64)>,
}

impl Objects {
    /// Most objects numbered at once: 40 bytes each.
    pub(crate) const MAX: usize = 1 << 13;

    pub(crate) fn new() -> Objects {
        Objects { next: ROOT + 1, used: core::cell::Cell::new(0), by_id: alloc::vec::Vec::new(), by_loc: alloc::vec::Vec::new() }
    }

    fn stamp(&self) -> u64 {
        self.used.set(self.used.get() + 1);
        self.used.get()
    }

    pub(crate) fn of(&mut self, loc: Loc) -> Result<u64, Error> {
        match self.by_loc.binary_search_by_key(&loc, |e| e.0) {
            Ok(i) => {
                let id = self.by_loc[i].1;
                if let Ok(k) = self.by_id.binary_search_by_key(&id, |e| e.0) {
                    self.by_id[k].2.set(self.stamp());
                }
                Ok(id)
            }
            Err(_) => {
                if self.by_id.len() >= Objects::MAX {
                    self.make_room();
                }
                let id = self.next;
                self.next += 1;
                let stamp = self.stamp();
                self.by_id.push((id, loc, core::cell::Cell::new(stamp)));
                let at = self.by_loc.binary_search_by_key(&loc, |e| e.0).unwrap_or_else(|i| i);
                self.by_loc.insert(at, (loc, id));
                Ok(id)
            }
        }
    }

    /// The quarter used longest ago goes.
    fn make_room(&mut self) {
        let mut stamps: alloc::vec::Vec<u64> = self.by_id.iter().map(|e| e.2.get()).collect();
        stamps.sort_unstable();
        let keep_from = stamps[stamps.len() / 4];
        self.by_id.retain(|e| e.2.get() >= keep_from);
        let by_id = &self.by_id;
        self.by_loc.retain(|(_, id)| by_id.binary_search_by_key(id, |e| e.0).is_ok());
    }

    pub(crate) fn at(&self, id: u64) -> Result<Loc, Error> {
        let k = self.by_id.binary_search_by_key(&id, |e| e.0).map_err(|_| Error::NotFound)?;
        self.by_id[k].2.set(self.stamp());
        Ok(self.by_id[k].1)
    }

    /// The entry at `loc` is gone.
    pub(crate) fn forget(&mut self, loc: Loc) {
        if let Ok(i) = self.by_loc.binary_search_by_key(&loc, |e| e.0) {
            let (_, id) = self.by_loc.remove(i);
            if let Ok(k) = self.by_id.binary_search_by_key(&id, |e| e.0) {
                self.by_id.remove(k);
            }
        }
    }

    /// The entry at `from` is at `to` now; what was at `to` is gone.
    pub(crate) fn moved(&mut self, from: Loc, to: Loc) {
        if from == to {
            return;
        }
        self.forget(to);
        if let Ok(i) = self.by_loc.binary_search_by_key(&from, |e| e.0) {
            let (_, id) = self.by_loc.remove(i);
            if let Ok(k) = self.by_id.binary_search_by_key(&id, |e| e.0) {
                self.by_id[k].1 = to;
            }
            let at = self.by_loc.binary_search_by_key(&to, |e| e.0).unwrap_or_else(|i| i);
            self.by_loc.insert(at, (to, id));
        }
    }

    /// Every entry of directory `dir` is gone.
    pub(crate) fn forget_dir(&mut self, dir: u32) {
        let from = self.by_loc.partition_point(|e| e.0 < (dir, 0));
        let to = self.by_loc.partition_point(|e| e.0 <= (dir, u32::MAX));
        let mut gone: alloc::vec::Vec<u64> = self.by_loc.drain(from..to).map(|e| e.1).collect();
        gone.sort_unstable();
        self.by_id.retain(|e| gone.binary_search(&e.0).is_err());
    }
}

/// Whether two names are one to a volume that keeps case but does not
/// tell names apart by it.
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    a.chars().flat_map(char::to_uppercase).eq(b.chars().flat_map(char::to_uppercase))
}

/// A time as FAT and exFAT write it: date and time words (in UTC; the
/// formats have no better), and the 10 ms beyond the even second.
pub(crate) fn dos_time(ns: u64) -> (u16, u16, u8) {
    let secs = (ns / 1_000_000_000) as i64;
    let (y, mo, d) = date(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    if y < 1980 {
        return (1 << 5 | 1, 0, 0);
    }
    let y = (y - 1980).min(127);
    let date = (y << 9 | mo << 5 | d) as u16;
    let time = ((s / 3600) << 11 | (s % 3600 / 60) << 5 | (s % 60 / 2)) as u16;
    (date, time, (s % 2 * 100) as u8 + (ns % 1_000_000_000 / 10_000_000) as u8)
}

/// The time of FAT's date and time words and 10 ms count.
pub(crate) fn from_dos_time(date: u16, time: u16, tenths: u8) -> u64 {
    let (y, mo, d) = (1980 + i64::from(date >> 9), i64::from(date >> 5 & 15).clamp(1, 12), i64::from(date & 31).clamp(1, 31));
    let secs = days(y, mo, d) * 86_400 + i64::from(time >> 11) * 3600 + i64::from(time >> 5 & 63) * 60 + i64::from(time & 31) * 2;
    secs as u64 * 1_000_000_000 + u64::from(tenths.min(199)) * 10_000_000
}
