//! FAT12, FAT16 and FAT32, with long names: the EFI system partition and
//! most removable media. Read and written.
//!
//! # Names
//!
//! Names keep their case and are not told apart by it. A name is the
//! entry's long name when it has one, else its 8.3 name; an entry whose
//! name cannot be a `silica.fs` name (or is 8.3 in a code page) is not
//! there. A name made here that is not 8.3 as it stands gets a long name
//! and an alias (`NAME~1.EXT`) no other entry of its directory has.
//!
//! # What a crash leaves
//!
//! FAT has no journal. Changes are ordered so that power lost between two
//! writes leaves clusters no file owns (space lost until a check finds
//! it), never a cluster two files own or an entry that points at clusters
//! not its own: new clusters are marked used before anything points at
//! them, an entry is updated after its clusters, and clusters are freed
//! after the entry that owned them is gone. What `sync` returned for is
//! on the medium.
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{
    Entry, Error, Kind, Loc, Media, Objects, ROOT, Stat, Usage, Volume, dos_time, from_dos_time, le16, le32, read_at, same_name,
    valid_name, write_at,
};

/// Entries a directory may have (the format's own limit).
const DIR_ENTRIES: u32 = 65536;
/// The longest a file may be.
const MAX_FILE: u64 = 0xFFFF_FFFF;

const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_LABEL: u8 = 0x08;
const ATTR_DIR: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LONG: u8 = 0x0F;

/// One entry of a directory, with its long name if it has one.
struct Found {
    /// Where the 8.3 entry is, and where its set starts (long name
    /// entries come first).
    index: u32,
    first: u32,
    name: String,
    /// The 8.3 name as text, when the entry has a long name too.
    alias: Option<String>,
    raw: [u8; 32],
}

impl Found {
    fn dir(&self) -> bool {
        self.raw[11] & ATTR_DIR != 0
    }

    fn cluster(&self) -> u32 {
        u32::from(le16(&self.raw, 26)) | u32::from(le16(&self.raw, 20)) << 16
    }

    fn size(&self) -> u64 {
        u64::from(le32(&self.raw, 28))
    }

    fn kind(&self) -> Kind {
        if self.dir() { Kind::Directory } else { Kind::File }
    }

    fn is(&self, name: &str) -> bool {
        same_name(&self.name, name) || self.alias.as_deref().is_some_and(|a| same_name(a, name))
    }
}

pub struct Fat<M: Media> {
    m: M,
    read_only: bool,
    /// 12, 16 or 32.
    bits: u8,
    cluster_bytes: u64,
    /// The file allocation tables: where the first is, how long each is,
    /// and how many are kept alike.
    fat_at: u64,
    fat_bytes: u64,
    fats: u64,
    /// FAT12 and FAT16: the root directory's fixed place.
    root_at: u64,
    root_entries: u32,
    /// FAT32: the root directory's first cluster (else 0).
    root_cluster: u32,
    data_at: u64,
    /// Clusters are numbered from 2 to below this.
    end: u32,
    fsinfo_at: Option<u64>,
    /// FSInfo says the free count is not known (it is not, between syncs).
    info_stale: bool,
    hint: u32,
    free: Option<u32>,
    objects: Objects,
    /// The last place reached in a chain: its first cluster, how far, and
    /// the cluster there.
    reached: (u32, u64, u32),
    failed: bool,
}

/// The sum that ties long name entries to their 8.3 entry.
fn checksum(short: &[u8]) -> u8 {
    short.iter().take(11).fold(0u8, |sum, c| sum.rotate_right(1).wrapping_add(*c))
}

/// The 8.3 name of an entry as text, when it is plain ASCII.
fn short_name(raw: &[u8; 32]) -> Option<String> {
    let mut s = String::new();
    let (base, ext) = (raw[..8].trim_ascii_end(), raw[8..11].trim_ascii_end());
    for (part, lower) in [(base, raw[12] & 0x08 != 0), (ext, raw[12] & 0x10 != 0)] {
        if part.is_empty() {
            continue;
        }
        if !s.is_empty() {
            s.push('.');
        }
        for c in part {
            if !c.is_ascii() || *c < 0x20 {
                return None;
            }
            s.push(char::from(if lower { c.to_ascii_lowercase() } else { *c }));
        }
    }
    Some(s)
}

/// Whether `c` may stand in an 8.3 name.
fn short_char(c: u8) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit() || b"!#$%&'()-@^_`{}~".contains(&c)
}

/// `name` as an 8.3 entry's name and case bits, when it is one as it
/// stands.
fn as_short(name: &str) -> Option<([u8; 11], u8)> {
    let (base, ext) = match name.rsplit_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 || (name.contains('.') && ext.is_empty()) {
        return None;
    }
    let mut out = [b' '; 11];
    let mut case = 0;
    for (part, at, bit) in [(base, 0, 0x08), (ext, 8, 0x10)] {
        let (mut lower, mut upper) = (false, false);
        for (i, c) in part.bytes().enumerate() {
            lower |= c.is_ascii_lowercase();
            upper |= c.is_ascii_uppercase();
            let c = c.to_ascii_uppercase();
            if !short_char(c) {
                return None;
            }
            out[at + i] = c;
        }
        // One case a part: what the case bits can say.
        if lower && upper {
            return None;
        }
        if lower {
            case |= bit;
        }
    }
    Some((out, case))
}

/// Whether `name` can be a long name.
fn valid_long(name: &str) -> bool {
    valid_name(name).is_ok()
        && name.encode_utf16().count() <= 255
        && !name.ends_with([' ', '.'])
        && !name.starts_with(' ')
        && !name.contains(['"', '*', ':', '<', '>', '?', '\\', '|'])
}

impl<M: Media> Fat<M> {
    /// The volume on `m`.
    pub fn mount(mut m: M, read_only: bool) -> Result<Fat<M>, Error> {
        let mut b = [0u8; 512];
        read_at(&mut m, 0, &mut b)?;
        let sector = u64::from(le16(&b, 11));
        let per_cluster = u64::from(b[13]);
        let reserved = u64::from(le16(&b, 14));
        let fats = u64::from(b[16]);
        let root_entries = u32::from(le16(&b, 17));
        let total = if le16(&b, 19) != 0 { u64::from(le16(&b, 19)) } else { u64::from(le32(&b, 32)) };
        let fat_sectors = if le16(&b, 22) != 0 { u64::from(le16(&b, 22)) } else { u64::from(le32(&b, 36)) };
        if b[510] != 0x55
            || b[511] != 0xAA
            || ![512, 1024, 2048, 4096].contains(&sector)
            || !per_cluster.is_power_of_two()
            || reserved == 0
            || !(1..=2).contains(&fats)
            || fat_sectors == 0
            || total.checked_mul(sector).is_none_or(|bytes| bytes > m.len())
        {
            return Err(Error::Corrupt);
        }
        let root_sectors = (u64::from(root_entries) * 32).div_ceil(sector);
        let data = reserved + fats * fat_sectors + root_sectors;
        if data >= total {
            return Err(Error::Corrupt);
        }
        let clusters = (total - data) / per_cluster;
        let bits = match clusters {
            0 => return Err(Error::Corrupt),
            1..4085 => 12,
            4085..65525 => 16,
            65525..0x0FFF_FFF5 => 32,
            _ => return Err(Error::Corrupt),
        };
        let end = clusters as u32 + 2;
        // The table has an entry for every cluster.
        if fat_sectors * sector * 8 / u64::from(bits) < u64::from(end) {
            return Err(Error::Corrupt);
        }
        let (mut root_cluster, mut fsinfo_at, mut fats_kept, mut fat_at) = (0, None, fats, reserved * sector);
        if bits == 32 {
            root_cluster = le32(&b, 44);
            if root_entries != 0 || !(2..end).contains(&root_cluster) {
                return Err(Error::Corrupt);
            }
            // Mirroring off: one table is the volume's, the other stale.
            if le16(&b, 40) & 0x80 != 0 {
                let active = u64::from(le16(&b, 40) & 0xF);
                if active >= fats {
                    return Err(Error::Corrupt);
                }
                fat_at += active * fat_sectors * sector;
                fats_kept = 1;
            }
            let info = u64::from(le16(&b, 48));
            if (1..reserved).contains(&info) {
                let mut i = [0u8; 512];
                read_at(&mut m, info * sector, &mut i)?;
                if le32(&i, 0) == 0x4161_5252 && le32(&i, 484) == 0x6141_7272 {
                    fsinfo_at = Some(info * sector);
                }
            }
        } else if root_entries == 0 {
            return Err(Error::Corrupt);
        }
        Ok(Fat {
            m,
            read_only,
            bits,
            cluster_bytes: per_cluster * sector,
            fat_at,
            fat_bytes: fat_sectors * sector,
            fats: fats_kept,
            root_at: (reserved + fats * fat_sectors) * sector,
            root_entries,
            root_cluster,
            data_at: data * sector,
            end,
            fsinfo_at,
            info_stale: false,
            hint: 2,
            free: None,
            objects: Objects::new(),
            reached: (0, 0, 0),
            failed: false,
        })
    }

    fn put(&mut self, at: u64, data: &[u8]) -> Result<(), Error> {
        let r = write_at(&mut self.m, at, data);
        self.failed |= r == Err(Error::Io);
        r
    }

    /// The table's word for `cluster`: the next of its chain (`None`:
    /// it is the last), 0 for a free one.
    fn next(&mut self, cluster: u32) -> Result<Option<u32>, Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        let mut b = [0u8; 4];
        let v = match self.bits {
            12 => {
                read_at(&mut self.m, self.fat_at + u64::from(cluster) * 3 / 2, &mut b[..2])?;
                let v = u32::from(le16(&b, 0));
                if cluster & 1 == 1 { v >> 4 } else { v & 0xFFF }
            }
            16 => {
                read_at(&mut self.m, self.fat_at + u64::from(cluster) * 2, &mut b[..2])?;
                u32::from(le16(&b, 0))
            }
            _ => {
                read_at(&mut self.m, self.fat_at + u64::from(cluster) * 4, &mut b)?;
                le32(&b, 0) & 0x0FFF_FFFF
            }
        };
        let last = match self.bits {
            12 => 0xFF8,
            16 => 0xFFF8,
            _ => 0x0FFF_FFF8,
        };
        if v >= last {
            Ok(None)
        } else if v == 0 {
            Ok(Some(0))
        } else if (2..self.end).contains(&v) {
            Ok(Some(v))
        } else {
            // A bad-cluster mark or a number off the volume, in a chain.
            Err(Error::Corrupt)
        }
    }

    /// Set the table's word for `cluster`: `Some(n)` the next of its
    /// chain (0: free), `None` the last.
    fn set(&mut self, cluster: u32, to: Option<u32>) -> Result<(), Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        let v = to.unwrap_or(0x0FFF_FFFF);
        for copy in 0..self.fats {
            let base = self.fat_at + copy * self.fat_bytes;
            let mut b = [0u8; 4];
            match self.bits {
                12 => {
                    let at = base + u64::from(cluster) * 3 / 2;
                    read_at(&mut self.m, at, &mut b[..2])?;
                    let old = le16(&b, 0);
                    let v = v as u16 & 0xFFF;
                    let new = if cluster & 1 == 1 { old & 0x000F | v << 4 } else { old & 0xF000 | v };
                    self.put(at, &new.to_le_bytes())?;
                }
                16 => self.put(base + u64::from(cluster) * 2, &(v as u16).to_le_bytes())?,
                _ => {
                    // The top four bits are not the chain's.
                    let at = base + u64::from(cluster) * 4;
                    read_at(&mut self.m, at, &mut b)?;
                    let new = le32(&b, 0) & 0xF000_0000 | v & 0x0FFF_FFFF;
                    self.put(at, &new.to_le_bytes())?;
                }
            }
        }
        Ok(())
    }

    fn cluster_at(&self, cluster: u32) -> Result<u64, Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        Ok(self.data_at + u64::from(cluster - 2) * self.cluster_bytes)
    }

    /// The `n`th cluster of the chain that starts at `first`; `None` when
    /// the chain is shorter.
    fn seek(&mut self, first: u32, n: u64) -> Result<Option<u32>, Error> {
        let (mut at, mut cluster) = match self.reached {
            (f, at, cluster) if f == first && at <= n => (at, cluster),
            _ => (0, first),
        };
        if n >= u64::from(self.end) {
            return Ok(None);
        }
        while at < n {
            match self.next(cluster)? {
                Some(0) => return Err(Error::Corrupt),
                Some(next) => cluster = next,
                None => return Ok(None),
            }
            at += 1;
        }
        self.reached = (first, at, cluster);
        Ok(Some(cluster))
    }

    /// How many free clusters there are.
    fn count_free(&mut self) -> Result<u32, Error> {
        if let Some(free) = self.free {
            return Ok(free);
        }
        let mut free = 0;
        if self.bits == 12 {
            for c in 2..self.end {
                free += u32::from(self.next(c).is_ok_and(|n| n == Some(0)));
            }
        } else {
            // The table in pieces, not an entry a read.
            let width = usize::from(self.bits / 8);
            let mut b = vec![0u8; 1 << 16];
            let (mut c, end) = (2u64, u64::from(self.end));
            while c < end {
                let n = ((end - c) as usize).min(b.len() / width);
                read_at(&mut self.m, self.fat_at + c * width as u64, &mut b[..n * width])?;
                for e in b[..n * width].chunks_exact(width) {
                    let v = if width == 2 { u32::from(le16(e, 0)) } else { le32(e, 0) & 0x0FFF_FFFF };
                    free += u32::from(v == 0);
                }
                c += n as u64;
            }
        }
        self.free = Some(free);
        Ok(free)
    }

    /// The first change since a sync: FSInfo's free count is not to be
    /// believed until the next.
    fn changing(&mut self) -> Result<(), Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if let Some(at) = self.fsinfo_at.filter(|_| !self.info_stale) {
            self.put(at + 488, &u32::MAX.to_le_bytes())?;
            self.info_stale = true;
        }
        Ok(())
    }

    /// Take a free cluster, marked as the last of a chain.
    fn allocate(&mut self) -> Result<u32, Error> {
        let span = self.end - 2;
        let start = u64::from(self.hint - 2);
        for i in 0..span {
            let c = 2 + ((start + u64::from(i)) % u64::from(span)) as u32;
            if self.next(c)? == Some(0) {
                self.set(c, None)?;
                self.hint = if c + 1 < self.end { c + 1 } else { 2 };
                self.free = self.free.map(|f| f.saturating_sub(1));
                return Ok(c);
            }
        }
        Err(Error::NoSpace)
    }

    /// Free the chain from `cluster` on.
    fn release(&mut self, mut cluster: u32) -> Result<(), Error> {
        self.reached = (0, 0, 0);
        for _ in 2..self.end {
            if cluster == 0 {
                break;
            }
            let next = self.next(cluster)?;
            self.set(cluster, Some(0))?;
            self.free = self.free.map(|f| f + 1);
            self.hint = self.hint.min(cluster);
            match next {
                Some(n) => cluster = n,
                None => break,
            }
        }
        Ok(())
    }

    fn zero(&mut self, cluster: u32) -> Result<(), Error> {
        const ZERO_CHUNK: usize = 64 << 10;
        let zeros = vec![0u8; (self.cluster_bytes as usize).min(ZERO_CHUNK)];
        let base = self.cluster_at(cluster)?;
        let mut done = 0u64;
        while done < self.cluster_bytes {
            let n = (self.cluster_bytes - done).min(zeros.len() as u64) as usize;
            self.put(base + done, &zeros[..n])?;
            done += n as u64;
        }
        Ok(())
    }

    /// The directory that is the volume's root, as directories are named
    /// here: by first cluster, 0 for the fixed root of FAT12 and FAT16.
    fn root(&self) -> u32 {
        self.root_cluster
    }

    /// Where entry `index` of directory `dir` lies; `None` past its end.
    fn entry_at(&mut self, dir: u32, index: u32) -> Result<Option<u64>, Error> {
        if index >= DIR_ENTRIES {
            return Ok(None);
        }
        if dir == 0 {
            return Ok((index < self.root_entries).then(|| self.root_at + u64::from(index) * 32));
        }
        let per = self.cluster_bytes / 32;
        match self.seek(dir, u64::from(index) / per)? {
            Some(c) => Ok(Some(self.cluster_at(c)? + u64::from(index) % per * 32)),
            None => Ok(None),
        }
    }

    /// Walk directory `dir` from entry `from` (the start of an entry's
    /// set): `each` is given every entry that has a usable name and says
    /// whether to stop. The set the walk stopped at, if it did.
    fn walk(&mut self, dir: u32, from: u32, mut each: impl FnMut(&Found) -> bool) -> Result<Option<u32>, Error> {
        // A long name being read: entries still to come, its checksum,
        // its UTF-16, where it started.
        let mut long: Option<(u8, u8, Vec<u16>, u32)> = None;
        let mut index = from;
        while let Some(at) = self.entry_at(dir, index)? {
            let mut raw = [0u8; 32];
            read_at(&mut self.m, at, &mut raw)?;
            index += 1;
            match raw[0] {
                0 => break,
                0xE5 => long = None,
                _ if raw[11] & 0x3F == ATTR_LONG => {
                    let (seq, sum) = (raw[0] & 0x3F, raw[13]);
                    if raw[0] & 0x40 != 0 && (1..=20).contains(&seq) {
                        long = Some((seq, sum, vec![0xFFFF; usize::from(seq) * 13], index - 1));
                    }
                    match &mut long {
                        Some((left, s, units, _)) if *left == seq && *s == sum && seq >= 1 => {
                            let part = &mut units[usize::from(seq - 1) * 13..usize::from(seq) * 13];
                            for (i, at) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].into_iter().enumerate() {
                                part[i] = le16(&raw, at);
                            }
                            *left -= 1;
                        }
                        _ => long = None,
                    }
                }
                _ => {
                    let named = long.take().filter(|(left, sum, _, _)| *left == 0 && *sum == checksum(&raw));
                    if raw[11] & ATTR_LABEL != 0 || raw[0] == b'.' {
                        continue;
                    }
                    let short = short_name(&raw);
                    let (name, alias, first) = match named {
                        Some((_, _, units, first)) => {
                            let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
                            (String::from_utf16(&units[..end]).ok(), short, first)
                        }
                        None => (short, None, index - 1),
                    };
                    let Some(name) = name.filter(|n| valid_name(n).is_ok()) else { continue };
                    if each(&Found { index: index - 1, first, name, alias, raw }) {
                        return Ok(Some(first));
                    }
                }
            }
        }
        Ok(None)
    }

    fn find(&mut self, dir: u32, name: &str) -> Result<Option<Found>, Error> {
        let mut found = None;
        self.walk(dir, 0, |f| {
            if f.is(name) {
                found = Some(Found { name: f.name.clone(), alias: f.alias.clone(), ..*f });
            }
            found.is_some()
        })?;
        Ok(found)
    }

    /// The entry of object `id`, and where it is.
    fn entry(&mut self, id: u64) -> Result<(Loc, [u8; 32]), Error> {
        let loc = self.objects.at(id)?;
        let at = self.entry_at(loc.0, loc.1)?.ok_or(Error::NotFound)?;
        let mut raw = [0u8; 32];
        read_at(&mut self.m, at, &mut raw)?;
        Ok((loc, raw))
    }

    /// The directory `id` names: its first cluster (0: the fixed root).
    fn dir_of(&mut self, id: u64) -> Result<u32, Error> {
        if id == ROOT {
            return Ok(self.root());
        }
        let (_, raw) = self.entry(id)?;
        if raw[11] & ATTR_DIR == 0 {
            return Err(Error::NotADirectory);
        }
        let cluster = u32::from(le16(&raw, 26)) | u32::from(le16(&raw, 20)) << 16;
        // A directory has a cluster of its own (its `.` and `..`).
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        Ok(cluster)
    }

    /// `count` entries of `dir` one after another that nothing uses, the
    /// directory made longer if it must be: the index of the first.
    fn room(&mut self, dir: u32, count: u32) -> Result<u32, Error> {
        let (mut index, mut run) = (0, 0);
        loop {
            let at = match self.entry_at(dir, index)? {
                Some(at) => at,
                None => {
                    // Past the end: a cluster more, where it can have one.
                    if dir == 0 || index >= DIR_ENTRIES {
                        return Err(Error::NoSpace);
                    }
                    let per = self.cluster_bytes / 32;
                    let last = self.seek(dir, u64::from(index) / per - 1)?.ok_or(Error::Corrupt)?;
                    let new = self.allocate()?;
                    self.zero(new)?;
                    self.set(last, Some(new))?;
                    continue;
                }
            };
            let mut first = [0u8; 1];
            read_at(&mut self.m, at, &mut first)?;
            run = if first[0] == 0 || first[0] == 0xE5 { run + 1 } else { 0 };
            index += 1;
            if run == count {
                return Ok(index - count);
            }
        }
    }

    /// An 8.3 name no entry of `dir` has, for the long name `name`.
    fn alias(&mut self, dir: u32, name: &str) -> Result<[u8; 11], Error> {
        let mut taken: BTreeSet<[u8; 11]> = BTreeSet::new();
        let mut index = 0;
        while let Some(at) = self.entry_at(dir, index)? {
            let mut raw = [0u8; 12];
            read_at(&mut self.m, at, &mut raw)?;
            if raw[0] == 0 {
                break;
            }
            if raw[0] != 0xE5 && raw[11] & 0x3F != ATTR_LONG {
                taken.insert(raw[..11].try_into().expect("11 bytes"));
            }
            index += 1;
        }
        let (base, ext) = match name.rsplit_once('.') {
            Some((b, e)) if !b.is_empty() => (b, e),
            _ => (name, ""),
        };
        let squeeze = |part: &str, most: usize| -> Vec<u8> {
            part.chars()
                .filter(|c| *c != ' ' && *c != '.')
                .map(|c| if c.is_ascii() && short_char(c.to_ascii_uppercase() as u8) { c.to_ascii_uppercase() as u8 } else { b'_' })
                .take(most)
                .collect()
        };
        let (base, ext) = (squeeze(base, 6), squeeze(ext, 3));
        for n in 1..1_000_000u32 {
            let mut tail = [0u8; 7];
            let mut digits = 0;
            let mut left = n;
            while left > 0 {
                tail[6 - digits] = b'0' + (left % 10) as u8;
                left /= 10;
                digits += 1;
            }
            let keep = base.len().min(7 - digits);
            let mut short = [b' '; 11];
            short[..keep].copy_from_slice(&base[..keep]);
            short[keep] = b'~';
            short[keep + 1..keep + 1 + digits].copy_from_slice(&tail[7 - digits..]);
            short[8..8 + ext.len()].copy_from_slice(&ext);
            if !taken.contains(&short) {
                return Ok(short);
            }
        }
        Err(Error::NoSpace)
    }

    /// Write the entries of `name` into `dir`: its long name's, when it
    /// needs one, then `raw` with the 8.3 name filled in. Where the 8.3
    /// entry is.
    fn insert(&mut self, dir: u32, name: &str, mut raw: [u8; 32]) -> Result<u32, Error> {
        if !valid_long(name) {
            return Err(Error::InvalidName);
        }
        let units: Vec<u16> = match as_short(name) {
            Some((short, case)) => {
                raw[..11].copy_from_slice(&short);
                raw[12] = case;
                Vec::new()
            }
            None => {
                let short = self.alias(dir, name)?;
                raw[..11].copy_from_slice(&short);
                raw[12] = 0;
                name.encode_utf16().collect()
            }
        };
        let parts = units.len().div_ceil(13) as u32;
        let first = self.room(dir, parts + 1)?;
        let sum = checksum(&raw);
        for part in (0..parts).rev() {
            let mut e = [0u8; 32];
            e[0] = (part + 1) as u8 | if part + 1 == parts { 0x40 } else { 0 };
            e[11] = ATTR_LONG;
            e[13] = sum;
            for (i, at) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].into_iter().enumerate() {
                let n = part as usize * 13 + i;
                // The name, one zero after it, then ones.
                let unit = match n.cmp(&units.len()) {
                    core::cmp::Ordering::Less => units[n],
                    core::cmp::Ordering::Equal => 0,
                    core::cmp::Ordering::Greater => 0xFFFF,
                };
                e[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let at = self.entry_at(dir, first + (parts - 1 - part))?.ok_or(Error::Corrupt)?;
            self.put(at, &e)?;
        }
        let at = self.entry_at(dir, first + parts)?.ok_or(Error::Corrupt)?;
        self.put(at, &raw)?;
        Ok(first + parts)
    }

    /// Mark the entries from `first` to `index` of `dir` as unused.
    fn erase(&mut self, dir: u32, first: u32, index: u32) -> Result<(), Error> {
        // The 8.3 entry first: without it the long name's are no one's.
        for i in (first..=index).rev() {
            let at = self.entry_at(dir, i)?.ok_or(Error::Corrupt)?;
            self.put(at, &[0xE5])?;
        }
        Ok(())
    }

    fn stamp(raw: &mut [u8; 32], now: u64) {
        let (date, time, _) = dos_time(now);
        raw[22..24].copy_from_slice(&time.to_le_bytes());
        raw[24..26].copy_from_slice(&date.to_le_bytes());
        raw[18..20].copy_from_slice(&date.to_le_bytes());
    }

    fn set_cluster(raw: &mut [u8; 32], cluster: u32) {
        raw[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        raw[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    }

    /// Give file `id` the length `size` (longer: zeros between), then
    /// write `data` at `offset` (which lies within `size`).
    fn resize_write(&mut self, id: u64, size: Option<u64>, offset: u64, data: &[u8], now: u64) -> Result<(), Error> {
        self.changing()?;
        let (loc, mut raw) = self.entry(id)?;
        if raw[11] & ATTR_DIR != 0 {
            return Err(Error::NotAFile);
        }
        if raw[11] & ATTR_READ_ONLY != 0 {
            return Err(Error::ReadOnly);
        }
        let old = u64::from(le32(&raw, 28));
        let end = offset.checked_add(data.len() as u64).ok_or(Error::Invalid)?;
        let new = size.unwrap_or(old.max(end));
        if new > MAX_FILE || end > new {
            return Err(Error::Invalid);
        }
        let entry_at = self.entry_at(loc.0, loc.1)?.ok_or(Error::NotFound)?;
        let mut first = u32::from(le16(&raw, 26)) | u32::from(le16(&raw, 20)) << 16;
        let cb = self.cluster_bytes;
        let (had, want) = (old.div_ceil(cb), new.div_ceil(cb));
        if old != 0 && !(2..self.end).contains(&first) {
            return Err(Error::Corrupt);
        }
        if new < old {
            // Shorter: the entry first, then the clusters it gave up.
            raw[28..32].copy_from_slice(&(new as u32).to_le_bytes());
            if want == 0 {
                Fat::<M>::set_cluster(&mut raw, 0);
            }
            Fat::<M>::stamp(&mut raw, now);
            self.put(entry_at, &raw)?;
            if want == 0 {
                self.release(first)?;
            } else if want < had {
                let last = self.seek(first, want - 1)?.ok_or(Error::Corrupt)?;
                if let Some(rest) = self.next(last)? {
                    self.set(last, None)?;
                    self.release(rest)?;
                }
            }
            return Ok(());
        }
        // Longer: clusters first (marked used, then linked), the entry last.
        let mut last = None;
        if want > had && had > 0 {
            let l = self.seek(first, had - 1)?.ok_or(Error::Corrupt)?;
            // Clusters past the length are no part of the file.
            if let Some(rest) = self.next(l)? {
                self.set(l, None)?;
                self.release(rest)?;
            }
            last = Some(l);
        }
        for _ in had..want {
            let c = match self.allocate() {
                Ok(c) => c,
                Err(e) => {
                    // What was taken for this call goes back.
                    if had > 0 {
                        let kept = self.seek(first, had - 1)?.ok_or(Error::Corrupt)?;
                        if let Some(rest) = self.next(kept)? {
                            self.set(kept, None)?;
                            self.release(rest)?;
                        }
                    } else if last.is_some() {
                        self.release(first)?;
                    }
                    return Err(e);
                }
            };
            match last {
                Some(l) => self.set(l, Some(c))?,
                None => first = c,
            }
            last = Some(c);
        }
        // Zeros from the old end to where the data starts (the rest of
        // the old last cluster is whatever was there before).
        let zeros = vec![0u8; cb as usize];
        let fill_to = if data.is_empty() { new } else { offset };
        let mut at = old;
        while at < fill_to {
            let c = self.seek(first, at / cb)?.ok_or(Error::Corrupt)?;
            let n = (cb - at % cb).min(fill_to - at);
            let place = self.cluster_at(c)? + at % cb;
            self.put(place, &zeros[..n as usize])?;
            at += n;
        }
        let mut done = 0;
        while done < data.len() {
            let at = offset + done as u64;
            let c = self.seek(first, at / cb)?.ok_or(Error::Corrupt)?;
            let n = ((cb - at % cb) as usize).min(data.len() - done);
            let place = self.cluster_at(c)? + at % cb;
            self.put(place, &data[done..done + n])?;
            done += n;
        }
        raw[28..32].copy_from_slice(&(new as u32).to_le_bytes());
        Fat::<M>::set_cluster(&mut raw, if want == 0 { 0 } else { first });
        raw[11] |= ATTR_ARCHIVE;
        Fat::<M>::stamp(&mut raw, now);
        self.put(entry_at, &raw)
    }

    /// Whether directory `inner` is `outer` or lies under it.
    fn within(&mut self, inner: u32, outer: u32) -> Result<bool, Error> {
        let mut dir = inner;
        // Each step is one level up; no volume is deeper than it has
        // clusters.
        for _ in 0..self.end {
            if dir == outer {
                return Ok(true);
            }
            if dir == self.root() || dir == 0 {
                return Ok(false);
            }
            // `..` is a directory's second entry.
            let at = self.entry_at(dir, 1)?.ok_or(Error::Corrupt)?;
            let mut raw = [0u8; 32];
            read_at(&mut self.m, at, &mut raw)?;
            if raw[..2] != *b".." {
                return Err(Error::Corrupt);
            }
            let up = u32::from(le16(&raw, 26)) | u32::from(le16(&raw, 20)) << 16;
            // 0 there is the root, whatever kind of root.
            dir = if up == 0 { self.root() } else { up };
        }
        Err(Error::Corrupt)
    }

    fn empty(&mut self, dir: u32) -> Result<bool, Error> {
        // Entries this system cannot name are entries all the same.
        let mut any = false;
        let mut index = 0;
        while let Some(at) = self.entry_at(dir, index)? {
            let mut raw = [0u8; 12];
            read_at(&mut self.m, at, &mut raw)?;
            if raw[0] == 0 {
                break;
            }
            any |= raw[0] != 0xE5 && raw[0] != b'.' && raw[11] & 0x3F != ATTR_LONG && raw[11] & ATTR_LABEL == 0;
            index += 1;
        }
        Ok(!any)
    }

    /// Remove what `f` in `dir` names: its entries, then its clusters.
    fn remove(&mut self, dir: u32, f: &Found) -> Result<(), Error> {
        if f.raw[11] & ATTR_READ_ONLY != 0 {
            return Err(Error::ReadOnly);
        }
        let cluster = f.cluster();
        if f.dir() {
            if !(2..self.end).contains(&cluster) {
                return Err(Error::Corrupt);
            }
            if !self.empty(cluster)? {
                return Err(Error::NotEmpty);
            }
            self.objects.forget_dir(cluster);
        }
        self.erase(dir, f.first, f.index)?;
        self.objects.forget((dir, f.index));
        if cluster != 0 {
            self.release(cluster)?;
        }
        Ok(())
    }
}

impl<M: Media> Volume for Fat<M> {
    fn stat(&mut self, id: u64) -> Result<Stat, Error> {
        if id == ROOT {
            let root = self.root();
            let mut n = 0;
            self.walk(root, 0, |_| {
                n += 1;
                false
            })?;
            return Ok(Stat { id, kind: Kind::Directory, size: n, generation: 0, modified_ns: 0 });
        }
        let (_, raw) = self.entry(id)?;
        let modified_ns = from_dos_time(le16(&raw, 24), le16(&raw, 22), 0);
        if raw[11] & ATTR_DIR != 0 {
            let dir = self.dir_of(id)?;
            let mut n = 0;
            self.walk(dir, 0, |_| {
                n += 1;
                false
            })?;
            return Ok(Stat { id, kind: Kind::Directory, size: n, generation: 0, modified_ns });
        }
        Ok(Stat { id, kind: Kind::File, size: u64::from(le32(&raw, 28)), generation: 0, modified_ns })
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error> {
        valid_name(name)?;
        let dir = self.dir_of(dir)?;
        let f = self.find(dir, name)?.ok_or(Error::NotFound)?;
        Ok((self.objects.of((dir, f.index))?, f.kind()))
    }

    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error> {
        let dir = self.dir_of(dir)?;
        let mut found: Vec<(String, u32, Kind, u64)> = Vec::new();
        let mut used = 0;
        let from = u32::try_from(cursor).map_err(|_| Error::Invalid)?;
        let next = self.walk(dir, from, |f| {
            if !found.is_empty() && used + f.name.len() > budget {
                return true;
            }
            used += f.name.len();
            found.push((f.name.clone(), f.index, f.kind(), if f.dir() { 0 } else { f.size() }));
            false
        })?;
        let mut out = Vec::new();
        for (name, index, kind, size) in found {
            out.push(Entry { name, id: self.objects.of((dir, index))?, kind, size });
        }
        Ok((out, u64::from(next.unwrap_or(0))))
    }

    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        let (_, raw) = self.entry(id)?;
        if raw[11] & ATTR_DIR != 0 {
            return Err(Error::NotAFile);
        }
        let size = u64::from(le32(&raw, 28));
        let first = u32::from(le16(&raw, 26)) | u32::from(le16(&raw, 20)) << 16;
        let len = (len as u64).min(size.saturating_sub(offset)) as usize;
        let cb = self.cluster_bytes;
        let mut buf = vec![0u8; len.min(cb as usize)];
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let c = self.seek(first, at / cb)?.ok_or(Error::Corrupt)?;
            let n = ((cb - at % cb) as usize).min(len - done);
            let place = self.cluster_at(c)? + at % cb;
            read_at(&mut self.m, place, &mut buf[..n])?;
            to(done, &buf[..n]);
            done += n;
        }
        Ok(done)
    }

    fn usage(&mut self) -> Usage {
        let free = self.count_free().unwrap_or(0);
        Usage {
            total_blocks: u64::from(self.end - 2) * self.cluster_bytes / 4096,
            free_blocks: u64::from(free) * self.cluster_bytes / 4096,
            generation: 0,
        }
    }

    fn create(&mut self, dir: u64, name: &str, kind: Kind, now: u64) -> Result<u64, Error> {
        valid_name(name)?;
        self.changing()?;
        let dir = self.dir_of(dir)?;
        if self.find(dir, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }
        let mut raw = [0u8; 32];
        let (date, time, tenths) = dos_time(now);
        raw[13] = tenths;
        raw[14..16].copy_from_slice(&time.to_le_bytes());
        raw[16..18].copy_from_slice(&date.to_le_bytes());
        Fat::<M>::stamp(&mut raw, now);
        let mut own = 0;
        if kind == Kind::Directory {
            if !valid_long(name) {
                return Err(Error::InvalidName);
            }
            // Its cluster first, with `.` and `..` in it.
            own = self.allocate()?;
            self.zero(own)?;
            let mut dots = [0u8; 64];
            for (i, (name, cluster)) in [(".", own), ("..", if dir == self.root() { 0 } else { dir })].into_iter().enumerate() {
                let mut e = raw;
                e[..11].fill(b' ');
                e[..name.len()].copy_from_slice(name.as_bytes());
                e[11] = ATTR_DIR;
                Fat::<M>::set_cluster(&mut e, cluster);
                dots[i * 32..i * 32 + 32].copy_from_slice(&e);
            }
            let at = self.cluster_at(own)?;
            self.put(at, &dots)?;
            raw[11] = ATTR_DIR;
            Fat::<M>::set_cluster(&mut raw, own);
        } else {
            raw[11] = ATTR_ARCHIVE;
        }
        match self.insert(dir, name, raw) {
            Ok(index) => self.objects.of((dir, index)),
            Err(e) => {
                if own != 0 {
                    self.release(own)?;
                }
                Err(e)
            }
        }
    }

    fn unlink(&mut self, dir: u64, name: &str, _now: u64) -> Result<(), Error> {
        valid_name(name)?;
        self.changing()?;
        let dir = self.dir_of(dir)?;
        let f = self.find(dir, name)?.ok_or(Error::NotFound)?;
        self.remove(dir, &f)
    }

    fn rename(&mut self, from: u64, old: &str, to: u64, new: &str, now: u64) -> Result<(), Error> {
        valid_name(old)?;
        valid_name(new)?;
        if !valid_long(new) {
            return Err(Error::InvalidName);
        }
        self.changing()?;
        let (from, to) = (self.dir_of(from)?, self.dir_of(to)?);
        let f = self.find(from, old)?.ok_or(Error::NotFound)?;
        if f.raw[11] & ATTR_READ_ONLY != 0 {
            return Err(Error::ReadOnly);
        }
        if f.dir() && self.within(to, f.cluster())? {
            return Err(Error::InvalidName);
        }
        // What has the new name goes, unless it is the entry itself
        // (a change of case).
        if let Some(there) = self.find(to, new)?
            && !(from == to && there.index == f.index)
        {
            if there.dir() != f.dir() {
                return Err(if there.dir() { Error::NotAFile } else { Error::NotADirectory });
            }
            self.remove(to, &there)?;
        }
        // The new entries first: a directory with no room for them
        // leaves the old name as it was.
        let mut raw = f.raw;
        Fat::<M>::stamp(&mut raw, now);
        let index = self.insert(to, new, raw)?;
        self.erase(from, f.first, f.index)?;
        self.objects.moved((from, f.index), (to, index));
        if f.dir() && from != to {
            let at = self.entry_at(f.cluster(), 1)?.ok_or(Error::Corrupt)?;
            let mut dots = [0u8; 32];
            read_at(&mut self.m, at, &mut dots)?;
            Fat::<M>::set_cluster(&mut dots, if to == self.root() { 0 } else { to });
            self.put(at, &dots)?;
        }
        Ok(())
    }

    fn write(&mut self, id: u64, offset: u64, data: &[u8], now: u64) -> Result<(), Error> {
        self.resize_write(id, None, offset, data, now)
    }

    fn truncate(&mut self, id: u64, size: u64, now: u64) -> Result<(), Error> {
        self.resize_write(id, Some(size), size, &[], now)
    }

    fn sync(&mut self) -> Result<(), Error> {
        if self.read_only {
            return Ok(());
        }
        if let Some(at) = self.fsinfo_at.filter(|_| self.info_stale) {
            let free = self.count_free()?;
            let mut words = [0u8; 8];
            words[..4].copy_from_slice(&free.to_le_bytes());
            words[4..].copy_from_slice(&self.hint.min(self.end - 1).to_le_bytes());
            self.put(at + 488, &words)?;
            self.info_stale = false;
        }
        let r = self.m.flush();
        self.failed |= r.is_err();
        r
    }

    fn failed(&self) -> bool {
        self.failed
    }
}
