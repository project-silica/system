//! exFAT: large removable media. Read and written.
//!
//! Names keep their case and are compared by the volume's own up-case
//! table, as every other system compares them (the table also makes the
//! hash stored with each name, which others use to find it).
//!
//! What is written here is always chained through the allocation table
//! (a file another system laid out as one run is given a chain when it
//! first grows here), and a file's valid length is its length: space
//! between an old end and a write beyond it is written as zeros.
//!
//! As with FAT there is no journal, and changes are ordered the same way:
//! a cluster is marked used before anything names it, and an entry is
//! updated after its clusters and freed before them. The volume's dirty
//! flag is set with the first change after a `sync` and cleared by the
//! next, so a volume left dirty is one whose last changes may be missing.
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{
    Entry, Error, Kind, Loc, Media, Objects, ROOT, Stat, Usage, Volume, dos_time, from_dos_time, le16, le32, le64, read_at, valid_name,
    write_at,
};

/// Entries a directory may have (64 MiB of them; the format allows 256).
const DIR_ENTRIES: u32 = 1 << 21;
const ATTR_READ_ONLY: u16 = 0x01;
const ATTR_DIR: u16 = 0x10;
const ATTR_ARCHIVE: u16 = 0x20;
/// Stream flags: it has clusters; they are one run, not a chain.
const ALLOCATED: u8 = 0x01;
const NO_CHAIN: u8 = 0x02;

/// Where a run of clusters lies and how to follow it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Chain {
    first: u32,
    /// One run of clusters, the table not used.
    contiguous: bool,
    /// Its length in bytes.
    len: u64,
}

/// What is known of a directory that was reached.
#[derive(Clone, Copy)]
struct DirInfo {
    chain: Chain,
    /// The directory it is in (its first cluster), and its entry there;
    /// the root has none.
    parent: Option<Loc>,
}

/// One file or directory entry set.
struct Found {
    index: u32,
    /// Entries after the first.
    secondaries: u8,
    name: Vec<u16>,
    attributes: u16,
    chain: Chain,
    modified_ns: u64,
}

impl Found {
    fn dir(&self) -> bool {
        self.attributes & ATTR_DIR != 0
    }

    fn kind(&self) -> Kind {
        if self.dir() { Kind::Directory } else { Kind::File }
    }

    fn text(&self) -> Option<String> {
        String::from_utf16(&self.name).ok().filter(|n| valid_name(n).is_ok())
    }
}

pub struct Exfat<M: Media> {
    m: M,
    read_only: bool,
    cluster_bytes: u64,
    fat_at: u64,
    heap_at: u64,
    /// Clusters are numbered from 2 to below this.
    end: u32,
    root: u32,
    bitmap: Chain,
    /// What each UTF-16 unit is in upper case, by the volume's table.
    upcase: Vec<u16>,
    dirs: BTreeMap<u32, DirInfo>,
    objects: Objects,
    /// Places reached in chains: first cluster, how far, the cluster.
    reached: [(u32, u64, u32); 4],
    turn: usize,
    hint: u32,
    free: Option<u32>,
    dirty: bool,
    failed: bool,
}

fn set_checksum(set: &[u8]) -> u16 {
    set.iter().enumerate().filter(|(i, _)| *i != 2 && *i != 3).fold(0u16, |sum, (_, b)| sum.rotate_right(1).wrapping_add(u16::from(*b)))
}

impl<M: Media> Exfat<M> {
    /// The volume on `m`.
    pub fn mount(mut m: M, read_only: bool) -> Result<Exfat<M>, Error> {
        let mut b = [0u8; 512];
        read_at(&mut m, 0, &mut b)?;
        let (sector_shift, cluster_shift) = (u32::from(b[108]), u32::from(b[109]));
        if b[3..11] != *b"EXFAT   "
            || b[510] != 0x55
            || b[511] != 0xAA
            || !(9..=12).contains(&sector_shift)
            || cluster_shift > 25 - sector_shift
        {
            return Err(Error::Corrupt);
        }
        let sector = 1u64 << sector_shift;
        let cluster_bytes = sector << cluster_shift;
        let fats = u64::from(b[110]);
        // With two tables the flags say which is the volume's.
        let active = u64::from(le16(&b, 106) & 1);
        let (fat_offset, fat_length) = (u64::from(le32(&b, 80)), u64::from(le32(&b, 84)));
        let (heap, clusters, root) = (u64::from(le32(&b, 88)), le32(&b, 92), le32(&b, 96));
        let end = clusters.checked_add(2).ok_or(Error::Corrupt)?;
        if !(1..=2).contains(&fats)
            || active >= fats
            || clusters == 0
            || fat_length * sector / 4 < u64::from(end)
            || heap < fat_offset + fat_length * fats
            || (heap * sector).checked_add(u64::from(clusters) * cluster_bytes).is_none_or(|bytes| bytes > m.len())
            || !(2..end).contains(&root)
        {
            return Err(Error::Corrupt);
        }
        let mut e = Exfat {
            m,
            read_only,
            cluster_bytes,
            fat_at: (fat_offset + active * fat_length) * sector,
            heap_at: heap * sector,
            end,
            root,
            bitmap: Chain { first: 0, contiguous: false, len: 0 },
            upcase: Vec::new(),
            dirs: BTreeMap::new(),
            objects: Objects::new(),
            reached: [(0, 0, 0); 4],
            turn: 0,
            hint: 2,
            free: None,
            dirty: false,
            failed: false,
        };
        // The root's length is its chain's.
        let mut len = 0;
        let mut c = root;
        let mut seen = 0u32;
        loop {
            seen += 1;
            len += cluster_bytes;
            if seen > clusters || len > u64::from(DIR_ENTRIES) * 32 {
                return Err(Error::Corrupt);
            }
            match e.next(c)? {
                Some(n) => c = n,
                None => break,
            }
        }
        let chain = Chain { first: root, contiguous: false, len };
        e.dirs.insert(root, DirInfo { chain, parent: None });
        // The bitmap and the up-case table are entries of the root.
        let mut table = None;
        let mut index = 0;
        while let Some(at) = e.entry_at(chain, index)? {
            let mut raw = [0u8; 32];
            read_at(&mut e.m, at, &mut raw)?;
            let own = Chain { first: le32(&raw, 20), contiguous: false, len: le64(&raw, 24) };
            match raw[0] {
                0 => break,
                0x81 if raw[1] & 1 == 0 => e.bitmap = own,
                0x82 => table = Some(own),
                _ => {}
            }
            index += 1;
        }
        if e.bitmap.len < u64::from(clusters).div_ceil(8) || !(2..end).contains(&e.bitmap.first) {
            return Err(Error::Corrupt);
        }
        // The table: a unit's upper case, or 0xFFFF and how many units
        // from there on are their own (the last unit, 0xFFFF, is its own
        // and is written so: a unit that is its own index is that).
        let table = table.filter(|t| t.len % 2 == 0 && t.len <= 1 << 17).ok_or(Error::Corrupt)?;
        let mut bytes = vec![0u8; table.len as usize];
        e.read_chain(table, 0, &mut bytes)?;
        let mut upcase: Vec<u16> = (0..=u16::MAX).collect();
        let mut units = bytes.as_chunks::<2>().0.iter().map(|c| le16(c, 0));
        let mut at = 0usize;
        while let Some(u) = units.next() {
            if usize::from(u) == at {
                at += 1;
            } else if u == 0xFFFF {
                at += usize::from(units.next().ok_or(Error::Corrupt)?);
            } else if at < upcase.len() {
                upcase[at] = u;
                at += 1;
            } else {
                return Err(Error::Corrupt);
            }
        }
        e.upcase = upcase;
        Ok(e)
    }

    fn put(&mut self, at: u64, data: &[u8]) -> Result<(), Error> {
        let r = write_at(&mut self.m, at, data);
        self.failed |= r == Err(Error::Io);
        r
    }

    /// The table's word for `cluster`: the next of its chain, or `None`
    /// at its end.
    fn next(&mut self, cluster: u32) -> Result<Option<u32>, Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        let mut b = [0u8; 4];
        read_at(&mut self.m, self.fat_at + u64::from(cluster) * 4, &mut b)?;
        match le32(&b, 0) {
            u32::MAX => Ok(None),
            v if (2..self.end).contains(&v) => Ok(Some(v)),
            _ => Err(Error::Corrupt),
        }
    }

    fn link(&mut self, cluster: u32, to: Option<u32>) -> Result<(), Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        self.put(self.fat_at + u64::from(cluster) * 4, &to.unwrap_or(u32::MAX).to_le_bytes())
    }

    fn cluster_at(&self, cluster: u32) -> Result<u64, Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        Ok(self.heap_at + u64::from(cluster - 2) * self.cluster_bytes)
    }

    /// The `n`th cluster of `chain`; `None` past its end.
    fn seek(&mut self, chain: Chain, n: u64) -> Result<Option<u32>, Error> {
        if n >= chain.len.div_ceil(self.cluster_bytes) {
            return Ok(None);
        }
        if n >= u64::from(self.end - 2) {
            return Err(Error::Corrupt);
        }
        if chain.contiguous {
            let c = u64::from(chain.first) + n;
            return if c < u64::from(self.end) { Ok(Some(c as u32)) } else { Err(Error::Corrupt) };
        }
        let slot = self.reached.iter().position(|(f, at, _)| *f == chain.first && *at <= n);
        let (mut at, mut cluster) = slot.map_or((0, chain.first), |s| (self.reached[s].1, self.reached[s].2));
        while at < n {
            cluster = self.next(cluster)?.ok_or(Error::Corrupt)?;
            at += 1;
        }
        let slot = slot.unwrap_or_else(|| {
            self.turn = (self.turn + 1) % self.reached.len();
            self.turn
        });
        self.reached[slot] = (chain.first, at, cluster);
        Ok(Some(cluster))
    }

    fn forget_reached(&mut self, first: u32) {
        for r in self.reached.iter_mut().filter(|r| r.0 == first) {
            *r = (0, 0, 0);
        }
    }

    fn read_chain(&mut self, chain: Chain, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        let cb = self.cluster_bytes;
        let mut done = 0;
        while done < out.len() {
            let at = offset + done as u64;
            let c = self.seek(chain, at / cb)?.ok_or(Error::Corrupt)?;
            let n = ((cb - at % cb) as usize).min(out.len() - done);
            let place = self.cluster_at(c)? + at % cb;
            read_at(&mut self.m, place, &mut out[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    fn write_chain(&mut self, chain: Chain, offset: u64, data: &[u8]) -> Result<(), Error> {
        let cb = self.cluster_bytes;
        let mut done = 0;
        while done < data.len() {
            let at = offset + done as u64;
            let c = self.seek(chain, at / cb)?.ok_or(Error::Corrupt)?;
            let n = ((cb - at % cb) as usize).min(data.len() - done);
            let place = self.cluster_at(c)? + at % cb;
            self.put(place, &data[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    /// Whether `cluster` is in use, by the bitmap; and set that.
    fn used(&mut self, cluster: u32) -> Result<bool, Error> {
        let mut b = [0u8; 1];
        self.read_chain(self.bitmap, u64::from(cluster - 2) / 8, &mut b)?;
        Ok(b[0] >> ((cluster - 2) % 8) & 1 == 1)
    }

    fn mark(&mut self, cluster: u32, used: bool) -> Result<(), Error> {
        if !(2..self.end).contains(&cluster) {
            return Err(Error::Corrupt);
        }
        let (at, bit) = (u64::from(cluster - 2) / 8, 1u8 << ((cluster - 2) % 8));
        let mut b = [0u8; 1];
        self.read_chain(self.bitmap, at, &mut b)?;
        let new = if used { b[0] | bit } else { b[0] & !bit };
        if new != b[0] {
            self.write_chain(self.bitmap, at, &[new])?;
            self.free = self.free.map(|f| if used { f.saturating_sub(1) } else { f + 1 });
        }
        Ok(())
    }

    fn count_free(&mut self) -> Result<u32, Error> {
        if let Some(free) = self.free {
            return Ok(free);
        }
        let clusters = u64::from(self.end - 2);
        let mut b = vec![0u8; 4096];
        let (mut at, mut used) = (0u64, 0u64);
        while at < clusters.div_ceil(8) {
            let n = (clusters.div_ceil(8) - at).min(4096) as usize;
            self.read_chain(self.bitmap, at, &mut b[..n])?;
            used += b[..n].iter().map(|x| u64::from(x.count_ones())).sum::<u64>();
            at += n as u64;
        }
        let free = clusters.saturating_sub(used) as u32;
        self.free = Some(free);
        Ok(free)
    }

    /// The first change since a sync: the volume is dirty until the next.
    fn changing(&mut self) -> Result<(), Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if !self.dirty {
            self.set_dirty(true)?;
            self.m.flush()?;
            self.dirty = true;
        }
        Ok(())
    }

    fn set_dirty(&mut self, dirty: bool) -> Result<(), Error> {
        // The flags are outside the boot region's checksum.
        let mut flags = [0u8; 2];
        read_at(&mut self.m, 106, &mut flags)?;
        let new = le16(&flags, 0) & !2 | if dirty { 2 } else { 0 };
        self.put(106, &new.to_le_bytes())
    }

    fn zero_cluster(&mut self, cluster: u32) -> Result<(), Error> {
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

    /// Take a free cluster: marked used, the end of a chain, zeroed if
    /// asked.
    fn allocate(&mut self, zero: bool) -> Result<u32, Error> {
        let span = self.end - 2;
        let start = u64::from(self.hint - 2);
        for i in 0..span {
            let c = 2 + ((start + u64::from(i)) % u64::from(span)) as u32;
            if !self.used(c)? {
                self.mark(c, true)?;
                self.link(c, None)?;
                if zero {
                    self.zero_cluster(c)?;
                }
                self.hint = if c + 1 < self.end { c + 1 } else { 2 };
                return Ok(c);
            }
        }
        Err(Error::NoSpace)
    }

    /// Free the clusters of `chain` from its `keep`th on.
    fn release(&mut self, chain: Chain, keep: u64) -> Result<(), Error> {
        let count = chain.len.div_ceil(self.cluster_bytes);
        if keep >= count {
            return Ok(());
        }
        let max_steps = u64::from(self.end - 2);
        let mut c = self.seek(chain, keep)?.ok_or(Error::Corrupt)?;
        self.forget_reached(chain.first);
        for i in keep..count {
            if i - keep >= max_steps {
                return Err(Error::Corrupt);
            }
            // The next is read before this one is no longer the chain's.
            let next = if chain.contiguous {
                c.checked_add(1)
            } else if i + 1 < count {
                self.next(c)?
            } else {
                None
            };
            self.mark(c, false)?;
            self.hint = self.hint.min(c);
            match next {
                Some(n) if i + 1 < count => c = n,
                _ => break,
            }
        }
        Ok(())
    }

    /// Give `chain` room for `len` bytes (zeroed where asked); the chain
    /// as it is then. A run is made a chain first.
    fn grow(&mut self, mut chain: Chain, len: u64, zero: bool) -> Result<Chain, Error> {
        let cb = self.cluster_bytes;
        let (had, want) = (chain.len.div_ceil(cb), len.div_ceil(cb));
        if want <= had {
            return Ok(Chain { len: chain.len.max(len), ..chain });
        }
        if chain.contiguous && had > 0 {
            for i in 0..had {
                let c = chain.first + i as u32;
                self.link(c, if i + 1 < had { Some(c + 1) } else { None })?;
            }
        }
        chain.contiguous = false;
        let mut last = if had > 0 { Some(self.seek(chain, had - 1)?.ok_or(Error::Corrupt)?) } else { None };
        let before = chain;
        for i in had..want {
            let c = match self.allocate(zero) {
                Ok(c) => c,
                Err(e) => {
                    // What was taken for this call goes back.
                    if i > had {
                        self.release(Chain { len: i * cb, ..chain }, had)?;
                    }
                    if had > 0 {
                        let kept = self.seek(before, had - 1)?.ok_or(Error::Corrupt)?;
                        self.link(kept, None)?;
                    }
                    return Err(e);
                }
            };
            match last {
                Some(l) => self.link(l, Some(c))?,
                None => chain.first = c,
            }
            last = Some(c);
            chain.len = (i + 1) * cb;
        }
        chain.len = len;
        Ok(chain)
    }

    /// Where entry `index` of the directory in `chain` lies.
    fn entry_at(&mut self, chain: Chain, index: u32) -> Result<Option<u64>, Error> {
        if index >= DIR_ENTRIES {
            return Ok(None);
        }
        let at = u64::from(index) * 32;
        match self.seek(chain, at / self.cluster_bytes)? {
            Some(c) => Ok(Some(self.cluster_at(c)? + at % self.cluster_bytes)),
            None => Ok(None),
        }
    }

    fn up(&self, units: &[u16]) -> Vec<u16> {
        units.iter().map(|u| self.upcase[usize::from(*u)]).collect()
    }

    fn hash(&self, name: &[u16]) -> u16 {
        self.up(name).iter().flat_map(|u| u.to_le_bytes()).fold(0u16, |h, b| h.rotate_right(1).wrapping_add(u16::from(b)))
    }

    /// The entries of one set, read whole.
    fn set(&mut self, chain: Chain, index: u32, secondaries: u8) -> Result<Vec<u8>, Error> {
        let mut set = vec![0u8; (usize::from(secondaries) + 1) * 32];
        for (i, e) in set.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            let at = self.entry_at(chain, index + i as u32)?.ok_or(Error::Corrupt)?;
            read_at(&mut self.m, at, e)?;
        }
        Ok(set)
    }

    /// Write a set back, its checksum made right. The first entry is
    /// written last: until then the set is what it was, or not in use.
    fn put_set(&mut self, chain: Chain, index: u32, set: &mut [u8]) -> Result<(), Error> {
        let sum = set_checksum(set);
        set[2..4].copy_from_slice(&sum.to_le_bytes());
        for (i, e) in set.as_chunks::<32>().0.iter().enumerate().rev() {
            let at = self.entry_at(chain, index + i as u32)?.ok_or(Error::Corrupt)?;
            self.put(at, e)?;
        }
        Ok(())
    }

    /// Walk the directory in `chain` from entry `from`: `each` is given
    /// every file and directory set that is whole and says whether to
    /// stop. The set the walk stopped at, if it did.
    fn walk(&mut self, chain: Chain, from: u32, mut each: impl FnMut(&Found) -> bool) -> Result<Option<u32>, Error> {
        let mut index = from;
        while let Some(at) = self.entry_at(chain, index)? {
            let mut raw = [0u8; 32];
            read_at(&mut self.m, at, &mut raw)?;
            if raw[0] == 0 {
                break;
            }
            let secondaries = raw[1];
            if raw[0] != 0x85 || !(2..=18).contains(&secondaries) {
                index += 1;
                continue;
            }
            // A set that runs off the directory, or is not what its
            // checksum says, is not an entry.
            let set = match self.set(chain, index, secondaries) {
                Ok(set) => set,
                Err(Error::Io) => return Err(Error::Io),
                Err(_) => break,
            };
            let stream = &set[32..64];
            let names = set[64..].as_chunks::<32>().0.iter();
            let length = usize::from(stream[3]);
            let whole = set_checksum(&set) == le16(&set, 2)
                && stream[0] == 0xC0
                && names.clone().all(|n| n[0] == 0xC1)
                && (1..=255).contains(&length)
                && length <= (usize::from(secondaries) - 1) * 15;
            if !whole {
                index += 1;
                continue;
            }
            let name: Vec<u16> = names.flat_map(|n| n[2..32].as_chunks::<2>().0.iter().map(|c| le16(c, 0))).take(length).collect();
            let stamp = le32(&set, 12);
            let found = Found {
                index,
                secondaries,
                name,
                attributes: le16(&set, 4),
                chain: Chain { first: le32(stream, 20), contiguous: stream[1] & NO_CHAIN != 0, len: le64(stream, 24) },
                modified_ns: from_dos_time((stamp >> 16) as u16, stamp as u16, set[21]),
            };
            if each(&found) {
                return Ok(Some(index));
            }
            index += u32::from(secondaries) + 1;
        }
        Ok(None)
    }

    fn find(&mut self, chain: Chain, name: &str) -> Result<Option<Found>, Error> {
        let want = self.up(&name.encode_utf16().collect::<Vec<u16>>());
        let upcase = core::mem::take(&mut self.upcase);
        let mut found = None;
        let r = self.walk(chain, 0, |f| {
            if f.name.len() == want.len() && f.name.iter().zip(&want).all(|(a, b)| upcase[usize::from(*a)] == *b) {
                found = Some(Found { name: f.name.clone(), ..*f });
            }
            found.is_some()
        });
        self.upcase = upcase;
        r?;
        Ok(found)
    }

    /// A directory has one entry: `f`, at `loc`, is refused when the
    /// cluster it starts at is the root's or was reached as a directory by
    /// another. Else one entry could remove or move what the other holds.
    fn only_entry(&self, loc: Loc, f: &Found) -> Result<(), Error> {
        match self.dirs.get(&f.chain.first) {
            Some(d) if d.parent != Some(loc) => Err(Error::Corrupt),
            _ => Ok(()),
        }
    }

    /// The directory `id` names.
    fn dir_of(&mut self, id: u64) -> Result<DirInfo, Error> {
        if id == ROOT {
            return Ok(self.dirs[&self.root]);
        }
        let loc = self.objects.at(id)?;
        let f = self.entry(id)?;
        if !f.dir() {
            return Err(Error::NotADirectory);
        }
        if !(2..self.end).contains(&f.chain.first) || f.chain.len == 0 || f.chain.len > u64::from(DIR_ENTRIES) * 32 {
            return Err(Error::Corrupt);
        }
        self.only_entry(loc, &f)?;
        let info = DirInfo { chain: f.chain, parent: Some(loc) };
        self.dirs.insert(f.chain.first, info);
        Ok(info)
    }

    /// The set of object `id`.
    fn entry(&mut self, id: u64) -> Result<Found, Error> {
        let loc = self.objects.at(id)?;
        let parent = self.dirs.get(&loc.0).ok_or(Error::NotFound)?.chain;
        let mut found = None;
        self.walk(parent, loc.1, |f| {
            if f.index == loc.1 {
                found = Some(Found { name: f.name.clone(), ..*f });
            }
            true
        })?;
        found.ok_or(Error::NotFound)
    }

    /// Write what changed of `f` (attributes, chain, time) into its set
    /// in the directory `parent`.
    fn update(&mut self, parent: Chain, f: &Found, now: u64) -> Result<(), Error> {
        let mut set = self.set(parent, f.index, f.secondaries)?;
        let (date, time, tenths) = dos_time(now);
        set[4..6].copy_from_slice(&f.attributes.to_le_bytes());
        set[12..16].copy_from_slice(&(u32::from(date) << 16 | u32::from(time)).to_le_bytes());
        set[21] = tenths;
        set[23] = 0x80;
        let flags = if f.chain.len == 0 { 0 } else { ALLOCATED | if f.chain.contiguous { NO_CHAIN } else { 0 } };
        set[33] = flags;
        set[40..48].copy_from_slice(&f.chain.len.to_le_bytes());
        set[52..56].copy_from_slice(&(if f.chain.len == 0 { 0 } else { f.chain.first }).to_le_bytes());
        set[56..64].copy_from_slice(&f.chain.len.to_le_bytes());
        self.put_set(parent, f.index, &mut set)
    }

    /// `count` entries of the directory `dir` one after another that
    /// nothing uses, the directory made longer if it must be: the index
    /// of the first, and the directory as it is then.
    fn room(&mut self, mut dir: DirInfo, count: u32) -> Result<(u32, DirInfo), Error> {
        let (mut index, mut run) = (0, 0);
        loop {
            let at = match self.entry_at(dir.chain, index)? {
                Some(at) => at,
                None => {
                    if index >= DIR_ENTRIES {
                        return Err(Error::NoSpace);
                    }
                    let old = dir.chain;
                    let chain = self.grow(old, old.len + self.cluster_bytes, true)?;
                    // The directory's own entry says how long it is.
                    if let Some((up, at)) = dir.parent {
                        let above = self.dirs.get(&up).ok_or(Error::Corrupt)?.chain;
                        let mut found = None;
                        self.walk(above, at, |f| {
                            if f.index == at {
                                found = Some(Found { name: f.name.clone(), ..*f });
                            }
                            true
                        })?;
                        let mut own = found.ok_or(Error::Corrupt)?;
                        own.chain = chain;
                        self.update(above, &own, own.modified_ns)?;
                    }
                    dir.chain = chain;
                    self.dirs.insert(chain.first, dir);
                    continue;
                }
            };
            let mut first = [0u8; 1];
            read_at(&mut self.m, at, &mut first)?;
            run = if first[0] & 0x80 == 0 { run + 1 } else { 0 };
            index += 1;
            if run == count {
                return Ok((index - count, dir));
            }
        }
    }

    /// Write a new set into `dir`: where it is.
    fn insert(&mut self, dir: DirInfo, name: &str, attributes: u16, chain: Chain, now: u64) -> Result<u32, Error> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let bad = |u: &u16| *u < 0x20 || [0x22, 0x2A, 0x2F, 0x3A, 0x3C, 0x3E, 0x3F, 0x5C, 0x7C].contains(u);
        if units.is_empty() || units.len() > 255 || units.iter().any(bad) {
            return Err(Error::InvalidName);
        }
        let parts = units.len().div_ceil(15);
        let mut set = vec![0u8; (2 + parts) * 32];
        let (date, time, tenths) = dos_time(now);
        let stamp = (u32::from(date) << 16 | u32::from(time)).to_le_bytes();
        set[0] = 0x85;
        set[1] = (1 + parts) as u8;
        set[4..6].copy_from_slice(&attributes.to_le_bytes());
        for at in [8, 12, 16] {
            set[at..at + 4].copy_from_slice(&stamp);
        }
        set[20] = tenths;
        set[21] = tenths;
        set[22..25].fill(0x80);
        set[32] = 0xC0;
        set[33] = if chain.len == 0 { 0 } else { ALLOCATED | if chain.contiguous { NO_CHAIN } else { 0 } };
        set[35] = units.len() as u8;
        set[36..38].copy_from_slice(&self.hash(&units).to_le_bytes());
        set[40..48].copy_from_slice(&chain.len.to_le_bytes());
        set[52..56].copy_from_slice(&(if chain.len == 0 { 0 } else { chain.first }).to_le_bytes());
        set[56..64].copy_from_slice(&chain.len.to_le_bytes());
        for (i, part) in units.chunks(15).enumerate() {
            let e = &mut set[64 + i * 32..96 + i * 32];
            e[0] = 0xC1;
            for (j, u) in part.iter().enumerate() {
                e[2 + 2 * j..4 + 2 * j].copy_from_slice(&u.to_le_bytes());
            }
        }
        let (index, dir) = self.room(dir, (2 + parts) as u32)?;
        self.put_set(dir.chain, index, &mut set)?;
        Ok(index)
    }

    /// Mark a set as not in use, its first entry first.
    fn erase(&mut self, parent: Chain, f: &Found) -> Result<(), Error> {
        for i in 0..=u32::from(f.secondaries) {
            let at = self.entry_at(parent, f.index + i)?.ok_or(Error::Corrupt)?;
            let mut kind = [0u8; 1];
            read_at(&mut self.m, at, &mut kind)?;
            self.put(at, &[kind[0] & 0x7F])?;
        }
        Ok(())
    }

    fn empty(&mut self, chain: Chain) -> Result<bool, Error> {
        let mut index = 0;
        while let Some(at) = self.entry_at(chain, index)? {
            let mut kind = [0u8; 1];
            read_at(&mut self.m, at, &mut kind)?;
            match kind[0] {
                0 => break,
                0x85 => return Ok(false),
                _ => index += 1,
            }
        }
        Ok(true)
    }

    /// Remove what `f` in directory `dir` names: its set, then its
    /// clusters.
    fn remove(&mut self, dir: DirInfo, f: &Found) -> Result<(), Error> {
        if f.attributes & ATTR_READ_ONLY != 0 {
            return Err(Error::ReadOnly);
        }
        let sound = f.chain.len == 0 || (2..self.end).contains(&f.chain.first);
        if !sound {
            return Err(Error::Corrupt);
        }
        if f.dir() {
            if f.chain.len > u64::from(DIR_ENTRIES) * 32 {
                return Err(Error::Corrupt);
            }
            self.only_entry((dir.chain.first, f.index), f)?;
            if !self.empty(f.chain)? {
                return Err(Error::NotEmpty);
            }
            self.objects.forget_dir(f.chain.first);
            self.dirs.remove(&f.chain.first);
        }
        self.erase(dir.chain, f)?;
        self.objects.forget((dir.chain.first, f.index));
        self.release(f.chain, 0)
    }

    /// Give file `id` the length `size` (`None`: what the write needs),
    /// then write `data` at `offset`.
    fn resize_write(&mut self, id: u64, size: Option<u64>, offset: u64, data: &[u8], now: u64) -> Result<(), Error> {
        self.changing()?;
        let loc = self.objects.at(id)?;
        let parent = self.dirs.get(&loc.0).ok_or(Error::NotFound)?.chain;
        let mut f = self.entry(id)?;
        if f.dir() {
            return Err(Error::NotAFile);
        }
        if f.attributes & ATTR_READ_ONLY != 0 {
            return Err(Error::ReadOnly);
        }
        let old = f.chain;
        if old.len != 0 && !(2..self.end).contains(&old.first) {
            return Err(Error::Corrupt);
        }
        let end = offset.checked_add(data.len() as u64).ok_or(Error::Invalid)?;
        let new = size.unwrap_or(old.len.max(end));
        if new > silica_fs::MAX_SIZE || end > new {
            return Err(Error::Invalid);
        }
        f.attributes |= ATTR_ARCHIVE;
        if new < old.len {
            // Shorter: the entry first, then the clusters it gave up.
            f.chain.len = new;
            self.update(parent, &f, now)?;
            return self.release(old, new.div_ceil(self.cluster_bytes));
        }
        // What lies between the valid length and the length reads as
        // zeros and is written as zeros before it is counted valid.
        let mut set = self.set(parent, f.index, f.secondaries)?;
        let valid = le64(&set, 40).min(old.len);
        set.clear();
        let chain = self.grow(old, new, false)?;
        const ZERO_CHUNK: usize = 64 << 10;
        let fill_to = if data.is_empty() { new } else { old.len.max(offset) };
        if valid < fill_to {
            let zeros = vec![0u8; (fill_to - valid).min(ZERO_CHUNK as u64) as usize];
            let mut at = valid;
            while at < fill_to {
                let n = (fill_to - at).min(zeros.len() as u64);
                self.write_chain(chain, at, &zeros[..n as usize])?;
                at += n;
            }
        }
        self.write_chain(chain, offset, data)?;
        f.chain = chain;
        self.update(parent, &f, now)
    }

    /// Whether the directory at `inner` is the one at `outer` or lies
    /// under it, by what was learned on the way to it.
    fn within(&self, inner: u32, outer: u32) -> bool {
        let mut dir = inner;
        for _ in 0..=self.dirs.len() {
            if dir == outer {
                return true;
            }
            match self.dirs.get(&dir).and_then(|d| d.parent) {
                Some((up, _)) => dir = up,
                None => return false,
            }
        }
        true
    }
}

impl<M: Media> Volume for Exfat<M> {
    fn stat(&mut self, id: u64) -> Result<Stat, Error> {
        let (chain, modified_ns) = if id == ROOT {
            (self.dirs[&self.root].chain, 0)
        } else {
            let f = self.entry(id)?;
            if !f.dir() {
                return Ok(Stat { id, kind: Kind::File, size: f.chain.len, generation: 0, modified_ns: f.modified_ns });
            }
            (self.dir_of(id)?.chain, f.modified_ns)
        };
        let mut n = 0;
        self.walk(chain, 0, |f| {
            n += u64::from(f.text().is_some());
            false
        })?;
        Ok(Stat { id, kind: Kind::Directory, size: n, generation: 0, modified_ns })
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error> {
        valid_name(name)?;
        let dir = self.dir_of(dir)?;
        let f = self.find(dir.chain, name)?.ok_or(Error::NotFound)?;
        Ok((self.objects.of((dir.chain.first, f.index))?, f.kind()))
    }

    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error> {
        let dir = self.dir_of(dir)?;
        let mut found: Vec<(String, u32, Kind, u64)> = Vec::new();
        let mut used = 0;
        let from = u32::try_from(cursor).map_err(|_| Error::Invalid)?;
        let next = self.walk(dir.chain, from, |f| {
            let Some(name) = f.text() else { return false };
            if !found.is_empty() && used + name.len() > budget {
                return true;
            }
            used += name.len();
            found.push((name, f.index, f.kind(), if f.dir() { 0 } else { f.chain.len }));
            false
        })?;
        let mut out = Vec::new();
        for (name, index, kind, size) in found {
            out.push(Entry { name, id: self.objects.of((dir.chain.first, index))?, kind, size });
        }
        Ok((out, u64::from(next.unwrap_or(0))))
    }

    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        let loc = self.objects.at(id)?;
        let parent = self.dirs.get(&loc.0).ok_or(Error::NotFound)?.chain;
        let f = self.entry(id)?;
        if f.dir() {
            return Err(Error::NotAFile);
        }
        // Past the valid length a file reads as zeros, whatever its
        // clusters hold.
        let valid = le64(&self.set(parent, f.index, 1)?, 40).min(f.chain.len);
        let len = (len as u64).min(f.chain.len.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; len.min(1 << 16)];
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let n = buf.len().min(len - done);
            let real = (valid.saturating_sub(at) as usize).min(n);
            self.read_chain(f.chain, at, &mut buf[..real])?;
            buf[real..n].fill(0);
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
        if self.find(dir.chain, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }
        let (attributes, chain) = match kind {
            Kind::File => (ATTR_ARCHIVE, Chain { first: 0, contiguous: false, len: 0 }),
            Kind::Directory => {
                let first = self.allocate(true)?;
                (ATTR_DIR, Chain { first, contiguous: false, len: self.cluster_bytes })
            }
        };
        match self.insert(dir, name, attributes, chain, now) {
            Ok(index) => self.objects.of((dir.chain.first, index)),
            Err(e) => {
                self.release(chain, 0)?;
                Err(e)
            }
        }
    }

    fn unlink(&mut self, dir: u64, name: &str, _now: u64) -> Result<(), Error> {
        valid_name(name)?;
        self.changing()?;
        let dir = self.dir_of(dir)?;
        let f = self.find(dir.chain, name)?.ok_or(Error::NotFound)?;
        self.remove(dir, &f)
    }

    fn rename(&mut self, from: u64, old: &str, to: u64, new: &str, now: u64) -> Result<(), Error> {
        valid_name(old)?;
        valid_name(new)?;
        self.changing()?;
        let (from, to) = (self.dir_of(from)?, self.dir_of(to)?);
        let f = self.find(from.chain, old)?.ok_or(Error::NotFound)?;
        if f.attributes & ATTR_READ_ONLY != 0 {
            return Err(Error::ReadOnly);
        }
        if f.dir() {
            self.only_entry((from.chain.first, f.index), &f)?;
            if self.within(to.chain.first, f.chain.first) {
                return Err(Error::InvalidName);
            }
        }
        let same = from.chain.first == to.chain.first;
        if let Some(there) = self.find(to.chain, new)?
            && !(same && there.index == f.index)
        {
            if there.dir() != f.dir() {
                return Err(if there.dir() { Error::NotAFile } else { Error::NotADirectory });
            }
            self.remove(to, &there)?;
        }
        // The new set first: a directory with no room for it leaves the
        // old name as it was.
        let index = self.insert(to, new, f.attributes, f.chain, now)?;
        // The directory may have grown, and `from` may be it.
        let from = if same { self.dirs[&from.chain.first] } else { from };
        self.erase(from.chain, &f)?;
        self.objects.moved((from.chain.first, f.index), (to.chain.first, index));
        if f.dir()
            && let Some(d) = self.dirs.get_mut(&f.chain.first)
        {
            d.parent = Some((to.chain.first, index));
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
        if self.read_only || !self.dirty {
            return Ok(());
        }
        let mut r = self.m.flush();
        if r.is_ok() {
            // Everything is on the medium: the volume is clean again.
            r = self.set_dirty(false).and_then(|()| self.m.flush());
            self.dirty = r.is_err();
        }
        self.failed |= r.is_err();
        r
    }

    fn failed(&self) -> bool {
        self.failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    /// Sparse in-memory media that tracks the largest single write so tests can
    /// verify large-cluster zeroing never allocates a whole 32 MiB buffer.
    struct SparseMedia {
        len: u64,
        pages: BTreeMap<u64, [u8; 4096]>,
        max_write: usize,
        zero_writes: u64,
        track_from: u64,
    }

    impl SparseMedia {
        fn new(len: u64) -> Self {
            Self { len, pages: BTreeMap::new(), max_write: 0, zero_writes: 0, track_from: u64::MAX }
        }
    }

    impl Media for SparseMedia {
        fn len(&self) -> u64 {
            self.len
        }

        fn read(&mut self, at: u64, out: &mut [u8]) -> Result<(), Error> {
            let mut done = 0;
            while done < out.len() {
                let pos = at + done as u64;
                let page = pos / 4096;
                let off = (pos % 4096) as usize;
                let n = (4096 - off).min(out.len() - done);
                match self.pages.get(&page) {
                    Some(p) => out[done..done + n].copy_from_slice(&p[off..off + n]),
                    None => out[done..done + n].fill(0),
                }
                done += n;
            }
            Ok(())
        }

        fn write(&mut self, at: u64, data: &[u8]) -> Result<(), Error> {
            self.max_write = self.max_write.max(data.len());
            if at >= self.track_from && data.iter().all(|&b| b == 0) {
                self.zero_writes += data.len() as u64;
            }
            let mut done = 0;
            while done < data.len() {
                let pos = at + done as u64;
                let page = pos / 4096;
                let off = (pos % 4096) as usize;
                let n = (4096 - off).min(data.len() - done);
                // Avoid storing all-zero pages during 32 MiB zeroing so test stays fast & tiny.
                if data[done..done + n].iter().all(|&b| b == 0) {
                    if let Some(p) = self.pages.get_mut(&page) {
                        p[off..off + n].fill(0);
                    }
                } else {
                    let p = self.pages.entry(page).or_insert([0u8; 4096]);
                    p[off..off + n].copy_from_slice(&data[done..done + n]);
                }
                done += n;
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Build a minimal valid exFAT volume on `SparseMedia` with `clusters`
    /// clusters of `1 << (sector_shift + cluster_shift)` bytes each.
    fn synthetic_exfat(sector_shift: u8, cluster_shift: u8, clusters: u32) -> Exfat<SparseMedia> {
        let sector = 1u64 << sector_shift;
        let cluster_bytes = sector << cluster_shift;
        let fat_offset = 24u32;
        let fat_length = ((u64::from(clusters) + 2) * 4).div_ceil(sector) as u32;
        let heap = fat_offset + fat_length;
        let total = u64::from(heap) * sector + u64::from(clusters) * cluster_bytes;
        let mut m = SparseMedia::new(total);

        // Boot sector.
        let mut boot = [0u8; 512];
        boot[3..11].copy_from_slice(b"EXFAT   ");
        boot[80..84].copy_from_slice(&fat_offset.to_le_bytes());
        boot[84..88].copy_from_slice(&fat_length.to_le_bytes());
        boot[88..92].copy_from_slice(&heap.to_le_bytes());
        boot[92..96].copy_from_slice(&clusters.to_le_bytes());
        // Root directory at cluster 4; bitmap at cluster 2; upcase at cluster 3.
        boot[96..100].copy_from_slice(&4u32.to_le_bytes());
        boot[108] = sector_shift;
        boot[109] = cluster_shift;
        boot[110] = 1; // 1 FAT
        boot[510] = 0x55;
        boot[511] = 0xAA;
        m.write(0, &boot).unwrap();

        let fat_at = u64::from(fat_offset) * sector;
        let heap_at = u64::from(heap) * sector;
        // Mark clusters 2 (bitmap), 3 (upcase), 4 (root) as EOF in FAT.
        for c in 2u32..=4 {
            m.write(fat_at + u64::from(c) * 4, &u32::MAX.to_le_bytes()).unwrap();
        }
        // Allocation bitmap (cluster 2): mark clusters 2, 3, 4 as used (bits 0, 1, 2).
        m.write(heap_at, &[0b0000_0111]).unwrap();
        // Upcase table (cluster 3): empty valid compressed table (0 bytes).
        // Root directory (cluster 4): bitmap entry (0x81) and upcase entry (0x82).
        let root_at = heap_at + 2 * cluster_bytes;
        let mut bm_ent = [0u8; 32];
        bm_ent[0] = 0x81;
        bm_ent[20..24].copy_from_slice(&2u32.to_le_bytes());
        bm_ent[24..32].copy_from_slice(&u64::from(clusters).div_ceil(8).to_le_bytes());
        m.write(root_at, &bm_ent).unwrap();

        let mut uc_ent = [0u8; 32];
        uc_ent[0] = 0x82;
        uc_ent[20..24].copy_from_slice(&3u32.to_le_bytes());
        uc_ent[24..32].copy_from_slice(&0u64.to_le_bytes());
        m.write(root_at + 32, &uc_ent).unwrap();

        Exfat::mount(m, false).unwrap()
    }

    #[test]
    fn seek_and_release_reject_cluster_cycles_within_volume_bound() {
        let mut vol = synthetic_exfat(9, 3, 16); // 4 KiB clusters, 16 clusters (2..18)
        // Create a 2-cluster cycle: 5 -> 6 -> 5, marked used in bitmap.
        vol.mark(5, true).unwrap();
        vol.mark(6, true).unwrap();
        vol.link(5, Some(6)).unwrap();
        vol.link(6, Some(5)).unwrap();

        // A corrupt chain claiming far more clusters than exist on the volume.
        let cyclic = Chain { first: 5, contiguous: false, len: 1000 * vol.cluster_bytes };

        // Seeking at or beyond the total cluster count (self.end - 2 == 16) fails with Corrupt.
        assert_eq!(vol.seek(cyclic, 16), Err(Error::Corrupt));
        assert_eq!(vol.seek(cyclic, 500), Err(Error::Corrupt));

        // Releasing the cyclic chain terminates within self.end - 2 steps and reports Corrupt.
        assert_eq!(vol.release(cyclic, 0), Err(Error::Corrupt));
        assert!(!vol.used(5).unwrap());
        assert!(!vol.used(6).unwrap());
    }

    #[test]
    fn large_cluster_zeroing_uses_bounded_chunks() {
        // 4 KiB sectors, 32 MiB clusters (sector_shift=12, cluster_shift=13 -> 1 << 25).
        let mut vol = synthetic_exfat(12, 13, 8);
        assert_eq!(vol.cluster_bytes, 32 << 20);
        // Track writes inside cluster 5 (allocated next).
        let c5_at = vol.cluster_at(5).unwrap();
        vol.m.max_write = 0;
        vol.m.track_from = c5_at;
        vol.m.zero_writes = 0;

        let c = vol.allocate(true).unwrap();
        assert_eq!(c, 5);
        assert!(vol.m.max_write <= (64 << 10), "single write exceeded 64 KiB chunk: {}", vol.m.max_write);
        assert_eq!(vol.m.zero_writes, 32 << 20);

        // Also verify sparse resize_write zeroes holes in bounded chunks.
        let file_id = vol.create(ROOT, "big.bin", Kind::File, 0).unwrap();
        vol.m.max_write = 0;
        vol.write(file_id, 200_000, b"tail", 0).unwrap();
        assert!(vol.m.max_write <= (64 << 10), "resize_write exceeded 64 KiB chunk: {}", vol.m.max_write);
        let mut got = [0u8; 4];
        vol.read_with(file_id, 200_000, 4, &mut |off, d| got[off..off + d.len()].copy_from_slice(d)).unwrap();
        assert_eq!(&got, b"tail");
    }
}
