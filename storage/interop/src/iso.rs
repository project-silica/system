//! ISO 9660 (ECMA-119): install media and optical discs, read-only.
//!
//! Names are Rock Ridge's when the volume has them (what `xorriso` and
//! every Unix writes: the names as they were), else Joliet's (UCS-2), else
//! the plain ones without their `;1`. Symbolic links, device nodes and
//! entries whose names cannot be a `silica.fs` name are not there.
//!
//! An object's number is where its directory record lies on the medium,
//! so nothing is kept for an object and every number names the same
//! record for as long as the medium is the same.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{Entry, Error, Kind, Media, ROOT, Stat, Usage, Volume, days, le32, read_at, valid_name};

/// The largest directory followed. A directory is searched from its start
/// for a name, so its size is the time a lookup may take.
const DIR_MAX: u64 = 64 << 20;
/// Most pieces a file may lie in (each up to 4 GiB).
const EXTENTS: usize = 256;
/// Most continuation areas one entry's name is followed through.
const CONTINUES: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    Plain,
    /// UCS-2, big-endian.
    Joliet,
    /// System use entries, after this many bytes of each record's area.
    RockRidge(usize),
}

/// One directory record.
#[derive(Clone, Copy)]
struct Record {
    /// Where its data starts, in bytes.
    at: u64,
    /// The data's length in bytes.
    len: u64,
    dir: bool,
    /// The file goes on in the next record.
    more: bool,
    modified_ns: u64,
}

pub struct Iso<M: Media> {
    m: M,
    block: u64,
    root: Record,
    names: Names,
}

/// What a record says, and the record's length.
fn record(b: &[u8], block: u64) -> Result<(Record, usize), Error> {
    let len = usize::from(*b.first().ok_or(Error::Corrupt)?);
    if len < 34 || len > b.len() || 33 + usize::from(b[32]) > len {
        return Err(Error::Corrupt);
    }
    // Both-endian fields: the little-endian half is read.
    let extent = u64::from(le32(b, 2)) + u64::from(b[1]);
    let stamp = &b[18..25];
    let day = days(1900 + i64::from(stamp[0]), i64::from(stamp[1]).clamp(1, 12), i64::from(stamp[2]).clamp(1, 31));
    let secs = day * 86_400 + i64::from(stamp[3]) * 3600 + i64::from(stamp[4]) * 60 + i64::from(stamp[5]) - i64::from(stamp[6] as i8) * 900;
    Ok((
        Record {
            at: extent.checked_mul(block).ok_or(Error::Corrupt)?,
            len: u64::from(le32(b, 10)),
            dir: b[25] & 2 != 0,
            more: b[25] & 0x80 != 0,
            modified_ns: u64::try_from(secs).unwrap_or(0).saturating_mul(1_000_000_000),
        },
        len,
    ))
}

impl<M: Media> Iso<M> {
    /// The volume on `m`.
    pub fn mount(mut m: M) -> Result<Iso<M>, Error> {
        let mut d = [0u8; 2048];
        let (mut primary, mut joliet) = (None, None);
        // The descriptors end with a terminator; a medium without one has
        // sixteen read and no more.
        for sector in 16..32u64 {
            read_at(&mut m, sector * 2048, &mut d)?;
            if d[1..6] != *b"CD001" {
                return Err(Error::Corrupt);
            }
            let block = u64::from(u16::from_le_bytes([d[128], d[129]]));
            let found = || -> Result<(u64, Record), Error> {
                if ![512, 1024, 2048].contains(&block) {
                    return Err(Error::Corrupt);
                }
                Ok((block, record(&d[156..190], block)?.0))
            };
            match d[0] {
                1 if primary.is_none() => primary = Some(found()?),
                // Joliet: a supplementary descriptor whose escape
                // sequences say UCS-2 (levels 1 to 3).
                2 if joliet.is_none() && d[88] == 0x25 && d[89] == 0x2F && matches!(d[90], 0x40 | 0x43 | 0x45) => {
                    joliet = Some(found()?);
                }
                255 => break,
                _ => {}
            }
        }
        let (block, root) = primary.ok_or(Error::Corrupt)?;
        if !root.dir {
            return Err(Error::Corrupt);
        }
        let mut iso = Iso { m, block, root, names: Names::Plain };
        // Rock Ridge announces itself in the root's own record: `SP`,
        // and how much of each system use area to skip.
        let mut first = [0u8; 255];
        let n = (root.len.min(255)) as usize;
        read_at(&mut iso.m, root.at, &mut first[..n])?;
        let (_, len) = record(&first[..n], block)?;
        let area = 33 + usize::from(first[32]) + usize::from(first[32] % 2 == 0);
        if len >= area + 7 && first[area..area + 2] == *b"SP" && first[area + 4] == 0xBE && first[area + 5] == 0xEF {
            iso.names = Names::RockRidge(usize::from(first[area + 6]));
        } else if let Some((block, root)) = joliet.filter(|(_, r)| r.dir) {
            iso.block = block;
            iso.root = root;
            iso.names = Names::Joliet;
        }
        Ok(iso)
    }

    /// The record numbered `id`.
    fn object(&mut self, id: u64) -> Result<Record, Error> {
        if id == ROOT {
            return Ok(self.root);
        }
        let mut b = [0u8; 255];
        // A record does not cross a block.
        let n = (self.block - id % self.block).min(255) as usize;
        read_at(&mut self.m, id, &mut b[..n]).map_err(|e| if e == Error::Corrupt { Error::NotFound } else { e })?;
        Ok(record(&b[..n], self.block).map_err(|_| Error::NotFound)?.0)
    }

    /// The name a record gives its entry, when it is one this system can
    /// use; the record with what Rock Ridge says of it applied.
    fn name(&mut self, b: &[u8], mut r: Record) -> Result<Option<(String, Record)>, Error> {
        let raw = &b[33..33 + usize::from(b[32])];
        if raw == [0] || raw == [1] {
            return Ok(None);
        }
        let mut name = match self.names {
            Names::Plain | Names::RockRidge(_) => {
                let end = raw.iter().position(|c| *c == b';').unwrap_or(raw.len());
                let plain = raw[..end].strip_suffix(b".").unwrap_or(&raw[..end]);
                core::str::from_utf8(plain).ok().map(String::from)
            }
            Names::Joliet => {
                let units = raw.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]]));
                let s: Option<String> = char::decode_utf16(units).collect::<Result<String, _>>().ok();
                s.map(|s| match s.rfind(';') {
                    Some(at) => String::from(&s[..at]),
                    None => s,
                })
            }
        };
        if let Names::RockRidge(skip) = self.names {
            let from = 33 + raw.len() + usize::from(raw.len().is_multiple_of(2)) + skip;
            let mut area: Vec<u8> = b.get(from..).unwrap_or(&[]).to_vec();
            let mut theirs: Option<Vec<u8>> = None;
            let mut hops = 0;
            let mut at = 0;
            while at + 4 <= area.len() {
                let len = usize::from(area[at + 2]);
                if len < 4 || at + len > area.len() {
                    break;
                }
                let e = &area[at..at + len];
                match &e[..2] {
                    b"NM" if len >= 5 => {
                        // `.` and `..` by another route.
                        if e[4] & 6 != 0 {
                            return Ok(None);
                        }
                        theirs.get_or_insert_with(Vec::new).extend_from_slice(&e[5..]);
                    }
                    // A symbolic link, or a directory moved here from
                    // deeper (listed again where it belongs, by `CL`).
                    b"SL" | b"RE" => return Ok(None),
                    b"CL" if len >= 8 => {
                        // The directory this entry stands for: its own
                        // first record says how long it is.
                        let at = u64::from(le32(e, 4)).checked_mul(self.block).ok_or(Error::Corrupt)?;
                        let mut own = [0u8; 34];
                        read_at(&mut self.m, at, &mut own)?;
                        let (own, _) = record(&own, self.block)?;
                        r = Record { at, len: own.len, dir: true, more: false, modified_ns: r.modified_ns };
                    }
                    b"CE" if len >= 28 && hops < CONTINUES => {
                        hops += 1;
                        let block = u64::from(le32(e, 4)).checked_mul(self.block).ok_or(Error::Corrupt)?;
                        let (offset, more) = (u64::from(le32(e, 12)), le32(e, 20) as usize);
                        if more > self.block as usize {
                            return Err(Error::Corrupt);
                        }
                        let mut next = vec![0u8; more];
                        read_at(&mut self.m, block.checked_add(offset).ok_or(Error::Corrupt)?, &mut next)?;
                        area = next;
                        at = 0;
                        continue;
                    }
                    b"ST" => break,
                    _ => {}
                }
                at += len;
            }
            if let Some(theirs) = theirs {
                name = String::from_utf8(theirs).ok();
            }
        }
        Ok(name.filter(|n| valid_name(n).is_ok()).map(|n| (n, r)))
    }

    /// Walk directory `dir` from byte `from` of it: `each` is given every
    /// entry with where its record lies in the directory and on the
    /// medium, and says whether to stop there. Where the walk stopped, or
    /// `None` at the directory's end.
    fn walk(&mut self, dir: Record, from: u64, mut each: impl FnMut(u64, u64, &str, &Record) -> bool) -> Result<Option<u64>, Error> {
        if !dir.dir {
            return Err(Error::NotADirectory);
        }
        if dir.len > DIR_MAX {
            return Err(Error::Corrupt);
        }
        let mut b = vec![0u8; self.block as usize];
        let mut continued = false;
        let mut start = from - from % self.block;
        while start < dir.len {
            let n = (dir.len - start).min(self.block) as usize;
            read_at(&mut self.m, dir.at.checked_add(start).ok_or(Error::Corrupt)?, &mut b[..n])?;
            let mut p = 0;
            while p < n && b[p] != 0 {
                let (r, len) = record(&b[p..n], self.block)?;
                let own = &b[p..p + len];
                let here = start + p as u64;
                // The pieces of a file after its first are that file.
                if !continued && here >= from {
                    let own = own.to_vec();
                    if let Some((name, r)) = self.name(&own, r)?
                        && each(here, dir.at + here, &name, &r)
                    {
                        return Ok(Some(here));
                    }
                }
                continued = r.more;
                p += len;
            }
            start += self.block;
        }
        Ok(None)
    }

    /// The pieces of file `id`, and its length.
    fn extents(&mut self, id: u64) -> Result<(Vec<Record>, u64), Error> {
        let mut pieces = Vec::new();
        let mut at = id;
        let mut total = 0u64;
        loop {
            let r = self.object(at)?;
            if r.dir {
                return Err(Error::NotAFile);
            }
            total = total.checked_add(r.len).ok_or(Error::Corrupt)?;
            pieces.push(r);
            if !r.more {
                return Ok((pieces, total));
            }
            if pieces.len() == EXTENTS {
                return Err(Error::Corrupt);
            }
            // The next record: after this one, or at the next block.
            let mut len = [0u8; 1];
            read_at(&mut self.m, at, &mut len)?;
            at += u64::from(len[0]);
            let mut next = [0u8; 1];
            if !at.is_multiple_of(self.block) {
                read_at(&mut self.m, at, &mut next)?;
            }
            if next[0] == 0 {
                at = (at / self.block + u64::from(!at.is_multiple_of(self.block))) * self.block;
            }
        }
    }
}

impl<M: Media> Volume for Iso<M> {
    fn stat(&mut self, id: u64) -> Result<Stat, Error> {
        let r = self.object(id)?;
        let (kind, size) = if r.dir {
            let mut n = 0;
            self.walk(r, 0, |_, _, _, _| {
                n += 1;
                false
            })?;
            (Kind::Directory, n)
        } else {
            (Kind::File, self.extents(id)?.1)
        };
        Ok(Stat { id, kind, size, generation: 0, modified_ns: r.modified_ns })
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error> {
        valid_name(name)?;
        let d = self.object(dir)?;
        let mut found = None;
        self.walk(d, 0, |_, id, n, r| {
            if n == name {
                found = Some((id, if r.dir { Kind::Directory } else { Kind::File }));
            }
            found.is_some()
        })?;
        found.ok_or(Error::NotFound)
    }

    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error> {
        let d = self.object(dir)?;
        let mut out: Vec<Entry> = Vec::new();
        let mut used = 0;
        let next = self.walk(d, cursor, |_, id, name, r| {
            if !out.is_empty() && used + name.len() > budget {
                return true;
            }
            used += name.len();
            let kind = if r.dir { Kind::Directory } else { Kind::File };
            out.push(Entry { name: String::from(name), id, kind, size: if r.dir { 0 } else { r.len } });
            false
        })?;
        // A file in pieces is as long as all of them.
        for e in out.iter_mut().filter(|e| e.kind == Kind::File) {
            if self.object(e.id)?.more {
                e.size = self.extents(e.id)?.1;
            }
        }
        Ok((out, next.unwrap_or(0)))
    }

    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        let (pieces, total) = self.extents(id)?;
        let len = (len as u64).min(total.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; len.min(1 << 16)];
        let (mut done, mut start) = (0, 0u64);
        for p in pieces {
            while done < len && offset + done as u64 >= start && offset + (done as u64) < start + p.len {
                let within = offset + done as u64 - start;
                let n = buf.len().min(len - done).min((p.len - within) as usize);
                read_at(&mut self.m, p.at.checked_add(within).ok_or(Error::Corrupt)?, &mut buf[..n])?;
                to(done, &buf[..n]);
                done += n;
            }
            start += p.len;
        }
        Ok(done)
    }

    fn usage(&mut self) -> Usage {
        Usage { total_blocks: self.m.len() / 4096, free_blocks: 0, generation: 0 }
    }
}
