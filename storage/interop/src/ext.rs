//! ext2, ext3 and ext4 (Linux's disks), read-only.
//!
//! What is read: files and directories, mapped by extents or by the older
//! block lists, on volumes with any block size, 64-bit block numbers,
//! flexible and meta block groups. What is not there: symbolic links,
//! device nodes, encrypted files and files kept inside their inode.
//!
//! A volume whose journal holds changes not yet applied (it was not
//! unmounted) is refused ([`Error::Invalid`]): read without them it would
//! show a state that never was, and applying them is writing. Checksums
//! are not checked: they detect a failing disk, not a hostile one, and
//! everything here is checked against the medium anyway.
//!
//! An object's number is its inode's.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{Entry, Error, Kind, Media, ROOT, Stat, Usage, Volume, le16, le32, read_at, valid_name};

const DIR_MAX: u64 = 64 << 20;
/// The root directory's inode.
const ROOT_INODE: u64 = 2;

const FILETYPE: u32 = 0x2;
const RECOVER: u32 = 0x4;
const META_BG: u32 = 0x10;
const EXTENTS: u32 = 0x40;
const BITS64: u32 = 0x80;
const FLEX_BG: u32 = 0x200;
const EA_INODE: u32 = 0x400;
const CSUM_SEED: u32 = 0x2000;
const LARGEDIR: u32 = 0x4000;
const CASEFOLD: u32 = 0x20000;
/// Features that change where things lie and are followed here.
const KNOWN: u32 = FILETYPE | META_BG | EXTENTS | BITS64 | FLEX_BG | EA_INODE | CSUM_SEED | LARGEDIR | CASEFOLD;

const FLAG_ENCRYPT: u32 = 0x800;
const FLAG_EXTENTS: u32 = 0x8_0000;
const FLAG_INLINE: u32 = 0x1000_0000;

struct Inode {
    mode: u16,
    size: u64,
    modified_ns: u64,
    flags: u32,
    /// The root of its block map.
    map: [u8; 60],
}

impl Inode {
    fn kind(&self) -> Option<Kind> {
        match self.mode & 0xF000 {
            0x8000 => Some(Kind::File),
            0x4000 => Some(Kind::Directory),
            _ => None,
        }
    }
}

pub struct Ext<M: Media> {
    m: M,
    block: u64,
    blocks: u64,
    free: u64,
    first_data_block: u64,
    blocks_per_group: u64,
    inodes: u64,
    inodes_per_group: u64,
    inode_size: u64,
    desc_size: u64,
    /// Meta block groups start at this one (`u64::MAX`: none).
    first_meta: u64,
    sparse: bool,
    filetype: bool,
    buf: Vec<u8>,
}

fn power_of(mut n: u64, base: u64) -> bool {
    while n.is_multiple_of(base) {
        n /= base;
    }
    n == 1
}

impl<M: Media> Ext<M> {
    /// The volume on `m`.
    pub fn mount(mut m: M) -> Result<Ext<M>, Error> {
        let mut sb = [0u8; 1024];
        read_at(&mut m, 1024, &mut sb)?;
        if le16(&sb, 0x38) != 0xEF53 {
            return Err(Error::Corrupt);
        }
        let incompat = le32(&sb, 0x60);
        if incompat & (RECOVER | !KNOWN) != 0 {
            return Err(Error::Invalid);
        }
        let log = le32(&sb, 0x18);
        if log > 6 {
            return Err(Error::Corrupt);
        }
        let block = 1024u64 << log;
        let wide = incompat & BITS64 != 0;
        let high = |at: usize| if wide { u64::from(le32(&sb, at)) << 32 } else { 0 };
        let blocks = u64::from(le32(&sb, 0x04)) | high(0x150);
        let old = le32(&sb, 0x4C) == 0;
        let inode_size = if old { 128 } else { u64::from(le16(&sb, 0x58)) };
        let desc_size = if wide { u64::from(le16(&sb, 0xFE)) } else { 32 };
        let e = Ext {
            block,
            blocks,
            free: u64::from(le32(&sb, 0x0C)) | high(0x158),
            first_data_block: u64::from(le32(&sb, 0x14)),
            blocks_per_group: u64::from(le32(&sb, 0x20)),
            inodes: u64::from(le32(&sb, 0x00)),
            inodes_per_group: u64::from(le32(&sb, 0x28)),
            inode_size,
            desc_size: if desc_size < 64 { 32 } else { desc_size },
            first_meta: if incompat & META_BG != 0 { u64::from(le32(&sb, 0x104)) } else { u64::MAX },
            sparse: le32(&sb, 0x64) & 1 != 0,
            filetype: incompat & FILETYPE != 0,
            buf: vec![0u8; block as usize],
            m,
        };
        let on_medium = blocks.checked_mul(block).is_some_and(|bytes| bytes <= e.m.len());
        if !on_medium
            || e.blocks_per_group == 0
            || e.inodes_per_group == 0
            || !(128..=block).contains(&e.inode_size)
            || e.desc_size > block
            || !e.desc_size.is_power_of_two()
            || e.first_data_block >= blocks
            || e.inodes < ROOT_INODE
        {
            return Err(Error::Corrupt);
        }
        Ok(e)
    }

    /// Read block `n` of the volume into `self.buf`.
    fn load(&mut self, n: u64) -> Result<(), Error> {
        if n >= self.blocks {
            return Err(Error::Corrupt);
        }
        self.m.read(n * self.block, &mut self.buf)
    }

    /// Where group `g`'s descriptor lies, in bytes.
    fn descriptor(&self, g: u64) -> Result<u64, Error> {
        let per = self.block / self.desc_size;
        let meta = g / per;
        let block = if meta < self.first_meta {
            // The table follows the first superblock.
            self.first_data_block + 1 + meta
        } else {
            // One block of descriptors at the start of each meta group,
            // after that group's copy of the superblock if it has one.
            let first = meta * per;
            let has_super = !self.sparse || first <= 1 || power_of(first, 3) || power_of(first, 5) || power_of(first, 7);
            first
                .checked_mul(self.blocks_per_group)
                .and_then(|b| b.checked_add(self.first_data_block + u64::from(has_super)))
                .ok_or(Error::Corrupt)?
        };
        if block >= self.blocks {
            return Err(Error::Corrupt);
        }
        Ok(block * self.block + g % per * self.desc_size)
    }

    fn inode(&mut self, id: u64) -> Result<Inode, Error> {
        let n = match id {
            ROOT => ROOT_INODE,
            ROOT_INODE => return Err(Error::NotFound),
            n => n,
        };
        if n == 0 || n > self.inodes {
            return Err(Error::NotFound);
        }
        let (g, index) = ((n - 1) / self.inodes_per_group, (n - 1) % self.inodes_per_group);
        let mut d = [0u8; 64];
        let at = self.descriptor(g)?;
        read_at(&mut self.m, at, &mut d[..self.desc_size.min(64) as usize])?;
        let table = u64::from(le32(&d, 8)) | if self.desc_size >= 64 { u64::from(le32(&d, 0x28)) << 32 } else { 0 };
        let at = table
            .checked_mul(self.block)
            .and_then(|t| t.checked_add(index * self.inode_size))
            .filter(|at| at / self.block < self.blocks)
            .ok_or(Error::Corrupt)?;
        let mut b = [0u8; 160];
        let have = self.inode_size.min(160) as usize;
        read_at(&mut self.m, at, &mut b[..have])?;
        let mut modified_ns = u64::from(le32(&b, 0x10)) * 1_000_000_000;
        if have >= 0x8C && le16(&b, 0x80) >= 12 {
            // Two more bits of seconds, thirty of nanoseconds.
            let extra = le32(&b, 0x88);
            modified_ns = (u64::from(le32(&b, 0x10)) | u64::from(extra & 3) << 32) * 1_000_000_000 + u64::from(extra >> 2);
        }
        let mut map = [0u8; 60];
        map.copy_from_slice(&b[0x28..0x64]);
        Ok(Inode {
            mode: le16(&b, 0),
            size: u64::from(le32(&b, 4)) | u64::from(le32(&b, 0x6C)) << 32,
            modified_ns,
            flags: le32(&b, 0x20),
            map,
        })
    }

    /// Where block `logical` of a file lies, and how many blocks from
    /// there lie one after another; `None` where the file has a hole.
    fn map(&mut self, inode: &Inode, logical: u64) -> Result<Option<(u64, u64)>, Error> {
        if inode.flags & (FLAG_INLINE | FLAG_ENCRYPT) != 0 {
            return Err(Error::Invalid);
        }
        if inode.flags & FLAG_EXTENTS == 0 {
            return self.map_list(inode, logical);
        }
        let mut node: Vec<u8> = inode.map.to_vec();
        let mut above = None;
        loop {
            let (entries, depth) = (usize::from(le16(&node, 2)), le16(&node, 6));
            // A tree is at most five deep, and each level is one less.
            if le16(&node, 0) != 0xF30A || entries > (node.len() - 12) / 12 || depth > 5 || above.is_some_and(|a| depth + 1 != a) {
                return Err(Error::Corrupt);
            }
            // The last entry that starts at or before the block.
            let Some(e) = (0..entries).map(|i| &node[12 + 12 * i..24 + 12 * i]).take_while(|e| u64::from(le32(e, 0)) <= logical).last()
            else {
                return Ok(None);
            };
            if depth == 0 {
                let first = u64::from(le32(e, 0));
                let len = le16(e, 4);
                // More than 32768: set aside, never written (zeros).
                let (len, written) = if len > 32768 { (u64::from(len - 32768), false) } else { (u64::from(len), true) };
                if logical - first >= len || !written {
                    return Ok(None);
                }
                let start = u64::from(le32(e, 8)) | u64::from(le16(e, 6)) << 32;
                let at = start.checked_add(logical - first).ok_or(Error::Corrupt)?;
                let run = len - (logical - first);
                if at.checked_add(run).is_none_or(|end| end > self.blocks) {
                    return Err(Error::Corrupt);
                }
                return Ok(Some((at, run)));
            }
            let child = u64::from(le32(e, 4)) | u64::from(le16(e, 8)) << 32;
            self.load(child)?;
            node.clear();
            node.extend_from_slice(&self.buf);
            above = Some(depth);
        }
    }

    /// The older map: twelve blocks named in the inode, then lists of
    /// blocks, lists of lists, and lists of those.
    fn map_list(&mut self, inode: &Inode, logical: u64) -> Result<Option<(u64, u64)>, Error> {
        let per = self.block / 4;
        let mut l = logical;
        let (mut at, levels) = if l < 12 {
            (u64::from(le32(&inode.map, 4 * l as usize)), 0)
        } else {
            l -= 12;
            let mut levels = 1;
            let mut span = per;
            loop {
                if l < span {
                    break;
                }
                l -= span;
                span = span.checked_mul(per).ok_or(Error::Invalid)?;
                levels += 1;
                if levels > 3 {
                    return Ok(None);
                }
            }
            (u64::from(le32(&inode.map, 4 * (11 + levels))), levels)
        };
        for level in (0..levels).rev() {
            if at == 0 {
                return Ok(None);
            }
            self.load(at)?;
            let index = (l / per.pow(level as u32)) % per;
            at = u64::from(le32(&self.buf, 4 * index as usize));
        }
        if at >= self.blocks {
            return Err(Error::Corrupt);
        }
        Ok((at != 0).then_some((at, 1)))
    }

    /// Walk directory `dir` from byte `from` of it: `each` is given where
    /// an entry lies, its inode, its name and its type when the entry
    /// says (0: it does not), and says whether to stop. Where the walk
    /// stopped, or `None` at the end.
    fn walk(&mut self, dir: &Inode, from: u64, mut each: impl FnMut(u64, u64, &str, u8) -> bool) -> Result<Option<u64>, Error> {
        if dir.kind() != Some(Kind::Directory) {
            return Err(Error::NotADirectory);
        }
        if dir.size > DIR_MAX {
            return Err(Error::Corrupt);
        }
        let size = self.block as usize;
        let mut b = vec![0u8; size];
        for n in from / self.block..dir.size / self.block {
            let Some((at, _)) = self.map(dir, n)? else { continue };
            self.m.read(at * self.block, &mut b)?;
            let mut p = 0;
            while p + 8 <= size {
                let inode = u64::from(le32(&b, p));
                let mut len = usize::from(le16(&b, p + 4));
                if len == 0 && size == 65536 {
                    len = 65536;
                }
                let name_len = usize::from(b[p + 6]);
                if len < 8 || len % 4 != 0 || p + len > size || (inode != 0 && 8 + name_len > len) {
                    return Err(Error::Corrupt);
                }
                let here = n * self.block + p as u64;
                if inode != 0 && here >= from {
                    let name = core::str::from_utf8(&b[p + 8..p + 8 + name_len]).ok().filter(|n| valid_name(n).is_ok());
                    let kind = if self.filetype { b[p + 7] } else { 0 };
                    if let Some(name) = name
                        && inode != ROOT_INODE
                        && inode <= self.inodes
                        && each(here, inode, name, kind)
                    {
                        return Ok(Some(here));
                    }
                }
                p += len;
            }
        }
        Ok(None)
    }

    /// What kind of object an entry names: the entry's word where it has
    /// one, else the inode's. `None`: nothing this system serves.
    fn kind_of(&mut self, inode: u64, hint: u8) -> Result<Option<Kind>, Error> {
        match hint {
            1 => Ok(Some(Kind::File)),
            2 => Ok(Some(Kind::Directory)),
            0 => Ok(self.inode(inode)?.kind()),
            _ => Ok(None),
        }
    }
}

impl<M: Media> Volume for Ext<M> {
    fn stat(&mut self, id: u64) -> Result<Stat, Error> {
        let inode = self.inode(id)?;
        let kind = inode.kind().ok_or(Error::NotFound)?;
        let size = match kind {
            Kind::File => inode.size,
            Kind::Directory => {
                let mut n = 0;
                self.walk(&inode, 0, |_, _, _, _| {
                    n += 1;
                    false
                })?;
                n
            }
        };
        Ok(Stat { id, kind, size, generation: 0, modified_ns: inode.modified_ns })
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error> {
        valid_name(name)?;
        let d = self.inode(dir)?;
        let mut found = None;
        self.walk(&d, 0, |_, inode, n, hint| {
            if n == name {
                found = Some((inode, hint));
            }
            found.is_some()
        })?;
        let (inode, hint) = found.ok_or(Error::NotFound)?;
        Ok((inode, self.kind_of(inode, hint)?.ok_or(Error::NotFound)?))
    }

    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error> {
        let d = self.inode(dir)?;
        let mut found: Vec<(String, u64, u8)> = Vec::new();
        let mut used = 0;
        let next = self.walk(&d, cursor, |_, inode, name, hint| {
            if !found.is_empty() && used + name.len() > budget {
                return true;
            }
            used += name.len();
            found.push((String::from(name), inode, hint));
            false
        })?;
        let mut out = Vec::new();
        for (name, id, hint) in found {
            match self.kind_of(id, hint)? {
                Some(Kind::File) => out.push(Entry { name, id, kind: Kind::File, size: self.inode(id)?.size }),
                Some(Kind::Directory) => out.push(Entry { name, id, kind: Kind::Directory, size: 0 }),
                None => {}
            }
        }
        Ok((out, next.unwrap_or(0)))
    }

    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        let inode = self.inode(id)?;
        if inode.kind() != Some(Kind::File) {
            return Err(Error::NotAFile);
        }
        let len = (len as u64).min(inode.size.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; len.min(1 << 16).max(self.block as usize)];
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (block, within) = (at / self.block, at % self.block);
            let n = match self.map(&inode, block)? {
                Some((start, run)) => {
                    let n = ((run * self.block - within).min((len - done) as u64) as usize).min(buf.len());
                    self.m.read(start * self.block + within, &mut buf[..n])?;
                    n
                }
                None => {
                    let n = ((self.block - within) as usize).min(len - done);
                    buf[..n].fill(0);
                    n
                }
            };
            to(done, &buf[..n]);
            done += n;
        }
        Ok(done)
    }

    fn usage(&mut self) -> Usage {
        Usage { total_blocks: self.blocks * self.block / 4096, free_blocks: self.free.min(self.blocks) * self.block / 4096, generation: 0 }
    }
}
