//! Copy-on-write, BLAKE2s-256 checksummed, crash-consistent native filesystem.
//!
//! Replaces POSIX global `/` paths and `uid`/`chmod` with capability-addressed
//! directory and file inode IDs, single-component name validation (making `..`
//! traversal structurally impossible), dual alternating superblocks, and strict
//! two-barrier CoW commits (`data + metadata -> flush -> superblock -> flush`).
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_crypto::blake2s;

/// Filesystem block size (4 KiB).
pub const BLOCK_SIZE: usize = 4096;
/// Minimum blocks required to format a volume (2 superblocks + 1 metadata + 1 data).
pub const MIN_BLOCKS: u64 = 4;
/// Maximum filename length in bytes (UTF-8, single component).
pub const MAX_NAME: usize = 255;
/// Root directory inode ID (always 1).
pub const ROOT_INODE: u64 = 1;

const SB_MAGIC: [u8; 8] = *b"SILICAFS";
const SB_VERSION: u32 = 1;
const META_MAGIC: [u8; 4] = *b"SMET";
const META_HDR: usize = 56;
const META_PAYLOAD_MAX: usize = BLOCK_SIZE - META_HDR;

/// Kind of filesystem entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File = 1,
    Directory = 2,
}

/// Filesystem errors (1:1 with `silica.fs.Directory.Error` / `File.Error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    AlreadyExists,
    NotADirectory,
    NotAFile,
    NotEmpty,
    InvalidName,
    NoSpace,
    Io,
    Corrupt,
    ReadOnly,
}

/// Metadata returned by `stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub id: u64,
    pub kind: EntryKind,
    pub size: u64,
    pub generation: u64,
    pub modified_ns: u64,
}

/// Directory listing entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub id: u64,
    pub kind: EntryKind,
    pub size: u64,
}

/// Volume block statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeStats {
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub generation: u64,
}

/// Abstract 4 KiB block storage backend (implemented over `silica-block` in
/// `fsd`, or over an in-memory crash-cut simulator in host tests).
pub trait BlockStore {
    fn blocks(&self) -> u64;
    fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError>;
    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), FsError>;
    fn flush(&mut self) -> Result<(), FsError>;
}

/// Validate a single directory entry name: non-empty, <= 255 bytes, not `.` or
/// `..`, and containing no `/`, `\0`, or ASCII control characters.
pub fn validate_name(name: &str) -> Result<(), FsError> {
    if name.is_empty() || name.len() > MAX_NAME || name == "." || name == ".." {
        return Err(FsError::InvalidName);
    }
    if name.bytes().any(|b| b == b'/' || b == 0 || b < 0x20 || b == 0x7F) {
        return Err(FsError::InvalidName);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DataBlock {
    block: u64,
    checksum: [u8; 32],
}

#[derive(Clone, Debug)]
struct Inode {
    id: u64,
    kind: EntryKind,
    size: u64,
    generation: u64,
    modified_ns: u64,
    /// For regular files: one entry per 4 KiB logical block (`None` = sparse zero block).
    blocks: Vec<Option<DataBlock>>,
    /// For directories: child name -> child inode ID.
    children: BTreeMap<String, u64>,
}

#[derive(Clone, Copy, Debug)]
struct Superblock {
    total_blocks: u64,
    generation: u64,
    meta_head: u64,
    meta_blocks: u32,
    next_inode: u64,
}

impl Superblock {
    fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..8].copy_from_slice(&SB_MAGIC);
        buf[8..12].copy_from_slice(&SB_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        buf[16..24].copy_from_slice(&self.total_blocks.to_le_bytes());
        buf[24..32].copy_from_slice(&self.generation.to_le_bytes());
        buf[32..40].copy_from_slice(&self.meta_head.to_le_bytes());
        buf[40..44].copy_from_slice(&self.meta_blocks.to_le_bytes());
        buf[48..56].copy_from_slice(&self.next_inode.to_le_bytes());
        let sum = blake2s::hash(&[&buf[..56]]);
        buf[56..88].copy_from_slice(&sum);
        buf
    }

    fn decode(buf: &[u8; BLOCK_SIZE], disk_blocks: u64) -> Option<Self> {
        if buf[0..8] != SB_MAGIC {
            return None;
        }
        let ver = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let bs = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if ver != SB_VERSION || bs as usize != BLOCK_SIZE {
            return None;
        }
        let expected = blake2s::hash(&[&buf[..56]]);
        if buf[56..88] != expected {
            return None;
        }
        let total_blocks = u64::from_le_bytes(buf[16..24].try_into().ok()?);
        let generation = u64::from_le_bytes(buf[24..32].try_into().ok()?);
        let meta_head = u64::from_le_bytes(buf[32..40].try_into().ok()?);
        let meta_blocks = u32::from_le_bytes(buf[40..44].try_into().ok()?);
        let next_inode = u64::from_le_bytes(buf[48..56].try_into().ok()?);
        if total_blocks < MIN_BLOCKS || total_blocks > disk_blocks || generation == 0 {
            return None;
        }
        if meta_blocks == 0 || meta_head < 2 || meta_head >= total_blocks || next_inode <= ROOT_INODE {
            return None;
        }
        Some(Superblock { total_blocks, generation, meta_head, meta_blocks, next_inode })
    }
}

/// Mounted CoW checksummed native filesystem.
pub struct Fs<S: BlockStore> {
    store: S,
    total_blocks: u64,
    generation: u64,
    next_inode: u64,
    inodes: BTreeMap<u64, Inode>,
    /// Blocks currently referenced by the last committed superblock (never
    /// overwritten until a newer generation is durably committed).
    committed_blocks: BTreeSet<u64>,
    /// Blocks allocated for uncommitted writes in the current transaction.
    pending_blocks: BTreeSet<u64>,
    /// Next block cursor for fast free-block allocation.
    alloc_cursor: u64,
    dirty: bool,
}

impl<S: BlockStore> Fs<S> {
    /// Format a fresh volume on `store` with an empty root directory and commit
    /// generation 1 durably.
    pub fn format(mut store: S) -> Result<Self, FsError> {
        let total_blocks = store.blocks();
        if total_blocks < MIN_BLOCKS {
            return Err(FsError::NoSpace);
        }
        let mut inodes = BTreeMap::new();
        inodes.insert(
            ROOT_INODE,
            Inode {
                id: ROOT_INODE,
                kind: EntryKind::Directory,
                size: 0,
                generation: 1,
                modified_ns: 0,
                blocks: Vec::new(),
                children: BTreeMap::new(),
            },
        );
        // Zero both superblock slots first so stale superblocks cannot win.
        let zero = [0u8; BLOCK_SIZE];
        store.write_block(0, &zero)?;
        store.write_block(1, &zero)?;
        store.flush()?;

        let mut fs = Self {
            store,
            total_blocks,
            generation: 0,
            next_inode: ROOT_INODE + 1,
            inodes,
            committed_blocks: BTreeSet::new(),
            pending_blocks: BTreeSet::new(),
            alloc_cursor: 2,
            dirty: true,
        };
        fs.sync()?;
        Ok(fs)
    }

    /// Mount an existing volume from `store`, picking the newest valid
    /// superblock (block 0 or 1) and verifying every metadata block checksum.
    pub fn mount(mut store: S) -> Result<Self, FsError> {
        let disk_blocks = store.blocks();
        if disk_blocks < MIN_BLOCKS {
            return Err(FsError::Corrupt);
        }
        let mut b0 = [0u8; BLOCK_SIZE];
        let mut b1 = [0u8; BLOCK_SIZE];
        store.read_block(0, &mut b0)?;
        store.read_block(1, &mut b1)?;
        let sb0 = Superblock::decode(&b0, disk_blocks);
        let sb1 = Superblock::decode(&b1, disk_blocks);

        // Try highest-generation valid superblock first; fall back to the other
        // if its metadata chain is incomplete (e.g. torn write).
        let candidates = match (sb0, sb1) {
            (Some(a), Some(b)) if a.generation >= b.generation => [Some(a), Some(b)],
            (Some(a), Some(b)) => [Some(b), Some(a)],
            (a, b) => [a.or(b), None],
        };
        for cand in candidates.into_iter().flatten() {
            if let Ok((inodes, committed_blocks)) = Self::load_metadata(&mut store, cand) {
                return Ok(Self {
                    store,
                    total_blocks: cand.total_blocks,
                    generation: cand.generation,
                    next_inode: cand.next_inode,
                    inodes,
                    committed_blocks,
                    pending_blocks: BTreeSet::new(),
                    alloc_cursor: 2,
                    dirty: false,
                });
            }
        }
        Err(FsError::Corrupt)
    }

    fn load_metadata(store: &mut S, sb: Superblock) -> Result<(BTreeMap<u64, Inode>, BTreeSet<u64>), FsError> {
        let mut committed = BTreeSet::new();
        committed.insert(0);
        committed.insert(1);
        let mut payload = Vec::new();
        let mut cur = sb.meta_head;
        let mut seen = 0u32;
        let mut blk = [0u8; BLOCK_SIZE];
        while cur != 0 {
            if seen >= sb.meta_blocks || cur < 2 || cur >= sb.total_blocks || !committed.insert(cur) {
                return Err(FsError::Corrupt);
            }
            store.read_block(cur, &mut blk)?;
            if blk[0..4] != META_MAGIC {
                return Err(FsError::Corrupt);
            }
            let blk_gen = u64::from_le_bytes(blk[4..12].try_into().map_err(|_| FsError::Corrupt)?);
            let next = u64::from_le_bytes(blk[12..20].try_into().map_err(|_| FsError::Corrupt)?);
            let plen = u32::from_le_bytes(blk[20..24].try_into().map_err(|_| FsError::Corrupt)?) as usize;
            if blk_gen != sb.generation || plen > META_PAYLOAD_MAX {
                return Err(FsError::Corrupt);
            }
            let sum = blake2s::hash(&[&blk[0..24], &blk[META_HDR..META_HDR + plen]]);
            if blk[24..56] != sum {
                return Err(FsError::Corrupt);
            }
            payload.extend_from_slice(&blk[META_HDR..META_HDR + plen]);
            cur = next;
            seen += 1;
        }
        if seen != sb.meta_blocks {
            return Err(FsError::Corrupt);
        }
        let inodes = decode_inodes(&payload, sb.total_blocks, &mut committed)?;
        if !inodes.get(&ROOT_INODE).is_some_and(|r| r.kind == EntryKind::Directory) {
            return Err(FsError::Corrupt);
        }
        Ok((inodes, committed))
    }

    /// Borrow the underlying block store (e.g. for inspection in tests).
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Consume the mounted filesystem and return its underlying block store.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Volume block usage and current generation.
    pub fn stats(&self) -> VolumeStats {
        let used = self.live_block_count();
        VolumeStats { total_blocks: self.total_blocks, free_blocks: self.total_blocks.saturating_sub(used), generation: self.generation }
    }

    fn live_block_count(&self) -> u64 {
        let mut set = self.committed_blocks.clone();
        for &b in &self.pending_blocks {
            set.insert(b);
        }
        set.len() as u64
    }

    /// Minimum free blocks reserved for CoW metadata commits so `sync()` and
    /// `unlink()` always succeed even when data space is 100% full.
    fn meta_reserve(&self) -> u64 {
        let est_bytes = self.inodes.len() * 96 + 512;
        (est_bytes.div_ceil(META_PAYLOAD_MAX) as u64).max(1)
    }

    fn alloc_block(&mut self, reserve_for_meta: bool) -> Result<u64, FsError> {
        let usable = self.total_blocks.saturating_sub(2);
        let free = self.total_blocks.saturating_sub(self.live_block_count());
        if reserve_for_meta && free <= self.meta_reserve() {
            return Err(FsError::NoSpace);
        }
        for step in 0..usable {
            let b = 2 + ((self.alloc_cursor - 2 + step) % usable);
            if !self.committed_blocks.contains(&b) && !self.pending_blocks.contains(&b) {
                self.pending_blocks.insert(b);
                self.alloc_cursor = 2 + ((b - 2 + 1) % usable);
                return Ok(b);
            }
        }
        Err(FsError::NoSpace)
    }

    /// Stat an inode (file or directory).
    pub fn stat(&self, id: u64) -> Result<Stat, FsError> {
        let inode = self.inodes.get(&id).ok_or(FsError::NotFound)?;
        let size = match inode.kind {
            EntryKind::File => inode.size,
            EntryKind::Directory => inode.children.len() as u64,
        };
        Ok(Stat { id: inode.id, kind: inode.kind, size, generation: inode.generation, modified_ns: inode.modified_ns })
    }

    /// List entries of directory `dir_id`.
    pub fn list(&self, dir_id: u64) -> Result<Vec<DirEntry>, FsError> {
        let dir = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
        if dir.kind != EntryKind::Directory {
            return Err(FsError::NotADirectory);
        }
        let mut out = Vec::with_capacity(dir.children.len());
        for (name, &cid) in &dir.children {
            if let Some(child) = self.inodes.get(&cid) {
                let size = match child.kind {
                    EntryKind::File => child.size,
                    EntryKind::Directory => child.children.len() as u64,
                };
                out.push(DirEntry { name: name.clone(), id: cid, kind: child.kind, size });
            }
        }
        Ok(out)
    }

    /// Look up a child in `dir_id` by single-component `name`.
    pub fn lookup(&self, dir_id: u64, name: &str) -> Result<(u64, EntryKind), FsError> {
        validate_name(name)?;
        let dir = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
        if dir.kind != EntryKind::Directory {
            return Err(FsError::NotADirectory);
        }
        let &cid = dir.children.get(name).ok_or(FsError::NotFound)?;
        let child = self.inodes.get(&cid).ok_or(FsError::Corrupt)?;
        Ok((cid, child.kind))
    }

    /// Create a new empty regular file in `dir_id`.
    pub fn create_file(&mut self, dir_id: u64, name: &str, now_ns: u64) -> Result<u64, FsError> {
        self.create_entry(dir_id, name, EntryKind::File, now_ns)
    }

    /// Create a new empty subdirectory in `dir_id`.
    pub fn create_dir(&mut self, dir_id: u64, name: &str, now_ns: u64) -> Result<u64, FsError> {
        self.create_entry(dir_id, name, EntryKind::Directory, now_ns)
    }

    fn create_entry(&mut self, dir_id: u64, name: &str, kind: EntryKind, now_ns: u64) -> Result<u64, FsError> {
        validate_name(name)?;
        let dir = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
        if dir.kind != EntryKind::Directory {
            return Err(FsError::NotADirectory);
        }
        if dir.children.contains_key(name) {
            return Err(FsError::AlreadyExists);
        }
        let id = self.next_inode;
        self.next_inode = self.next_inode.checked_add(1).ok_or(FsError::NoSpace)?;
        let next_gen = self.generation + 1;
        self.inodes.insert(
            id,
            Inode { id, kind, size: 0, generation: next_gen, modified_ns: now_ns, blocks: Vec::new(), children: BTreeMap::new() },
        );
        let dir = self.inodes.get_mut(&dir_id).ok_or(FsError::NotFound)?;
        dir.children.insert(String::from(name), id);
        dir.generation = next_gen;
        dir.modified_ns = now_ns;
        self.dirty = true;
        Ok(id)
    }

    /// Remove a file or empty directory from `dir_id`.
    pub fn unlink(&mut self, dir_id: u64, name: &str, now_ns: u64) -> Result<(), FsError> {
        validate_name(name)?;
        let dir = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
        if dir.kind != EntryKind::Directory {
            return Err(FsError::NotADirectory);
        }
        let &cid = dir.children.get(name).ok_or(FsError::NotFound)?;
        if let Some(child) = self.inodes.get(&cid)
            && child.kind == EntryKind::Directory
            && !child.children.is_empty()
        {
            return Err(FsError::NotEmpty);
        }
        let next_gen = self.generation + 1;
        if let Some(removed) = self.inodes.remove(&cid) {
            for db in removed.blocks.into_iter().flatten() {
                if !self.committed_blocks.contains(&db.block) {
                    self.pending_blocks.remove(&db.block);
                }
            }
        }
        let dir = self.inodes.get_mut(&dir_id).ok_or(FsError::NotFound)?;
        dir.children.remove(name);
        dir.generation = next_gen;
        dir.modified_ns = now_ns;
        self.dirty = true;
        Ok(())
    }

    /// Atomically rename `old_name` to `new_name` within `dir_id`.
    pub fn rename(&mut self, dir_id: u64, old_name: &str, new_name: &str, now_ns: u64) -> Result<(), FsError> {
        validate_name(old_name)?;
        validate_name(new_name)?;
        if old_name == new_name {
            return Ok(());
        }
        let dir = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
        if dir.kind != EntryKind::Directory {
            return Err(FsError::NotADirectory);
        }
        if !dir.children.contains_key(old_name) {
            return Err(FsError::NotFound);
        }
        if dir.children.contains_key(new_name) {
            return Err(FsError::AlreadyExists);
        }
        let next_gen = self.generation + 1;
        let dir = self.inodes.get_mut(&dir_id).ok_or(FsError::NotFound)?;
        let cid = dir.children.remove(old_name).ok_or(FsError::NotFound)?;
        dir.children.insert(String::from(new_name), cid);
        dir.generation = next_gen;
        dir.modified_ns = now_ns;
        self.dirty = true;
        Ok(())
    }

    /// Read bytes from regular file `file_id` starting at `offset`, verifying
    /// every data block's BLAKE2s-256 checksum on read.
    pub fn read(&mut self, file_id: u64, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let (size, blocks) = {
            let inode = self.inodes.get(&file_id).ok_or(FsError::NotFound)?;
            if inode.kind != EntryKind::File {
                return Err(FsError::NotAFile);
            }
            (inode.size, inode.blocks.clone())
        };
        if offset >= size || out.is_empty() {
            return Ok(0);
        }
        let to_read = ((size - offset) as usize).min(out.len());
        let mut done = 0usize;
        let mut blk_buf = [0u8; BLOCK_SIZE];
        while done < to_read {
            let pos = offset + done as u64;
            let idx = (pos / BLOCK_SIZE as u64) as usize;
            let off_in_blk = (pos % BLOCK_SIZE as u64) as usize;
            let take = (BLOCK_SIZE - off_in_blk).min(to_read - done);
            match blocks.get(idx).copied().flatten() {
                None => out[done..done + take].fill(0),
                Some(db) => {
                    self.store.read_block(db.block, &mut blk_buf)?;
                    let sum = blake2s::hash(&[&blk_buf]);
                    if sum != db.checksum {
                        return Err(FsError::Corrupt);
                    }
                    out[done..done + take].copy_from_slice(&blk_buf[off_in_blk..off_in_blk + take]);
                }
            }
            done += take;
        }
        Ok(to_read)
    }

    /// Write `data` into regular file `file_id` at `offset` using copy-on-write
    /// block allocation (never overwriting any committed block).
    pub fn write(&mut self, file_id: u64, offset: u64, data: &[u8], now_ns: u64) -> Result<usize, FsError> {
        let inode = self.inodes.get(&file_id).ok_or(FsError::NotFound)?;
        if inode.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(data.len() as u64).ok_or(FsError::NoSpace)?;
        let need_blks = end.div_ceil(BLOCK_SIZE as u64) as usize;
        let mut cur_blocks = inode.blocks.clone();
        if cur_blocks.len() < need_blks {
            cur_blocks.resize(need_blks, None);
        }

        // Write modified blocks to fresh CoW physical blocks first; only update
        // the in-memory inode once every block allocation & write succeeds.
        let mut newly_allocated = Vec::new();
        let mut done = 0usize;
        let mut blk_buf = [0u8; BLOCK_SIZE];
        while done < data.len() {
            let pos = offset + done as u64;
            let idx = (pos / BLOCK_SIZE as u64) as usize;
            let off_in_blk = (pos % BLOCK_SIZE as u64) as usize;
            let put = (BLOCK_SIZE - off_in_blk).min(data.len() - done);

            if put < BLOCK_SIZE {
                if let Some(old) = cur_blocks[idx] {
                    if let Err(e) = self.store.read_block(old.block, &mut blk_buf) {
                        for b in newly_allocated {
                            self.pending_blocks.remove(&b);
                        }
                        return Err(e);
                    }
                    if blake2s::hash(&[&blk_buf]) != old.checksum {
                        for b in newly_allocated {
                            self.pending_blocks.remove(&b);
                        }
                        return Err(FsError::Corrupt);
                    }
                } else {
                    blk_buf.fill(0);
                }
            }
            blk_buf[off_in_blk..off_in_blk + put].copy_from_slice(&data[done..done + put]);
            let new_phys = match self.alloc_block(true) {
                Ok(b) => b,
                Err(e) => {
                    for b in newly_allocated {
                        self.pending_blocks.remove(&b);
                    }
                    return Err(e);
                }
            };
            newly_allocated.push(new_phys);
            if let Err(e) = self.store.write_block(new_phys, &blk_buf) {
                for b in newly_allocated {
                    self.pending_blocks.remove(&b);
                }
                return Err(e);
            }
            let sum = blake2s::hash(&[&blk_buf]);
            cur_blocks[idx] = Some(DataBlock { block: new_phys, checksum: sum });
            done += put;
        }

        let next_gen = self.generation + 1;
        let inode = self.inodes.get_mut(&file_id).ok_or(FsError::NotFound)?;
        inode.blocks = cur_blocks;
        if end > inode.size {
            inode.size = end;
        }
        inode.generation = next_gen;
        inode.modified_ns = now_ns;
        self.dirty = true;
        Ok(data.len())
    }

    /// Resize regular file `file_id` to `new_size` bytes.
    pub fn truncate(&mut self, file_id: u64, new_size: u64, now_ns: u64) -> Result<(), FsError> {
        let inode = self.inodes.get(&file_id).ok_or(FsError::NotFound)?;
        if inode.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        let keep_blks = new_size.div_ceil(BLOCK_SIZE as u64) as usize;
        let tail_rem = (new_size % BLOCK_SIZE as u64) as usize;
        let mut cur_blocks = inode.blocks.clone();
        let dropped: Vec<u64> = cur_blocks.iter().skip(keep_blks).flatten().map(|db| db.block).collect();
        cur_blocks.truncate(keep_blks);

        // Zero trailing bytes in the partial last block via CoW if shrinking inside a block.
        if tail_rem != 0
            && let Some(Some(old)) = cur_blocks.last().copied()
        {
            let mut blk_buf = [0u8; BLOCK_SIZE];
            self.store.read_block(old.block, &mut blk_buf)?;
            if blake2s::hash(&[&blk_buf]) != old.checksum {
                return Err(FsError::Corrupt);
            }
            blk_buf[tail_rem..].fill(0);
            let new_phys = self.alloc_block(true)?;
            if let Err(e) = self.store.write_block(new_phys, &blk_buf) {
                self.pending_blocks.remove(&new_phys);
                return Err(e);
            }
            let sum = blake2s::hash(&[&blk_buf]);
            if let Some(slot) = cur_blocks.last_mut() {
                *slot = Some(DataBlock { block: new_phys, checksum: sum });
            }
        }
        for b in dropped {
            if !self.committed_blocks.contains(&b) {
                self.pending_blocks.remove(&b);
            }
        }

        let next_gen = self.generation + 1;
        let inode = self.inodes.get_mut(&file_id).ok_or(FsError::NotFound)?;
        inode.blocks = cur_blocks;
        inode.size = new_size;
        inode.generation = next_gen;
        inode.modified_ns = now_ns;
        self.dirty = true;
        Ok(())
    }

    /// Atomically commit all pending changes to durable storage:
    /// 1. Allocate fresh CoW blocks for the metadata snapshot chain.
    /// 2. Write every metadata block with its BLAKE2s-256 checksum.
    /// 3. `flush()` (barrier 1: data + metadata durable).
    /// 4. Write the new superblock (`generation + 1`) to alternating slot `(generation + 1) & 1`.
    /// 5. `flush()` (barrier 2: superblock durable).
    /// 6. Reclaim superseded blocks from the previous generation.
    pub fn sync(&mut self) -> Result<(), FsError> {
        if !self.dirty {
            return Ok(());
        }
        let next_gen = self.generation + 1;
        let payload = encode_inodes(&self.inodes);
        let chunks: Vec<&[u8]> = if payload.is_empty() { vec![&[]] } else { payload.chunks(META_PAYLOAD_MAX).collect() };
        let mut meta_addrs = Vec::with_capacity(chunks.len());
        for _ in 0..chunks.len() {
            match self.alloc_block(false) {
                Ok(b) => meta_addrs.push(b),
                Err(e) => {
                    for b in meta_addrs {
                        self.pending_blocks.remove(&b);
                    }
                    return Err(e);
                }
            }
        }

        let mut blk = [0u8; BLOCK_SIZE];
        for (i, chunk) in chunks.iter().enumerate() {
            blk.fill(0);
            let next_blk = meta_addrs.get(i + 1).copied().unwrap_or(0);
            blk[0..4].copy_from_slice(&META_MAGIC);
            blk[4..12].copy_from_slice(&next_gen.to_le_bytes());
            blk[12..20].copy_from_slice(&next_blk.to_le_bytes());
            blk[20..24].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
            blk[META_HDR..META_HDR + chunk.len()].copy_from_slice(chunk);
            let sum = blake2s::hash(&[&blk[0..24], chunk]);
            blk[24..56].copy_from_slice(&sum);
            if let Err(e) = self.store.write_block(meta_addrs[i], &blk) {
                for b in meta_addrs {
                    self.pending_blocks.remove(&b);
                }
                return Err(e);
            }
        }

        // Barrier 1: all data + metadata blocks durable before superblock flips.
        self.store.flush()?;

        let sb = Superblock {
            total_blocks: self.total_blocks,
            generation: next_gen,
            meta_head: meta_addrs[0],
            meta_blocks: meta_addrs.len() as u32,
            next_inode: self.next_inode,
        };
        let sb_slot = next_gen & 1;
        self.store.write_block(sb_slot, &sb.encode())?;

        // Barrier 2: new superblock durable; superseded blocks may now be reused.
        self.store.flush()?;

        let mut new_committed = BTreeSet::new();
        new_committed.insert(0);
        new_committed.insert(1);
        for &b in &meta_addrs {
            new_committed.insert(b);
        }
        for inode in self.inodes.values() {
            for db in inode.blocks.iter().flatten() {
                new_committed.insert(db.block);
            }
        }
        self.committed_blocks = new_committed;
        self.pending_blocks.clear();
        self.generation = next_gen;
        self.dirty = false;
        Ok(())
    }
}

fn encode_inodes(inodes: &BTreeMap<u64, Inode>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(inodes.len() as u32).to_le_bytes());
    for inode in inodes.values() {
        out.extend_from_slice(&inode.id.to_le_bytes());
        out.push(inode.kind as u8);
        out.extend_from_slice(&inode.size.to_le_bytes());
        out.extend_from_slice(&inode.generation.to_le_bytes());
        out.extend_from_slice(&inode.modified_ns.to_le_bytes());
        match inode.kind {
            EntryKind::File => {
                out.extend_from_slice(&(inode.blocks.len() as u32).to_le_bytes());
                for slot in &inode.blocks {
                    match slot {
                        None => out.push(0),
                        Some(db) => {
                            out.push(1);
                            out.extend_from_slice(&db.block.to_le_bytes());
                            out.extend_from_slice(&db.checksum);
                        }
                    }
                }
            }
            EntryKind::Directory => {
                out.extend_from_slice(&(inode.children.len() as u32).to_le_bytes());
                for (name, &cid) in &inode.children {
                    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                    out.extend_from_slice(name.as_bytes());
                    out.extend_from_slice(&cid.to_le_bytes());
                }
            }
        }
    }
    out
}

fn decode_inodes(buf: &[u8], total_blocks: u64, committed: &mut BTreeSet<u64>) -> Result<BTreeMap<u64, Inode>, FsError> {
    let mut off = 0usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8], FsError> {
        let end = off.checked_add(n).ok_or(FsError::Corrupt)?;
        let s = buf.get(*off..end).ok_or(FsError::Corrupt)?;
        *off = end;
        Ok(s)
    };
    let count = u32::from_le_bytes(take(&mut off, 4)?.try_into().map_err(|_| FsError::Corrupt)?) as usize;
    let mut inodes = BTreeMap::new();
    for _ in 0..count {
        let id = u64::from_le_bytes(take(&mut off, 8)?.try_into().map_err(|_| FsError::Corrupt)?);
        let kind = match take(&mut off, 1)?[0] {
            1 => EntryKind::File,
            2 => EntryKind::Directory,
            _ => return Err(FsError::Corrupt),
        };
        let size = u64::from_le_bytes(take(&mut off, 8)?.try_into().map_err(|_| FsError::Corrupt)?);
        let generation = u64::from_le_bytes(take(&mut off, 8)?.try_into().map_err(|_| FsError::Corrupt)?);
        let modified_ns = u64::from_le_bytes(take(&mut off, 8)?.try_into().map_err(|_| FsError::Corrupt)?);
        let mut blocks = Vec::new();
        let mut children = BTreeMap::new();
        match kind {
            EntryKind::File => {
                let nblks = u32::from_le_bytes(take(&mut off, 4)?.try_into().map_err(|_| FsError::Corrupt)?) as usize;
                if nblks as u64 > total_blocks {
                    return Err(FsError::Corrupt);
                }
                blocks.try_reserve(nblks).map_err(|_| FsError::Corrupt)?;
                for _ in 0..nblks {
                    match take(&mut off, 1)?[0] {
                        0 => blocks.push(None),
                        1 => {
                            let block = u64::from_le_bytes(take(&mut off, 8)?.try_into().map_err(|_| FsError::Corrupt)?);
                            if block < 2 || block >= total_blocks {
                                return Err(FsError::Corrupt);
                            }
                            let mut checksum = [0u8; 32];
                            checksum.copy_from_slice(take(&mut off, 32)?);
                            committed.insert(block);
                            blocks.push(Some(DataBlock { block, checksum }));
                        }
                        _ => return Err(FsError::Corrupt),
                    }
                }
            }
            EntryKind::Directory => {
                let nch = u32::from_le_bytes(take(&mut off, 4)?.try_into().map_err(|_| FsError::Corrupt)?) as usize;
                for _ in 0..nch {
                    let nlen = u16::from_le_bytes(take(&mut off, 2)?.try_into().map_err(|_| FsError::Corrupt)?) as usize;
                    let name = core::str::from_utf8(take(&mut off, nlen)?).map_err(|_| FsError::Corrupt)?;
                    validate_name(name).map_err(|_| FsError::Corrupt)?;
                    let cid = u64::from_le_bytes(take(&mut off, 8)?.try_into().map_err(|_| FsError::Corrupt)?);
                    children.insert(String::from(name), cid);
                }
            }
        }
        if inodes.insert(id, Inode { id, kind, size, generation, modified_ns, blocks, children }).is_some() {
            return Err(FsError::Corrupt);
        }
    }
    if off != buf.len() {
        return Err(FsError::Corrupt);
    }
    Ok(inodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory block device that records every write and flush so we can
    /// replay a power cut at EVERY single block boundary.
    #[derive(Clone)]
    struct TracingStore {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        log: Vec<Op>,
    }

    #[derive(Clone)]
    #[allow(clippy::large_enum_variant)]
    enum Op {
        Write(u64, [u8; BLOCK_SIZE]),
        Flush,
    }

    impl TracingStore {
        fn new(n: usize) -> Self {
            Self { blocks: vec![[0u8; BLOCK_SIZE]; n], log: Vec::new() }
        }

        fn replay_prefix(&self, count: usize) -> Self {
            let mut s = Self::new(self.blocks.len());
            for op in self.log.iter().take(count) {
                if let Op::Write(b, data) = op {
                    s.blocks[*b as usize] = *data;
                }
            }
            s
        }
    }

    impl BlockStore for TracingStore {
        fn blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError> {
            let b = self.blocks.get(block as usize).ok_or(FsError::Io)?;
            out.copy_from_slice(b);
            Ok(())
        }

        fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), FsError> {
            let b = self.blocks.get_mut(block as usize).ok_or(FsError::Io)?;
            b.copy_from_slice(data);
            self.log.push(Op::Write(block, *data));
            Ok(())
        }

        fn flush(&mut self) -> Result<(), FsError> {
            self.log.push(Op::Flush);
            Ok(())
        }
    }

    #[test]
    fn name_validation_blocks_traversal_and_control_bytes() {
        for bad in ["", ".", "..", "a/b", "/etc", "foo\0bar", "a\nb", "a\x1fb", "a\x7fb"] {
            assert_eq!(validate_name(bad), Err(FsError::InvalidName), "must reject {bad:?}");
        }
        assert_eq!(validate_name("hello.txt"), Ok(()));
        assert_eq!(validate_name("..."), Ok(()));
    }

    #[test]
    fn cow_crash_consistency_at_every_single_block_boundary() {
        let store = TracingStore::new(64);
        let mut fs = Fs::format(store).unwrap();
        let after_format = fs.store().log.len();

        let dir = fs.create_dir(ROOT_INODE, "etc", 10).unwrap();
        let f1 = fs.create_file(dir, "config", 11).unwrap();
        fs.write(f1, 0, b"version=1\n", 12).unwrap();
        fs.sync().unwrap();
        let after_commit1 = fs.store().log.len();

        // Second transaction: overwrite f1, add f2 (multi-block), rename, commit.
        let big = vec![0xABu8; BLOCK_SIZE * 2 + 123];
        let f2 = fs.create_file(ROOT_INODE, "blob", 20).unwrap();
        fs.write(f2, 0, &big, 21).unwrap();
        fs.write(f1, 0, b"version=2\n", 22).unwrap();
        fs.rename(ROOT_INODE, "blob", "blob2", 23).unwrap();
        fs.sync().unwrap();
        let after_commit2 = fs.store().log.len();

        // Third transaction: truncate & unlink.
        fs.truncate(f2, 500, 30).unwrap();
        fs.unlink(dir, "config", 31).unwrap();
        fs.sync().unwrap();

        let full_store = fs.into_store();
        // Cut power at EVERY single write/flush boundary from format onward!
        for cut in after_format..=full_store.log.len() {
            let crashed = full_store.replay_prefix(cut);
            let mut m = Fs::mount(crashed).expect("volume must always mount cleanly after any block cut");
            if cut >= after_commit1 && cut < after_commit2 {
                // Must be either commit 1 (config="version=1\n") or commit 2 (config="version=2\n" + blob2).
                let (d_id, _) = m.lookup(ROOT_INODE, "etc").unwrap();
                let (c_id, _) = m.lookup(d_id, "config").unwrap();
                let mut buf = [0u8; 32];
                let n = m.read(c_id, 0, &mut buf).unwrap();
                assert!(buf[..n] == *b"version=1\n" || buf[..n] == *b"version=2\n");
            }
            if cut == full_store.log.len() {
                let (b_id, _) = m.lookup(ROOT_INODE, "blob2").unwrap();
                assert_eq!(m.stat(b_id).unwrap().size, 500);
                let mut buf = vec![0u8; 500];
                assert_eq!(m.read(b_id, 0, &mut buf).unwrap(), 500);
                assert!(buf.iter().all(|&b| b == 0xAB));
            }
        }
    }

    #[test]
    fn full_disk_returns_clean_no_space_and_reclaims_on_unlink() {
        let store = TracingStore::new(12); // 2 SB + 10 usable blocks
        let mut fs = Fs::format(store).unwrap();
        let f1 = fs.create_file(ROOT_INODE, "fill", 1).unwrap();
        let chunk = [0x42u8; BLOCK_SIZE];
        let mut written_blocks = 0u64;
        loop {
            match fs.write(f1, written_blocks * BLOCK_SIZE as u64, &chunk, 2) {
                Ok(_) => written_blocks += 1,
                Err(FsError::NoSpace) => break,
                Err(e) => panic!("unexpected error on full disk: {e:?}"),
            }
        }
        assert!(written_blocks >= 4);
        // Truncate back to leave room for the metadata block and sync cleanly.
        fs.truncate(f1, (written_blocks - 2) * BLOCK_SIZE as u64, 3).unwrap();
        fs.sync().unwrap();

        // Unlink and sync -> space is reclaimed.
        let free_before = fs.stats().free_blocks;
        fs.unlink(ROOT_INODE, "fill", 4).unwrap();
        fs.sync().unwrap();
        assert!(fs.stats().free_blocks > free_before);
    }

    #[test]
    fn bit_flip_in_data_block_is_detected_as_corrupt() {
        let store = TracingStore::new(16);
        let mut fs = Fs::format(store).unwrap();
        let f = fs.create_file(ROOT_INODE, "secret", 1).unwrap();
        fs.write(f, 0, b"integrity-protected payload", 2).unwrap();
        fs.sync().unwrap();
        let data_blk = fs.inodes[&f].blocks[0].unwrap().block;

        // Flip 1 bit on disk.
        let mut raw = fs.into_store();
        raw.blocks[data_blk as usize][5] ^= 0x01;

        let mut m = Fs::mount(raw).unwrap();
        let (fid, _) = m.lookup(ROOT_INODE, "secret").unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(m.read(fid, 0, &mut buf), Err(FsError::Corrupt));
    }
}
