//! A mounted volume: objects, directories and file data over the tree,
//! and the commits that make them durable.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::crypt::{self, Dev, Keeper, Local, Ptr};
use crate::node::{Key, MAX_VAL};
use crate::sb::{self, CHAIN_ROOM, FLUSHED, LOG_ROOM, Op, SLOTS, Slot, Super, Val};
use crate::space::Space;
use crate::tree::Tree;
use crate::{Access, BLOCK, Disk, Entry, Error, Kind, MAX_SIZE, ROOT, Stat, Usage, valid_name};

/// An object's metadata: [`Inode`].
const INODE: u8 = 0;
/// A directory's entries whose names hash to the key's offset.
const DIRENT: u8 = 1;
/// Where a file's contiguous block run starting at `off` lies: either a single
/// [`Ptr`] (32 bytes) or a run header (`addr: u64`, `txg: u64`, `count: u16`)
/// followed by `count` 16-byte Poly1305 tags (`2..=MAX_EXTENT_RUN`).
const EXTENT: u8 = 2;
/// Maximum blocks in one contiguous extent run (`18 + 60 * 16 = 978 <= MAX_VAL`).
const MAX_EXTENT_RUN: usize = 60;
const EXTENT_RUN_HDR: usize = 18;
/// Most blocks of a file brought in at once (`Fs::fetch`).
pub const FETCH_MOST: u64 = 64;

/// Validate an encoded `EXTENT` value and return `(start_addr, txg, block_count)`.
fn decode_extent(val: &[u8]) -> Option<(u64, u64, usize)> {
    if val.len() == Ptr::LEN {
        let p = Ptr::decode(val);
        return Some((p.addr, p.txg, 1));
    }
    if val.len() < EXTENT_RUN_HDR + 32 || !(val.len() - EXTENT_RUN_HDR).is_multiple_of(16) {
        return None;
    }
    let addr = u64::from_le_bytes(val[0..8].try_into().ok()?);
    let txg = u64::from_le_bytes(val[8..16].try_into().ok()?);
    let count = u16::from_le_bytes(val[16..18].try_into().ok()?) as usize;
    if !(2..=MAX_EXTENT_RUN).contains(&count) || val.len() != EXTENT_RUN_HDR + count * 16 {
        return None;
    }
    addr.checked_add(count as u64)?;
    Some((addr, txg, count))
}

/// Extract the [`Ptr`] for block index `idx` within a validated `EXTENT` value.
fn extent_ptr(val: &[u8], idx: usize) -> Ptr {
    if val.len() == Ptr::LEN {
        return Ptr::decode(val);
    }
    let addr = u64::from_le_bytes(val[0..8].try_into().unwrap_or([0; 8]));
    let txg = u64::from_le_bytes(val[8..16].try_into().unwrap_or([0; 8]));
    let off = EXTENT_RUN_HDR + idx * 16;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&val[off..off + 16]);
    Ptr { addr: addr + idx as u64, txg, tag }
}

/// Encode a contiguous run of `tags.len()` blocks (`1..=MAX_EXTENT_RUN`) into a [`Val`].
fn encode_extent(addr: u64, txg: u64, tags: &[[u8; 16]]) -> Val {
    if tags.len() == 1 {
        let mut b = [0u8; Ptr::LEN];
        Ptr { addr, txg, tag: tags[0] }.encode(&mut b);
        return Val::new(&b);
    }
    let mut v = Vec::with_capacity(EXTENT_RUN_HDR + tags.len() * 16);
    v.extend_from_slice(&addr.to_le_bytes());
    v.extend_from_slice(&txg.to_le_bytes());
    v.extend_from_slice(&(tags.len() as u16).to_le_bytes());
    for t in tags {
        v.extend_from_slice(t);
    }
    Val::Heap(v)
}

/// Slice `[from..from + len)` from a validated `EXTENT` value (`len >= 1`).
fn slice_extent(val: &[u8], from: usize, len: usize) -> Val {
    let (addr, txg, _) = decode_extent(val).expect("validated extent");
    if len == 1 {
        let mut b = [0u8; Ptr::LEN];
        extent_ptr(val, from).encode(&mut b);
        return Val::new(&b);
    }
    let mut v = Vec::with_capacity(EXTENT_RUN_HDR + len * 16);
    v.extend_from_slice(&(addr + from as u64).to_le_bytes());
    v.extend_from_slice(&txg.to_le_bytes());
    v.extend_from_slice(&(len as u16).to_le_bytes());
    let start = EXTENT_RUN_HDR + from * 16;
    v.extend_from_slice(&val[start..start + len * 16]);
    Val::Heap(v)
}

/// Blocks of log chain after which a `sync` is a checkpoint: what bounds
/// the reads a mount takes.
const CHAIN_MAX: usize = 64;
/// Log, beyond what a superblock holds, a commit may have to move to the
/// chain; changes past it are not logged and the next commit is a
/// checkpoint.
const SPILL: usize = 4 * CHAIN_ROOM;
/// Tree changes one operation makes at most, each of which can bring a
/// path into memory and split every node on it.
const OP_ITEMS: u64 = 8;

/// How much memory a volume may use.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Tree nodes kept as read from disk.
    pub nodes: usize,
    /// File blocks kept as read from disk.
    pub pages: usize,
    /// File blocks written and not yet on disk, past which they are
    /// written out (durable only with the next `sync`).
    pub dirty_pages: usize,
    /// Tree nodes changed since the last checkpoint, past which the next
    /// commit is one.
    pub dirty_nodes: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config { nodes: 2048, pages: 4096, dirty_pages: 1024, dirty_nodes: 4096 }
    }
}

/// What a page brought into memory starts as.
#[derive(Clone, Copy)]
enum Fill {
    /// Zeros: all of it is overwritten, or it lies past the end.
    Zeros,
    /// What is on the device.
    Block,
    /// The same, for a reader of so many blocks from this one on.
    Reading(u64),
}

#[derive(Clone, Copy)]
struct Inode {
    kind: Kind,
    size: u64,
    modified_ns: u64,
    generation: u64,
    parent: u64,
}

impl Inode {
    const LEN: usize = 33;

    fn encode(&self) -> [u8; Inode::LEN] {
        let mut b = [0u8; Inode::LEN];
        b[0] = self.kind as u8;
        b[1..9].copy_from_slice(&self.size.to_le_bytes());
        b[9..17].copy_from_slice(&self.modified_ns.to_le_bytes());
        b[17..25].copy_from_slice(&self.generation.to_le_bytes());
        b[25..33].copy_from_slice(&self.parent.to_le_bytes());
        b
    }

    fn decode(b: &[u8]) -> Result<Inode, Error> {
        let w = |at: usize| b.get(at..at + 8).and_then(|s| s.try_into().ok()).map(u64::from_le_bytes).ok_or(Error::Corrupt);
        if b.len() != Inode::LEN {
            return Err(Error::Corrupt);
        }
        let kind = match b[0] {
            1 => Kind::File,
            2 => Kind::Directory,
            _ => return Err(Error::Corrupt),
        };
        Ok(Inode { kind, size: w(1)?, modified_ns: w(9)?, generation: w(17)?, parent: w(25)? })
    }
}

/// The entries of one directory item: each an object number (8), its kind
/// (1), the name's length (1) and the name.
fn entries(group: &[u8]) -> impl Iterator<Item = Result<(u64, Kind, &str, core::ops::Range<usize>), Error>> {
    let mut at = 0;
    core::iter::from_fn(move || {
        if at == group.len() {
            return None;
        }
        let parse = || {
            let head = group.get(at..at + 10)?;
            let id = u64::from_le_bytes(head[..8].try_into().ok()?);
            let kind = match head[8] {
                1 => Kind::File,
                2 => Kind::Directory,
                _ => return None,
            };
            let end = at + 10 + head[9] as usize;
            let name = core::str::from_utf8(group.get(at + 10..end)?).ok()?;
            valid_name(name).ok()?;
            Some((id, kind, name, at..end))
        };
        match parse() {
            Some(e) => {
                at = e.3.end;
                Some(Ok(e))
            }
            None => {
                at = group.len();
                Some(Err(Error::Corrupt))
            }
        }
    })
}

fn find(group: &[u8], name: &str) -> Result<Option<(u64, Kind, core::ops::Range<usize>)>, Error> {
    for e in entries(group) {
        let (id, kind, n, range) = e?;
        if n == name {
            return Ok(Some((id, kind, range)));
        }
    }
    Ok(None)
}

struct Page {
    data: Box<[u8; BLOCK]>,
    dirty: bool,
    /// Which of its places in the queue of clean pages counts: the last.
    stamp: u64,
}

/// A mounted volume on a [`Disk`].
pub struct Fs<D: Disk> {
    dev: Dev<D>,
    uuid: [u8; 16],
    slots: [Slot; SLOTS],
    tree: Tree,
    space: Space,
    /// The transaction being built: the number its commit will have, and
    /// the number in the nonce of every block written until then.
    txg: u64,
    /// The superblock that moves this session past every transaction
    /// number an earlier one may have used is durable.
    writing: bool,
    /// The last checkpoint: its tree, its bitmap, and its free blocks.
    ckpt: (Ptr, Ptr, u64),
    next_obj: u64,
    /// The log the next superblock carries.
    log: Vec<Op>,
    log_bytes: usize,
    /// More changed than the log holds: the next commit is a checkpoint.
    overflow: bool,
    chain: Ptr,
    chain_blocks: Vec<u64>,
    /// File blocks no longer pointed at: free when the next commit is
    /// durable.
    freed_data: Vec<u64>,
    /// Tree and chain blocks no longer pointed at: free when the next
    /// checkpoint is durable.
    freed_nodes: Vec<u64>,
    pages: BTreeMap<(u64, u64), Page>,
    dirty: BTreeSet<(u64, u64)>,
    /// Clean pages, longest clean first, each with the page's stamp when
    /// it was added: an entry whose page has another stamp (or is gone) is
    /// left over from an earlier time the page was clean.
    clean: VecDeque<((u64, u64), u64)>,
    stamp: u64,
    /// Something changed since the last commit.
    changed: bool,
    /// The operation under way changed the tree.
    touched: bool,
    /// The log is being applied: what it allocated and freed is summed
    /// here, block by block, and brought to the bitmap when all of it is
    /// known. The log holds the last change to each item, not the
    /// order of changes to different items: a block one item gave up and
    /// another took may be met as taken first.
    replaying: Option<BTreeMap<u64, i32>>,
    failed: bool,
    /// Blocks kept back for operations that free blocks.
    hold: u64,
    cfg: Config,
    /// Inodes as the tree holds them, decoded: what nearly every call asks
    /// first. [`Fs::apply`], the one way the tree changes, keeps them so.
    inodes: Inodes,
    /// Decoded directory entries, direct-mapped by `(dir, dirent_hash)` for
    /// O(1) lookup, insert, and per-item invalidation with zero allocation.
    names: NameCache,
}

/// Inodes kept decoded, each in the one place its number picks (one kept
/// later for a number that picks the same place takes it): found with no
/// search, in memory allocated once. Numbers are given out in order, so
/// the objects made last are all kept together.
struct Inodes(Vec<Option<(u64, Inode)>>);

impl Inodes {
    fn new(n: usize) -> Inodes {
        Inodes(alloc::vec![None; n.max(1).next_power_of_two()])
    }

    fn slot(&self, id: u64) -> usize {
        id as usize & (self.0.len() - 1)
    }

    fn get(&self, id: u64) -> Option<Inode> {
        match self.0[self.slot(id)] {
            Some((kept, inode)) if kept == id => Some(inode),
            _ => None,
        }
    }

    fn keep(&mut self, id: u64, inode: Inode) {
        let at = self.slot(id);
        self.0[at] = Some((id, inode));
    }

    fn forget(&mut self, id: u64) {
        let at = self.slot(id);
        if self.0[at].is_some_and(|(kept, _)| kept == id) {
            self.0[at] = None;
        }
    }

    fn clear(&mut self) {
        self.0.fill(None);
    }
}

#[derive(Clone, Copy)]
struct NameEntry {
    dir: u64,
    hash: u64,
    name: Short,
    id: u64,
    kind: Kind,
}

/// Fixed-size direct-mapped cache of decoded directory entries, keyed by
/// `(dir, dirent_hash)`: O(1) lookup, insert, and invalidation with zero heap
/// allocation and no B-tree traversal.
struct NameCache(Vec<Option<NameEntry>>);

impl NameCache {
    fn new(n: usize) -> NameCache {
        NameCache(alloc::vec![None; n.clamp(64, 4096).next_power_of_two()])
    }

    #[inline(always)]
    fn slot(&self, dir: u64, hash: u64) -> usize {
        ((dir.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ hash) as usize) & (self.0.len() - 1)
    }

    #[inline]
    fn get(&self, dir: u64, hash: u64, name: &str) -> Option<(u64, Kind)> {
        let short = Short::new(name)?;
        let e = self.0[self.slot(dir, hash)]?;
        (e.dir == dir && e.hash == hash && e.name == short).then_some((e.id, e.kind))
    }

    #[inline]
    fn keep(&mut self, dir: u64, hash: u64, name: &str, id: u64, kind: Kind) {
        if let Some(short) = Short::new(name) {
            let at = self.slot(dir, hash);
            self.0[at] = Some(NameEntry { dir, hash, name: short, id, kind });
        }
    }

    #[inline]
    fn forget_item(&mut self, dir: u64, hash: u64) {
        let at = self.slot(dir, hash);
        if self.0[at].is_some_and(|e| e.dir == dir && e.hash == hash) {
            self.0[at] = None;
        }
    }

    fn clear(&mut self) {
        self.0.fill(None);
    }
}

/// A name as the name cache keys it: in place, so keeping one allocates
/// nothing, and as four words (its length, then its bytes, zero after
/// them), so comparing two is four integer comparisons. Longer names are
/// not kept (they are found in the tree).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Short([u64; 4]);

impl Short {
    const MAX: usize = 31;

    fn new(name: &str) -> Option<Short> {
        if name.len() > Short::MAX {
            return None;
        }
        let mut b = [0u8; 32];
        b[0] = name.len() as u8;
        b[1..1 + name.len()].copy_from_slice(name.as_bytes());
        Some(Short(core::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap_or([0; 8])))))
    }
}

impl<D: Disk> Fs<D> {
    fn empty(dev: Dev<D>, uuid: [u8; 16], slots: [Slot; SLOTS], tree: Tree, space: Space, cfg: Config) -> Fs<D> {
        let hold = ((space.total() - Space::start_of(space.total()).unwrap_or(0)) / 32).clamp(8, 512);
        Fs {
            dev,
            uuid,
            slots,
            tree,
            space,
            txg: 1,
            writing: false,
            ckpt: (Ptr::NULL, Ptr::NULL, 0),
            next_obj: ROOT + 1,
            log: Vec::new(),
            log_bytes: 0,
            overflow: false,
            chain: Ptr::NULL,
            chain_blocks: Vec::new(),
            freed_data: Vec::new(),
            freed_nodes: Vec::new(),
            pages: BTreeMap::new(),
            dirty: BTreeSet::new(),
            clean: VecDeque::new(),
            stamp: 0,
            changed: false,
            touched: false,
            replaying: None,
            failed: false,
            hold,
            cfg,
            inodes: Inodes::new(cfg.nodes),
            names: NameCache::new(cfg.nodes * 2),
        }
    }

    /// Make an empty volume on `disk`, whatever it held, with the volume
    /// key `volume` (32 bytes nobody can guess: every block is sealed
    /// under keys made from it) opened by `access`, held in this memory.
    #[cold]
    #[inline(never)]
    pub fn format(disk: D, uuid: [u8; 16], volume: [u8; 32], access: Access, cfg: Config) -> Result<Fs<D>, Error> {
        let mut keeper = Local::with_key(&volume, &access);
        let slot = keeper.slot(&uuid, &access)?;
        Fs::format_with(disk, Box::new(keeper), uuid, slot, cfg)
    }

    /// [`Fs::format`] with a key `keeper` holds already (a new one), which
    /// `slot` opens.
    #[cold]
    #[inline(never)]
    pub fn format_with(disk: D, mut keeper: Box<dyn Keeper>, uuid: [u8; 16], slot: Slot, cfg: Config) -> Result<Fs<D>, Error> {
        let total = disk.blocks().min(crypt::LIMIT - 1);
        let space = Space::new(total).ok_or(Error::NoSpace)?;
        let names = keeper.names()?;
        let dev = Dev { disk, keeper, names, version: sb::VERSION, total };
        let mut slots = [Slot::Empty; SLOTS];
        slots[0] = slot;
        let mut fs = Fs::empty(dev, uuid, slots, Tree::new(cfg.nodes), space, cfg);
        let root = Inode { kind: Kind::Directory, size: 0, modified_ns: 0, generation: 1, parent: ROOT };
        fs.tree.put(&mut fs.dev, &mut fs.freed_nodes, &Key::new(ROOT, INODE, 0), &root.encode())?;
        // Both superblocks: one left from an earlier volume would be found
        // by the next mount.
        fs.checkpoint()?;
        fs.changed = true;
        fs.delta()?;
        fs.writing = true;
        Ok(fs)
    }

    /// Mount the volume on `disk`, its key opened by `access` and held in
    /// this memory. Nothing is written until something changes.
    pub fn mount(disk: D, access: Access, cfg: Config) -> Result<Fs<D>, Error> {
        Fs::mount_with(disk, Box::new(Local::new(&access)), cfg)
    }

    /// [`Fs::mount`], with the key opened and held by `keeper`.
    #[cold]
    #[inline(never)]
    pub fn mount_with(disk: D, keeper: Box<dyn Keeper>, cfg: Config) -> Result<Fs<D>, Error> {
        let blocks = disk.blocks();
        let mut dev = Dev { disk, keeper, names: [0; 32], version: 0, total: 0 };
        let mut found: Vec<Super> = Vec::new();
        let mut locked = false;
        for at in 0..2 {
            let mut b = crate::zeroed();
            if dev.disk.read(at, &mut b).is_err() {
                continue;
            }
            let Some(head) = Super::header(&b) else { continue };
            if !dev.keeper.unlock(&head.uuid, &head.slots)? {
                locked = true;
                continue;
            }
            if let Ok(sb) = head.open(&mut *dev.keeper, at, &b) {
                found.push(sb);
            }
        }
        if found.len() == 2 && found[1].txg > found[0].txg {
            found.swap(0, 1);
        }
        let mut last = if locked { Error::Locked } else { Error::Corrupt };
        for sb in found {
            // The key of this superblock's volume (the other may be of
            // one that was here before).
            if sb.total > blocks || !dev.keeper.unlock(&sb.uuid, &sb.slots)? {
                continue;
            }
            dev.names = dev.keeper.names()?;
            dev.version = sb.version;
            dev.total = sb.total;
            match Fs::load(dev, sb, cfg) {
                Ok(fs) => return Ok(fs),
                // The newest superblock reached the disk and what was
                // written with it did not: the one before stands.
                Err((back, e, true)) => {
                    dev = back;
                    last = e;
                }
                Err((_, e, false)) => return Err(e),
            }
        }
        Err(last)
    }

    /// The volume as superblock `sb` says. The flag in the error: `sb` is
    /// one whose transaction went out in a single flush, and a block of it
    /// is not there.
    fn load(mut dev: Dev<D>, sb: Super, cfg: Config) -> Result<Fs<D>, (Dev<D>, Error, bool)> {
        let atomic = sb.flags & FLUSHED == 0;
        // The chain, newest block first.
        let mut chain = Vec::new();
        let mut chain_blocks = Vec::new();
        let mut at = sb.chain;
        while !at.is_null() {
            if chain.len() > CHAIN_MAX {
                return Err((dev, Error::Corrupt, false));
            }
            let page = match dev.read(&at) {
                Ok(page) => page,
                Err(e) => return Err((dev, e, atomic && at.txg == sb.txg)),
            };
            let parsed = sb::chain_parse(&page).and_then(|(prev, log)| Ok((prev, Op::decode_all(log)?)));
            match parsed {
                Ok((prev, ops)) => {
                    chain.push(ops);
                    chain_blocks.push(at.addr);
                    at = prev;
                }
                Err(e) => return Err((dev, e, false)),
            }
        }
        chain.reverse();
        chain_blocks.reverse();
        let log = match Op::decode_all(&sb.log) {
            Ok(log) => log,
            Err(e) => return Err((dev, e, false)),
        };
        if atomic {
            for op in chain.iter().flatten().chain(&log) {
                let Op::Put(key, val) = op else { continue };
                if key.kind != EXTENT {
                    continue;
                }
                let Some((_, txg, count)) = decode_extent(val) else { continue };
                if txg == sb.txg {
                    for i in 0..count {
                        let ptr = extent_ptr(val, i);
                        if let Err(e) = dev.read(&ptr) {
                            return Err((dev, e, true));
                        }
                    }
                }
            }
        }
        let space = match Space::load(&mut dev, sb.total, sb.space, sb.free) {
            Ok(space) => space,
            Err(e) => return Err((dev, e, false)),
        };
        if sb.tree.is_null() || sb.next_obj <= ROOT {
            return Err((dev, Error::Corrupt, false));
        }
        let mut fs = Fs::empty(dev, sb.uuid, sb.slots, Tree::at(sb.tree, cfg.nodes), space, cfg);
        fs.ckpt = (sb.tree, sb.space, sb.free);
        fs.next_obj = sb.next_obj;
        fs.chain = sb.chain;
        // An odd step: the first superblock of this session goes where the
        // one mounted is not. Past anything written and lost: a session
        // writes with numbers at most one beyond its last durable
        // superblock, which is this one or the one after.
        fs.txg = sb.txg + 3;
        let mut net = BTreeMap::new();
        for addr in &chain_blocks {
            *net.entry(*addr).or_default() = 1;
        }
        fs.replaying = Some(net);
        let replay: Result<(), Error> = (|| {
            for op in chain.into_iter().flatten().chain(log.iter().cloned()) {
                fs.apply(op)?;
            }
            // Nothing is written while the log is applied, so a block it
            // freed is free at once: the superblock that freed it is the
            // one mounted.
            for (addr, net) in fs.replaying.take().unwrap_or_default() {
                match net {
                    0 => {}
                    1 => fs.space.mark(&mut fs.dev, addr)?,
                    -1 => fs.space.release(&mut fs.dev, addr)?,
                    _ => return Err(Error::Corrupt),
                }
            }
            Ok(())
        })();
        fs.replaying = None;
        fs.chain_blocks = chain_blocks;
        fs.log_bytes = log.iter().map(Op::len).sum();
        fs.log = log;
        match replay {
            Ok(()) => Ok(fs),
            Err(e) => {
                let Fs { dev, .. } = fs;
                Err((dev, e, false))
            }
        }
    }

    /// The device, for whoever mounts it next.
    pub fn into_disk(self) -> D {
        let Fs { dev, .. } = self;
        dev.disk
    }
}

/// Commits.
impl<D: Disk> Fs<D> {
    /// Change the tree as `op` says, with the blocks that follows for.
    fn apply(&mut self, op: Op) -> Result<(), Error> {
        self.touched = true;
        self.forget_decoded(&op);
        match &op {
            Op::Put(key, val) => {
                if key.kind == EXTENT {
                    let Some((addr, _, count)) = decode_extent(val) else {
                        return Err(Error::Corrupt);
                    };
                    self.forget(key)?;
                    if let Some(net) = self.replaying.as_mut() {
                        for i in 0..count as u64 {
                            *net.entry(addr + i).or_default() += 1;
                        }
                    }
                }
                let put = self.tree.put(&mut self.dev, &mut self.freed_nodes, key, val);
                if key.kind == INODE {
                    // As it is now, or (the tree half changed) not at all.
                    match (&put, Inode::decode(val)) {
                        (Ok(()), Ok(inode)) => self.inodes.keep(key.obj, inode),
                        _ => self.inodes.forget(key.obj),
                    }
                }
                put?;
            }
            Op::Del(key) => {
                if key.kind == EXTENT {
                    self.forget(key)?;
                }
                self.tree.del(&mut self.dev, &mut self.freed_nodes, key)?;
            }
            Op::DelRange(from, to) => {
                while let Some(key) = self.tree.seek_key(&mut self.dev, from)?.filter(|key| key < to) {
                    if key.kind == EXTENT {
                        self.forget(&key)?;
                    }
                    self.tree.del(&mut self.dev, &mut self.freed_nodes, &key)?;
                }
            }
        }
        if self.replaying.is_none() {
            self.record(op);
        }
        Ok(())
    }

    /// The block(s) the extent `key` points at, if any, are no longer pointed
    /// at.
    fn forget(&mut self, key: &Key) -> Result<(), Error> {
        let old = self.tree.get(&mut self.dev, key, decode_extent)?;
        match old {
            None => Ok(()),
            Some(None) => Err(Error::Corrupt),
            Some(Some((addr, _, count))) => {
                match self.replaying.as_mut() {
                    Some(net) => {
                        for i in 0..count as u64 {
                            *net.entry(addr + i).or_default() -= 1;
                        }
                    }
                    None => {
                        for i in 0..count as u64 {
                            self.freed_data.push(addr + i);
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Clear any existing extents of `obj` overlapping `[start, end)`,
    /// splitting straddling runs into surviving prefix/suffix extents and
    /// freeing only the overwritten block range.
    fn clear_extents(&mut self, obj: u64, start: u64, end: u64) -> Result<(), Error> {
        if start >= end {
            return Ok(());
        }
        // Check for a run starting before `start` that straddles `start`.
        let prev = self.tree.seek_le(&mut self.dev, &Key::new(obj, EXTENT, start), |k, v| (*k, v.to_vec()))?;
        if let Some((k, v)) = prev
            && k.obj == obj
            && k.kind == EXTENT
        {
            let (addr, _, count) = decode_extent(&v).ok_or(Error::Corrupt)?;
            let old_end = k.off + count as u64;
            if old_end > start {
                let ov_start = start.max(k.off);
                let ov_end = end.min(old_end);
                for b in ov_start..ov_end {
                    self.freed_data.push(addr + (b - k.off));
                }
                let prefix_len = (start - k.off) as usize;
                let suffix_off = ov_end - k.off;
                let suffix_len = (old_end - ov_end) as usize;
                if prefix_len > 0 {
                    let pval = slice_extent(&v, 0, prefix_len);
                    self.tree.put(&mut self.dev, &mut self.freed_nodes, &k, &pval)?;
                    self.record(Op::Put(k, pval));
                } else {
                    self.tree.del(&mut self.dev, &mut self.freed_nodes, &k)?;
                    self.record(Op::Del(k));
                }
                if suffix_len > 0 {
                    let sk = Key::new(obj, EXTENT, ov_end);
                    let sval = slice_extent(&v, suffix_off as usize, suffix_len);
                    self.tree.put(&mut self.dev, &mut self.freed_nodes, &sk, &sval)?;
                    self.record(Op::Put(sk, sval));
                }
            }
        }
        // Handle any remaining extents starting in `[start, end)`.
        let mut cursor = Key::new(obj, EXTENT, start);
        let limit = Key::new(obj, EXTENT, end);
        while let Some((k, v)) = self.tree.seek(&mut self.dev, &cursor)?.filter(|(k, _)| k < &limit) {
            let (addr, _, count) = decode_extent(&v).ok_or(Error::Corrupt)?;
            let old_end = k.off + count as u64;
            if old_end <= end {
                self.apply(Op::Del(k))?;
            } else {
                let drop_len = (end - k.off) as usize;
                for i in 0..drop_len as u64 {
                    self.freed_data.push(addr + i);
                }
                self.tree.del(&mut self.dev, &mut self.freed_nodes, &k)?;
                self.record(Op::Del(k));
                let sk = Key::new(obj, EXTENT, end);
                let sval = slice_extent(&v, drop_len, count - drop_len);
                self.tree.put(&mut self.dev, &mut self.freed_nodes, &sk, &sval)?;
                self.record(Op::Put(sk, sval));
                break;
            }
            cursor = Key::new(obj, EXTENT, k.off + 1);
        }
        Ok(())
    }

    /// Add `op` to the log the next superblock carries. A change to an
    /// item replaces an earlier one to the same item (so a block written
    /// and synced a thousand times is in the log once), unless a range
    /// deleted since covers it: operations on different items may be
    /// applied in any order, those on one item may not.
    fn record(&mut self, op: Op) {
        self.changed = true;
        if self.overflow {
            return;
        }
        if let Op::Put(key, _) | Op::Del(key) = &op {
            // Coalesce hot repeated keys (e.g. directory inode / freshly created
            // entries) in O(1) without turning long un-synced batches O(N^2).
            let tail = self.log.len().saturating_sub(16);
            for old in self.log[tail..].iter_mut().rev() {
                match old {
                    Op::DelRange(from, to) if *from <= *key && *key < *to => break,
                    Op::Put(k, _) | Op::Del(k) if k == key => {
                        self.log_bytes = self.log_bytes - old.len() + op.len();
                        *old = op;
                        return;
                    }
                    _ => {}
                }
            }
        }
        self.log_bytes += op.len();
        self.log.push(op);
        if self.log_bytes > LOG_ROOM + SPILL {
            self.overflow = true;
            self.log.clear();
            self.log_bytes = 0;
        }
    }

    fn usable(&self) -> Result<(), Error> {
        if self.failed { Err(Error::Io) } else { Ok(()) }
    }

    /// Write the superblock that puts this session's transaction numbers
    /// past any an earlier session used, before anything else is written.
    #[cold]
    #[inline(never)]
    fn start_writing(&mut self) -> Result<(), Error> {
        if self.writing {
            return Ok(());
        }
        self.write_super(FLUSHED)?;
        self.txg += 1;
        self.writing = true;
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn write_super(&mut self, flags: u32) -> Result<(), Error> {
        let mut log = Vec::with_capacity(self.log_bytes);
        for op in &self.log {
            op.encode(&mut log);
        }
        let sb = Super {
            version: self.dev.version,
            uuid: self.uuid,
            txg: self.txg,
            total: self.space.total(),
            slots: self.slots,
            tree: self.ckpt.0,
            space: self.ckpt.1,
            next_obj: self.next_obj,
            free: self.ckpt.2,
            flags,
            chain: self.chain,
            chain_len: self.chain_blocks.len() as u32,
            log,
        };
        let block = sb.encode(&mut *self.dev.keeper)?;
        self.dev.disk.write(self.txg & 1, &block)?;
        self.dev.disk.flush()
    }

    /// Write every file block changed in memory to free blocks and point
    /// the file at them, coalescing contiguous blocks into extent runs.
    /// Durable with the next commit.
    fn writeback(&mut self) -> Result<(), Error> {
        let mut run_obj: u64 = 0;
        let mut run_block: u64 = 0;
        let mut run_addr: u64 = 0;
        let mut run_txg: u64 = 0;
        let mut run_tags: Vec<[u8; 16]> = Vec::new();
        let flush_run = |fs: &mut Self, obj: u64, start_block: u64, addr: u64, txg: u64, tags: &mut Vec<[u8; 16]>| -> Result<(), Error> {
            if tags.is_empty() {
                return Ok(());
            }
            let count = tags.len() as u64;
            fs.clear_extents(obj, start_block, start_block + count)?;
            let val = encode_extent(addr, txg, tags);
            tags.clear();
            fs.apply(Op::Put(Key::new(obj, EXTENT, start_block), val))
        };
        while let Some((obj, block)) = self.dirty.pop_first() {
            let Some(page) = self.pages.get_mut(&(obj, block)) else { continue };
            page.dirty = false;
            let mut sealed = page.data.clone();
            self.stamp += 1;
            page.stamp = self.stamp;
            self.clean.push_back(((obj, block), self.stamp));
            let addr = self.space.alloc(&mut self.dev)?;
            let ptr = self.dev.write(addr, self.txg, &mut sealed)?;
            let contiguous = !run_tags.is_empty()
                && obj == run_obj
                && block == run_block + run_tags.len() as u64
                && ptr.addr == run_addr + run_tags.len() as u64
                && ptr.txg == run_txg
                && run_tags.len() < MAX_EXTENT_RUN;
            if !contiguous {
                flush_run(self, run_obj, run_block, run_addr, run_txg, &mut run_tags)?;
                run_obj = obj;
                run_block = block;
                run_addr = ptr.addr;
                run_txg = ptr.txg;
            }
            run_tags.push(ptr.tag);
        }
        flush_run(self, run_obj, run_block, run_addr, run_txg, &mut run_tags)?;
        self.evict();
        Ok(())
    }

    /// Evict clean cached file pages and tree nodes down to `keep_quarters / 4`
    /// of the configured cache limits (0 drops all clean cached pages and nodes
    /// while leaving every dirty page untouched). Used under memory pressure.
    pub fn trim_clean(&mut self, keep_quarters: usize) {
        let q = keep_quarters.min(4);
        let page_target = self.cfg.pages * q / 4;
        let node_target = self.cfg.nodes * q / 4;
        while self.pages.len().saturating_sub(self.dirty.len()) > page_target {
            let Some((key, stamp)) = self.clean.pop_front() else { break };
            if self.pages.get(&key).is_some_and(|p| !p.dirty && p.stamp == stamp) {
                self.pages.remove(&key);
            }
        }
        if self.clean.len() > 2 * self.pages.len() + 64 {
            let pages = &self.pages;
            self.clean.retain(|(key, stamp)| pages.get(key).is_some_and(|p| !p.dirty && p.stamp == *stamp));
        }
        self.tree.trim_clean(node_target);
        if q == 0 {
            self.names.clear();
        }
    }

    /// `(clean_pages, dirty_pages, cached_tree_nodes)` currently resident in memory.
    pub fn cached_counts(&self) -> (usize, usize, usize) {
        (self.pages.len().saturating_sub(self.dirty.len()), self.dirty.len(), self.tree.cached_nodes())
    }

    fn evict(&mut self) {
        while self.pages.len() > self.cfg.pages + self.dirty.len() {
            let Some((key, stamp)) = self.clean.pop_front() else { break };
            if self.pages.get(&key).is_some_and(|p| !p.dirty && p.stamp == stamp) {
                self.pages.remove(&key);
            }
        }
        // Entries left over are dropped when met; when most of the queue
        // is left over, all at once.
        if self.clean.len() > 2 * self.pages.len() + 64 {
            let pages = &self.pages;
            self.clean.retain(|(key, stamp)| pages.get(key).is_some_and(|p| !p.dirty && p.stamp == *stamp));
        }
    }

    #[cold]
    #[inline(never)]
    fn commit(&mut self, checkpoint: bool) -> Result<(), Error> {
        let r = (|| {
            self.start_writing()?;
            self.writeback()?;
            let full = self.overflow || self.chain_blocks.len() >= CHAIN_MAX || self.tree.dirty() > self.cfg.dirty_nodes;
            if checkpoint || full { self.checkpoint() } else { self.delta() }
        })();
        // What reached the device is unknown: nothing more is written, and
        // the next mount finds the last commit that did.
        self.failed |= r.is_err();
        r
    }

    /// One flush: the log goes out in the superblock, beside the data it
    /// points at.
    #[cold]
    #[inline(never)]
    fn delta(&mut self) -> Result<(), Error> {
        while self.log_bytes > LOG_ROOM {
            let mut bytes = Vec::with_capacity(CHAIN_ROOM);
            let mut n = 0;
            for op in &self.log {
                if bytes.len() + op.len() > CHAIN_ROOM {
                    break;
                }
                op.encode(&mut bytes);
                n += 1;
            }
            let addr = self.space.alloc(&mut self.dev)?;
            let mut page = sb::chain_block(&self.chain, &bytes);
            self.chain = self.dev.write(addr, self.txg, &mut page)?;
            self.chain_blocks.push(addr);
            self.log.drain(..n);
            self.log_bytes -= bytes.len();
        }
        self.write_super(0)?;
        for addr in core::mem::take(&mut self.freed_data) {
            self.space.release(&mut self.dev, addr)?;
        }
        self.txg += 1;
        self.changed = false;
        Ok(())
    }

    /// Two flushes: the tree and the bitmap go to free blocks, then the
    /// superblock that points at them; the log starts empty.
    #[cold]
    #[inline(never)]
    fn checkpoint(&mut self) -> Result<(), Error> {
        self.freed_nodes.append(&mut self.chain_blocks);
        self.chain = Ptr::NULL;
        let txg = self.txg;
        let space = &mut self.space;
        let root = self.tree.flush(&mut self.dev, txg, &mut |dev| space.alloc(dev))?;
        // Free from here on, and nothing is allocated before the
        // superblock that says so is durable.
        for addr in self.freed_data.drain(..).chain(self.freed_nodes.drain(..)) {
            self.space.release(&mut self.dev, addr)?;
        }
        let bitmap = self.space.persist(&mut self.dev, txg)?;
        self.dev.disk.flush()?;
        self.ckpt = (root, bitmap, self.space.free());
        self.log.clear();
        self.log_bytes = 0;
        self.overflow = false;
        self.write_super(FLUSHED)?;
        self.txg += 1;
        self.changed = false;
        Ok(())
    }

    /// Make room for an operation that writes `pages` file blocks, or
    /// refuse it before it changes anything. Every tree node in memory and
    /// every unwritten file block needs a free block when it is written;
    /// an operation is let in only when that still holds after it.
    #[inline]
    fn reserve(&mut self, pages: u64, freeing: bool) -> Result<(), Error> {
        self.usable()?;
        if !self.writing {
            self.start_writing().inspect_err(|_| self.failed = true)?;
        }
        let hold = if freeing { 0 } else { self.hold };
        let op = OP_ITEMS * (2 * self.tree.depth() as u64 + 2) + SPILL.div_ceil(CHAIN_ROOM) as u64 + 2;
        if self.space.free() >= self.tree.dirty() as u64 + self.dirty.len() as u64 + pages + op + hold {
            return Ok(());
        }
        self.reserve_slow(pages, hold)
    }

    #[cold]
    #[inline(never)]
    fn reserve_slow(&mut self, pages: u64, hold: u64) -> Result<(), Error> {
        let op = OP_ITEMS * (2 * self.tree.depth() as u64 + 2) + SPILL.div_ceil(CHAIN_ROOM) as u64 + 2;
        // Blocks freed since the last checkpoint come back with the next.
        if !self.freed_data.is_empty() || !self.freed_nodes.is_empty() || !self.chain_blocks.is_empty() {
            self.commit(true)?;
            if self.space.free() >= self.tree.dirty() as u64 + self.dirty.len() as u64 + pages + op + hold {
                return Ok(());
            }
        }
        Err(Error::NoSpace)
    }

    /// Run an operation that changes the volume. One that fails after it
    /// changed the tree leaves the tree half changed: nothing more is
    /// committed, and the volume is as the last commit left it.
    fn change<R>(&mut self, f: impl FnOnce(&mut Fs<D>) -> Result<R, Error>) -> Result<R, Error> {
        self.usable()?;
        self.touched = false;
        let r = f(self);
        self.failed |= r.is_err() && self.touched;
        r
    }

    /// Make everything done so far durable.
    pub fn sync(&mut self) -> Result<(), Error> {
        self.usable()?;
        if !self.changed && self.dirty.is_empty() {
            return Ok(());
        }
        self.commit(false)
    }

    /// [`Fs::sync`], as a checkpoint: the log is empty after it, so the
    /// next mount has nothing to apply.
    pub fn checkpoint_now(&mut self) -> Result<(), Error> {
        self.usable()?;
        self.commit(true)
    }

    /// Replace key slot `slot`: with `Some`, whoever `access` names may
    /// open the volume from now on; with `None`, whoever the slot named no
    /// longer can. Both superblocks are rewritten before this returns, so
    /// no copy of the old slot is left.
    pub fn set_slot(&mut self, slot: usize, access: Option<Access>) -> Result<(), Error> {
        self.usable()?;
        let new = match access {
            Some(a) => self.dev.keeper.slot(&self.uuid, &a)?,
            None => Slot::Empty,
        };
        self.put_slot(slot, new)
    }

    /// [`Fs::set_slot`] with a slot the keeper made another way (its own
    /// keys, which never come here).
    pub fn put_slot(&mut self, slot: usize, new: Slot) -> Result<(), Error> {
        self.usable()?;
        let mut slots = self.slots;
        *slots.get_mut(slot).ok_or(Error::Invalid)? = new;
        if slots.iter().all(|s| *s == Slot::Empty) {
            return Err(Error::Invalid);
        }
        self.slots = slots;
        for _ in 0..2 {
            self.changed = true;
            self.commit(false)?;
        }
        Ok(())
    }

    /// The device failed under a write: the volume takes no more changes
    /// and is to be mounted again, as its last commit left it.
    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn usage(&self) -> Usage {
        // Blocks waiting for the next checkpoint are free to whatever
        // needs them: `reserve` makes that checkpoint when room is short.
        let waiting = (self.freed_data.len() + self.freed_nodes.len() + self.chain_blocks.len()) as u64;
        Usage {
            total_blocks: self.space.total(),
            free_blocks: self.space.free() + waiting,
            generation: self.txg - if self.writing { 1 } else { 3 },
        }
    }

    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    /// Place names, and write superblocks, as volume version `version` does.
    #[cfg(test)]
    pub(crate) fn write_as_version(&mut self, version: u32) {
        self.dev.version = version;
    }

    #[cfg(test)]
    pub(crate) fn names_key(&self) -> [u8; 32] {
        self.dev.names
    }
}

/// Objects, directories and files.
impl<D: Disk> Fs<D> {
    fn inode(&mut self, id: u64) -> Result<Inode, Error> {
        if let Some(inode) = self.inodes.get(id) {
            return Ok(inode);
        }
        let inode = self.tree.get(&mut self.dev, &Key::new(id, INODE, 0), Inode::decode)?.ok_or(Error::NotFound)??;
        self.inodes.keep(id, inode);
        Ok(inode)
    }

    /// What `op` changes is no longer as it was decoded: forgotten before
    /// the tree changes (if that fails half way, nothing decoded is of
    /// before). An entry of a directory item can have been found only
    /// while it was in the item; every name kept under the item's key
    /// goes, without reading what the item held.
    fn forget_decoded(&mut self, op: &Op) {
        let (from, to) = match op {
            Op::Put(key, _) | Op::Del(key) => {
                match key.kind {
                    // A new value is kept once it is in the tree (`apply`).
                    INODE if matches!(op, Op::Del(_)) => self.inodes.forget(key.obj),
                    DIRENT => self.names.forget_item(key.obj, key.off),
                    _ => {}
                }
                return;
            }
            Op::DelRange(from, to) => (from.obj, to.obj),
        };
        // Whole objects (all `destroy` removes): everything of each goes.
        if to == from + 1 && self.inodes.get(from).is_some_and(|i| i.kind == Kind::File) {
            self.inodes.forget(from);
            return;
        }
        if to.saturating_sub(from) > 64 {
            self.inodes.clear();
            self.names.clear();
            return;
        }
        for obj in from..=to {
            self.inodes.forget(obj);
        }
        self.names.clear();
    }

    fn put_inode(&mut self, id: u64, inode: &Inode) -> Result<(), Error> {
        self.apply(Op::Put(Key::new(id, INODE, 0), Val::new(&inode.encode())))
    }

    fn dir(&mut self, id: u64) -> Result<Inode, Error> {
        let inode = self.inode(id)?;
        if inode.kind == Kind::Directory { Ok(inode) } else { Err(Error::NotADirectory) }
    }

    fn file(&mut self, id: u64) -> Result<Inode, Error> {
        let inode = self.inode(id)?;
        if inode.kind == Kind::File { Ok(inode) } else { Err(Error::NotAFile) }
    }

    /// The item the entry `name` of `dir` is in (hashed once for every
    /// step of an operation that names it).
    fn dirent(&self, dir: u64, name: &str) -> Key {
        Key::new(dir, DIRENT, crypt::name_hash(&self.dev.names, self.dev.version, dir, name.as_bytes()))
    }

    fn group(&mut self, key: &Key) -> Result<Val, Error> {
        Ok(self.tree.get(&mut self.dev, key, Val::new)?.unwrap_or_default())
    }

    /// Add the entry `name` to `group`, what item `key` holds. The caller
    /// has checked it is not there, and that it fits.
    fn link(&mut self, key: Key, mut group: Val, name: &str, id: u64, kind: Kind) -> Result<(), Error> {
        group.extend(&id.to_le_bytes());
        group.extend(&[kind as u8, name.len() as u8]);
        group.extend(name.as_bytes());
        self.apply(Op::Put(key, group))
    }

    /// Whether `name` fits in `group`: names that hash alike share one
    /// item, which holds three of the longest.
    fn linkable(group: &[u8], name: &str) -> Result<(), Error> {
        if group.len() + 10 + name.len() > MAX_VAL { Err(Error::NoSpace) } else { Ok(()) }
    }

    fn unlink_entry(&mut self, key: Key, name: &str) -> Result<(), Error> {
        let mut group = self.group(&key)?;
        let (_, _, range) = find(&group, name)?.ok_or(Error::Corrupt)?;
        group.remove(range);
        self.apply(if group.is_empty() { Op::Del(key) } else { Op::Put(key, group) })
    }

    /// Everything of object `id` goes: its metadata, and its blocks.
    fn destroy(&mut self, id: u64) -> Result<(), Error> {
        if self.inodes.get(id).is_some_and(|i| i.kind == Kind::File && i.size == 0) {
            return self.apply(Op::Del(Key::new(id, INODE, 0)));
        }
        self.drop_pages(id, 0);
        self.apply(Op::DelRange(Key::new(id, 0, 0), Key::new(id + 1, 0, 0)))
    }

    fn drop_pages(&mut self, id: u64, from: u64) {
        if self.pages.is_empty() {
            return;
        }
        let gone: Vec<(u64, u64)> = self.pages.range((id, from)..=(id, u64::MAX)).map(|(k, _)| *k).collect();
        for key in gone {
            self.pages.remove(&key);
            self.dirty.remove(&key);
        }
    }

    /// `dir` has `by` more entries (or fewer) and changed at `now`.
    fn touch_dir(&mut self, dir: u64, by: i64, now: u64) -> Result<(), Error> {
        let mut inode = self.dir(dir)?;
        inode.size = inode.size.checked_add_signed(by).ok_or(Error::Corrupt)?;
        inode.modified_ns = now;
        inode.generation = self.txg;
        self.put_inode(dir, &inode)
    }

    pub fn stat(&mut self, id: u64) -> Result<Stat, Error> {
        let inode = self.inode(id)?;
        Ok(Stat { id, kind: inode.kind, size: inode.size, generation: inode.generation, modified_ns: inode.modified_ns })
    }

    /// The object `name` is in directory `dir`.
    pub fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error> {
        valid_name(name)?;
        let key = self.dirent(dir, name);
        self.lookup_at(&key, name)
    }

    /// [`Fs::lookup`] of a valid `name`, whose item is `key`.
    fn lookup_at(&mut self, key: &Key, name: &str) -> Result<(u64, Kind), Error> {
        if let Some(found) = self.names.get(key.obj, key.off, name) {
            return Ok(found);
        }
        self.dir(key.obj)?;
        let found = self.tree.get(&mut self.dev, key, |group| find(group, name).map(|e| e.map(|(id, kind, _)| (id, kind))))?;
        let (id, kind) = found.transpose()?.flatten().ok_or(Error::NotFound)?;
        self.names.keep(key.obj, key.off, name, id, kind);
        Ok((id, kind))
    }

    /// Keep that `name`, in item `key`, is `id`, which the tree says now.
    fn remember(&mut self, key: &Key, name: &str, id: u64, kind: Kind) {
        self.names.keep(key.obj, key.off, name, id, kind);
    }

    /// Entries of `dir` from `cursor` on (0: the first), as many as have
    /// names of `budget` bytes together and one at least, and the cursor
    /// for the rest (0: that was all). Entries added or removed between
    /// calls are seen or not; none is seen twice.
    pub fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error> {
        self.dir(dir)?;
        let mut out = Vec::new();
        let mut used = 0;
        let mut at = cursor;
        loop {
            let found = self.tree.seek(&mut self.dev, &Key::new(dir, DIRENT, at))?;
            let Some((key, group)) = found.filter(|(k, _)| k.obj == dir && k.kind == DIRENT) else { return Ok((out, 0)) };
            if !out.is_empty() && used + group.len() > budget {
                return Ok((out, key.off));
            }
            used += group.len();
            for e in entries(&group) {
                let (id, kind, name, _) = e?;
                let size = self.inode(id).map_err(|_| Error::Corrupt)?.size;
                out.push(Entry { name: String::from(name), id, kind, size });
            }
            match key.off.checked_add(1) {
                Some(next) => at = next,
                None => return Ok((out, 0)),
            }
        }
    }

    /// Make an empty file or directory `name` in `dir`.
    pub fn create(&mut self, dir: u64, name: &str, kind: Kind, now: u64) -> Result<u64, Error> {
        valid_name(name)?;
        self.dir(dir)?;
        let key = self.dirent(dir, name);
        let group = self.group(&key)?;
        if find(&group, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }
        Self::linkable(&group, name)?;
        self.reserve(0, false)?;
        let id = self.change(|fs| {
            let id = fs.next_obj;
            fs.next_obj += 1;
            fs.link(key, group, name, id, kind)?;
            fs.put_inode(id, &Inode { kind, size: 0, modified_ns: now, generation: fs.txg, parent: dir })?;
            fs.touch_dir(dir, 1, now)?;
            Ok(id)
        })?;
        // A file made is a file about to be used.
        self.remember(&key, name, id, kind);
        Ok(id)
    }

    /// Remove the file or empty directory `name` from `dir`. Whoever still
    /// names the object by number finds it gone.
    pub fn unlink(&mut self, dir: u64, name: &str, now: u64) -> Result<(), Error> {
        valid_name(name)?;
        let key = self.dirent(dir, name);
        let mut group = self.group(&key)?;
        let (id, kind, range) = find(&group, name)?.ok_or(Error::NotFound)?;
        if kind == Kind::Directory && self.inode(id)?.size != 0 {
            return Err(Error::NotEmpty);
        }
        self.reserve(0, true)?;
        group.remove(range);
        self.change(|fs| {
            fs.apply(if group.is_empty() { Op::Del(key) } else { Op::Put(key, group) })?;
            fs.destroy(id)?;
            fs.touch_dir(dir, -1, now)
        })
    }

    /// Move the entry `old` of `from` to be `new` of `to`, replacing a
    /// file or empty directory that has that name. All of it or none of it
    /// survives a crash.
    pub fn rename(&mut self, from: u64, old: &str, to: u64, new: &str, now: u64) -> Result<(), Error> {
        valid_name(old)?;
        valid_name(new)?;
        let kold = self.dirent(from, old);
        let (id, kind) = self.lookup_at(&kold, old)?;
        self.dir(to)?;
        if from == to && old == new {
            return Ok(());
        }
        let knew = self.dirent(to, new);
        // The item `new` goes in, read once: whether `new` is there
        // already, and whether it fits.
        let group = self.group(&knew)?;
        let target = find(&group, new)?.map(|(t, kind, _)| (t, kind));
        match (kind, target) {
            (_, None) => Self::linkable(&group, new)?,
            (Kind::File, Some((_, Kind::File))) => {}
            (Kind::File, Some((_, Kind::Directory))) => return Err(Error::NotAFile),
            (Kind::Directory, Some((_, Kind::File))) => return Err(Error::NotADirectory),
            (Kind::Directory, Some((t, Kind::Directory))) => {
                if self.inode(t)?.size != 0 {
                    return Err(Error::NotEmpty);
                }
            }
        }
        if kind == Kind::Directory && from != to {
            // A directory moved under itself would be reachable from
            // nowhere.
            let mut at = to;
            let mut steps = 0u32;
            while at != ROOT {
                if at == id {
                    return Err(Error::Invalid);
                }
                at = self.dir(at).map_err(|_| Error::Corrupt)?.parent;
                steps += 1;
                if steps > 1 << 16 {
                    return Err(Error::Corrupt);
                }
            }
        }
        self.reserve(0, true)?;
        self.change(|fs| {
            if let Some((t, _)) = target {
                fs.unlink_entry(knew, new)?;
                fs.destroy(t)?;
                fs.touch_dir(to, -1, now)?;
            }
            fs.unlink_entry(kold, old)?;
            // As read, unless an entry just left it.
            let group = if target.is_some() || kold == knew { fs.group(&knew)? } else { group };
            fs.link(knew, group, new, id, kind)?;
            if from == to {
                fs.touch_dir(from, 0, now)?;
            } else {
                fs.touch_dir(from, -1, now)?;
                fs.touch_dir(to, 1, now)?;
                let mut inode = fs.inode(id)?;
                inode.parent = to;
                inode.generation = fs.txg;
                fs.put_inode(id, &inode)?;
            }
            Ok(())
        })?;
        self.remember(&knew, new, id, kind);
        Ok(())
    }

    /// Block `block` of file `obj`, in memory.
    fn page(&mut self, obj: u64, block: u64, fill: Fill) -> Result<&mut Page, Error> {
        if !self.pages.contains_key(&(obj, block)) {
            self.fetch(obj, block, fill)?;
        }
        self.pages.get_mut(&(obj, block)).ok_or(Error::Corrupt)
    }

    /// Bring in the page for `block` of `obj`, which is not there, and those
    /// after it that a reader will want.
    ///
    /// Who reads on from what is already here goes on reading: then twice as
    /// many blocks come as are here just before this one. So a file read from
    /// one end to the other, in pieces of any size, soon takes
    /// [`FETCH_MOST`] at a time, one read here and there takes no more than
    /// it asked for, and nothing has to be remembered of either.
    fn fetch(&mut self, obj: u64, block: u64, fill: Fill) -> Result<(), Error> {
        let want = match fill {
            Fill::Zeros => 0,
            Fill::Block => 1,
            Fill::Reading(blocks) => {
                let most = FETCH_MOST.min(self.cfg.pages as u64 / 4).max(1);
                let before = self.pages.range((obj, block.saturating_sub(most / 2))..(obj, block)).rev();
                let before = before.zip(1..).take_while(|(((_, at), _), i)| at + i == block).count() as u64;
                blocks.max(2 * before).min(most)
            }
        };
        for (data, block) in self.blocks(obj, block, want)?.into_iter().zip(block..) {
            self.stamp += 1;
            self.pages.insert((obj, block), Page { data, dirty: false, stamp: self.stamp });
            self.clean.push_back(((obj, block), self.stamp));
        }
        self.evict();
        Ok(())
    }

    /// Block `block` of `obj`, which is not in memory, and those after it up
    /// to `want` that are not either and are not holes, from the device.
    fn blocks(&mut self, obj: u64, block: u64, want: u64) -> Result<Vec<Box<[u8; BLOCK]>>, Error> {
        let mut ptrs: Vec<Ptr> = Vec::new();
        while (ptrs.len() as u64) < want {
            let at = block + ptrs.len() as u64;
            let room = want as usize - ptrs.len();
            let run = self.tree.seek_le(&mut self.dev, &Key::new(obj, EXTENT, at), |k, v| {
                if k.obj != obj || k.kind != EXTENT {
                    return Ok(Vec::new());
                }
                let Some((_, _, count)) = decode_extent(v) else { return Err(Error::Corrupt) };
                let first = usize::try_from(at - k.off).unwrap_or(count);
                Ok((first..count).take(room).map(|i| extent_ptr(v, i)).collect())
            });
            let run = match run.and_then(|found| found.unwrap_or(Ok(Vec::new()))) {
                // What comes after the block asked for is no reason to fail.
                Err(e) if ptrs.is_empty() => return Err(e),
                run => run.unwrap_or_default(),
            };
            let new = run.iter().zip(at..).take_while(|(_, at)| !self.pages.contains_key(&(obj, *at))).count();
            ptrs.extend(&run[..new]);
            if new == 0 || new < run.len() {
                break;
            }
        }
        Ok(match &ptrs[..] {
            [] => vec![crate::zeroed()],
            [ptr] => vec![self.dev.read(ptr)?],
            // A block that cannot be read fails who asks for it.
            [ptr, ..] => match self.dev.read_many(&ptrs) {
                Ok(texts) => texts,
                Err(_) => vec![self.dev.read(ptr)?],
            },
        })
    }

    /// As [`Fs::read_with`], but what comes from the device is handed over
    /// and not kept: for who keeps it itself.
    pub fn read_through(&mut self, id: u64, offset: u64, len: usize, mut to: impl FnMut(usize, &[u8])) -> Result<usize, Error> {
        let size = self.file(id)?.size;
        let end = offset.saturating_add(len as u64).min(size);
        let mut at = offset;
        // The part of block `block` that is asked for, given all of it.
        let mut give = |block: u64, data: &[u8; BLOCK]| {
            let first = block * BLOCK as u64;
            let (from, upto) = (offset.max(first), end.min(first + BLOCK as u64));
            to((from - offset) as usize, &data[(from - first) as usize..(upto - first) as usize]);
            upto
        };
        while at < end {
            let block = at / BLOCK as u64;
            if let Some(page) = self.pages.get(&(id, block)) {
                at = give(block, &page.data);
                continue;
            }
            let rest = end.div_ceil(BLOCK as u64) - block;
            for (data, block) in self.blocks(id, block, rest.min(FETCH_MOST))?.iter().zip(block..) {
                at = give(block, data);
            }
        }
        Ok(at.saturating_sub(offset) as usize)
    }

    /// Read `len` bytes from `offset` of file `id`, or as many as the file
    /// has there, handing them to `to` piece by piece (where the piece
    /// goes in what was asked for, and the piece).
    pub fn read_with(&mut self, id: u64, offset: u64, len: usize, mut to: impl FnMut(usize, &[u8])) -> Result<usize, Error> {
        let size = self.file(id)?.size;
        if offset >= size {
            return Ok(0);
        }
        let len = (len as u64).min(size - offset) as usize;
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let within = (at % BLOCK as u64) as usize;
            let n = (BLOCK - within).min(len - done);
            let rest = (offset + len as u64 - 1) / BLOCK as u64 - at / BLOCK as u64 + 1;
            let page = self.page(id, at / BLOCK as u64, Fill::Reading(rest))?;
            to(done, &page.data[within..within + n]);
            done += n;
        }
        Ok(len)
    }

    /// The bytes from `offset` of file `id`, up to `len` and as many as the
    /// file has there, as the page cache holds them; they lie in one block
    /// (`offset % BLOCK + len <= BLOCK`, [`Error::Invalid`] otherwise).
    pub fn read_in_place(&mut self, id: u64, offset: u64, len: usize) -> Result<&[u8], Error> {
        let within = (offset % BLOCK as u64) as usize;
        if within + len > BLOCK {
            return Err(Error::Invalid);
        }
        let size = self.file(id)?.size;
        if offset >= size {
            return Ok(&[]);
        }
        let n = (len as u64).min(size - offset) as usize;
        let page = self.page(id, offset / BLOCK as u64, Fill::Reading(1))?;
        Ok(&page.data[within..within + n])
    }

    /// Read from `offset` of file `id` into `out`: as many bytes as the
    /// file has there.
    pub fn read(&mut self, id: u64, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        self.read_with(id, offset, out.len(), |at, piece| out[at..at + piece.len()].copy_from_slice(piece))
    }

    /// Write `data` at `offset` of file `id`, which grows to hold it.
    /// Durable with the next [`Fs::sync`].
    pub fn write(&mut self, id: u64, offset: u64, data: &[u8], now: u64) -> Result<(), Error> {
        let mut inode = self.file(id)?;
        let end = offset.checked_add(data.len() as u64).filter(|end| *end <= MAX_SIZE).ok_or(Error::Invalid)?;
        if data.is_empty() {
            return Ok(());
        }
        let first = offset / BLOCK as u64;
        self.reserve((end - 1) / BLOCK as u64 - first + 1, false)?;
        self.change(|fs| {
            let mut done = 0;
            while done < data.len() {
                let at = offset + done as u64;
                let within = (at % BLOCK as u64) as usize;
                let n = (BLOCK - within).min(data.len() - done);
                let block = at / BLOCK as u64;
                // What is there matters when part of the block stays and
                // the block is within the file.
                let fill = n < BLOCK && block * (BLOCK as u64) < inode.size;
                let page = fs.page(id, block, if fill { Fill::Block } else { Fill::Zeros })?;
                page.data[within..within + n].copy_from_slice(&data[done..done + n]);
                page.dirty = true;
                fs.dirty.insert((id, block));
                done += n;
            }
            inode.size = inode.size.max(end);
            inode.modified_ns = now;
            inode.generation = fs.txg;
            fs.put_inode(id, &inode)?;
            if fs.dirty.len() > fs.cfg.dirty_pages {
                fs.writeback()?;
            }
            Ok(())
        })
    }

    /// Make file `id` `size` bytes long: what lies past it goes, what is
    /// added reads as zeros.
    pub fn truncate(&mut self, id: u64, size: u64, now: u64) -> Result<(), Error> {
        let mut inode = self.file(id)?;
        if size > MAX_SIZE {
            return Err(Error::Invalid);
        }
        self.reserve(1, size <= inode.size)?;
        self.change(|fs| {
            if size < inode.size {
                let keep = size.div_ceil(BLOCK as u64);
                fs.drop_pages(id, keep);
                // If an extent starts before `keep` and extends past `keep`, trim its tail.
                if keep > 0 {
                    fs.clear_extents(id, keep, keep + MAX_EXTENT_RUN as u64)?;
                }
                fs.apply(Op::DelRange(Key::new(id, EXTENT, keep), Key::new(id, EXTENT + 1, 0)))?;
                let within = (size % BLOCK as u64) as usize;
                if within != 0 {
                    // The rest of the last block must read as zeros if the
                    // file grows again.
                    let block = size / BLOCK as u64;
                    let page = fs.page(id, block, Fill::Block)?;
                    page.data[within..].fill(0);
                    page.dirty = true;
                    fs.dirty.insert((id, block));
                }
            }
            inode.size = size;
            inode.modified_ns = now;
            inode.generation = fs.txg;
            fs.put_inode(id, &inode)
        })
    }
}

/// What [`Fs::audit`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Audit {
    pub files: u64,
    pub directories: u64,
    /// Blocks of file data.
    pub data_blocks: u64,
    /// Blocks of tree.
    pub tree_blocks: u64,
}

impl<D: Disk> Fs<D> {
    /// Check the whole volume against itself: every tree block and, with
    /// `data`, every file block is read and is what was written; every
    /// block pointed at is in use, by one pointer only; no block is in use
    /// that nothing points at; every entry names an object of its kind
    /// whose parent is the directory it is in, every object is in one
    /// directory, and every directory has as many entries as it says.
    #[cold]
    #[inline(never)]
    pub fn audit(&mut self, data: bool) -> Result<Audit, Error> {
        use crate::tree::Visit;
        let mut blocks: Vec<u64> = Vec::new();
        let mut extents: Vec<Ptr> = Vec::new();
        // Object: kind, size, parent; then what was found of it.
        let mut objects: BTreeMap<u64, (Inode, u64, u64)> = BTreeMap::new();
        let mut links: Vec<(u64, u64, Kind)> = Vec::new();
        let mut found = Audit { files: 0, directories: 0, data_blocks: 0, tree_blocks: 0 };
        let mut tree = core::mem::replace(&mut self.tree, Tree::new(0));
        let walked = tree.walk(&mut self.dev, &mut |v| {
            match v {
                Visit::Block(addr) => {
                    blocks.push(addr);
                    found.tree_blocks += 1;
                }
                Visit::Item(key, val) => match key.kind {
                    INODE if key.off == 0 => {
                        objects.insert(key.obj, (Inode::decode(val)?, 0, 0));
                    }
                    DIRENT => {
                        for e in entries(val) {
                            let (id, kind, _, _) = e?;
                            links.push((key.obj, id, kind));
                        }
                    }
                    EXTENT => {
                        let (_, _, count) = decode_extent(val).ok_or(Error::Corrupt)?;
                        let (inode, _, last) = objects.get_mut(&key.obj).ok_or(Error::Corrupt)?;
                        let end = key.off.checked_add(count as u64).ok_or(Error::Corrupt)?;
                        if inode.kind != Kind::File || end > inode.size.div_ceil(BLOCK as u64) || key.off < *last {
                            return Err(Error::Corrupt);
                        }
                        *last = end;
                        for i in 0..count {
                            extents.push(extent_ptr(val, i));
                        }
                    }
                    _ => return Err(Error::Corrupt),
                },
            }
            Ok(())
        });
        self.tree = tree;
        walked?;
        for (dir, id, kind) in links {
            let (parent, _, _) = objects.get_mut(&dir).ok_or(Error::Corrupt)?;
            if parent.kind != Kind::Directory {
                return Err(Error::Corrupt);
            }
            parent.size = parent.size.checked_sub(1).ok_or(Error::Corrupt)?;
            let (inode, linked, _) = objects.get_mut(&id).ok_or(Error::Corrupt)?;
            if inode.kind != kind || inode.parent != dir || id == ROOT {
                return Err(Error::Corrupt);
            }
            *linked += 1;
        }
        for (id, (inode, linked, _)) in &objects {
            let entries_left = if inode.kind == Kind::Directory { inode.size } else { 0 };
            if entries_left != 0 || *linked != u64::from(*id != ROOT) || *id >= self.next_obj {
                return Err(Error::Corrupt);
            }
            match inode.kind {
                Kind::File => found.files += 1,
                Kind::Directory => found.directories += 1,
            }
        }
        if !objects.contains_key(&ROOT) {
            return Err(Error::Corrupt);
        }
        found.data_blocks = extents.len() as u64;
        for ptr in &extents {
            blocks.push(ptr.addr);
            if data {
                self.dev.read(ptr)?;
            }
        }
        blocks.extend_from_slice(&self.chain_blocks);
        blocks.extend_from_slice(&self.freed_data);
        blocks.extend_from_slice(&self.freed_nodes);
        blocks.sort_unstable();
        if blocks.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::Corrupt);
        }
        for addr in &blocks {
            if !self.space.used(&mut self.dev, *addr)? {
                return Err(Error::Corrupt);
            }
        }
        if self.space.capacity() - self.space.free() != blocks.len() as u64 {
            return Err(Error::Corrupt);
        }
        Ok(found)
    }
}

impl<D: Disk> crate::Volume for Fs<D> {
    fn stat(&mut self, id: u64) -> Result<Stat, Error> {
        Fs::stat(self, id)
    }
    fn lookup(&mut self, dir: u64, name: &str) -> Result<(u64, Kind), Error> {
        Fs::lookup(self, dir, name)
    }
    fn list(&mut self, dir: u64, cursor: u64, budget: usize) -> Result<(Vec<Entry>, u64), Error> {
        Fs::list(self, dir, cursor, budget)
    }
    fn read_with(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        Fs::read_with(self, id, offset, len, to)
    }
    fn read_through(&mut self, id: u64, offset: u64, len: usize, to: &mut dyn FnMut(usize, &[u8])) -> Result<usize, Error> {
        Fs::read_through(self, id, offset, len, to)
    }
    fn reads_in_place(&self) -> bool {
        true
    }
    fn read_in_place(&mut self, id: u64, offset: u64, len: usize) -> Result<Option<&[u8]>, Error> {
        Fs::read_in_place(self, id, offset, len).map(Some)
    }
    fn usage(&mut self) -> Usage {
        Fs::usage(self)
    }
    fn create(&mut self, dir: u64, name: &str, kind: Kind, now: u64) -> Result<u64, Error> {
        Fs::create(self, dir, name, kind, now)
    }
    fn unlink(&mut self, dir: u64, name: &str, now: u64) -> Result<(), Error> {
        Fs::unlink(self, dir, name, now)
    }
    fn rename(&mut self, from: u64, old: &str, to: u64, new: &str, now: u64) -> Result<(), Error> {
        Fs::rename(self, from, old, to, new, now)
    }
    fn write(&mut self, id: u64, offset: u64, data: &[u8], now: u64) -> Result<(), Error> {
        Fs::write(self, id, offset, data, now)
    }
    fn truncate(&mut self, id: u64, size: u64, now: u64) -> Result<(), Error> {
        Fs::truncate(self, id, size, now)
    }
    fn sync(&mut self) -> Result<(), Error> {
        Fs::sync(self)
    }
    fn failed(&self) -> bool {
        Fs::failed(self)
    }
}
