//! The superblock, and the log it carries.
//!
//! Blocks 0 and 1 each hold a superblock; a commit writes the one its
//! transaction number's parity names, so the newest is always beside the
//! one before. A superblock is 512 bytes in the clear (what the volume is,
//! and the volume key wrapped for whoever may open it), then the tag and
//! the sealed rest: the roots of the last checkpoint, and the log of what
//! changed since.
//!
//! | offset | field |
//! | --- | --- |
//! | 0 | `SILICAFS` |
//! | 8 | u32 version (3; 2 is read and kept, see [`crate::name_hash`]) |
//! | 12 | u32 block size (4096) |
//! | 16 | uuid (16) |
//! | 32 | u64 transaction |
//! | 40 | u64 blocks |
//! | 48 | 4 key slots of 64: u8 kind, 3 zero, nonce (12), wrapped key (48) |
//! | 512 | tag (16) over the header and the rest |
//! | 528 | sealed: tree root (28), bitmap root (28), u64 next object, u64 free blocks at the checkpoint, u32 flags, log chain head (28), u32 chain length, u32 log length, log |

use alloc::vec::Vec;

use crate::crypt::{self, Keeper, Ptr};
use crate::node::{Key, MAX_VAL};
use crate::{BLOCK, Error};

const MAGIC: &[u8; 8] = b"SILICAFS";
/// The version a new volume has. One of version 2 is mounted as it is and
/// stays version 2: the two differ only in how names are placed.
pub const VERSION: u32 = 3;
const VERSIONS: core::ops::RangeInclusive<u32> = 2..=VERSION;
const HEADER: usize = 512;
const BODY: usize = HEADER + 16;
const FIXED: usize = 112;
/// Bytes of log a superblock holds.
pub const LOG_ROOM: usize = BLOCK - BODY - FIXED;
/// Bytes of log a block of the chain holds, after the pointer to the block
/// before it and its length.
pub const CHAIN_ROOM: usize = BLOCK - Ptr::LEN - 4;

/// Key slots in a superblock.
pub const SLOTS: usize = 4;

/// How a slot gives the volume key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Empty,
    /// The key itself: a volume anyone may read (its blocks are still
    /// checked, against accident rather than intent).
    Clear([u8; 32]),
    /// The key sealed under a key-encryption key, with the nonce used.
    Wrapped([u8; 12], [u8; 48]),
}

impl Slot {
    /// Bytes of a slot as a superblock holds it.
    pub const LEN: usize = 64;

    /// The slot as a superblock holds it, into `s` ([`Slot::LEN`] bytes).
    pub fn encode(&self, s: &mut [u8]) {
        s[..Slot::LEN].fill(0);
        match self {
            Slot::Empty => {}
            Slot::Clear(key) => {
                s[0] = 1;
                s[16..48].copy_from_slice(key);
            }
            Slot::Wrapped(nonce, wrapped) => {
                s[0] = 2;
                s[4..16].copy_from_slice(nonce);
                s[16..64].copy_from_slice(wrapped);
            }
        }
    }

    /// The slot `s` holds ([`Slot::LEN`] bytes); an unknown kind is empty.
    pub fn decode(s: &[u8]) -> Option<Slot> {
        let s = s.get(..Slot::LEN)?;
        Some(match s[0] {
            1 => Slot::Clear(s[16..48].try_into().ok()?),
            2 => Slot::Wrapped(s[4..16].try_into().ok()?, s[16..64].try_into().ok()?),
            _ => Slot::Empty,
        })
    }
}

/// The flag of a superblock written after everything it points at was
/// flushed. Without it, what the superblock's own transaction wrote went
/// to the device together with it and is checked when mounting.
pub const FLUSHED: u32 = 1;

#[derive(Clone)]
pub struct Super {
    pub version: u32,
    pub uuid: [u8; 16],
    pub txg: u64,
    pub total: u64,
    pub slots: [Slot; SLOTS],
    pub tree: Ptr,
    pub space: Ptr,
    pub next_obj: u64,
    pub free: u64,
    pub flags: u32,
    pub chain: Ptr,
    pub chain_len: u32,
    pub log: Vec<u8>,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u32_at(b, at) as u64 | (u32_at(b, at + 4) as u64) << 32
}

impl Super {
    /// The block for slot `txg & 1`.
    pub fn encode(&self, keeper: &mut dyn Keeper) -> Result<alloc::boxed::Box<[u8; BLOCK]>, Error> {
        assert!(self.log.len() <= LOG_ROOM);
        let mut b = crate::zeroed();
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&self.version.to_le_bytes());
        b[12..16].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        b[16..32].copy_from_slice(&self.uuid);
        b[32..40].copy_from_slice(&self.txg.to_le_bytes());
        b[40..48].copy_from_slice(&self.total.to_le_bytes());
        for (i, slot) in self.slots.iter().enumerate() {
            slot.encode(&mut b[48 + Slot::LEN * i..]);
        }
        let body = &mut b[BODY..];
        self.tree.encode(&mut body[0..]);
        self.space.encode(&mut body[28..]);
        body[56..64].copy_from_slice(&self.next_obj.to_le_bytes());
        body[64..72].copy_from_slice(&self.free.to_le_bytes());
        body[72..76].copy_from_slice(&self.flags.to_le_bytes());
        self.chain.encode(&mut body[76..]);
        body[104..108].copy_from_slice(&self.chain_len.to_le_bytes());
        body[108..112].copy_from_slice(&(self.log.len() as u32).to_le_bytes());
        body[FIXED..FIXED + self.log.len()].copy_from_slice(&self.log);
        let (head, rest) = b.split_at_mut(HEADER);
        let (tag, body) = rest.split_at_mut(16);
        tag.copy_from_slice(&keeper.seal(self.txg & 1, self.txg, head, body)?);
        Ok(b)
    }

    /// The clear part of the block in slot `at`: enough to find the key.
    /// `None`: not a superblock of this format.
    pub fn header(b: &[u8; BLOCK]) -> Option<Super> {
        if &b[..8] != MAGIC || !VERSIONS.contains(&u32_at(b, 8)) || u32_at(b, 12) != BLOCK as u32 {
            return None;
        }
        let mut slots = [Slot::Empty; SLOTS];
        for (i, slot) in slots.iter_mut().enumerate() {
            *slot = Slot::decode(&b[48 + Slot::LEN * i..])?;
        }
        Some(Super {
            version: u32_at(b, 8),
            uuid: b[16..32].try_into().ok()?,
            txg: u64_at(b, 32),
            total: u64_at(b, 40),
            slots,
            tree: Ptr::NULL,
            space: Ptr::NULL,
            next_obj: 0,
            free: 0,
            flags: 0,
            chain: Ptr::NULL,
            chain_len: 0,
            log: Vec::new(),
        })
    }

    /// Open the rest of the block in slot `at` whose header is `self`.
    pub fn open(mut self, keeper: &mut dyn Keeper, at: u64, b: &[u8; BLOCK]) -> Result<Super, Error> {
        if self.txg & 1 != at || self.txg >= crypt::LIMIT {
            return Err(Error::Corrupt);
        }
        let mut body = [0u8; BLOCK - BODY];
        body.copy_from_slice(&b[BODY..]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&b[HEADER..BODY]);
        keeper.open(&Ptr { addr: at, txg: self.txg, tag }, &b[..HEADER], &mut body)?;
        self.tree = Ptr::decode(&body[0..]);
        self.space = Ptr::decode(&body[28..]);
        self.next_obj = u64_at(&body, 56);
        self.free = u64_at(&body, 64);
        self.flags = u32_at(&body, 72);
        self.chain = Ptr::decode(&body[76..]);
        self.chain_len = u32_at(&body, 104);
        let len = u32_at(&body, 108) as usize;
        if len > LOG_ROOM {
            return Err(Error::Corrupt);
        }
        self.log = body[FIXED..FIXED + len].to_vec();
        Ok(self)
    }
}

/// An item's value as an operation carries it: in place up to
/// [`Val::INLINE`] bytes (an inode, an extent's pointer, a directory item
/// of a name or two), on the heap past that. Every change to the tree is
/// an operation the log keeps until the next commit, so values that fit in
/// place spare a metadata change most of its allocations.
#[derive(Clone)]
pub enum Val {
    Inline(u8, [u8; Val::INLINE]),
    Heap(Vec<u8>),
}

impl Val {
    pub const INLINE: usize = 46;

    pub fn new(bytes: &[u8]) -> Val {
        let mut v = Val::default();
        v.extend(bytes);
        v
    }

    /// Append `bytes`, moving to the heap when they no longer fit in place.
    pub fn extend(&mut self, bytes: &[u8]) {
        match self {
            Val::Inline(n, b) if *n as usize + bytes.len() <= Val::INLINE => {
                b[*n as usize..*n as usize + bytes.len()].copy_from_slice(bytes);
                *n += bytes.len() as u8;
            }
            Val::Inline(n, b) => {
                let mut v = Vec::with_capacity(*n as usize + bytes.len());
                v.extend_from_slice(&b[..*n as usize]);
                v.extend_from_slice(bytes);
                *self = Val::Heap(v);
            }
            Val::Heap(v) => v.extend_from_slice(bytes),
        }
    }

    /// Remove the bytes of `range`.
    pub fn remove(&mut self, range: core::ops::Range<usize>) {
        match self {
            Val::Inline(n, b) => {
                b.copy_within(range.end..*n as usize, range.start);
                *n -= range.len() as u8;
            }
            Val::Heap(v) => drop(v.drain(range)),
        }
    }
}

impl Default for Val {
    fn default() -> Val {
        Val::Inline(0, [0; Val::INLINE])
    }
}

impl core::ops::Deref for Val {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Val::Inline(n, b) => &b[..*n as usize],
            Val::Heap(v) => v,
        }
    }
}

impl PartialEq for Val {
    fn eq(&self, other: &Val) -> bool {
        **self == **other
    }
}

impl Eq for Val {}

impl core::fmt::Debug for Val {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        (**self).fmt(f)
    }
}

/// One change to the tree, as the log records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Put(Key, Val),
    Del(Key),
    /// Every item from the first key up to, not including, the second.
    DelRange(Key, Key),
}

impl Op {
    pub fn len(&self) -> usize {
        match self {
            Op::Put(_, val) => 1 + Key::LEN + 2 + val.len(),
            Op::Del(_) => 1 + Key::LEN,
            Op::DelRange(..) => 1 + 2 * Key::LEN,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Op::Put(key, val) => {
                out.push(1);
                out.extend_from_slice(&key.encode());
                out.extend_from_slice(&(val.len() as u16).to_le_bytes());
                out.extend_from_slice(val);
            }
            Op::Del(key) => {
                out.push(2);
                out.extend_from_slice(&key.encode());
            }
            Op::DelRange(from, to) => {
                out.push(3);
                out.extend_from_slice(&from.encode());
                out.extend_from_slice(&to.encode());
            }
        }
    }

    /// The operations `log` holds, in order.
    pub fn decode_all(mut log: &[u8]) -> Result<Vec<Op>, Error> {
        let mut ops = Vec::new();
        fn take<'a>(log: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
            let (head, rest) = log.split_at_checked(n).ok_or(Error::Corrupt)?;
            *log = rest;
            Ok(head)
        }
        while let Some((&kind, rest)) = log.split_first() {
            log = rest;
            let key = Key::decode(take(&mut log, Key::LEN)?);
            ops.push(match kind {
                1 => {
                    let len = take(&mut log, 2)?;
                    let len = u16::from_le_bytes([len[0], len[1]]) as usize;
                    if len > MAX_VAL {
                        return Err(Error::Corrupt);
                    }
                    Op::Put(key, Val::new(take(&mut log, len)?))
                }
                2 => Op::Del(key),
                3 => Op::DelRange(key, Key::decode(take(&mut log, Key::LEN)?)),
                _ => return Err(Error::Corrupt),
            });
        }
        Ok(ops)
    }
}

/// A block of the log's chain: the pointer to the block before it, then
/// the log bytes it holds.
pub fn chain_block(prev: &Ptr, log: &[u8]) -> alloc::boxed::Box<[u8; BLOCK]> {
    assert!(log.len() <= CHAIN_ROOM);
    let mut b = crate::zeroed();
    prev.encode(&mut b[..]);
    b[28..32].copy_from_slice(&(log.len() as u32).to_le_bytes());
    b[32..32 + log.len()].copy_from_slice(log);
    b
}

/// What [`chain_block`] made.
pub fn chain_parse(b: &[u8; BLOCK]) -> Result<(Ptr, &[u8]), Error> {
    let len = u32_at(b, 28) as usize;
    if len > CHAIN_ROOM {
        return Err(Error::Corrupt);
    }
    Ok((Ptr::decode(&b[..]), &b[32..32 + len]))
}
