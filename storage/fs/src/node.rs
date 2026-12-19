//! The two kinds of tree block: a leaf, a slotted page of items, and an
//! inner node, separator keys and pointers. Both decoders are total: any
//! 4096 bytes are either a node every later operation is safe on, or
//! [`Error::Corrupt`].

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::crypt::Ptr;
use crate::{BLOCK, Error};

/// What an item is about (`obj`), which of its items (`kind`), and where
/// in it (`off`). Items sort by all three, so everything of one object is
/// together and a file's blocks are in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub obj: u64,
    pub kind: u8,
    pub off: u64,
}

impl Key {
    pub const LEN: usize = 17;
    pub const MIN: Key = Key { obj: 0, kind: 0, off: 0 };

    pub const fn new(obj: u64, kind: u8, off: u64) -> Key {
        Key { obj, kind, off }
    }

    /// Big-endian, so encoded keys compare as bytes the way keys do.
    pub fn encode(&self) -> [u8; Key::LEN] {
        let mut b = [0u8; Key::LEN];
        b[..8].copy_from_slice(&self.obj.to_be_bytes());
        b[8] = self.kind;
        b[9..].copy_from_slice(&self.off.to_be_bytes());
        b
    }

    /// The key encoded at `at` of a block.
    fn at(b: &[u8; BLOCK], at: usize) -> Key {
        let k: &[u8; Key::LEN] = b[at..at + Key::LEN].try_into().unwrap_or(&[0; Key::LEN]);
        let w = |i: usize| u64::from_be_bytes([k[i], k[i + 1], k[i + 2], k[i + 3], k[i + 4], k[i + 5], k[i + 6], k[i + 7]]);
        Key { obj: w(0), kind: k[8], off: w(9) }
    }

    pub fn decode(b: &[u8]) -> Key {
        let w = |at: usize| u64::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3], b[at + 4], b[at + 5], b[at + 6], b[at + 7]]);
        Key { obj: w(0), kind: b[8], off: w(9) }
    }
}

/// The longest value an item may have.
pub const MAX_VAL: usize = 1024;

const KIND_LEAF: u8 = 1;
const KIND_INNER: u8 = 2;
const HDR: usize = 8;
const SLOT: usize = Key::LEN + 4;

/// A leaf: `n` slots (key, where its value starts, how long it is) growing
/// up from the header, the values growing down from the end.
///
/// | offset | field |
/// | --- | --- |
/// | 0 | 1 |
/// | 2 | u16 n |
/// | 4 | u16 heap: where the lowest value starts |
/// | 8 | slots: key (17), u16 offset, u16 length |
pub struct Leaf {
    buf: Box<[u8; BLOCK]>,
    /// Bytes of values in use (the heap may have holes where values were).
    live: usize,
}

fn rd16(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes([b[at], b[at + 1]]) as usize
}

fn wr16(b: &mut [u8], at: usize, v: usize) {
    b[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
}

impl Leaf {
    /// Bytes items may take in a leaf: their slots and their values.
    pub const ROOM: usize = BLOCK - HDR;

    pub fn new() -> Leaf {
        let mut buf = crate::zeroed();
        buf[0] = KIND_LEAF;
        wr16(&mut buf[..], 4, BLOCK);
        Leaf { buf, live: 0 }
    }

    fn parse(buf: Box<[u8; BLOCK]>) -> Result<Leaf, Error> {
        let n = rd16(&buf[..], 2);
        let heap = rd16(&buf[..], 4);
        let slots_end = HDR + n * SLOT;
        if slots_end > BLOCK || heap < slots_end || heap > BLOCK {
            return Err(Error::Corrupt);
        }
        let mut live = 0;
        for i in 0..n {
            let at = HDR + i * SLOT;
            let off = rd16(&buf[..], at + Key::LEN);
            let len = rd16(&buf[..], at + Key::LEN + 2);
            if len > MAX_VAL || off < heap || off + len > BLOCK {
                return Err(Error::Corrupt);
            }
            if i > 0 && buf[at - SLOT..at - SLOT + Key::LEN] >= buf[at..at + Key::LEN] {
                return Err(Error::Corrupt);
            }
            live += len;
        }
        // Values that overlap could not be told from values that do not,
        // except that together they claim more than the page has.
        if slots_end + live > BLOCK {
            return Err(Error::Corrupt);
        }
        Ok(Leaf { buf, live })
    }

    pub fn len(&self) -> usize {
        rd16(&self.buf[..], 2)
    }

    fn heap(&self) -> usize {
        rd16(&self.buf[..], 4)
    }

    /// Bytes its items take: what decides whether two leaves fit in one.
    pub fn used(&self) -> usize {
        self.len() * SLOT + self.live
    }

    pub fn key(&self, i: usize) -> Key {
        Key::decode(&self.buf[HDR + i * SLOT..])
    }

    pub fn val(&self, i: usize) -> &[u8] {
        let at = HDR + i * SLOT + Key::LEN;
        let off = rd16(&self.buf[..], at);
        &self.buf[off..off + rd16(&self.buf[..], at + 2)]
    }

    /// `Ok(i)`: item `i` has `key`. `Err(i)`: none has, and it would be
    /// item `i`.
    #[inline]
    pub fn search(&self, key: &Key) -> Result<usize, usize> {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            let at = HDR + mid * SLOT;
            // As integers: the bytes compare the same way (`Key::encode`),
            // one word at a time instead of a byte.
            match Key::at(&self.buf, at).cmp(key) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => return Ok(mid),
            }
        }
        Err(lo)
    }

    /// Move the values together at the end of the page without heap allocation.
    #[cold]
    #[inline(never)]
    fn compact(&mut self) {
        let mut fresh = [0u8; BLOCK];
        let n = self.len();
        let mut heap = BLOCK;
        for i in 0..n {
            let at = HDR + i * SLOT;
            let val = self.val(i);
            heap -= val.len();
            fresh[heap..heap + val.len()].copy_from_slice(val);
            fresh[at..at + Key::LEN].copy_from_slice(&self.buf[at..at + Key::LEN]);
            wr16(&mut fresh[..], at + Key::LEN, heap);
            wr16(&mut fresh[..], at + Key::LEN + 2, val.len());
        }
        fresh[0] = KIND_LEAF;
        wr16(&mut fresh[..], 2, n);
        wr16(&mut fresh[..], 4, heap);
        self.buf.copy_from_slice(&fresh);
    }

    /// Make `key` item `i` with value `val`; `false` (and nothing changed)
    /// when the leaf has no room.
    #[inline]
    pub fn insert(&mut self, i: usize, key: &Key, val: &[u8]) -> bool {
        debug_assert!(val.len() <= MAX_VAL);
        let n = self.len();
        if self.used() + SLOT + val.len() > Leaf::ROOM {
            return false;
        }
        if self.heap() - (HDR + n * SLOT) < SLOT + val.len() {
            self.compact();
        }
        let heap = self.heap() - val.len();
        self.buf[heap..heap + val.len()].copy_from_slice(val);
        let at = HDR + i * SLOT;
        self.buf.copy_within(at..HDR + n * SLOT, at + SLOT);
        self.buf[at..at + Key::LEN].copy_from_slice(&key.encode());
        wr16(&mut self.buf[..], at + Key::LEN, heap);
        wr16(&mut self.buf[..], at + Key::LEN + 2, val.len());
        wr16(&mut self.buf[..], 2, n + 1);
        wr16(&mut self.buf[..], 4, heap);
        self.live += val.len();
        true
    }

    #[inline]
    pub fn remove(&mut self, i: usize) {
        let n = self.len();
        let at = HDR + i * SLOT;
        let off = rd16(&self.buf[..], at + Key::LEN);
        let len = rd16(&self.buf[..], at + Key::LEN + 2);
        self.buf.copy_within(at + SLOT..HDR + n * SLOT, at);
        wr16(&mut self.buf[..], 2, n - 1);
        self.live -= len;
        if n == 1 {
            wr16(&mut self.buf[..], 4, BLOCK);
        } else if off == self.heap() {
            // Reclaim tail-of-heap immediately (common for create->rename->unlink),
            // avoiding periodic full-page compaction.
            wr16(&mut self.buf[..], 4, off + len);
        }
    }

    /// Give item `i` the value `val`; `false` when it does not fit (the
    /// item is then gone: the caller splits and inserts it).
    #[inline]
    pub fn replace(&mut self, i: usize, val: &[u8]) -> bool {
        let at = HDR + i * SLOT + Key::LEN;
        if rd16(&self.buf[..], at + 2) == val.len() {
            let off = rd16(&self.buf[..], at);
            self.buf[off..off + val.len()].copy_from_slice(val);
            return true;
        }
        let key = self.key(i);
        self.remove(i);
        self.insert(i, &key, val)
    }

    /// Move every item of `right` (all greater than this leaf's) here. The
    /// caller has checked they fit.
    pub fn absorb(&mut self, right: &Leaf) {
        for i in 0..right.len() {
            let ok = self.insert(self.len(), &right.key(i), right.val(i));
            debug_assert!(ok);
        }
    }

    /// Split in two with `key` = `val` added: this leaf keeps the lower
    /// half by bytes, the upper half is returned. Either half has room for
    /// more: an item is at most a quarter of a page.
    pub fn split_with(&mut self, key: &Key, val: &[u8]) -> Leaf {
        let at = match self.search(key) {
            Ok(i) => {
                self.remove(i);
                i
            }
            Err(i) => i,
        };
        let n = self.len();
        let total = self.used() + SLOT + val.len();
        let mut left = Leaf::new();
        let mut right = Leaf::new();
        let mut put = |k: &Key, v: &[u8]| {
            let into = if left.used() * 2 < total { &mut left } else { &mut right };
            let ok = into.insert(into.len(), k, v);
            debug_assert!(ok);
        };
        for i in 0..at {
            put(&self.key(i), self.val(i));
        }
        put(key, val);
        for i in at..n {
            put(&self.key(i), self.val(i));
        }
        *self = left;
        right
    }

    /// The page as it goes to disk.
    pub fn bytes(&self) -> &[u8; BLOCK] {
        &self.buf
    }
}

/// An inner node: `kids[i]` holds every key from `keys[i]` up to
/// `keys[i + 1]`; the first holds everything below `keys[1]`, whatever
/// `keys[0]` says.
///
/// On disk: 2, then `u16 n` at 2, then from 8 `n` times a key (17) and a
/// pointer (28).
pub struct Inner {
    pub keys: Vec<Key>,
    pub kids: Vec<Child>,
}

/// A node's child: on disk, or changed since the last checkpoint and in
/// memory only (an index into the tree's own table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Child {
    Disk(Ptr),
    Mem(u32),
}

impl Inner {
    /// Most children a node has.
    pub const MAX: usize = (BLOCK - HDR) / (Key::LEN + Ptr::LEN);

    fn parse(buf: &[u8; BLOCK]) -> Result<Inner, Error> {
        let n = rd16(buf, 2);
        if n == 0 || n > Inner::MAX {
            return Err(Error::Corrupt);
        }
        let mut keys = Vec::with_capacity(n + 1);
        let mut kids = Vec::with_capacity(n + 1);
        for i in 0..n {
            let at = HDR + i * (Key::LEN + Ptr::LEN);
            let key = Key::decode(&buf[at..]);
            let ptr = Ptr::decode(&buf[at + Key::LEN..]);
            if ptr.is_null() || keys.last().is_some_and(|last| *last >= key) {
                return Err(Error::Corrupt);
            }
            keys.push(key);
            kids.push(Child::Disk(ptr));
        }
        Ok(Inner { keys, kids })
    }

    /// The page as it goes to disk. Every child is on disk by then.
    pub fn encode(&self) -> Box<[u8; BLOCK]> {
        let mut buf = crate::zeroed();
        buf[0] = KIND_INNER;
        wr16(&mut buf[..], 2, self.keys.len());
        for (i, (key, kid)) in self.keys.iter().zip(&self.kids).enumerate() {
            let at = HDR + i * (Key::LEN + Ptr::LEN);
            buf[at..at + Key::LEN].copy_from_slice(&key.encode());
            match kid {
                Child::Disk(ptr) => ptr.encode(&mut buf[at + Key::LEN..]),
                Child::Mem(_) => unreachable!("a node is written after its children"),
            }
        }
        buf
    }

    /// Which child holds `key`.
    pub fn child_for(&self, key: &Key) -> usize {
        self.keys[1..].partition_point(|k| k <= key)
    }
}

pub enum Node {
    Leaf(Leaf),
    Inner(Inner),
}

impl Node {
    pub fn parse(buf: Box<[u8; BLOCK]>) -> Result<Node, Error> {
        match buf[0] {
            KIND_LEAF => Ok(Node::Leaf(Leaf::parse(buf)?)),
            KIND_INNER => Ok(Node::Inner(Inner::parse(&buf)?)),
            _ => Err(Error::Corrupt),
        }
    }
}
