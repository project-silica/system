//! The copy-on-write B+tree every item of the volume lives in.
//!
//! A node that changes is never written where it was: it moves into memory
//! ([`Child::Mem`]), its old block is noted as free once the next
//! checkpoint is durable, and so do its ancestors up to the root. A
//! checkpoint ([`Tree::flush`]) writes the nodes in memory to new blocks,
//! children first, each parent holding its children's tags: the root's
//! pointer in the superblock then answers for every byte of the tree.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use crate::crypt::{Dev, Ptr};
use crate::node::{Child, Inner, Key, Leaf, Node};
use crate::{Disk, Error};

/// More levels than any tree this code grows has (a level multiplies what
/// the tree holds by 45 at least); a tree read from disk that is deeper is
/// refused rather than followed.
const MAX_DEPTH: usize = 12;

pub struct Tree {
    root: Child,
    /// Nodes changed since the last checkpoint.
    mem: Vec<Option<Node>>,
    vacant: Vec<u32>,
    dirty: usize,
    /// Nodes as they are on disk, by address, with the pointer each was
    /// verified against.
    cache: BTreeMap<u64, (Ptr, Node)>,
    order: VecDeque<u64>,
    cache_max: usize,
    /// Levels, as of the last descent that reached a leaf.
    depth: usize,
}

impl Tree {
    /// An empty tree: one leaf, in memory.
    pub fn new(cache_max: usize) -> Tree {
        let mut t = Tree::at(Ptr::NULL, cache_max);
        t.root = Child::Mem(t.adopt(Node::Leaf(Leaf::new())));
        t
    }

    /// The tree whose root `root` points at.
    pub fn at(root: Ptr, cache_max: usize) -> Tree {
        Tree {
            root: Child::Disk(root),
            mem: Vec::new(),
            vacant: Vec::new(),
            dirty: 0,
            cache: BTreeMap::new(),
            order: VecDeque::new(),
            cache_max: cache_max.max(MAX_DEPTH * 4),
            depth: 1,
        }
    }

    /// Nodes in memory: the blocks the next checkpoint needs.
    pub fn dirty(&self) -> usize {
        self.dirty
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Evict cached clean tree nodes down to `target` entries (e.g. under memory pressure).
    pub fn trim_clean(&mut self, target: usize) {
        while self.order.len() > target {
            if let Some(old) = self.order.pop_front() {
                self.cache.remove(&old);
            }
        }
    }

    /// Number of cached clean tree nodes.
    pub fn cached_nodes(&self) -> usize {
        self.cache.len()
    }

    fn adopt(&mut self, node: Node) -> u32 {
        self.dirty += 1;
        match self.vacant.pop() {
            Some(id) => {
                self.mem[id as usize] = Some(node);
                id
            }
            None => {
                self.mem.push(Some(node));
                self.mem.len() as u32 - 1
            }
        }
    }

    fn take(&mut self, id: u32) -> Node {
        self.mem[id as usize].take().expect("a node in memory is where its parent says")
    }

    fn drop_mem(&mut self, id: u32) {
        self.mem[id as usize] = None;
        self.vacant.push(id);
        self.dirty -= 1;
    }

    fn load<D: Disk>(&mut self, dev: &mut Dev<D>, ptr: &Ptr) -> Result<(), Error> {
        if self.cache.get(&ptr.addr).is_some_and(|(p, _)| p == ptr) {
            return Ok(());
        }
        let node = Node::parse(dev.read(ptr)?)?;
        while self.order.len() >= self.cache_max {
            if let Some(old) = self.order.pop_front() {
                self.cache.remove(&old);
            }
        }
        if self.cache.insert(ptr.addr, (*ptr, node)).is_none() {
            self.order.push_back(ptr.addr);
        }
        Ok(())
    }

    fn node<D: Disk>(&mut self, dev: &mut Dev<D>, at: Child) -> Result<&Node, Error> {
        match at {
            Child::Mem(id) => Ok(self.mem[id as usize].as_ref().expect("a node in memory is where its parent says")),
            Child::Disk(ptr) => {
                self.load(dev, &ptr)?;
                Ok(&self.cache[&ptr.addr].1)
            }
        }
    }

    /// Bring the node at `at` into memory to be changed; its block, if it
    /// had one, is free once the next checkpoint is durable.
    fn own<D: Disk>(&mut self, dev: &mut Dev<D>, freed: &mut Vec<u64>, at: Child) -> Result<u32, Error> {
        match at {
            Child::Mem(id) => Ok(id),
            Child::Disk(ptr) => {
                self.load(dev, &ptr)?;
                let (_, node) = self.cache.remove(&ptr.addr).expect("just loaded");
                freed.push(ptr.addr);
                Ok(self.adopt(node))
            }
        }
    }

    /// Call `f` with the value of `key`, if it has one.
    pub fn get<D: Disk, R>(&mut self, dev: &mut Dev<D>, key: &Key, f: impl FnOnce(&[u8]) -> R) -> Result<Option<R>, Error> {
        self.get_from(dev, self.root, key, f)
    }

    fn get_from<D: Disk, R>(&mut self, dev: &mut Dev<D>, mut at: Child, key: &Key, f: impl FnOnce(&[u8]) -> R) -> Result<Option<R>, Error> {
        for depth in 1..=MAX_DEPTH {
            match self.node(dev, at)? {
                Node::Leaf(leaf) => {
                    let r = leaf.search(key).ok().map(|i| f(leaf.val(i)));
                    self.depth = depth;
                    return Ok(r);
                }
                Node::Inner(inner) => at = inner.kids[inner.child_for(key)],
            }
        }
        Err(Error::Corrupt)
    }

    /// The first item at or after `key`.
    pub fn seek<D: Disk>(&mut self, dev: &mut Dev<D>, key: &Key) -> Result<Option<(Key, Vec<u8>)>, Error> {
        self.seek_in(dev, self.root, key, 1, &|leaf, i| (leaf.key(i), leaf.val(i).to_vec()))
    }

    /// The key of the first item at or after `key`.
    pub fn seek_key<D: Disk>(&mut self, dev: &mut Dev<D>, key: &Key) -> Result<Option<Key>, Error> {
        self.seek_in(dev, self.root, key, 1, &|leaf, i| leaf.key(i))
    }

    /// The last item at or before `key`, transformed by `take`.
    pub fn seek_le<D: Disk, T>(&mut self, dev: &mut Dev<D>, key: &Key, take: impl Fn(&Key, &[u8]) -> T) -> Result<Option<T>, Error> {
        self.seek_le_in(dev, self.root, key, 1, &take)
    }

    fn seek_le_in<D: Disk, T>(
        &mut self,
        dev: &mut Dev<D>,
        at: Child,
        key: &Key,
        depth: usize,
        take: &impl Fn(&Key, &[u8]) -> T,
    ) -> Result<Option<T>, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        let first = match self.node(dev, at)? {
            Node::Leaf(leaf) => {
                let idx = match leaf.search(key) {
                    Ok(i) => Some(i),
                    Err(i) => i.checked_sub(1),
                };
                return Ok(idx.map(|i| take(&leaf.key(i), leaf.val(i))));
            }
            Node::Inner(inner) => inner.child_for(key),
        };
        for i in (0..=first).rev() {
            let kid = match self.node(dev, at)? {
                Node::Inner(inner) => inner.kids[i],
                Node::Leaf(_) => return Err(Error::Corrupt),
            };
            if let Some(found) = self.seek_le_in(dev, kid, key, depth + 1, take)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn seek_in<D: Disk, T>(
        &mut self,
        dev: &mut Dev<D>,
        at: Child,
        key: &Key,
        depth: usize,
        take: &impl Fn(&Leaf, usize) -> T,
    ) -> Result<Option<T>, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        let (first, kids) = match self.node(dev, at)? {
            Node::Leaf(leaf) => {
                let i = leaf.search(key).unwrap_or_else(|i| i);
                return Ok((i < leaf.len()).then(|| take(leaf, i)));
            }
            Node::Inner(inner) => (inner.child_for(key), inner.kids.len()),
        };
        // The child that would hold `key` may hold nothing that high; the
        // next one's first item is then the answer.
        for i in first..kids {
            let kid = match self.node(dev, at)? {
                Node::Inner(inner) => inner.kids[i],
                Node::Leaf(_) => return Err(Error::Corrupt),
            };
            if let Some(found) = self.seek_in(dev, kid, key, depth + 1, take)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Give `key` the value `val`.
    pub fn put<D: Disk>(&mut self, dev: &mut Dev<D>, freed: &mut Vec<u64>, key: &Key, val: &[u8]) -> Result<(), Error> {
        let id = self.own(dev, freed, self.root)?;
        self.root = Child::Mem(id);
        if let Some((sep, right)) = self.put_in(dev, freed, id, key, val, 1)? {
            let root = Inner { keys: vec![Key::MIN, sep], kids: vec![Child::Mem(id), Child::Mem(right)] };
            self.root = Child::Mem(self.adopt(Node::Inner(root)));
        }
        Ok(())
    }

    /// Returns the node split off to the right, and its lowest key.
    fn put_in<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        freed: &mut Vec<u64>,
        id: u32,
        key: &Key,
        val: &[u8],
        depth: usize,
    ) -> Result<Option<(Key, u32)>, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        if let Some(Node::Leaf(leaf)) = self.mem[id as usize].as_mut() {
            let fits = match leaf.search(key) {
                Ok(i) => leaf.replace(i, val),
                Err(i) => leaf.insert(i, key, val),
            };
            if fits {
                return Ok(None);
            }
        }
        let mut node = self.take(id);
        let r = self.put_node(dev, freed, &mut node, key, val, depth);
        self.mem[id as usize] = Some(node);
        r
    }

    fn put_node<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        freed: &mut Vec<u64>,
        node: &mut Node,
        key: &Key,
        val: &[u8],
        depth: usize,
    ) -> Result<Option<(Key, u32)>, Error> {
        match node {
            Node::Leaf(leaf) => {
                let fits = match leaf.search(key) {
                    Ok(i) => leaf.replace(i, val),
                    Err(i) => leaf.insert(i, key, val),
                };
                if fits {
                    return Ok(None);
                }
                let right = leaf.split_with(key, val);
                let sep = right.key(0);
                Ok(Some((sep, self.adopt(Node::Leaf(right)))))
            }
            Node::Inner(inner) => {
                let i = inner.child_for(key);
                let kid = self.own(dev, freed, inner.kids[i])?;
                inner.kids[i] = Child::Mem(kid);
                if let Some((sep, right)) = self.put_in(dev, freed, kid, key, val, depth + 1)? {
                    inner.keys.insert(i + 1, sep);
                    inner.kids.insert(i + 1, Child::Mem(right));
                }
                if inner.keys.len() <= Inner::MAX {
                    return Ok(None);
                }
                let mid = inner.keys.len() / 2;
                let right = Inner { keys: inner.keys.split_off(mid), kids: inner.kids.split_off(mid) };
                let sep = right.keys[0];
                Ok(Some((sep, self.adopt(Node::Inner(right)))))
            }
        }
    }

    /// Remove `key`. `false`: it had no value (and nothing changed).
    pub fn del<D: Disk>(&mut self, dev: &mut Dev<D>, freed: &mut Vec<u64>, key: &Key) -> Result<bool, Error> {
        if matches!(self.root, Child::Disk(_)) && self.get(dev, key, |_| ())?.is_none() {
            return Ok(false);
        }
        let id = self.own(dev, freed, self.root)?;
        self.root = Child::Mem(id);
        let removed = self.del_in(dev, freed, id, key, 1)?;
        if !removed {
            return Ok(false);
        }
        // A root with one child is a level nothing needs.
        while let Child::Mem(id) = self.root {
            match self.mem[id as usize].as_ref() {
                Some(Node::Inner(inner)) if inner.kids.is_empty() => {
                    self.mem[id as usize] = Some(Node::Leaf(Leaf::new()));
                    break;
                }
                Some(Node::Inner(inner)) if inner.kids.len() == 1 => {
                    self.root = inner.kids[0];
                    self.drop_mem(id);
                }
                _ => break,
            }
        }
        Ok(true)
    }

    fn del_in<D: Disk>(&mut self, dev: &mut Dev<D>, freed: &mut Vec<u64>, id: u32, key: &Key, depth: usize) -> Result<bool, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        if let Some(Node::Leaf(leaf)) = self.mem[id as usize].as_mut() {
            return if let Ok(i) = leaf.search(key) {
                leaf.remove(i);
                Ok(true)
            } else {
                Ok(false)
            };
        }
        let mut node = self.take(id);
        let r = self.del_node(dev, freed, &mut node, key, depth);
        self.mem[id as usize] = Some(node);
        r
    }

    /// How full a node in memory is, of 256.
    fn fill(&self, id: u32) -> usize {
        match self.mem[id as usize].as_ref() {
            Some(Node::Leaf(leaf)) => leaf.used() * 256 / Leaf::ROOM,
            Some(Node::Inner(inner)) => inner.keys.len() * 256 / Inner::MAX,
            None => 256,
        }
    }

    fn del_node<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        freed: &mut Vec<u64>,
        node: &mut Node,
        key: &Key,
        depth: usize,
    ) -> Result<bool, Error> {
        let inner = match node {
            Node::Leaf(leaf) => {
                return if let Ok(i) = leaf.search(key) {
                    leaf.remove(i);
                    Ok(true)
                } else {
                    Ok(false)
                };
            }
            Node::Inner(inner) => inner,
        };
        let i = inner.child_for(key);
        if matches!(inner.kids[i], Child::Disk(_)) && self.get_from(dev, inner.kids[i], key, |_| ())?.is_none() {
            return Ok(false);
        }
        let kid = self.own(dev, freed, inner.kids[i])?;
        inner.kids[i] = Child::Mem(kid);
        if !self.del_in(dev, freed, kid, key, depth + 1)? {
            return Ok(false);
        }
        // A child left a quarter full joins a neighbour when the two fit
        // in one node, so what is deleted gives its blocks back; a child
        // left empty with no neighbour to join goes on its own.
        if self.fill(kid) >= 64 {
            return Ok(true);
        }
        let n = inner.kids.len();
        for (left, right) in [(i, i + 1), (i.wrapping_sub(1), i)] {
            if right >= n || left >= n {
                continue;
            }
            if !self.fit(dev, inner.kids[left], inner.kids[right])? {
                continue;
            }
            let l = self.own(dev, freed, inner.kids[left])?;
            let r = self.own(dev, freed, inner.kids[right])?;
            let from = self.take(r);
            match (self.mem[l as usize].as_mut(), from) {
                (Some(Node::Leaf(a)), Node::Leaf(b)) => a.absorb(&b),
                (Some(Node::Inner(a)), Node::Inner(mut b)) => {
                    a.keys.append(&mut b.keys);
                    a.kids.append(&mut b.kids);
                }
                _ => return Err(Error::Corrupt),
            }
            self.vacant.push(r);
            self.dirty -= 1;
            inner.kids[left] = Child::Mem(l);
            inner.keys.remove(right);
            inner.kids.remove(right);
            return Ok(true);
        }
        let empty = match self.mem[kid as usize].as_ref() {
            Some(Node::Leaf(leaf)) => leaf.len() == 0,
            Some(Node::Inner(inner)) => inner.kids.is_empty(),
            None => false,
        };
        if empty && (n > 1 || depth > 1) {
            self.drop_mem(kid);
            inner.keys.remove(i);
            inner.kids.remove(i);
        }
        Ok(true)
    }

    /// Whether the nodes at `a` and `b` fit in one.
    fn fit<D: Disk>(&mut self, dev: &mut Dev<D>, a: Child, b: Child) -> Result<bool, Error> {
        let size = |n: &Node| match n {
            Node::Leaf(leaf) => (true, leaf.used(), Leaf::ROOM),
            Node::Inner(inner) => (false, inner.keys.len(), Inner::MAX),
        };
        let (a_leaf, a_used, room) = size(self.node(dev, a)?);
        let (b_leaf, b_used, _) = size(self.node(dev, b)?);
        if a_leaf != b_leaf {
            return Err(Error::Corrupt);
        }
        Ok(a_used + b_used <= room)
    }

    /// Write every node in memory to a block `alloc` gives, children
    /// before parents, and return the root's pointer.
    pub fn flush<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        txg: u64,
        alloc: &mut dyn FnMut(&mut Dev<D>) -> Result<u64, Error>,
    ) -> Result<Ptr, Error> {
        let ptr = self.flush_at(dev, txg, alloc, self.root)?;
        self.root = Child::Disk(ptr);
        Ok(ptr)
    }

    fn flush_at<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        txg: u64,
        alloc: &mut dyn FnMut(&mut Dev<D>) -> Result<u64, Error>,
        at: Child,
    ) -> Result<Ptr, Error> {
        let id = match at {
            Child::Disk(ptr) => return Ok(ptr),
            Child::Mem(id) => id,
        };
        let mut node = self.take(id);
        // A node that could not be written stays in memory, where its
        // parent says it is: the tree can still be read.
        let written = self.write_node(dev, txg, alloc, &mut node);
        let (addr, ptr) = match written {
            Ok(at) => at,
            Err(e) => {
                self.mem[id as usize] = Some(node);
                return Err(e);
            }
        };
        self.vacant.push(id);
        self.dirty -= 1;
        while self.order.len() >= self.cache_max {
            if let Some(old) = self.order.pop_front() {
                self.cache.remove(&old);
            }
        }
        if self.cache.insert(addr, (ptr, node)).is_none() {
            self.order.push_back(addr);
        }
        Ok(ptr)
    }
}

impl Tree {
    fn write_node<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        txg: u64,
        alloc: &mut dyn FnMut(&mut Dev<D>) -> Result<u64, Error>,
        node: &mut Node,
    ) -> Result<(u64, Ptr), Error> {
        let mut page = match node {
            Node::Leaf(leaf) => alloc::boxed::Box::new(*leaf.bytes()),
            Node::Inner(inner) => {
                for i in 0..inner.kids.len() {
                    inner.kids[i] = Child::Disk(self.flush_at(dev, txg, alloc, inner.kids[i])?);
                }
                inner.encode()
            }
        };
        let addr = alloc(dev)?;
        Ok((addr, dev.write(addr, txg, &mut page)?))
    }
}

/// What [`Tree::walk`] passes: a node's block, or an item.
pub enum Visit<'a> {
    Block(u64),
    Item(Key, &'a [u8]),
}

impl Tree {
    /// Visit every node on disk and every item, in key order.
    pub fn walk<D: Disk>(&mut self, dev: &mut Dev<D>, f: &mut dyn FnMut(Visit) -> Result<(), Error>) -> Result<(), Error> {
        self.walk_at(dev, f, self.root, 1)
    }

    fn walk_at<D: Disk>(
        &mut self,
        dev: &mut Dev<D>,
        f: &mut dyn FnMut(Visit) -> Result<(), Error>,
        at: Child,
        depth: usize,
    ) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        if let Child::Disk(ptr) = at {
            f(Visit::Block(ptr.addr))?;
        }
        let kids = match self.node(dev, at)? {
            Node::Leaf(leaf) => {
                for i in 0..leaf.len() {
                    f(Visit::Item(leaf.key(i), leaf.val(i)))?;
                }
                return Ok(());
            }
            Node::Inner(inner) => inner.kids.clone(),
        };
        for kid in kids {
            self.walk_at(dev, f, kid, depth + 1)?;
        }
        Ok(())
    }
}
