#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_crypto::blake2s::Blake2s;

const MAGIC: &[u8; 12] = b"SILICA PKG\0\0";
const VERSION: u32 = 1;
pub const MAX: usize = 1 << 20;
pub const FILES: usize = 1 << 14;
pub const DIGEST: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    Format,
    Name,
    Order,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'a> {
    pub path: &'a str,
    pub size: u64,
    pub digest: &'a [u8; DIGEST],
}

const PATH: usize = 1024;
pub const DEPTH: usize = PATH / 2;

#[derive(Clone, Debug)]
pub struct Manifest<B> {
    bytes: B,
    name: usize,
    files: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node<'a> {
    File(usize, File<'a>),
    Dir(Dir),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dir {
    pub first: u32,
    pub depth: u16,
}

impl Dir {
    pub const ROOT: Dir = Dir { first: 0, depth: 0 };
}

pub fn digest(bytes: &[u8]) -> [u8; DIGEST] {
    Blake2s::new().update(bytes).finish()
}

fn prefix(path: &str, depth: u16) -> Option<&str> {
    let mut end = 0;
    for _ in 0..depth {
        end += path[end..].find('/')? + 1;
    }
    Some(&path[..end])
}

impl<B: AsRef<[u8]>> Manifest<B> {
    pub fn parse(held: B) -> Result<Manifest<B>, Invalid> {
        let bytes = held.as_ref();
        if bytes.len() > MAX || bytes.len() < 22 || bytes[..12] != *MAGIC || bytes[12..16] != VERSION.to_le_bytes() {
            return Err(Invalid::Format);
        }
        let count = u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes")) as usize;
        if !(1..=FILES).contains(&count) {
            return Err(Invalid::Format);
        }
        let mut at = 20;
        let text = |at: &mut usize, most: usize| -> Result<&str, Invalid> {
            let len = usize::from(u16::from_le_bytes(bytes.get(*at..*at + 2).ok_or(Invalid::Format)?.try_into().expect("2 bytes")));
            let s = bytes.get(*at + 2..*at + 2 + len).ok_or(Invalid::Format)?;
            *at += 2 + len;
            if len == 0 || len > most {
                return Err(Invalid::Name);
            }
            core::str::from_utf8(s).map_err(|_| Invalid::Name)
        };
        let name = text(&mut at, 64)?.len();
        if !bytes[22..22 + name].iter().all(|b| b.is_ascii_graphic()) {
            return Err(Invalid::Name);
        }
        let mut files = Vec::with_capacity(count);
        let mut before: Option<&str> = None;
        for _ in 0..count {
            files.push(at as u32);
            let path = text(&mut at, PATH)?;
            if !path.split('/').all(|name| silica_fs::valid_name(name).is_ok()) {
                return Err(Invalid::Name);
            }
            if let Some(b) = before
                && (!less(b, path) || path.strip_prefix(b).is_some_and(|rest| rest.starts_with('/')))
            {
                return Err(Invalid::Order);
            }
            before = Some(path);
            at = at.checked_add(8 + DIGEST).filter(|end| *end <= bytes.len()).ok_or(Invalid::Format)?;
        }
        if at != bytes.len() {
            return Err(Invalid::Format);
        }
        Ok(Manifest { bytes: held, name, files })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.bytes.as_ref()[22..22 + self.name]).expect("checked")
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn id(&self) -> [u8; DIGEST] {
        digest(self.bytes.as_ref())
    }

    pub fn file(&self, i: usize) -> Option<File<'_>> {
        let (at, bytes) = (*self.files.get(i)? as usize, self.bytes.as_ref());
        let path = self.path(at);
        let end = at + 2 + path.len();
        Some(File {
            path,
            size: u64::from_le_bytes(bytes[end..end + 8].try_into().expect("checked")),
            digest: bytes[end + 8..end + 8 + DIGEST].try_into().expect("checked"),
        })
    }

    pub fn files(&self) -> impl Iterator<Item = File<'_>> + '_ {
        (0..self.len()).filter_map(|i| self.file(i))
    }

    pub fn bytes(&self) -> u64 {
        self.files().fold(0u64, |sum, f| sum.saturating_add(f.size))
    }

    fn prefix_of(&self, dir: Dir) -> Option<&str> {
        let p = prefix(self.file(dir.first as usize)?.path, dir.depth)?;
        let earlier = dir.first.checked_sub(1).and_then(|i| self.file(i as usize));
        (!earlier.is_some_and(|f| f.path.starts_with(p))).then_some(p)
    }

    pub fn has(&self, dir: Dir) -> bool {
        self.prefix_of(dir).is_some()
    }

    pub fn next(&self, dir: Dir, from: u32) -> Option<(&str, Node<'_>, u32)> {
        let p = self.prefix_of(dir)?;
        let i = from.max(dir.first);
        let f = self.file(i as usize).filter(|f| f.path.starts_with(p))?;
        let rest = &f.path[p.len()..];
        match rest.find('/') {
            None => Some((rest, Node::File(i as usize, f), i + 1)),
            Some(end) => {
                let under = &f.path[..p.len() + end + 1];
                let after = self.first_not(i, |path| path.starts_with(under));
                Some((&rest[..end], Node::Dir(Dir { first: i, depth: dir.depth + 1 }), after))
            }
        }
    }

    pub fn lookup(&self, dir: Dir, name: &str) -> Option<Node<'_>> {
        let p = self.prefix_of(dir)?;
        let before = |path: &str| less_bytes(path.bytes(), p.bytes().chain(name.bytes()));
        let (n, node, _) = self.next(dir, self.first_not(dir.first, before))?;
        (n == name).then_some(node)
    }

    fn first_not(&self, from: u32, so: impl Fn(&str) -> bool) -> u32 {
        let rest = self.files.get(from as usize..).unwrap_or(&[]);
        from + rest.partition_point(|at| so(self.path(*at as usize))) as u32
    }

    fn path(&self, at: usize) -> &str {
        let bytes = self.bytes.as_ref();
        let len = usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().expect("checked")));
        core::str::from_utf8(&bytes[at + 2..at + 2 + len]).expect("checked")
    }
}

pub fn length(bytes: &[u8]) -> Option<usize> {
    let count = u32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?) as usize;
    let text = |at: usize| Some(at + 2 + usize::from(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?)));
    let mut at = text(20)?;
    for _ in 0..count.min(FILES) {
        at = text(at)? + 8 + DIGEST;
    }
    (at <= bytes.len()).then_some(at)
}

fn less(a: &str, b: &str) -> bool {
    less_bytes(a.bytes(), b.bytes())
}

fn less_bytes(a: impl Iterator<Item = u8>, b: impl Iterator<Item = u8>) -> bool {
    let key = |c: u8| if c == b'/' { 0 } else { c };
    a.map(key).lt(b.map(key))
}

pub fn build(name: &str, files: &[(&str, u64, [u8; DIGEST])]) -> Result<Vec<u8>, Invalid> {
    let mut sorted: Vec<&(&str, u64, [u8; DIGEST])> = files.iter().collect();
    sorted.sort_by(|a, b| {
        if less(a.0, b.0) {
            core::cmp::Ordering::Less
        } else if less(b.0, a.0) {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        }
    });
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    let text = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&(s.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    };
    text(&mut out, name);
    for (path, size, digest) in sorted {
        text(&mut out, path);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(digest);
    }
    Manifest::parse(&out[..])?;
    Ok(out)
}

pub mod app;
pub mod pack;

#[cfg(test)]
mod tests;
