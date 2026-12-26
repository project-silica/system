#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Arguments;
use silica_crypto::blake2s::Blake2s;
use silica_formats::pkgsig;
use silica_pkg::pack::{PackReader, Span, parse_pack};
use silica_pkg::{DIGEST, Dir as Node, Manifest, Node as Held};
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::pkg::store::{self, Error};

pub const OWN: u64 = 1 << 63;
pub const OWN_FILE: u64 = 1 << 62;
pub const MOVE: usize = 1 << 20;

const TAG_SHIFT: u32 = 24;
const FIRST_SHIFT: u32 = 10;
const _: () = assert!(silica_pkg::FILES <= 1 << (TAG_SHIFT - FIRST_SHIFT) && silica_pkg::DEPTH < 1 << FIRST_SHIFT);
const KEPT_BYTES: usize = 2 << 20;
const KEPT: usize = 64;
const PIECE: usize = 1 << 16;
const PAGE: usize = 24;
const NEW: &str = "new";

pub type Id = [u8; DIGEST];
pub type Keys = [u8; pkgsig::KEYS];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    NotFound,
    NoSpace,
    Io,
}

impl From<Fault> for Error {
    fn from(f: Fault) -> Error {
        if f == Fault::NoSpace { Error::NoSpace } else { Error::Io }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Place {
    Bundles,
    Blobs,
}

pub trait Volume {
    type File;
    fn names(&mut self, place: Place) -> Result<Vec<String>, Fault>;
    fn open(&mut self, place: Place, name: &str) -> Result<Self::File, Fault>;
    fn size(&mut self, file: &mut Self::File) -> Result<u64, Fault>;
    fn read(&mut self, file: &mut Self::File, at: u64, len: usize, each: &mut dyn FnMut(&[u8])) -> Result<usize, Fault>;
    fn create(&mut self, place: Place, name: &str) -> Result<Self::File, Fault>;
    fn write(&mut self, file: &mut Self::File, at: u64, bytes: &[u8]) -> Result<(), Fault>;
    fn unlink(&mut self, place: Place, name: &str) -> Result<(), Fault>;
    fn rename(&mut self, place: Place, from: &str, to: &str) -> Result<(), Fault>;
    fn sync(&mut self, place: Place) -> Result<(), Fault>;
    fn tell(&mut self, line: Arguments);
}

pub struct SystemBundle {
    id: Id,
    manifest: Manifest<Vec<u8>>,
    files: Vec<Span>,
}

struct Bundle {
    id: Id,
    name: String,
    files: u32,
    bytes: u64,
    manifest: usize,
}

impl Bundle {
    fn of(id: Id, m: &Manifest<Vec<u8>>) -> Bundle {
        Bundle { id, name: String::from(m.name()), files: m.len() as u32, bytes: m.bytes(), manifest: m.as_bytes().len() }
    }
}

struct View {
    id: Id,
    used: u64,
    manifest: Option<Manifest<Vec<u8>>>,
}

struct Import<F> {
    manifest: Manifest<Vec<u8>>,
    file: Option<(u32, F, u64, Blake2s)>,
}

pub enum Found {
    SystemFile(u64),
    Blob(String),
    Dir(u64),
}

pub struct Store<V: Volume, P> {
    pub volume: V,
    pub pack: Option<P>,
    system: Vec<SystemBundle>,
    keys: Vec<Keys>,
    bundles: Option<Vec<Bundle>>,
    unread: Vec<Id>,
    views: Vec<View>,
    used: u64,
    import: Option<Import<V::File>>,
}

pub fn hex(d: &Id) -> String {
    let mut s = String::with_capacity(2 * DIGEST);
    for b in d {
        for n in [b >> 4, b & 15] {
            s.push(char::from(b"0123456789abcdef"[usize::from(n)]));
        }
    }
    s
}

pub fn unhex(s: &str) -> Option<Id> {
    let b = s.as_bytes();
    if b.len() != 2 * DIGEST {
        return None;
    }
    let mut d = [0u8; DIGEST];
    for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
        let n = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        d[i] = n(pair[0])? << 4 | n(pair[1])?;
    }
    Some(d)
}

pub fn dir_id(node: Node) -> u64 {
    OWN >> 1 | u64::from(node.first) << 16 | u64::from(node.depth)
}

fn tag(id: &Id) -> u64 {
    u64::from_le_bytes(*id.first_chunk().expect("a digest is longer")) & ((1 << (63 - TAG_SHIFT)) - 1)
}

fn signed(keys: &[Keys], id: &Id, signature: &[u8; pkgsig::LEN]) -> bool {
    keys.iter().fold(false, |any, k| any | pkgsig::verify(k, id, signature))
}

fn whole<P: PackReader>(pack: &P, manifest: &Manifest<Vec<u8>>, files: &[Span]) -> bool {
    let mut piece = vec![0u8; PIECE];
    manifest.len() == files.len()
        && manifest.files().zip(files).all(|(f, span)| {
            if span.len as u64 != f.size {
                return false;
            }
            let (mut hash, mut done) = (Blake2s::new(), 0);
            while done < span.len {
                let n = piece.len().min(span.len - done);
                if !pack.read_at(span.offset.saturating_add(done), &mut piece[..n]) {
                    return false;
                }
                hash.update(&piece[..n]);
                done += n;
            }
            hash.finish() == *f.digest
        })
}

pub fn system_bundles<P: PackReader>(pack: &P, keys: &[Keys], tell: &mut dyn FnMut(Arguments)) -> Vec<SystemBundle> {
    let Ok(entries) = parse_pack(pack) else {
        tell(format_args!("pkgstore: syspkgs failed structural parse; refusing all system bundles"));
        return Vec::new();
    };
    let mut verified = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut bytes = vec![0u8; entry.manifest.len];
        if !pack.read_at(entry.manifest.offset, &mut bytes) {
            continue;
        }
        let id = silica_pkg::digest(&bytes);
        if !signed(keys, &id, &entry.sig) {
            tell(format_args!("pkgstore: refusing unsigned system bundle {}", hex(&id)));
            continue;
        }
        let Ok(manifest) = Manifest::parse(bytes) else {
            tell(format_args!("pkgstore: refusing malformed system bundle {}", hex(&id)));
            continue;
        };
        if !whole(pack, &manifest, &entry.files) {
            tell(format_args!("pkgstore: refusing corrupt system bundle {}", manifest.name()));
            continue;
        }
        verified.push(SystemBundle { id, manifest, files: entry.files });
    }
    if !verified.is_empty() {
        tell(format_args!("pkgstore: verified {} signed system bundles", verified.len()));
    }
    verified
}

impl<V: Volume, P: PackReader> Store<V, P> {
    pub fn new(volume: V, keys: Vec<Keys>, pack: Option<P>, system: Vec<SystemBundle>) -> Self {
        Store { volume, pack, system, keys, bundles: None, unread: Vec::new(), views: Vec::new(), used: 0, import: None }
    }

    fn manifest(&mut self, id: &Id) -> Result<Manifest<Vec<u8>>, Error> {
        if let Some(sb) = self.system.iter().find(|b| b.id == *id) {
            return Ok(sb.manifest.clone());
        }
        let mut f = match self.volume.open(Place::Bundles, &hex(id)) {
            Err(Fault::NotFound) => return Err(Error::NotFound),
            f => f?,
        };
        let size = self.volume.size(&mut f)? as usize;
        if size > silica_pkg::MAX {
            return Err(Error::Corrupt);
        }
        let mut all = Vec::with_capacity(size);
        while all.len() < size {
            let (at, n) = (all.len() as u64, MOVE.min(size - all.len()));
            let got = self.volume.read(&mut f, at, n, &mut |b| all.extend_from_slice(b))?;
            if got == 0 || got > n {
                return Err(Error::Io);
            }
        }
        let m = Manifest::parse(all).map_err(|_| Error::Corrupt)?;
        if m.id() != *id { Err(Error::Corrupt) } else { Ok(m) }
    }

    fn system_index(&self, id: &Id) -> Option<usize> {
        self.system.iter().position(|b| b.id == *id)
    }

    fn bundles(&mut self) -> Result<&mut Vec<Bundle>, Error> {
        if self.bundles.is_none() {
            self.unread = self.volume.names(Place::Bundles)?.iter().filter_map(|name| unhex(name)).collect();
            self.bundles = Some(Vec::new());
            let found = self.read_unread().len();
            for id in &self.unread {
                self.volume.tell(format_args!("pkgstore: bundle {} is left out until its manifest can be read", hex(id)));
            }
            self.volume.tell(format_args!("pkgstore: {found} bundles"));
        }
        self.bundles.as_mut().ok_or(Error::Io)
    }

    fn read_unread(&mut self) -> &mut Vec<Bundle> {
        for id in core::mem::take(&mut self.unread) {
            match self.manifest(&id) {
                Ok(m) => self.bundles.get_or_insert_default().push(Bundle::of(id, &m)),
                Err(Error::NotFound) => {}
                Err(Error::Corrupt) => {
                    self.volume.tell(format_args!("pkgstore: bundle {} is left out: its manifest is not what it was", hex(&id)));
                }
                Err(_) => self.unread.push(id),
            }
        }
        self.bundles.get_or_insert_default()
    }

    fn all_bundles(&mut self) -> Result<&mut Vec<Bundle>, Error> {
        self.bundles()?;
        Ok(self.read_unread())
    }

    fn known(&mut self, id: &[u8]) -> Result<Id, Error> {
        let id: Id = id.try_into().map_err(|_| Error::NotFound)?;
        if self.system_index(&id).is_some() {
            return Ok(id);
        }
        let listed = |all: &mut Vec<Bundle>| all.iter().any(|b| b.id == id);
        if self.bundles().is_ok_and(listed) || self.all_bundles().is_ok_and(listed) { Ok(id) } else { Err(Error::NotFound) }
    }

    fn view(&mut self, id: &Id) -> Result<usize, Error> {
        self.used += 1;
        if let Some(i) = self.views.iter().position(|v| v.id == *id && v.manifest.is_some()) {
            self.views[i].used = self.used;
            return Ok(i);
        }
        let needs = match self.system_index(id) {
            Some(i) => self.system[i].manifest.as_bytes().len(),
            None => self.bundles()?.iter().find(|b| b.id == *id).ok_or(Error::NotFound)?.manifest,
        };
        let size = |v: &View| v.manifest.as_ref().map_or(0, |m| m.as_bytes().len());
        loop {
            let kept: usize = self.views.iter().map(size).sum();
            let full = self.views.len() >= KEPT && self.views.iter().all(|v| v.manifest.is_some());
            if kept + needs <= KEPT_BYTES && !full {
                break;
            }
            let Some(oldest) = self.views.iter_mut().filter(|v| v.manifest.is_some()).min_by_key(|v| v.used) else { break };
            oldest.manifest = None;
        }
        let m = self.manifest(id)?;
        let i = match self.views.iter().position(|v| v.manifest.is_none()) {
            Some(i) => i,
            None => {
                self.views.push(View { id: *id, used: 0, manifest: None });
                self.views.len() - 1
            }
        };
        let v = &mut self.views[i];
        (v.id, v.used, v.manifest) = (*id, self.used, Some(m));
        Ok(i)
    }

    pub fn badge(&self, i: usize, node: Node) -> u64 {
        OWN | tag(&self.views[i].id) << TAG_SHIFT | u64::from(node.first) << FIRST_SHIFT | u64::from(node.depth)
    }

    pub fn named(&mut self, badge: u64) -> Option<(usize, Node)> {
        let field = |from: u32, to: u32| badge >> from & ((1 << (to - from)) - 1);
        let node = Node { first: field(FIRST_SHIFT, TAG_SHIFT) as u32, depth: field(0, FIRST_SHIFT) as u16 };
        let of = field(TAG_SHIFT, 63);
        let id = match self.system.iter().find(|b| tag(&b.id) == of) {
            Some(b) => b.id,
            None => {
                if !self.bundles().ok()?.iter().any(|b| tag(&b.id) == of) {
                    self.read_unread();
                }
                let mut ids = self.bundles().ok()?.iter().map(|b| b.id).filter(|id| tag(id) == of);
                let (Some(id), None) = (ids.next(), ids.next()) else { return None };
                id
            }
        };
        let i = self.view(&id).ok()?;
        self.views[i].manifest.as_ref()?.has(node).then_some((i, node))
    }

    pub fn system_file(&self, badge: u64) -> Option<(usize, usize, Span)> {
        let (bundle, file) = (((badge >> 32) & 0xFFFF) as usize, (badge & 0xFFFF_FFFF) as usize);
        Some((bundle, file, *self.system.get(bundle)?.files.get(file)?))
    }

    pub fn find(&self, (i, node): (usize, Node), name: &str) -> Result<Found, DirError> {
        let view = &self.views[i];
        match view.manifest.as_ref().and_then(|m| m.lookup(node, name)) {
            Some(Held::Dir(d)) => Ok(Found::Dir(self.badge(i, d))),
            Some(Held::File(file, f)) => match self.system_index(&view.id) {
                Some(bundle) if bundle > 0xFFFF => Err(DirError::NoRoom),
                Some(bundle) => Ok(Found::SystemFile(OWN_FILE | (bundle as u64) << 32 | file as u64)),
                None => Ok(Found::Blob(hex(f.digest))),
            },
            None => Err(DirError::NotFound),
        }
    }

    pub fn entries(&self, (i, node): (usize, Node), cursor: u64) -> Result<(Vec<dir::DirEntry<'_>>, u64), DirError> {
        let m = self.views[i].manifest.as_ref().ok_or(DirError::NotFound)?;
        let (mut page, mut cursor, mut room) = (Vec::new(), (cursor as u32).saturating_sub(1), 2400usize);
        let mut next = 0;
        while let Some((name, held, after)) = m.next(node, cursor) {
            if room < name.len() + 28 {
                next = u64::from(cursor) + 1;
                break;
            }
            room -= name.len() + 28;
            page.push(match held {
                Held::File(n, f) => dir::DirEntry { name, id: n as u64 + 1, kind: dir::EntryKind::File, size: f.size },
                Held::Dir(d) => dir::DirEntry { name, id: dir_id(d), kind: dir::EntryKind::Directory, size: 0 },
            });
            cursor = after;
        }
        Ok((page, next))
    }

    pub fn list(&mut self, from: u32) -> Result<(Vec<store::Bundle<'_>>, u32), Error> {
        if let Err(e) = self.all_bundles()
            && self.system.is_empty()
        {
            return Err(e);
        }
        let system = self.system.iter().map(|b| store::Bundle {
            id: &b.id,
            name: b.manifest.name(),
            files: b.manifest.len() as u32,
            bytes: b.manifest.bytes(),
        });
        let own = self.bundles.iter().flatten().filter(|b| self.system_index(&b.id).is_none());
        let mut all: Vec<_> =
            system.chain(own.map(|b| store::Bundle { id: &b.id, name: &b.name, files: b.files, bytes: b.bytes })).collect();
        let from = (from as usize).min(all.len());
        let end = (from + PAGE).min(all.len());
        let next = if end < all.len() { end as u32 } else { 0 };
        all.truncate(end);
        all.drain(..from);
        Ok((all, next))
    }

    pub fn open(&mut self, id: &[u8]) -> Result<u64, Error> {
        let id = self.known(id)?;
        let i = self.view(&id)?;
        Ok(self.badge(i, Node::ROOT))
    }

    pub fn verify(&mut self, id: &[u8]) -> Result<(), Error> {
        let id = self.known(id)?;
        if let Some(b) = self.system_index(&id).map(|i| &self.system[i]) {
            let pack = self.pack.as_ref().ok_or(Error::Corrupt)?;
            return if whole(pack, &b.manifest, &b.files) { Ok(()) } else { Err(Error::Corrupt) };
        }
        let m = self.manifest(&id)?;
        for f in m.files() {
            let mut blob = match self.volume.open(Place::Blobs, &hex(f.digest)) {
                Err(Fault::NotFound) => return Err(Error::Corrupt),
                blob => blob?,
            };
            let (mut hash, mut done) = (Blake2s::new(), 0u64);
            loop {
                let got = self.volume.read(&mut blob, done, MOVE, &mut |b| {
                    hash.update(b);
                })?;
                if got == 0 || got > MOVE {
                    break;
                }
                done += got as u64;
            }
            if done != f.size || hash.finish() != *f.digest {
                self.volume.tell(format_args!("ERROR: pkgstore: bundle {}: {} is not what its manifest names", hex(&id), f.path));
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }

    pub fn forget_import(&mut self) {
        self.import = None;
    }

    pub fn begin(&mut self, bytes: Vec<u8>, signature: &[u8; pkgsig::LEN]) -> Result<Id, Error> {
        self.import = None;
        let id = silica_pkg::digest(&bytes);
        if !signed(&self.keys, &id, signature) {
            return Err(Error::Unsigned);
        }
        let manifest = Manifest::parse(bytes).map_err(|_| Error::Invalid)?;
        self.import = Some(Import { manifest, file: None });
        Ok(id)
    }

    pub fn need(&mut self, from: u32) -> Result<(u32, bool), Error> {
        let import = self.import.as_ref().ok_or(Error::NotReady)?;
        let count = import.manifest.len() as u32;
        for index in from..count {
            let digest = import.manifest.file(index as usize).ok_or(Error::NotReady)?.digest;
            match self.volume.open(Place::Blobs, &hex(digest)) {
                Err(Fault::NotFound) => return Ok((index, true)),
                blob => blob?,
            };
        }
        Ok((count, false))
    }

    pub fn put(&mut self, index: u32, bytes: &[u8], last: bool) -> Result<(), Error> {
        let import = self.import.as_mut().ok_or(Error::NotReady)?;
        let f = import.manifest.file(index as usize).ok_or(Error::Invalid)?;
        let (size, digest) = (f.size, *f.digest);
        if !matches!(&import.file, Some((i, ..)) if *i == index) {
            let _ = self.volume.unlink(Place::Blobs, NEW);
            import.file = Some((index, self.volume.create(Place::Blobs, NEW)?, 0, Blake2s::new()));
        }
        let Some((_, f, written, hash)) = import.file.as_mut() else { return Err(Error::NotReady) };
        if *written + bytes.len() as u64 > size {
            import.file = None;
            return Err(Error::WrongFile);
        }
        self.volume.write(f, *written, bytes)?;
        hash.update(bytes);
        *written += bytes.len() as u64;
        if !last {
            return Ok(());
        }
        let whole = *written == size && hash.clone().finish() == digest;
        import.file = None;
        if !whole {
            let _ = self.volume.unlink(Place::Blobs, NEW);
            return Err(Error::WrongFile);
        }
        Ok(self.volume.rename(Place::Blobs, NEW, &hex(&digest))?)
    }

    pub fn commit(&mut self) -> Result<Id, Error> {
        if self.need(0)?.1 {
            return Err(Error::NotReady);
        }
        self.all_bundles()?;
        let import = self.import.take().ok_or(Error::NotReady)?;
        let id = import.manifest.id();
        self.volume.sync(Place::Blobs)?;
        let _ = self.volume.unlink(Place::Bundles, NEW);
        let mut f = self.volume.create(Place::Bundles, NEW)?;
        self.volume.write(&mut f, 0, import.manifest.as_bytes())?;
        self.unread.retain(|u| *u != id);
        if !self.bundles()?.iter().any(|b| b.id == id) {
            self.unread.push(id);
        }
        self.volume.rename(Place::Bundles, NEW, &hex(&id))?;
        self.volume.sync(Place::Bundles)?;
        let b = Bundle::of(id, &import.manifest);
        self.volume.tell(format_args!("pkgstore: bundle {} ({}): {} files, {} bytes", hex(&id), b.name, b.files, b.bytes));
        if self.unread.pop_if(|u| *u == id).is_some() {
            self.bundles()?.push(b);
        }
        Ok(id)
    }

    pub fn remove(&mut self, id: &[u8]) -> Result<(), Error> {
        let id = self.known(id)?;
        if self.system_index(&id).is_some() {
            return Err(Error::Protected);
        }
        match self.volume.unlink(Place::Bundles, &hex(&id)) {
            Err(Fault::NotFound) => {}
            gone => gone?,
        }
        self.volume.sync(Place::Bundles)?;
        self.bundles()?.retain(|b| b.id != id);
        for v in self.views.iter_mut().filter(|v| v.id == id) {
            v.manifest = None;
        }
        self.volume.tell(format_args!("pkgstore: bundle {} removed", hex(&id)));
        Ok(())
    }

    fn named_blobs(&mut self) -> Result<BTreeSet<Id>, Error> {
        let ids: Vec<Id> = self.all_bundles()?.iter().map(|b| b.id).collect();
        if !self.unread.is_empty() {
            return Err(Error::Io);
        }
        let mut named = BTreeSet::new();
        for id in ids {
            let m = self.manifest(&id)?;
            named.extend(m.files().map(|f| *f.digest));
        }
        if let Some(import) = &self.import {
            named.extend(import.manifest.files().map(|f| *f.digest));
        }
        Ok(named)
    }

    pub fn collect(&mut self) -> Result<(u32, u64), Error> {
        let named = self.named_blobs()?;
        let (mut files, mut bytes) = (0, 0);
        for name in self.volume.names(Place::Blobs)? {
            if unhex(&name).is_some_and(|d| named.contains(&d)) || name == NEW && self.import.is_some() {
                continue;
            }
            if let Ok(mut f) = self.volume.open(Place::Blobs, &name) {
                bytes += self.volume.size(&mut f).unwrap_or(0);
            }
            self.volume.unlink(Place::Blobs, &name)?;
            files += 1;
        }
        self.volume.sync(Place::Blobs)?;
        self.volume.tell(format_args!("pkgstore: {files} files that no bundle names freed ({bytes} bytes)"));
        Ok((files, bytes))
    }

    pub fn trust(&mut self, id: &[u8]) -> Result<bool, Error> {
        let id = self.known(id)?;
        Ok(self.system_index(&id).is_some())
    }
}

#[cfg(test)]
mod tests;
