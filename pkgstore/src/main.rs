//! The package store (`silica.pkg.Store`): immutable bundles, kept on the
//! machine's volume by what they hold.
//!
//! # On the volume
//!
//! Under `pkg` in the volume's root: `bundles/<identity>` is a bundle's
//! manifest, `blobs/<digest>` a file's bytes (identities and digests as 64
//! hexadecimal digits). A file two bundles name is there once. A bundle
//! exists when its manifest is there, which is written last, after every
//! file it names was written and synced: at whatever write the power
//! goes, the volume holds whole bundles and, at worst, files nothing
//! names, which `collect` frees.
//!
//! # What is trusted
//!
//! A bundle is taken in only when its manifest is signed by one of the
//! machine's keys (`pkg.keys`: Ed25519 and ML-DSA-87, both), and each file
//! only when its bytes hash to what that manifest says. What is hashed is
//! this service's own copy of what the client put, and that copy is what
//! is written: a client that changes its frame while it is read changes
//! nothing. The manifest is hostile input until parsed (`silica-pkg`),
//! and its paths are never the volume's: a file is stored under its
//! digest, so no path in a manifest leads anywhere.
//!
//! # A bundle's directories
//!
//! `open` returns a capability to this service's endpoint whose badge
//! names a bundle and a directory of its manifest; it is served as
//! `silica.fs.Directory` with the `read` scope alone, from the manifest in
//! memory. `open_file` through it returns the filesystem service's own
//! capability to the file's bytes, to read: the store is on the way to a
//! file, never on the way of its bytes. The manifests of the bundles
//! opened last are kept (1 MiB of them); a root whose manifest made room
//! for another names nothing and is opened again.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_crypto::blake2s::Blake2s;
use silica_formats::pkgsig;
use silica_fs_serve::windows::{self, Windows};
use silica_idl_rt::{Array, CallError, Caller, CapList, Header, Status, encode_error_reply, status_reply};
use silica_pkg::pack::{PackReader, Span, parse_pack};
use silica_pkg::{DIGEST, Dir as Node, Manifest, Node as Held};
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file::{self, Error as FileError};
use silica_protocols::pkg::store::{self, Error};
use silica_protocols::scope;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot, serve};
use silica_rt::mem::{Lent, Memory, Object, SharedMemory};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

/// Grants: the service's endpoint, the volume's root, user keys, system keys, system bundle pack.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const ROOT: Cap = Cap(slots::FIRST_GRANT + 1);
const KEYS: u64 = slots::FIRST_GRANT + 2;
const SYSTEM_KEYS: u64 = slots::FIRST_GRANT + 3;
const SYSPKGS: u64 = slots::FIRST_GRANT + 4;

type DirClient = dir::Client<Channel, Handle>;
type FileClient = file::Client<Channel, Handle>;

/// The memory file data moves through: 1 MiB, this service's own.
const BITS: u8 = 20;
const MOVE: usize = 1 << BITS;
/// The manifests kept of the bundles used last, in bytes and in number: read
/// again when a directory of another is called.
const KEPT_BYTES: usize = 2 << 20;
const KEPT: usize = 64;
const READ: u32 = scope::FS_READ as u32;
const ALL: u32 = 0x0f;

/// A bundle directory's badge: bit 63, then the start of the bundle's identity
/// ([`tag`], 39 bits), the directory's first file (14) and its depth (10). It
/// names the bundle, not where its manifest is kept, so it is good for as long
/// as the bundle is there, this service's own restarts included.
const OWN: u64 = 1 << 63;
const TAG_SHIFT: u32 = 24;
const FIRST_SHIFT: u32 = 10;
const _: () = assert!(silica_pkg::FILES <= 1 << (TAG_SHIFT - FIRST_SHIFT) && silica_pkg::DEPTH < 1 << FIRST_SHIFT);

/// What a badge has of the bundle `id`.
fn tag(id: &[u8; DIGEST]) -> u64 {
    u64::from_le_bytes(*id.first_chunk().expect("a digest is longer")) & ((1 << (63 - TAG_SHIFT)) - 1)
}

/// A read-only file capability inside a verified boot-archive system bundle:
/// bit 62, then system bundle index (16 bits) and file index (32 bits).
const OWN_FILE: u64 = 1 << 62;

/// A cryptographically verified system bundle from the boot archive (`syspkgs`,
/// verified under `system.keys`).
struct SystemBundle {
    id: [u8; DIGEST],
    manifest: Manifest<Vec<u8>>,
    files: Vec<Span>,
}

struct LentReader<'a>(&'a Lent);

impl PackReader for LentReader<'_> {
    fn len(&self) -> usize {
        self.0.region().len()
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else { return false };
        if end > self.0.region().len() {
            return false;
        }
        self.0.region().read_bytes(offset, dst);
        true
    }
}

fn hex(d: &[u8; DIGEST]) -> String {
    let mut s = String::with_capacity(2 * DIGEST);
    for b in d {
        for n in [b >> 4, b & 15] {
            s.push(char::from(b"0123456789abcdef"[usize::from(n)]));
        }
    }
    s
}

fn unhex(s: &str) -> Option<[u8; DIGEST]> {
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

/// The volume's answer, as the store's caller sees it.
fn vol<E>(e: CallError<E>) -> Error
where
    E: Into<VolError>,
{
    match e {
        CallError::Error(e) => match e.into() {
            VolError::NoSpace => Error::NoSpace,
            VolError::Other => Error::Io,
        },
        _ => Error::Io,
    }
}

enum VolError {
    NoSpace,
    Other,
}

impl From<DirError> for VolError {
    fn from(e: DirError) -> VolError {
        if e == DirError::NoSpace { VolError::NoSpace } else { VolError::Other }
    }
}

impl From<file::Error> for VolError {
    fn from(e: file::Error) -> VolError {
        if e == file::Error::NoSpace { VolError::NoSpace } else { VolError::Other }
    }
}

/// A bundle, as `list` says it.
struct Bundle {
    id: [u8; DIGEST],
    name: String,
    files: u32,
    bytes: u64,
    /// The manifest's length.
    manifest: usize,
}

impl Bundle {
    fn of(id: [u8; DIGEST], m: &Manifest<Vec<u8>>) -> Bundle {
        Bundle { id, name: String::from(m.name()), files: m.len() as u32, bytes: m.bytes(), manifest: m.as_bytes().len() }
    }
}

/// A manifest kept for its bundle's directories.
struct View {
    id: [u8; DIGEST],
    used: u64,
    manifest: Option<Manifest<Vec<u8>>>,
}

/// A bundle being taken in.
struct Import {
    manifest: Manifest<Vec<u8>>,
    /// The file being put: its index, what was written of it, its hash so
    /// far.
    file: Option<(u32, FileClient, u64, Blake2s)>,
}

struct Store {
    root: DirClient,
    /// `pkg/bundles` and `pkg/blobs`, once the volume is there.
    dirs: Option<(DirClient, DirClient)>,
    /// The volume bundles, read from the volume once.
    bundles: Option<Vec<Bundle>>,
    /// Boot-archive system bundles verified under `system.keys`.
    syspkgs_frame: Option<Lent>,
    system_bundles: Vec<SystemBundle>,
    keys: Vec<[u8; pkgsig::KEYS]>,
    memory: Memory,
    alive_note: Object,
    /// Files of the system bundles, for who maps them.
    windows: Windows<SharedMemory>,
    views: Vec<View>,
    used: u64,
    import: Option<Import>,
    /// The directory the call being answered is to, when it is to one.
    at: Option<(usize, Node)>,
    /// The system-bundle file the call being answered is to, when it is to one.
    at_file: Option<(usize, usize)>,
    /// Badge of the current top-level `silica.pkg.Store` caller.
    caller: u64,
    /// Registered `Store::watch` notification handles `(caller_id, note)` (max 16).
    watchers: Vec<(u64, Handle)>,
    buf: Vec<u8>,
}

/// A capability of this program's, lent: a copy that what receives it keeps.
fn lend(cap: Cap, rights: Rights) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

impl Store {
    /// `pkg/bundles` and `pkg/blobs`, made if the volume has none.
    fn dirs(&mut self) -> Result<&mut (DirClient, DirClient), Error> {
        if self.dirs.is_none() {
            let sub = |d: &mut DirClient, name: &str| -> Result<DirClient, Error> {
                let h = match d.open_dir(name, ALL) {
                    Ok(r) => r.dir,
                    Err(CallError::Error(DirError::NotFound)) => d.create_dir(name).map_err(vol)?.dir,
                    Err(e) => return Err(vol(e)),
                };
                Ok(DirClient::from(Channel::owned(h)))
            };
            let mut pkg = sub(&mut self.root, "pkg")?;
            self.dirs = Some((sub(&mut pkg, "bundles")?, sub(&mut pkg, "blobs")?));
        }
        self.dirs.as_mut().ok_or(Error::Io)
    }

    /// The whole of file `name` of `d`, if it is at most `most` bytes.
    fn read(&mut self, bundles: bool, name: &str, most: usize) -> Result<Vec<u8>, Error> {
        let frame = self.memory.frame();
        self.dirs()?;
        let (b, l) = self.dirs.as_mut().ok_or(Error::Io)?;
        let d = if bundles { b } else { l };
        let mut f = match d.open_file(name, READ) {
            Ok(r) => FileClient::from(Channel::owned(r.file)),
            Err(CallError::Error(DirError::NotFound)) => return Err(Error::NotFound),
            Err(e) => return Err(vol(e)),
        };
        let size = f.stat().map_err(vol)?.stat.size as usize;
        if size > most {
            return Err(Error::Corrupt);
        }
        let mut all = vec![0u8; size];
        let mut done = 0;
        while done < size {
            let n = MOVE.min(size - done);
            let lent = lend(frame, Rights(Rights::READ.0 | Rights::WRITE.0)).ok_or(Error::Io)?;
            let got = f.read_frame(done as u64, lent, 0, n as u32).map_err(vol)?.read as usize;
            if got == 0 || got > n {
                return Err(Error::Io);
            }
            self.memory.shared().read_bytes(0, &mut all[done..done + got]);
            done += got;
        }
        Ok(all)
    }

    /// The names in `pkg/bundles` or `pkg/blobs`.
    fn names(&mut self, bundles: bool) -> Result<Vec<String>, Error> {
        self.dirs()?;
        let (b, l) = self.dirs.as_mut().ok_or(Error::Io)?;
        let d = if bundles { b } else { l };
        let (mut all, mut cursor) = (Vec::new(), 0);
        loop {
            let page = d.entries(cursor).map_err(vol)?;
            all.extend(page.entries.iter().map(|e| String::from(e.name)));
            if page.next == 0 {
                return Ok(all);
            }
            cursor = page.next;
        }
    }

    /// The manifest of bundle `id`, from a verified system bundle or from the volume.
    fn manifest(&mut self, id: &[u8; DIGEST]) -> Result<Manifest<Vec<u8>>, Error> {
        if let Some(sb) = self.system_bundles.iter().find(|b| b.id == *id) {
            return Ok(sb.manifest.clone());
        }
        let bytes = self.read(true, &hex(id), silica_pkg::MAX)?;
        let m = Manifest::parse(bytes).map_err(|_| Error::Corrupt)?;
        if m.id() != *id { Err(Error::Corrupt) } else { Ok(m) }
    }

    fn system_index(&self, id: &[u8; DIGEST]) -> Option<usize> {
        self.system_bundles.iter().position(|b| b.id == *id)
    }

    fn bundles(&mut self) -> Result<&mut Vec<Bundle>, Error> {
        if self.bundles.is_none() {
            let mut all = Vec::new();
            for name in self.names(true)? {
                let Some(id) = unhex(&name) else { continue };
                match self.manifest(&id) {
                    Ok(m) => all.push(Bundle::of(id, &m)),
                    Err(e) => println!("pkgstore: bundle {name} is left out: its manifest cannot be read ({e:?})"),
                }
            }
            println!("pkgstore: {} bundles", all.len());
            self.bundles = Some(all);
        }
        self.bundles.as_mut().ok_or(Error::Io)
    }

    fn known(&mut self, id: &[u8]) -> Result<[u8; DIGEST], Error> {
        let id: [u8; DIGEST] = id.try_into().map_err(|_| Error::NotFound)?;
        if self.system_index(&id).is_some() {
            return Ok(id);
        }
        if self.bundles().is_ok_and(|all| all.iter().any(|b| b.id == id)) { Ok(id) } else { Err(Error::NotFound) }
    }

    /// The place bundle `id`'s manifest is kept in, read into one if it
    /// is in none; those used longest ago make room.
    fn view(&mut self, id: &[u8; DIGEST]) -> Result<usize, Error> {
        self.used += 1;
        if let Some(i) = self.views.iter().position(|v| v.id == *id && v.manifest.is_some()) {
            self.views[i].used = self.used;
            return Ok(i);
        }
        let needs = match self.system_index(id) {
            Some(i) => self.system_bundles[i].manifest.as_bytes().len(),
            None => self.bundles()?.iter().find(|b| b.id == *id).ok_or(Error::NotFound)?.manifest,
        };
        // Room is made first: this one and those kept are never both held
        // beyond the bound.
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

    /// A capability to directory `node` of the manifest kept in place `i`.
    fn mint(&self, i: usize, node: Node) -> Handle {
        let badge = OWN | tag(&self.views[i].id) << TAG_SHIFT | u64::from(node.first) << FIRST_SHIFT | u64::from(node.depth);
        Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge)
    }

    /// The directory `badge` names, and the place its manifest is kept in, if
    /// the bundle is there. Two bundles on the volume whose identities start
    /// the same (one would have to be made so) are neither of them named.
    fn named(&mut self, badge: u64) -> Option<(usize, Node)> {
        let field = |from: u32, to: u32| badge >> from & ((1 << (to - from)) - 1);
        let node = Node { first: field(FIRST_SHIFT, TAG_SHIFT) as u32, depth: field(0, FIRST_SHIFT) as u16 };
        let of = field(TAG_SHIFT, 63);
        let id = match self.system_bundles.iter().find(|b| tag(&b.id) == of) {
            Some(b) => b.id,
            None => {
                let mut ids = self.bundles().ok()?.iter().map(|b| b.id).filter(|id| tag(id) == of);
                let (Some(id), None) = (ids.next(), ids.next()) else { return None };
                id
            }
        };
        let i = self.view(&id).ok()?;
        self.views[i].manifest.as_ref()?.has(node).then_some((i, node))
    }

    fn blob_exists(&mut self, digest: &[u8; DIGEST]) -> Result<bool, Error> {
        match self.dirs()?.1.open_file(&hex(digest), READ) {
            Ok(_) => Ok(true),
            Err(CallError::Error(DirError::NotFound)) => Ok(false),
            Err(e) => Err(vol(e)),
        }
    }

    /// Write `self.buf` as file `name` of `pkg/bundles` or `pkg/blobs`,
    /// whole or not at all: under another name first.
    fn write_new(&mut self, bundles: bool, name: &str) -> Result<(), Error> {
        let frame = self.memory.frame();
        let data = core::mem::take(&mut self.buf);
        self.dirs()?;
        let (b, l) = self.dirs.as_mut().ok_or(Error::Io)?;
        let d = if bundles { b } else { l };
        let _ = d.unlink("new");
        let mut f = FileClient::from(Channel::owned(d.create_file("new").map_err(vol)?.file));
        let mut done = 0;
        while done < data.len() {
            let n = MOVE.min(data.len() - done);
            self.memory.shared().write_bytes(0, &data[done..done + n]);
            let lent = lend(frame, Rights::READ).ok_or(Error::Io)?;
            let w = f.write_frame(done as u64, lent, 0, n as u32).map_err(vol)?.written as usize;
            if w == 0 {
                return Err(Error::Io);
            }
            done += w;
        }
        d.rename("new", name).map_err(vol)?;
        d.sync().map_err(vol)?;
        Ok(())
    }

    /// A capability to read-only file `file_idx` of verified system bundle `sys_idx`.
    fn mint_sys_file(&self, sys_idx: usize, file_idx: usize) -> Option<Handle> {
        if sys_idx > 0xFFFF || file_idx > 0xFFFF_FFFF {
            return None;
        }
        let badge = OWN_FILE | (sys_idx as u64) << 32 | (file_idx as u64);
        Some(Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge))
    }

    fn named_sys_file(&self, badge: u64) -> Option<(usize, usize)> {
        let sys_idx = ((badge >> 32) & 0xFFFF) as usize;
        let file_idx = (badge & 0xFFFF_FFFF) as usize;
        let sb = self.system_bundles.get(sys_idx)?;
        (file_idx < sb.files.len()).then_some((sys_idx, file_idx))
    }

    fn answer_list(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let fail = |reply: &mut [u8], reply_caps: &mut CapList<Handle>, status| {
            status_reply(reply, reply_caps, store::ListRequest::ORDINAL, store::VERSION, status)
        };
        let Ok(req) = store::ListRequest::decode_message(request, caps) else { return fail(reply, reply_caps, Status::MalformedRequest) };
        // Populate volume bundles if a data volume is mounted; if none is mounted yet,
        // verified boot-archive system bundles are still served cleanly.
        let vol_err = if self.system_bundles.is_empty() {
            self.bundles().err()
        } else {
            let _ = self.bundles();
            None
        };
        let encoded = if let Some(e) = vol_err {
            encode_error_reply(reply, reply_caps, store::ListRequest::ORDINAL, store::VERSION, &e)
        } else {
            let mut combined: Vec<store::Bundle<'_>> =
                Vec::with_capacity(self.system_bundles.len() + self.bundles.as_ref().map_or(0, Vec::len));
            for sb in &self.system_bundles {
                combined.push(store::Bundle {
                    id: &sb.id,
                    name: sb.manifest.name(),
                    files: sb.manifest.len() as u32,
                    bytes: sb.manifest.bytes(),
                });
            }
            if let Some(vol_all) = self.bundles.as_ref() {
                for b in vol_all {
                    if self.system_index(&b.id).is_none() {
                        combined.push(store::Bundle { id: &b.id, name: &b.name, files: b.files, bytes: b.bytes });
                    }
                }
            }
            let from = (req.from as usize).min(combined.len());
            let end = (from + 24).min(combined.len());
            let page = &combined[from..end];
            let next = if end < combined.len() { end as u32 } else { 0 };
            store::ListReply { bundles: Array::new(page), next }.encode_message(reply, reply_caps)
        };
        encoded.unwrap_or_else(|_| fail(reply, reply_caps, Status::ReplyTooLarge))
    }

    fn answer_entries(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let fail = |reply: &mut [u8], reply_caps: &mut CapList<Handle>, status| {
            status_reply(reply, reply_caps, dir::EntriesRequest::ORDINAL, dir::VERSION, status)
        };
        let not_found = |reply: &mut [u8], reply_caps: &mut CapList<Handle>| {
            encode_error_reply(reply, reply_caps, dir::EntriesRequest::ORDINAL, dir::VERSION, &DirError::NotFound)
                .unwrap_or_else(|_| fail(reply, reply_caps, Status::ReplyTooLarge))
        };
        let Ok(req) = dir::EntriesRequest::decode_message(request, caps) else { return fail(reply, reply_caps, Status::MalformedRequest) };
        let Some((i, node)) = self.at else { return not_found(reply, reply_caps) };
        let Some(m) = self.views[i].manifest.as_ref() else { return not_found(reply, reply_caps) };
        // A cursor is the file to go on from, plus one (0: the start).
        let (mut page, mut cursor, mut room) = (Vec::new(), (req.cursor as u32).saturating_sub(1), 2400usize);
        let mut next = 0;
        while let Some((name, held, after)) = m.next(node, cursor) {
            if room < name.len() + 28 {
                next = u64::from(cursor) + 1;
                break;
            }
            room -= name.len() + 28;
            page.push(match held {
                Held::File(n, f) => dir::DirEntry { name, id: n as u64 + 1, kind: dir::EntryKind::File, size: f.size },
                Held::Dir(d) => dir::DirEntry {
                    name,
                    id: OWN >> 1 | u64::from(d.first) << 16 | u64::from(d.depth),
                    kind: dir::EntryKind::Directory,
                    size: 0,
                },
            });
            cursor = after;
        }
        dir::EntriesReply { entries: Array::new(&page), next }
            .encode_message(reply, reply_caps)
            .unwrap_or_else(|_| fail(reply, reply_caps, Status::ReplyTooLarge))
    }

    /// The digests every bundle names, and the one being taken in.
    fn named_blobs(&mut self) -> Result<BTreeSet<[u8; DIGEST]>, Error> {
        let ids: Vec<[u8; DIGEST]> = self.bundles()?.iter().map(|b| b.id).collect();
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
}

impl store::Server<Handle> for Store {
    fn list(&mut self, _from: u32) -> Result<store::ListReply<'_>, Error> {
        unreachable!("list is answered by Store::answer_list")
    }

    fn open(&mut self, id: &[u8]) -> Result<store::OpenReply<Handle>, Error> {
        let id = self.known(id)?;
        let i = self.view(&id)?;
        Ok(store::OpenReply { root: self.mint(i, Node::ROOT) })
    }

    fn verify(&mut self, id: &[u8]) -> Result<store::VerifyReply, Error> {
        let id = self.known(id)?;
        if let Some(sys_idx) = self.system_index(&id) {
            let Some(frame) = self.syspkgs_frame.as_ref() else { return Err(Error::Corrupt) };
            let sb = &self.system_bundles[sys_idx];
            let mut piece = vec![0u8; 1 << 16];
            for (idx, f) in sb.manifest.files().enumerate() {
                let Some(&span) = sb.files.get(idx) else { return Err(Error::Corrupt) };
                if span.len as u64 != f.size || span.offset.saturating_add(span.len) > frame.region().len() {
                    return Err(Error::Corrupt);
                }
                let mut hash = Blake2s::new();
                let mut done = 0usize;
                while done < span.len {
                    let n = piece.len().min(span.len - done);
                    frame.region().read_bytes(span.offset + done, &mut piece[..n]);
                    hash.update(&piece[..n]);
                    done += n;
                }
                if hash.finish() != *f.digest {
                    return Err(Error::Corrupt);
                }
            }
            return Ok(store::VerifyReply {});
        }
        let m = self.manifest(&id)?;
        let frame = self.memory.frame();
        for f in m.files() {
            let mut blob = match self.dirs()?.1.open_file(&hex(f.digest), READ) {
                Ok(r) => FileClient::from(Channel::owned(r.file)),
                Err(CallError::Error(DirError::NotFound)) => return Err(Error::Corrupt),
                Err(e) => return Err(vol(e)),
            };
            let (mut hash, mut done) = (Blake2s::new(), 0u64);
            let mut piece = vec![0u8; 1 << 16];
            loop {
                let lent = lend(frame, Rights(Rights::READ.0 | Rights::WRITE.0)).ok_or(Error::Io)?;
                let got = blob.read_frame(done, lent, 0, MOVE as u32).map_err(vol)?.read as usize;
                if got == 0 || got > MOVE {
                    break;
                }
                for at in (0..got).step_by(piece.len()) {
                    let n = piece.len().min(got - at);
                    self.memory.shared().read_bytes(at, &mut piece[..n]);
                    hash.update(&piece[..n]);
                }
                done += got as u64;
            }
            if done != f.size || hash.finish() != *f.digest {
                println!("ERROR: pkgstore: bundle {}: {} is not what its manifest names", hex(&id), f.path);
                return Err(Error::Corrupt);
            }
        }
        Ok(store::VerifyReply {})
    }

    fn begin(&mut self, frame: Handle, manifest: u32) -> Result<store::BeginReply<'_>, Error> {
        self.import = None;
        let len = manifest as usize;
        let slot =
            sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().filter(|s| s.ty == ObjectType::Frame).ok_or(Error::Invalid)?;
        let lent = Lent::map(frame.cap(), slot.bits, Rights::READ).map_err(|_| Error::Invalid)?;
        if len > silica_pkg::MAX || len + pkgsig::LEN > lent.region().len() {
            return Err(Error::Invalid);
        }
        // Copied out before anything is checked: what is checked is what
        // is kept, whatever the client does with its frame.
        let mut bytes = vec![0u8; len];
        let mut signature = [0u8; pkgsig::LEN];
        lent.region().read_bytes(0, &mut bytes);
        lent.region().read_bytes(len, &mut signature);
        let id = silica_pkg::digest(&bytes);
        // The signature first: a manifest nobody the machine trusts made
        // is not parsed at all.
        if !self.keys.iter().fold(false, |any, keys| any | pkgsig::verify(keys, &id, &signature)) {
            return Err(Error::Unsigned);
        }
        let manifest = Manifest::parse(bytes).map_err(|_| Error::Invalid)?;
        self.dirs()?;
        self.import = Some(Import { manifest, file: None });
        self.buf.clear();
        self.buf.extend_from_slice(&id);
        Ok(store::BeginReply { id: &self.buf })
    }

    fn need(&mut self, from: u32) -> Result<store::NeedReply, Error> {
        let count = self.import.as_ref().ok_or(Error::NotReady)?.manifest.len() as u32;
        for index in from..count {
            let digest = *self.import.as_ref().and_then(|i| i.manifest.file(index as usize)).ok_or(Error::NotReady)?.digest;
            if !self.blob_exists(&digest)? {
                return Ok(store::NeedReply { index, missing: true });
            }
        }
        Ok(store::NeedReply { index: count, missing: false })
    }

    fn put(&mut self, index: u32, frame: Handle, len: u32, last: bool) -> Result<store::PutReply, Error> {
        let len = len as usize;
        let (size, digest) = {
            let import = self.import.as_ref().ok_or(Error::NotReady)?;
            let f = import.manifest.file(index as usize).ok_or(Error::Invalid)?;
            (f.size, *f.digest)
        };
        let slot =
            sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().filter(|s| s.ty == ObjectType::Frame).ok_or(Error::Invalid)?;
        let lent = Lent::map(frame.cap(), slot.bits, Rights::READ).map_err(|_| Error::Invalid)?;
        if len > MOVE || len > lent.region().len() {
            return Err(Error::Invalid);
        }
        // This service's copy: it is what is hashed and what is written.
        self.buf.resize(len, 0);
        lent.region().read_bytes(0, &mut self.buf);
        drop(lent);
        self.memory.shared().write_bytes(0, &self.buf);
        let own = self.memory.frame();
        // The file being put goes on, or another begins.
        let going = matches!(&self.import, Some(Import { file: Some((i, ..)), .. }) if *i == index);
        if !going {
            let blobs = &mut self.dirs()?.1;
            let _ = blobs.unlink("new");
            let f = FileClient::from(Channel::owned(blobs.create_file("new").map_err(vol)?.file));
            self.import.as_mut().ok_or(Error::NotReady)?.file = Some((index, f, 0, Blake2s::new()));
        }
        let Some(Import { file: Some((_, f, written, hash)), .. }) = self.import.as_mut() else { return Err(Error::NotReady) };
        if *written + len as u64 > size {
            self.import.as_mut().ok_or(Error::NotReady)?.file = None;
            return Err(Error::WrongFile);
        }
        let mut done = 0;
        while done < len {
            let lent = lend(own, Rights::READ).ok_or(Error::Io)?;
            let w = f.write_frame(*written + done as u64, lent, done as u32, (len - done) as u32).map_err(vol)?.written as usize;
            if w == 0 {
                return Err(Error::Io);
            }
            done += w;
        }
        hash.update(&self.buf);
        *written += len as u64;
        if !last {
            return Ok(store::PutReply {});
        }
        let whole = *written == size && hash.clone().finish() == digest;
        self.import.as_mut().ok_or(Error::NotReady)?.file = None;
        let blobs = &mut self.dirs()?.1;
        if !whole {
            let _ = blobs.unlink("new");
            return Err(Error::WrongFile);
        }
        blobs.rename("new", &hex(&digest)).map_err(vol)?;
        Ok(store::PutReply {})
    }

    fn commit(&mut self) -> Result<store::CommitReply<'_>, Error> {
        if self.need(0)?.missing {
            return Err(Error::NotReady);
        }
        let import = self.import.take().ok_or(Error::NotReady)?;
        let id = import.manifest.id();
        // The files are on the device before the manifest that makes
        // them a bundle.
        self.dirs()?.1.sync().map_err(vol)?;
        self.buf.clear();
        self.buf.extend_from_slice(import.manifest.as_bytes());
        self.write_new(true, &hex(&id))?;
        let bundle = Bundle::of(id, &import.manifest);
        println!("pkgstore: bundle {} ({}): {} files, {} bytes", hex(&id), bundle.name, bundle.files, bundle.bytes);
        let all = self.bundles()?;
        if !all.iter().any(|b| b.id == id) {
            all.push(bundle);
        }
        self.buf.clear();
        self.buf.extend_from_slice(&id);
        self.notify_watchers();
        Ok(store::CommitReply { id: &self.buf })
    }

    fn remove(&mut self, id: &[u8]) -> Result<store::RemoveReply, Error> {
        let id = self.known(id)?;
        if self.system_index(&id).is_some() {
            return Err(Error::Protected);
        }
        let bundles = &mut self.dirs()?.0;
        bundles.unlink(&hex(&id)).map_err(vol)?;
        bundles.sync().map_err(vol)?;
        self.bundles()?.retain(|b| b.id != id);
        // Its directories name nothing from now on, and nothing is kept of it.
        for v in self.views.iter_mut().filter(|v| v.id == id) {
            v.manifest = None;
        }
        println!("pkgstore: bundle {} removed", hex(&id));
        self.notify_watchers();
        Ok(store::RemoveReply {})
    }

    fn collect(&mut self) -> Result<store::CollectReply, Error> {
        let named = self.named_blobs()?;
        let (mut files, mut bytes) = (0, 0);
        for name in self.names(false)? {
            if unhex(&name).is_some_and(|d| named.contains(&d)) || name == "new" && self.import.is_some() {
                continue;
            }
            let blobs = &mut self.dirs()?.1;
            if let Ok(r) = blobs.open_file(&name, READ) {
                bytes += FileClient::from(Channel::owned(r.file)).stat().map_or(0, |s| s.stat.size);
            }
            blobs.unlink(&name).map_err(vol)?;
            files += 1;
        }
        self.dirs()?.1.sync().map_err(vol)?;
        println!("pkgstore: {files} files that no bundle names freed ({bytes} bytes)");
        Ok(store::CollectReply { files, bytes })
    }

    fn trust(&mut self, id: &[u8]) -> Result<store::TrustReply, Error> {
        let id = self.known(id)?;
        Ok(store::TrustReply { system: self.system_index(&id).is_some() })
    }

    fn watch(&mut self, note: Handle) -> Result<store::WatchReply, Error> {
        let slot = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        if !slot.is_some_and(|s| s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0) {
            return Err(Error::Invalid);
        }
        let caller_id = self.caller & 0xFFFF_FFFF;
        if let Some((_, existing)) = self.watchers.iter_mut().find(|(id, _)| *id == caller_id) {
            *existing = note;
        } else {
            if self.watchers.len() >= 16 {
                return Err(Error::NoSpace);
            }
            self.watchers.push((caller_id, note));
        }
        Ok(store::WatchReply {})
    }
}

impl Store {
    /// Signal all registered `Store::watch` listeners (dropping revoked/dead handles).
    fn notify_watchers(&mut self) {
        self.watchers.retain(|(_, h)| sys::signal(h.cap()).is_ok());
    }
}

impl dir::Server<Handle> for Store {
    fn stat(&mut self) -> Result<dir::StatReply, DirError> {
        let (_, node) = self.at.ok_or(DirError::NotFound)?;
        let id = OWN >> 1 | u64::from(node.first) << 16 | u64::from(node.depth);
        Ok(dir::StatReply { stat: dir::Stat { id, kind: dir::EntryKind::Directory, size: 0, generation: 0, modified_ns: 0 } })
    }

    fn open_file(&mut self, name: &str, _rights: u32) -> Result<dir::OpenFileReply<Handle>, DirError> {
        let (i, node) = self.at.ok_or(DirError::NotFound)?;
        let (file_idx, digest) = match self.views[i].manifest.as_ref().and_then(|m| m.lookup(node, name)) {
            Some(Held::File(idx, f)) => (idx, *f.digest),
            Some(Held::Dir(_)) => return Err(DirError::NotAFile),
            None => return Err(DirError::NotFound),
        };
        if let Some(sys_idx) = self.system_index(&self.views[i].id) {
            return Ok(dir::OpenFileReply { file: self.mint_sys_file(sys_idx, file_idx).ok_or(DirError::NoRoom)? });
        }
        // The volume's own capability to the bytes, to read.
        let blobs = &mut self.dirs().map_err(|_| DirError::Io)?.1;
        match blobs.open_file(&hex(&digest), READ) {
            Ok(r) => Ok(dir::OpenFileReply { file: r.file }),
            Err(CallError::Error(DirError::NotFound)) => Err(DirError::Corrupt),
            Err(_) => Err(DirError::Io),
        }
    }

    fn open_dir(&mut self, name: &str, _rights: u32) -> Result<dir::OpenDirReply<Handle>, DirError> {
        let (i, node) = self.at.ok_or(DirError::NotFound)?;
        match self.views[i].manifest.as_ref().and_then(|m| m.lookup(node, name)) {
            Some(Held::Dir(d)) => Ok(dir::OpenDirReply { dir: self.mint(i, d) }),
            Some(Held::File(..)) => Err(DirError::NotADirectory),
            None => Err(DirError::NotFound),
        }
    }

    fn stats(&mut self) -> Result<dir::StatsReply, DirError> {
        Ok(dir::StatsReply { total_blocks: 0, free_blocks: 0, generation: 0 })
    }

    fn entries(&mut self, _cursor: u64) -> Result<dir::EntriesReply<'_>, DirError> {
        unreachable!("entries is answered by Store::answer_entries")
    }

    fn restrict(&mut self, _rights: u32) -> Result<dir::RestrictReply<Handle>, DirError> {
        let (i, node) = self.at.ok_or(DirError::NotFound)?;
        Ok(dir::RestrictReply { dir: self.mint(i, node) })
    }

    // A bundle never changes: its directories are called with the `read`
    // scope alone, so none of these is reached.
    fn create_file(&mut self, _name: &str) -> Result<dir::CreateFileReply<Handle>, DirError> {
        Err(DirError::ReadOnly)
    }
    fn create_dir(&mut self, _name: &str) -> Result<dir::CreateDirReply<Handle>, DirError> {
        Err(DirError::ReadOnly)
    }
    fn unlink(&mut self, _name: &str) -> Result<dir::UnlinkReply, DirError> {
        Err(DirError::ReadOnly)
    }
    fn rename(&mut self, _old_name: &str, _new_name: &str) -> Result<dir::RenameReply, DirError> {
        Err(DirError::ReadOnly)
    }
    fn sync(&mut self) -> Result<dir::SyncReply, DirError> {
        Err(DirError::ReadOnly)
    }
    fn move_new(&mut self, _name: &str, _to: Handle, _new_name: &str) -> Result<dir::MoveNewReply, DirError> {
        Err(DirError::ReadOnly)
    }
    fn rename_to(&mut self, _name: &str, _to: Handle, _new_name: &str) -> Result<dir::RenameToReply, DirError> {
        Err(DirError::ReadOnly)
    }
    fn watch(&mut self, _changed: Handle) -> Result<dir::WatchReply, DirError> {
        // Nothing of a bundle ever changes: there is nothing to tell.
        Ok(dir::WatchReply {})
    }
    fn check(&mut self, _data: bool) -> Result<dir::CheckReply, DirError> {
        Err(DirError::Invalid)
    }
    fn recovery_key(&mut self) -> Result<dir::RecoveryKeyReply<'_>, DirError> {
        Err(DirError::Invalid)
    }
    fn recover(&mut self, _key: &[u8]) -> Result<dir::RecoverReply, DirError> {
        Err(DirError::Invalid)
    }
}

impl file::Server<Handle> for Store {
    fn stat(&mut self) -> Result<file::StatReply, FileError> {
        let (sys_idx, file_idx) = self.at_file.ok_or(FileError::Gone)?;
        let span = *self.system_bundles.get(sys_idx).and_then(|b| b.files.get(file_idx)).ok_or(FileError::Gone)?;
        let id = OWN_FILE | ((sys_idx as u64) << 32) | (file_idx as u64);
        Ok(file::StatReply { stat: file::Stat { id, size: span.len as u64, generation: 0, modified_ns: 0 } })
    }

    fn read(&mut self, offset: u64, len: u32) -> Result<file::ReadReply<'_>, FileError> {
        let (sys_idx, file_idx) = self.at_file.ok_or(FileError::Gone)?;
        let span = *self.system_bundles.get(sys_idx).and_then(|b| b.files.get(file_idx)).ok_or(FileError::Gone)?;
        let frame = self.syspkgs_frame.as_ref().ok_or(FileError::Io)?;
        let want = (len as usize).min(4096);
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= span.len || want == 0 {
            self.buf.clear();
            return Ok(file::ReadReply { data: &self.buf });
        }
        let avail = want.min(span.len - off);
        self.buf.resize(avail, 0);
        frame.region().read_bytes(span.offset + off, &mut self.buf);
        Ok(file::ReadReply { data: &self.buf })
    }

    fn read_frame(&mut self, offset: u64, frame_cap: Handle, frame_offset: u32, len: u32) -> Result<file::ReadFrameReply, FileError> {
        let (sys_idx, file_idx) = self.at_file.ok_or(FileError::Gone)?;
        let span = *self.system_bundles.get(sys_idx).and_then(|b| b.files.get(file_idx)).ok_or(FileError::Gone)?;
        let src = self.syspkgs_frame.as_ref().ok_or(FileError::Io)?;
        let slot = sys::inspect_slot(slots::SPACE, frame_cap.cap().0)
            .ok()
            .flatten()
            .filter(|s| s.ty == ObjectType::Frame)
            .ok_or(FileError::Invalid)?;
        let dst = Lent::map(frame_cap.cap(), slot.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| FileError::Invalid)?;
        let foff = frame_offset as usize;
        let req = len as usize;
        if foff.checked_add(req).is_none_or(|e| e > dst.region().len()) {
            return Err(FileError::Invalid);
        }
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= span.len || req == 0 {
            return Ok(file::ReadFrameReply { read: 0 });
        }
        let n = req.min(span.len - off);
        let mut chunk = [0u8; 4096];
        let mut done = 0usize;
        while done < n {
            let step = chunk.len().min(n - done);
            src.region().read_bytes(span.offset + off + done, &mut chunk[..step]);
            dst.region().write_bytes(foff + done, &chunk[..step]);
            done += step;
        }
        Ok(file::ReadFrameReply { read: n as u32 })
    }

    fn restrict(&mut self, _rights: u32) -> Result<file::RestrictReply<Handle>, FileError> {
        let (sys_idx, file_idx) = self.at_file.ok_or(FileError::Gone)?;
        Ok(file::RestrictReply { file: self.mint_sys_file(sys_idx, file_idx).ok_or(FileError::NoRoom)? })
    }

    fn write(&mut self, _offset: u64, _data: &[u8]) -> Result<file::WriteReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn write_frame(&mut self, _offset: u64, _frame: Handle, _frame_offset: u32, _len: u32) -> Result<file::WriteFrameReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn truncate(&mut self, _size: u64) -> Result<file::TruncateReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn lock(&mut self, _shared: bool, _holder: Handle, _wait: bool) -> Result<file::LockReply<Handle>, FileError> {
        Err(FileError::ReadOnly)
    }

    fn lock_range(
        &mut self,
        _offset: u64,
        _len: u64,
        shared: bool,
        holder: Handle,
        _wait: bool,
    ) -> Result<file::LockRangeReply<Handle>, FileError> {
        let _ = self.at_file.ok_or(FileError::Gone)?;
        if !shared {
            return Err(FileError::ReadOnly);
        }
        let note = sys::inspect_slot(slots::SPACE, holder.cap().0).ok().flatten().ok_or(FileError::Invalid)?;
        if note.ty != ObjectType::Notification || note.rights.0 & Rights::WRITE.0 == 0 {
            return Err(FileError::Invalid);
        }
        Ok(file::LockRangeReply { held: true, service: Handle::mint(self.alive_note.cap(), Rights(0), 0) })
    }

    fn map_ro(&mut self, offset: u64, len: u64) -> Result<file::MapRoReply<Handle>, FileError> {
        let (sys_idx, file_idx) = self.at_file.ok_or(FileError::Gone)?;
        let span = *self.system_bundles.get(sys_idx).and_then(|b| b.files.get(file_idx)).ok_or(FileError::Gone)?;
        let src = self.syspkgs_frame.as_ref().ok_or(FileError::Io)?;
        let size = span.len as u64;
        if offset >= size {
            return Err(FileError::Invalid);
        }
        let file = (sys_idx as u64) << 32 | file_idx as u64;
        let piece = self.windows.get(file, offset, size, |mem, from, len| {
            let mut chunk = [0u8; 4096];
            for at in (0..len).step_by(chunk.len()) {
                let some = &mut chunk[..(len - at).min(4096)];
                src.region().read_bytes(span.offset + from as usize + at, some);
                mem.shared().write_bytes(at, some);
            }
            Ok(())
        })?;
        let (mem, from, bytes) = piece.ok_or(FileError::NoRoom)?;
        let end = size.min(from + bytes).min(offset.saturating_add(len));
        Ok(file::MapRoReply {
            frame: windows::lend(mem).ok_or(FileError::NoRoom)?,
            frame_offset: (offset - from) as u32,
            mapped_len: (end - offset) as u32,
        })
    }

    fn sync_range(&mut self, _offset: u64, _len: u64) -> Result<file::SyncRangeReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn allocate(&mut self, _offset: u64, _len: u64) -> Result<file::AllocateReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn sync(&mut self) -> Result<file::SyncReply, FileError> {
        Err(FileError::ReadOnly)
    }
}

/// Load and cryptographically verify boot-archive system bundles (`syspkgs`)
/// against `system.keys` (both Ed25519 + ML-DSA-87 signatures AND every file's
/// BLAKE2s-256 digest). Fail closed on any invalid signature or digest.
fn load_system_bundles(system_keys: &[[u8; pkgsig::KEYS]]) -> (Option<Lent>, Vec<SystemBundle>) {
    if system_keys.is_empty() {
        return (None, Vec::new());
    }
    let Some(info) = sys::inspect_slot(slots::SPACE, SYSPKGS).ok().flatten().filter(|s| s.ty == ObjectType::Frame) else {
        return (None, Vec::new());
    };
    let Ok(lent) = Lent::map(Cap(SYSPKGS), info.bits, Rights::READ) else {
        return (None, Vec::new());
    };
    let Ok(entries) = parse_pack(&LentReader(&lent)) else {
        println!("pkgstore: syspkgs failed structural parse; refusing all system bundles");
        return (None, Vec::new());
    };
    let mut verified = Vec::with_capacity(entries.len());
    let mut chunk = vec![0u8; 1 << 16];
    for entry in entries {
        let mut mbytes = vec![0u8; entry.manifest.len];
        lent.region().read_bytes(entry.manifest.offset, &mut mbytes);
        let id = silica_pkg::digest(&mbytes);
        if !system_keys.iter().fold(false, |any, k| any | pkgsig::verify(k, &id, &entry.sig)) {
            println!("pkgstore: refusing unsigned system bundle {}", hex(&id));
            continue;
        }
        let Ok(manifest) = Manifest::parse(mbytes) else {
            println!("pkgstore: refusing malformed system bundle {}", hex(&id));
            continue;
        };
        if manifest.len() != entry.files.len() {
            println!("pkgstore: refusing mismatched file count in system bundle {}", manifest.name());
            continue;
        }
        let mut files_ok = true;
        for (idx, f) in manifest.files().enumerate() {
            let span = entry.files[idx];
            if span.len as u64 != f.size {
                files_ok = false;
                break;
            }
            let mut hash = Blake2s::new();
            let mut done = 0usize;
            while done < span.len {
                let n = chunk.len().min(span.len - done);
                lent.region().read_bytes(span.offset + done, &mut chunk[..n]);
                hash.update(&chunk[..n]);
                done += n;
            }
            if hash.finish() != *f.digest {
                files_ok = false;
                break;
            }
        }
        if !files_ok {
            println!("pkgstore: refusing corrupt system bundle {}", manifest.name());
            continue;
        }
        verified.push(SystemBundle { id, manifest, files: entry.files });
    }
    if !verified.is_empty() {
        println!("pkgstore: verified {} signed system bundles", verified.len());
    }
    (Some(lent), verified)
}

/// The machine's keys: the file in `slot`, as many keys as it holds whole
/// (zeros follow them in the frame).
fn keys(slot: u64) -> Vec<[u8; pkgsig::KEYS]> {
    let mut all = Vec::new();
    let Some(info) = sys::inspect_slot(slots::SPACE, slot).ok().flatten().filter(|s| s.ty == ObjectType::Frame) else { return all };
    let Ok(lent) = Lent::map(Cap(slot), info.bits, Rights::READ) else { return all };
    let mut at = 0;
    while at + pkgsig::KEYS <= lent.region().len() && all.len() < 16 {
        let mut k = [0u8; pkgsig::KEYS];
        lent.region().read_bytes(at, &mut k);
        if k.iter().all(|b| *b == 0) {
            break;
        }
        all.push(k);
        at += pkgsig::KEYS;
    }
    all
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let Ok(memory) = Memory::new(BITS) else {
        println!("ERROR: pkgstore: no memory to move files through");
        return 1;
    };
    let Ok(alive_note) = Object::new(ObjectType::Notification, 0) else {
        println!("ERROR: pkgstore: no memory for lock service notification");
        return 1;
    };
    let user_keys = keys(KEYS);
    let system_keys = keys(SYSTEM_KEYS);
    if user_keys.is_empty() {
        println!("pkgstore: the machine was given no keys (pkg.keys): no user bundle is taken in");
    } else {
        println!("pkgstore: bundles are taken from {} signers", user_keys.len());
    }
    let (syspkgs_frame, system_bundles) = load_system_bundles(&system_keys);
    let mut store = Store {
        root: DirClient::from(Channel::new(ROOT)),
        dirs: None,
        bundles: None,
        syspkgs_frame,
        system_bundles,
        keys: user_keys,
        memory,
        alive_note,
        windows: Windows::new(silica_rt::mem::available() / 2),
        views: Vec::new(),
        used: 0,
        import: None,
        at: None,
        at_file: None,
        caller: 0,
        watchers: Vec::new(),
        buf: Vec::new(),
    };
    serve(ENDPOINT, |badge, request, caps, reply, reply_caps| {
        store.caller = badge;
        let ordinal = Header::decode(request).ok().filter(|h| !h.reply).map(|h| h.ordinal);
        if badge & OWN != 0 {
            // A bundle's directory: read, and nothing else.
            store.at = store.named(badge);
            if ordinal == Some(dir::EntriesRequest::ORDINAL) {
                return store.answer_entries(request, caps, reply, reply_caps);
            }
            return dir::dispatch_scoped(&mut store, Caller(scope::FS_READ), request, caps, reply, reply_caps);
        }
        if badge & OWN_FILE != 0 {
            // A file inside a verified boot-archive system bundle: read-only.
            store.at_file = store.named_sys_file(badge);
            return file::dispatch_scoped(&mut store, Caller(scope::FS_READ), request, caps, reply, reply_caps);
        }
        if ordinal == Some(store::ListRequest::ORDINAL) && scope::has(badge, scope::PKG_READ) {
            return store.answer_list(request, caps, reply, reply_caps);
        }
        store::dispatch_scoped(&mut store, Caller(scope::of(badge)), request, caps, reply, reply_caps)
    })
}
