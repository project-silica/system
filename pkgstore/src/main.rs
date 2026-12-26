#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Arguments;
use pkgstore::{Fault, Found, Keys, MOVE, OWN, OWN_FILE, Place, Volume, dir_id, system_bundles};
use silica_formats::pkgsig;
use silica_fs_serve::windows::{self, Windows};
use silica_idl_rt::{Array, CallError, Caller, CapList, EncodeError, Header, Status, encode_error_reply, status_reply};
use silica_pkg::Dir as Node;
use silica_pkg::pack::{PackReader, Span};
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file::{self, Error as FileError};
use silica_protocols::pkg::store::{self, Error};
use silica_protocols::scope;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot, serve};
use silica_rt::mem::{Lent, Memory, Object, SharedMemory};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const ROOT: Cap = Cap(slots::FIRST_GRANT + 1);
const KEYS: u64 = slots::FIRST_GRANT + 2;
const SYSTEM_KEYS: u64 = slots::FIRST_GRANT + 3;
const SYSPKGS: u64 = slots::FIRST_GRANT + 4;

type DirClient = dir::Client<Channel, Handle>;
type FileClient = file::Client<Channel, Handle>;

const BITS: u8 = 20;
const _: () = assert!(MOVE == 1 << BITS);
const PIECE: usize = 1 << 16;
const READ: u32 = scope::FS_READ as u32;
const ALL: u32 = 0x0f;

struct Pack(Lent);

impl PackReader for Pack {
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

fn of_dir(e: CallError<DirError>) -> Fault {
    match e {
        CallError::Error(DirError::NotFound) => Fault::NotFound,
        CallError::Error(DirError::NoSpace) => Fault::NoSpace,
        _ => Fault::Io,
    }
}

fn of_file(e: CallError<FileError>) -> Fault {
    if matches!(e, CallError::Error(FileError::NoSpace)) { Fault::NoSpace } else { Fault::Io }
}

struct Disk {
    root: DirClient,
    dirs: Option<(DirClient, DirClient)>,
    memory: Memory,
}

fn lend(cap: Cap, rights: Rights) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

impl Disk {
    fn dir(&mut self, place: Place) -> Result<&mut DirClient, Fault> {
        if self.dirs.is_none() {
            let sub = |d: &mut DirClient, name: &str| -> Result<DirClient, Fault> {
                let h = match d.open_dir(name, ALL) {
                    Ok(r) => r.dir,
                    Err(CallError::Error(DirError::NotFound)) => d.create_dir(name).map_err(of_dir)?.dir,
                    Err(e) => return Err(of_dir(e)),
                };
                Ok(DirClient::from(Channel::owned(h)))
            };
            let mut pkg = sub(&mut self.root, "pkg")?;
            self.dirs = Some((sub(&mut pkg, "bundles")?, sub(&mut pkg, "blobs")?));
        }
        let (bundles, blobs) = self.dirs.as_mut().ok_or(Fault::Io)?;
        Ok(if place == Place::Bundles { bundles } else { blobs })
    }

    fn file(&mut self, place: Place, name: &str) -> Result<Handle, Fault> {
        Ok(self.dir(place)?.open_file(name, READ).map_err(of_dir)?.file)
    }
}

impl Volume for Disk {
    type File = FileClient;

    fn names(&mut self, place: Place) -> Result<Vec<String>, Fault> {
        let d = self.dir(place)?;
        let (mut all, mut cursor) = (Vec::new(), 0);
        loop {
            let page = d.entries(cursor).map_err(of_dir)?;
            all.extend(page.entries.iter().map(|e| String::from(e.name)));
            if page.next == 0 {
                return Ok(all);
            }
            cursor = page.next;
        }
    }

    fn open(&mut self, place: Place, name: &str) -> Result<FileClient, Fault> {
        Ok(FileClient::from(Channel::owned(self.file(place, name)?)))
    }

    fn size(&mut self, file: &mut FileClient) -> Result<u64, Fault> {
        Ok(file.stat().map_err(of_file)?.stat.size)
    }

    fn read(&mut self, file: &mut FileClient, at: u64, len: usize, each: &mut dyn FnMut(&[u8])) -> Result<usize, Fault> {
        let len = len.min(MOVE);
        let lent = lend(self.memory.frame(), Rights(Rights::READ.0 | Rights::WRITE.0)).ok_or(Fault::Io)?;
        let got = file.read_frame(at, lent, 0, len as u32).map_err(of_file)?.read as usize;
        if got > len {
            return Err(Fault::Io);
        }
        let mut piece = vec![0u8; PIECE.min(got)];
        for from in (0..got).step_by(PIECE) {
            let some = &mut piece[..PIECE.min(got - from)];
            self.memory.shared().read_bytes(from, some);
            each(some);
        }
        Ok(got)
    }

    fn create(&mut self, place: Place, name: &str) -> Result<FileClient, Fault> {
        Ok(FileClient::from(Channel::owned(self.dir(place)?.create_file(name).map_err(of_dir)?.file)))
    }

    fn write(&mut self, file: &mut FileClient, at: u64, bytes: &[u8]) -> Result<(), Fault> {
        let mut done = 0;
        for some in bytes.chunks(MOVE) {
            self.memory.shared().write_bytes(0, some);
            let end = done + some.len();
            let mut from = 0;
            while done < end {
                let lent = lend(self.memory.frame(), Rights::READ).ok_or(Fault::Io)?;
                let w = file.write_frame(at + done as u64, lent, from as u32, (end - done) as u32).map_err(of_file)?.written as usize;
                if w == 0 || w > end - done {
                    return Err(Fault::Io);
                }
                (done, from) = (done + w, from + w);
            }
        }
        Ok(())
    }

    fn unlink(&mut self, place: Place, name: &str) -> Result<(), Fault> {
        self.dir(place)?.unlink(name).map_err(of_dir).map(|_| ())
    }

    fn rename(&mut self, place: Place, from: &str, to: &str) -> Result<(), Fault> {
        self.dir(place)?.rename(from, to).map_err(of_dir).map(|_| ())
    }

    fn sync(&mut self, place: Place) -> Result<(), Fault> {
        self.dir(place)?.sync().map_err(of_dir).map(|_| ())
    }

    fn tell(&mut self, line: Arguments) {
        println!("{line}");
    }
}

struct Service {
    store: pkgstore::Store<Disk, Pack>,
    alive_note: Object,
    windows: Windows<SharedMemory>,
    at: Option<(usize, Node)>,
    at_file: Option<(usize, usize, Span)>,
    caller: u64,
    watchers: Vec<(u64, Handle)>,
    buf: Vec<u8>,
}

fn lent(frame: Cap, rights: Rights) -> Option<Lent> {
    let slot = sys::inspect_slot(slots::SPACE, frame.0).ok().flatten().filter(|s| s.ty == ObjectType::Frame)?;
    Lent::map(frame, slot.bits, rights).ok()
}

fn mint(badge: u64) -> Handle {
    Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge)
}

fn file_badge(bundle: usize, file: usize) -> u64 {
    OWN_FILE | (bundle as u64) << 32 | file as u64
}

type Caps = CapList<Handle>;

fn answered(ordinal: u32, version: u32, reply: &mut [u8], caps: &mut Caps, wrote: Result<usize, EncodeError>) -> usize {
    wrote.unwrap_or_else(|_| status_reply(reply, caps, ordinal, version, Status::ReplyTooLarge))
}

impl Service {
    fn answer_list(&mut self, request: &[u8], caps: Caps, reply: &mut [u8], reply_caps: &mut Caps) -> usize {
        const N: (u32, u32) = (store::ListRequest::ORDINAL, store::VERSION);
        let Ok(req) = store::ListRequest::decode_message(request, caps) else {
            return status_reply(reply, reply_caps, N.0, N.1, Status::MalformedRequest);
        };
        let wrote = match self.store.list(req.from) {
            Ok((page, next)) => store::ListReply { bundles: Array::new(&page), next }.encode_message(reply, reply_caps),
            Err(e) => encode_error_reply(reply, reply_caps, N.0, N.1, &e),
        };
        answered(N.0, N.1, reply, reply_caps, wrote)
    }

    fn answer_entries(&mut self, request: &[u8], caps: Caps, reply: &mut [u8], reply_caps: &mut Caps) -> usize {
        const N: (u32, u32) = (dir::EntriesRequest::ORDINAL, dir::VERSION);
        let Ok(req) = dir::EntriesRequest::decode_message(request, caps) else {
            return status_reply(reply, reply_caps, N.0, N.1, Status::MalformedRequest);
        };
        let wrote = match self.at.ok_or(DirError::NotFound).and_then(|at| self.store.entries(at, req.cursor)) {
            Ok((page, next)) => dir::EntriesReply { entries: Array::new(&page), next }.encode_message(reply, reply_caps),
            Err(e) => encode_error_reply(reply, reply_caps, N.0, N.1, &e),
        };
        answered(N.0, N.1, reply, reply_caps, wrote)
    }

    fn system_file(&self) -> Result<(u64, Span, &Lent), FileError> {
        let (bundle, file, span) = self.at_file.ok_or(FileError::Gone)?;
        Ok((file_badge(bundle, file), span, &self.store.pack.as_ref().ok_or(FileError::Io)?.0))
    }

    fn notify_watchers(&mut self) {
        self.watchers.retain(|(_, h)| sys::signal(h.cap()).is_ok());
    }

    fn id_reply(&mut self, id: pkgstore::Id) -> &[u8] {
        self.buf.clear();
        self.buf.extend_from_slice(&id);
        &self.buf
    }
}

impl store::Server<Handle> for Service {
    fn list(&mut self, _from: u32) -> Result<store::ListReply<'_>, Error> {
        unreachable!("list is answered by Service::answer_list")
    }

    fn open(&mut self, id: &[u8]) -> Result<store::OpenReply<Handle>, Error> {
        Ok(store::OpenReply { root: mint(self.store.open(id)?) })
    }

    fn verify(&mut self, id: &[u8]) -> Result<store::VerifyReply, Error> {
        self.store.verify(id).map(|()| store::VerifyReply {})
    }

    fn begin(&mut self, frame: Handle, manifest: u32) -> Result<store::BeginReply<'_>, Error> {
        self.store.forget_import();
        let len = manifest as usize;
        let lent = lent(frame.cap(), Rights::READ).ok_or(Error::Invalid)?;
        if len > silica_pkg::MAX || len + pkgsig::LEN > lent.region().len() {
            return Err(Error::Invalid);
        }
        let mut bytes = vec![0u8; len];
        let mut signature = [0u8; pkgsig::LEN];
        lent.region().read_bytes(0, &mut bytes);
        lent.region().read_bytes(len, &mut signature);
        let id = self.store.begin(bytes, &signature)?;
        Ok(store::BeginReply { id: self.id_reply(id) })
    }

    fn need(&mut self, from: u32) -> Result<store::NeedReply, Error> {
        self.store.need(from).map(|(index, missing)| store::NeedReply { index, missing })
    }

    fn put(&mut self, index: u32, frame: Handle, len: u32, last: bool) -> Result<store::PutReply, Error> {
        let len = len as usize;
        let lent = lent(frame.cap(), Rights::READ).ok_or(Error::Invalid)?;
        if len > MOVE || len > lent.region().len() {
            return Err(Error::Invalid);
        }
        self.buf.resize(len, 0);
        lent.region().read_bytes(0, &mut self.buf);
        drop(lent);
        self.store.put(index, &self.buf, last).map(|()| store::PutReply {})
    }

    fn commit(&mut self) -> Result<store::CommitReply<'_>, Error> {
        let id = self.store.commit()?;
        self.notify_watchers();
        Ok(store::CommitReply { id: self.id_reply(id) })
    }

    fn remove(&mut self, id: &[u8]) -> Result<store::RemoveReply, Error> {
        self.store.remove(id)?;
        self.notify_watchers();
        Ok(store::RemoveReply {})
    }

    fn collect(&mut self) -> Result<store::CollectReply, Error> {
        self.store.collect().map(|(files, bytes)| store::CollectReply { files, bytes })
    }

    fn trust(&mut self, id: &[u8]) -> Result<store::TrustReply, Error> {
        self.store.trust(id).map(|system| store::TrustReply { system })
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

impl dir::Server<Handle> for Service {
    fn set_modified(&mut self, _modified_ns: u64) -> Result<dir::SetModifiedReply, DirError> {
        Err(DirError::ReadOnly)
    }

    fn stat(&mut self) -> Result<dir::StatReply, DirError> {
        let (_, node) = self.at.ok_or(DirError::NotFound)?;
        Ok(dir::StatReply { stat: dir::Stat { id: dir_id(node), kind: dir::EntryKind::Directory, size: 0, generation: 0, modified_ns: 0 } })
    }

    fn open_file(&mut self, name: &str, _rights: u32) -> Result<dir::OpenFileReply<Handle>, DirError> {
        match self.store.find(self.at.ok_or(DirError::NotFound)?, name)? {
            Found::Dir(_) => Err(DirError::NotAFile),
            Found::SystemFile(badge) => Ok(dir::OpenFileReply { file: mint(badge) }),
            Found::Blob(name) => match self.store.volume.file(Place::Blobs, &name) {
                Ok(file) => Ok(dir::OpenFileReply { file }),
                Err(Fault::NotFound) => Err(DirError::Corrupt),
                Err(_) => Err(DirError::Io),
            },
        }
    }

    fn open_dir(&mut self, name: &str, _rights: u32) -> Result<dir::OpenDirReply<Handle>, DirError> {
        match self.store.find(self.at.ok_or(DirError::NotFound)?, name)? {
            Found::Dir(badge) => Ok(dir::OpenDirReply { dir: mint(badge) }),
            _ => Err(DirError::NotADirectory),
        }
    }

    fn stats(&mut self) -> Result<dir::StatsReply, DirError> {
        Ok(dir::StatsReply { total_blocks: 0, free_blocks: 0, generation: 0 })
    }

    fn entries(&mut self, _cursor: u64) -> Result<dir::EntriesReply<'_>, DirError> {
        unreachable!("entries is answered by Service::answer_entries")
    }

    fn restrict(&mut self, _rights: u32) -> Result<dir::RestrictReply<Handle>, DirError> {
        let (i, node) = self.at.ok_or(DirError::NotFound)?;
        Ok(dir::RestrictReply { dir: mint(self.store.badge(i, node)) })
    }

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

impl file::Server<Handle> for Service {
    fn stat(&mut self) -> Result<file::StatReply, FileError> {
        let (id, span, _) = self.system_file()?;
        Ok(file::StatReply { stat: file::Stat { id, size: span.len as u64, generation: 0, modified_ns: 0 } })
    }

    fn read(&mut self, offset: u64, len: u32) -> Result<file::ReadReply<'_>, FileError> {
        let (_, span, _) = self.system_file()?;
        let want = (len as usize).min(4096);
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= span.len || want == 0 {
            self.buf.clear();
            return Ok(file::ReadReply { data: &self.buf });
        }
        self.buf.resize(want.min(span.len - off), 0);
        let pack = self.store.pack.as_ref().ok_or(FileError::Io)?;
        pack.0.region().read_bytes(span.offset + off, &mut self.buf);
        Ok(file::ReadReply { data: &self.buf })
    }

    fn read_frame(&mut self, offset: u64, frame_cap: Handle, frame_offset: u32, len: u32) -> Result<file::ReadFrameReply, FileError> {
        let (_, span, src) = self.system_file()?;
        let dst = lent(frame_cap.cap(), Rights(Rights::READ.0 | Rights::WRITE.0)).ok_or(FileError::Invalid)?;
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
        Ok(file::RestrictReply { file: mint(self.system_file()?.0) })
    }

    fn write(&mut self, _offset: u64, _data: &[u8]) -> Result<file::WriteReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn write_frame(&mut self, _offset: u64, _frame: Handle, _frame_offset: u32, _len: u32) -> Result<file::WriteFrameReply, FileError> {
        Err(FileError::ReadOnly)
    }

    fn set_modified(&mut self, _modified_ns: u64) -> Result<file::SetModifiedReply, FileError> {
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
        let (bundle, file, span) = self.at_file.ok_or(FileError::Gone)?;
        let src = &self.store.pack.as_ref().ok_or(FileError::Io)?.0;
        let size = span.len as u64;
        if offset >= size {
            return Err(FileError::Invalid);
        }
        let file = (bundle as u64) << 32 | file as u64;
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

fn keys(slot: u64) -> Vec<Keys> {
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
    let pack = if system_keys.is_empty() { None } else { lent(Cap(SYSPKGS), Rights::READ).map(Pack) };
    let system = pack.as_ref().map(|p| system_bundles(p, &system_keys, &mut |line| println!("{line}"))).unwrap_or_default();
    let disk = Disk { root: DirClient::from(Channel::new(ROOT)), dirs: None, memory };
    let mut service = Service {
        store: pkgstore::Store::new(disk, user_keys, pack, system),
        alive_note,
        windows: Windows::new(silica_rt::mem::available() / 2),
        at: None,
        at_file: None,
        caller: 0,
        watchers: Vec::new(),
        buf: Vec::new(),
    };
    serve(ENDPOINT, |badge, request, caps, reply, reply_caps| {
        service.caller = badge;
        let ordinal = Header::decode(request).ok().filter(|h| !h.reply).map(|h| h.ordinal);
        if badge & OWN != 0 {
            service.at = service.store.named(badge);
            if ordinal == Some(dir::EntriesRequest::ORDINAL) {
                return service.answer_entries(request, caps, reply, reply_caps);
            }
            return dir::dispatch_scoped(&mut service, Caller(scope::FS_READ), request, caps, reply, reply_caps);
        }
        if badge & OWN_FILE != 0 {
            service.at_file = service.store.system_file(badge);
            return file::dispatch_scoped(&mut service, Caller(scope::FS_READ), request, caps, reply, reply_caps);
        }
        if ordinal == Some(store::ListRequest::ORDINAL) && scope::has(badge, scope::PKG_READ) {
            return service.answer_list(request, caps, reply, reply_caps);
        }
        store::dispatch_scoped(&mut service, Caller(scope::of(badge)), request, caps, reply, reply_caps)
    })
}
