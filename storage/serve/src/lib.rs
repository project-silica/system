#![no_std]

extern crate alloc;

mod locks;
pub mod windows;

use alloc::vec::Vec;
use locks::{Locks, Refused};
use silica_fs::{Error as FsError, Kind, ROOT, Volume};
use silica_idl_rt::{Array, Caller, CapList, Header, Status, encode_error_reply, status_reply};
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_protocols::scope;
use silica_rt::ipc::{Handle, free_slot};
use silica_rt::mem::{Lent, SharedMemory};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use windows::Windows;

const CALL_MAX: usize = 1 << 20;
const WATCHERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    pub id: u64,
    pub kind: Kind,
    pub scopes: u64,
}

impl Who {
    const OWN: u64 = 1 << 63;
    const ID_MAX: u64 = (1 << 57) - 1;

    pub const fn root(scopes: u64) -> Who {
        Who { id: ROOT, kind: Kind::Directory, scopes: scopes & 0x1f }
    }

    pub fn of(badge: u64) -> Who {
        if badge & Who::OWN == 0 {
            return Who::root(scope::of(badge));
        }
        let kind = if badge >> 5 & 1 == 1 { Kind::File } else { Kind::Directory };
        Who { id: badge >> 6 & Who::ID_MAX, kind, scopes: badge & 0x1f }
    }

    pub fn badge(&self) -> Option<u64> {
        (self.id <= Who::ID_MAX).then_some(Who::OWN | self.id << 6 | u64::from(self.kind == Kind::File) << 5 | self.scopes & 0x1f)
    }

    pub fn mint(&self, endpoint: Cap) -> Option<Handle> {
        Some(Handle::mint(endpoint, Rights(Rights::WRITE.0 | Rights::GRANT.0), self.badge()?))
    }
}

pub fn dir_error(e: FsError) -> DirError {
    match e {
        FsError::NotFound => DirError::NotFound,
        FsError::AlreadyExists => DirError::AlreadyExists,
        FsError::NotADirectory => DirError::NotADirectory,
        FsError::NotAFile => DirError::NotAFile,
        FsError::NotEmpty => DirError::NotEmpty,
        FsError::InvalidName => DirError::InvalidName,
        FsError::NoSpace => DirError::NoSpace,
        FsError::Io | FsError::Locked => DirError::Io,
        FsError::Corrupt => DirError::Corrupt,
        FsError::ReadOnly => DirError::ReadOnly,
        FsError::Invalid => DirError::Invalid,
        FsError::NoRoom => DirError::NoRoom,
    }
}

fn file_error(e: FsError) -> FileError {
    match e {
        FsError::NotFound => FileError::Gone,
        FsError::NoSpace => FileError::NoSpace,
        FsError::Io | FsError::Locked => FileError::Io,
        FsError::Corrupt => FileError::Corrupt,
        FsError::ReadOnly => FileError::ReadOnly,
        FsError::NoRoom => FileError::NoRoom,
        _ => FileError::Invalid,
    }
}

fn no_file(e: DirError) -> FileError {
    match e {
        DirError::Corrupt => FileError::Corrupt,
        DirError::Io => FileError::Io,
        DirError::Invalid => FileError::Invalid,
        _ => FileError::NoVolume,
    }
}

fn wire(kind: Kind) -> dir::EntryKind {
    match kind {
        Kind::File => dir::EntryKind::File,
        Kind::Directory => dir::EntryKind::Directory,
    }
}

fn now() -> u64 {
    silica_rt::time::now().map_or_else(|| silica_rt::clock().now(), |wall| wall.ns)
}

pub trait Host {
    type Volume: Volume + ?Sized;

    fn volume(&mut self) -> Result<&mut Self::Volume, DirError>;

    fn check(&mut self, _data: bool) -> Result<dir::CheckReply, DirError> {
        Err(DirError::Invalid)
    }

    fn recovery_key(&mut self, _key: &mut Vec<u8>) -> Result<(), DirError> {
        Err(DirError::Invalid)
    }

    fn recover(&mut self, _key: &[u8]) -> Result<(), DirError> {
        Err(DirError::Invalid)
    }
}

struct Holder {
    _notice: Handle,
    note: Handle,
    object: u64,
}

impl locks::Holder for Holder {
    fn alive(&self) -> bool {
        sys::inspect_slot(slots::SPACE, self.note.cap().0).is_ok_and(|s| s.is_some())
    }
    fn tell(&self) {
        let _ = sys::signal(self.note.cap());
    }
    fn same(&self, other: &Self) -> bool {
        self.object == other.object
    }
}

pub struct Server<H: Host> {
    pub host: H,
    endpoint: Cap,
    object: u64,
    who: Who,
    watchers: Vec<(u64, Handle)>,
    locks: Locks<Holder>,
    windows: Windows<SharedMemory>,
    listen: Cap,
    unlocked: u64,
    buf: Vec<u8>,
    key_in_buf: bool,
}

impl<H: Host> Server<H> {
    pub fn new(host: H, endpoint: Cap, listen: Cap, unlocked: u64, windows: u64) -> Server<H> {
        let object = sys::inspect_slot(slots::SPACE, endpoint.0).ok().flatten().map_or(0, |s| s.object);
        Server {
            host,
            endpoint,
            object,
            who: Who::of(0),
            watchers: Vec::new(),
            locks: Locks::new(),
            windows: Windows::new(windows),
            listen,
            unlocked,
            buf: Vec::new(),
            key_in_buf: false,
        }
    }

    pub fn shrink(&mut self) {
        self.windows.shrink();
    }

    fn changing(&mut self, id: u64, from: u64, to: u64) {
        if self.windows.has(id) {
            let size = self.host.volume().ok().and_then(|v| v.stat(id).ok()).map_or(0, |s| s.size);
            self.windows.changed(id, from.min(size), to);
        }
    }

    fn lent_file(&mut self, dir: u64, name: &str) -> Option<u64> {
        if self.windows.is_empty() {
            return None;
        }
        let (id, _) = self.host.volume().ok()?.lookup(dir, name).ok()?;
        self.windows.has(id).then_some(id)
    }

    fn removed(&mut self, file: Option<u64>) {
        if let Some(id) = file
            && self.host.volume().is_ok_and(|v| v.stat(id).is_err())
        {
            self.windows.removed(id);
        }
    }

    pub fn unlocked(&mut self) {
        self.locks.settle(None);
    }

    pub fn changed(&mut self, id: u64) {
        self.watchers.retain(|(dir, note)| *dir != id || sys::signal(note.cap()).is_ok());
    }

    pub fn call<R: silica_idl_rt::ReplyBuf + ?Sized>(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut R,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        if core::mem::take(&mut self.key_in_buf) {
            silica_crypto::wipe(&mut self.buf);
        }
        let who = Who::of(badge);
        self.who = who;
        let caller = Caller(who.scopes);
        match who.kind {
            Kind::Directory => {
                let entries = Header::decode(request).is_ok_and(|h| !h.reply && h.ordinal == dir::EntriesRequest::ORDINAL);
                if entries && who.scopes & dir::scope::READ != 0 {
                    self.answer_entries(request, caps, reply, reply_caps)
                } else {
                    dir::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
                }
            }
            Kind::File => file::dispatch_scoped(self, caller, request, caps, reply, reply_caps),
        }
    }

    #[inline(never)]
    fn move_entry(&mut self, name: &str, to: Handle, new_name: &str, replace: bool) -> Result<(), DirError> {
        let slot = sys::inspect_slot(slots::SPACE, to.cap().0).ok().flatten().ok_or(DirError::Invalid)?;
        if slot.ty != ObjectType::Endpoint || slot.object != self.object {
            return Err(DirError::Invalid);
        }
        let target = Who::of(slot.badge);
        if target.kind != Kind::Directory || target.scopes & dir::scope::CREATE == 0 {
            return Err(DirError::Invalid);
        }
        let from = self.who.id;
        if !replace {
            match self.host.volume()?.lookup(target.id, new_name).map_err(dir_error) {
                Ok(_) => return Err(DirError::AlreadyExists),
                Err(DirError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        let replaced = self.lent_file(target.id, new_name);
        self.host.volume()?.rename(from, name, target.id, new_name, now()).map_err(dir_error)?;
        self.removed(replaced);
        self.changed(from);
        self.changed(target.id);
        Ok(())
    }

    fn file(&mut self) -> Result<&mut H::Volume, FileError> {
        self.host.volume().map_err(no_file)
    }

    fn lent(frame: &Handle, at: u32, len: u32, rights: Rights) -> Result<(Lent, usize), FileError> {
        let slot = sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().ok_or(FileError::Invalid)?;
        if slot.ty != ObjectType::Frame {
            return Err(FileError::Invalid);
        }
        let lent = Lent::map(frame.cap(), slot.bits, rights).map_err(|_| FileError::Invalid)?;
        let end = (at as usize).checked_add(len as usize).ok_or(FileError::Invalid)?;
        if end > lent.region().len() {
            return Err(FileError::Invalid);
        }
        Ok((lent, (len as usize).min(CALL_MAX)))
    }

    #[inline(never)]
    fn answer_entries<R: silica_idl_rt::ReplyBuf + ?Sized>(
        &mut self,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut R,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        let fail = |reply: &mut [u8], reply_caps: &mut CapList<Handle>, status| {
            status_reply(reply, reply_caps, dir::EntriesRequest::ORDINAL, dir::VERSION, status)
        };
        let req = match dir::EntriesRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(_) => return fail(reply.buf(), reply_caps, Status::MalformedRequest),
        };
        let id = self.who.id;
        let listed = self.host.volume().and_then(|fs| fs.list(id, req.cursor, 2400).map_err(dir_error));
        let reply = reply.buf();
        let encoded = match &listed {
            Ok((entries, next)) => {
                let page: Vec<dir::DirEntry<'_>> =
                    entries.iter().map(|e| dir::DirEntry { name: &e.name, id: e.id, kind: wire(e.kind), size: e.size }).collect();
                dir::EntriesReply { entries: Array::new(&page), next: *next }.encode_message(reply, reply_caps)
            }
            Err(e) => encode_error_reply(reply, reply_caps, dir::EntriesRequest::ORDINAL, dir::VERSION, e),
        };
        encoded.unwrap_or_else(|_| fail(reply, reply_caps, Status::ReplyTooLarge))
    }
}

impl<H: Host> dir::Server<Handle> for Server<H> {
    fn stat(&mut self) -> Result<dir::StatReply, DirError> {
        let id = self.who.id;
        let s = self.host.volume()?.stat(id).map_err(dir_error)?;
        Ok(dir::StatReply {
            stat: dir::Stat { id: s.id, kind: wire(s.kind), size: s.size, generation: s.generation, modified_ns: s.modified_ns },
        })
    }

    #[inline]
    fn open_file(&mut self, name: &str, rights: u32) -> Result<dir::OpenFileReply<Handle>, DirError> {
        let who = self.who;
        let (id, kind) = self.host.volume()?.lookup(who.id, name).map_err(dir_error)?;
        if kind != Kind::File {
            return Err(DirError::NotAFile);
        }
        let file = Who { id, kind, scopes: who.scopes & u64::from(rights) & 0b11 }.mint(self.endpoint).ok_or(DirError::NoRoom)?;
        Ok(dir::OpenFileReply { file })
    }

    #[inline(never)]
    fn open_dir(&mut self, name: &str, rights: u32) -> Result<dir::OpenDirReply<Handle>, DirError> {
        let who = self.who;
        let (id, kind) = self.host.volume()?.lookup(who.id, name).map_err(dir_error)?;
        if kind != Kind::Directory {
            return Err(DirError::NotADirectory);
        }
        let dir = Who { id, kind, scopes: who.scopes & u64::from(rights) }.mint(self.endpoint).ok_or(DirError::NoRoom)?;
        Ok(dir::OpenDirReply { dir })
    }

    #[inline]
    fn create_file(&mut self, name: &str) -> Result<dir::CreateFileReply<Handle>, DirError> {
        let who = self.who;
        let id = self.host.volume()?.create(who.id, name, Kind::File, now()).map_err(dir_error)?;
        self.changed(who.id);
        let file = Who { id, kind: Kind::File, scopes: who.scopes & 0b11 }.mint(self.endpoint).ok_or(DirError::NoRoom)?;
        Ok(dir::CreateFileReply { file })
    }

    #[inline(never)]
    fn create_dir(&mut self, name: &str) -> Result<dir::CreateDirReply<Handle>, DirError> {
        let who = self.who;
        let id = self.host.volume()?.create(who.id, name, Kind::Directory, now()).map_err(dir_error)?;
        self.changed(who.id);
        let dir = Who { id, kind: Kind::Directory, scopes: who.scopes }.mint(self.endpoint).ok_or(DirError::NoRoom)?;
        Ok(dir::CreateDirReply { dir })
    }

    #[inline]
    fn unlink(&mut self, name: &str) -> Result<dir::UnlinkReply, DirError> {
        let id = self.who.id;
        let file = self.lent_file(id, name);
        self.host.volume()?.unlink(id, name, now()).map_err(dir_error)?;
        self.removed(file);
        self.changed(id);
        Ok(dir::UnlinkReply {})
    }

    #[inline]
    fn rename(&mut self, old_name: &str, new_name: &str) -> Result<dir::RenameReply, DirError> {
        let id = self.who.id;
        let replaced = self.lent_file(id, new_name);
        self.host.volume()?.rename(id, old_name, id, new_name, now()).map_err(dir_error)?;
        self.removed(replaced);
        self.changed(id);
        Ok(dir::RenameReply {})
    }

    #[inline(never)]
    fn sync(&mut self) -> Result<dir::SyncReply, DirError> {
        self.host.volume()?.sync().map_err(dir_error)?;
        Ok(dir::SyncReply {})
    }

    #[inline(never)]
    fn stats(&mut self) -> Result<dir::StatsReply, DirError> {
        let u = self.host.volume()?.usage();
        Ok(dir::StatsReply { total_blocks: u.total_blocks, free_blocks: u.free_blocks, generation: u.generation })
    }

    fn entries(&mut self, _cursor: u64) -> Result<dir::EntriesReply<'_>, DirError> {
        unreachable!("entries is answered by Server::answer_entries")
    }

    #[inline(never)]
    fn rename_to(&mut self, name: &str, to: Handle, new_name: &str) -> Result<dir::RenameToReply, DirError> {
        self.move_entry(name, to, new_name, true)?;
        Ok(dir::RenameToReply {})
    }

    #[inline(never)]
    fn move_new(&mut self, name: &str, to: Handle, new_name: &str) -> Result<dir::MoveNewReply, DirError> {
        self.move_entry(name, to, new_name, false)?;
        Ok(dir::MoveNewReply {})
    }

    #[inline(never)]
    fn restrict(&mut self, rights: u32) -> Result<dir::RestrictReply<Handle>, DirError> {
        let who = self.who;
        let dir = Who { scopes: who.scopes & u64::from(rights), ..who }.mint(self.endpoint).ok_or(DirError::NoRoom)?;
        Ok(dir::RestrictReply { dir })
    }

    #[inline(never)]
    fn watch(&mut self, changed: Handle) -> Result<dir::WatchReply, DirError> {
        let id = self.who.id;
        match self.host.volume() {
            Ok(fs) => {
                fs.stat(id).map_err(dir_error)?;
            }
            Err(e) if id != ROOT => return Err(e),
            Err(_) => {}
        }
        if self.watchers.len() >= WATCHERS {
            self.watchers.retain(|(_, note)| sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten().is_some());
        }
        if self.watchers.len() >= WATCHERS {
            return Err(DirError::NoRoom);
        }
        self.watchers.push((id, changed));
        Ok(dir::WatchReply {})
    }

    #[inline(never)]
    fn set_modified(&mut self, modified_ns: u64) -> Result<dir::SetModifiedReply, DirError> {
        let id = self.who.id;
        self.host.volume()?.set_modified(id, modified_ns).map_err(dir_error)?;
        Ok(dir::SetModifiedReply {})
    }

    #[cold]
    #[inline(never)]
    fn check(&mut self, data: bool) -> Result<dir::CheckReply, DirError> {
        self.host.check(data)
    }

    #[cold]
    #[inline(never)]
    fn recovery_key(&mut self) -> Result<dir::RecoveryKeyReply<'_>, DirError> {
        self.buf.clear();
        self.key_in_buf = true;
        self.host.recovery_key(&mut self.buf)?;
        Ok(dir::RecoveryKeyReply { key: &self.buf })
    }

    #[cold]
    #[inline(never)]
    fn recover(&mut self, key: &[u8]) -> Result<dir::RecoverReply, DirError> {
        self.host.recover(key)?;
        self.changed(ROOT);
        Ok(dir::RecoverReply {})
    }
}

impl<H: Host> file::Server<Handle> for Server<H> {
    fn stat(&mut self) -> Result<file::StatReply, FileError> {
        let id = self.who.id;
        let s = self.file()?.stat(id).map_err(file_error)?;
        Ok(file::StatReply { stat: file::Stat { id: s.id, size: s.size, generation: s.generation, modified_ns: s.modified_ns } })
    }

    #[inline]
    fn read(&mut self, offset: u64, len: u32) -> Result<file::ReadReply<'_>, FileError> {
        let id = self.who.id;
        let len = (len as usize).min(silica_fs::BLOCK);
        if (offset % silica_fs::BLOCK as u64) as usize + len <= silica_fs::BLOCK && self.host.volume().map_err(no_file)?.reads_in_place() {
            let fs = self.host.volume().map_err(no_file)?;
            let data = fs.read_in_place(id, offset, len).map_err(file_error)?.unwrap_or(&[]);
            return Ok(file::ReadReply { data });
        }
        self.buf.resize(len, 0);
        let buf = &mut self.buf;
        let fs = self.host.volume().map_err(no_file)?;
        let n = fs.read_with(id, offset, len, &mut |at, piece| buf[at..at + piece.len()].copy_from_slice(piece)).map_err(file_error)?;
        Ok(file::ReadReply { data: &self.buf[..n] })
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<file::WriteReply, FileError> {
        let id = self.who.id;
        self.changing(id, offset, offset.saturating_add(data.len() as u64));
        self.file()?.write(id, offset, data, now()).map_err(file_error)?;
        Ok(file::WriteReply { written: data.len() as u32 })
    }

    #[inline(never)]
    fn read_frame(&mut self, offset: u64, frame: Handle, frame_offset: u32, len: u32) -> Result<file::ReadFrameReply, FileError> {
        let id = self.who.id;
        let (lent, len) = Self::lent(&frame, frame_offset, len, Rights(Rights::READ.0 | Rights::WRITE.0))?;
        let region = lent.region();
        let read = self
            .file()?
            .read_with(id, offset, len, &mut |at, piece| region.write_bytes(frame_offset as usize + at, piece))
            .map_err(file_error)?;
        Ok(file::ReadFrameReply { read: read as u32 })
    }

    #[inline(never)]
    fn write_frame(&mut self, offset: u64, frame: Handle, frame_offset: u32, len: u32) -> Result<file::WriteFrameReply, FileError> {
        let id = self.who.id;
        let (lent, len) = Self::lent(&frame, frame_offset, len, Rights::READ)?;
        self.changing(id, offset, offset.saturating_add(len as u64));
        let fs = self.host.volume().map_err(no_file)?;
        let stamp = now();
        self.buf.resize(1 << 16, 0);
        let mut done = 0;
        while done < len {
            let n = self.buf.len().min(len - done);
            lent.region().read_bytes(frame_offset as usize + done, &mut self.buf[..n]);
            fs.write(id, offset + done as u64, &self.buf[..n], stamp).map_err(file_error)?;
            done += n;
        }
        Ok(file::WriteFrameReply { written: done as u32 })
    }

    #[inline(never)]
    fn truncate(&mut self, size: u64) -> Result<file::TruncateReply, FileError> {
        let id = self.who.id;
        self.changing(id, size, u64::MAX);
        self.file()?.truncate(id, size, now()).map_err(file_error)?;
        Ok(file::TruncateReply {})
    }

    #[inline(never)]
    fn sync(&mut self) -> Result<file::SyncReply, FileError> {
        self.file()?.sync().map_err(file_error)?;
        Ok(file::SyncReply {})
    }

    #[inline(never)]
    fn lock(&mut self, shared: bool, holder: Handle, wait: bool) -> Result<file::LockReply<Handle>, FileError> {
        let r = self.lock_range_inner(0, 0, shared, holder, wait)?;
        Ok(file::LockReply { held: r.held, service: r.service })
    }

    #[inline(never)]
    fn lock_range(
        &mut self,
        offset: u64,
        len: u64,
        shared: bool,
        holder: Handle,
        wait: bool,
    ) -> Result<file::LockRangeReply<Handle>, FileError> {
        if !shared && self.who.scopes & file::scope::WRITE == 0 {
            return Err(FileError::ReadOnly);
        }
        self.lock_range_inner(offset, len, shared, holder, wait)
    }

    #[inline(never)]
    fn map_ro(&mut self, offset: u64, len: u64) -> Result<file::MapRoReply<Handle>, FileError> {
        let id = self.who.id;
        let volume = self.host.volume().map_err(no_file)?;
        let size = volume.stat(id).map_err(file_error)?.size;
        if offset >= size {
            return Err(FileError::Invalid);
        }
        let piece = self.windows.get(id, offset, size, |mem, from, len| {
            let shared = mem.shared();
            volume.read_through(id, from, len, &mut |at, piece| shared.write_bytes(at, piece)).map(|_| ())
        });
        let (mem, from, bytes) = piece.map_err(file_error)?.ok_or(FileError::NoRoom)?;
        let end = size.min(from + bytes).min(offset.saturating_add(len));
        Ok(file::MapRoReply {
            frame: windows::lend(mem).ok_or(FileError::NoRoom)?,
            frame_offset: (offset - from) as u32,
            mapped_len: (end - offset) as u32,
        })
    }

    #[inline(never)]
    fn sync_range(&mut self, _offset: u64, _len: u64) -> Result<file::SyncRangeReply, FileError> {
        self.file()?.sync().map_err(file_error)?;
        Ok(file::SyncRangeReply {})
    }

    #[inline(never)]
    fn allocate(&mut self, offset: u64, len: u64) -> Result<file::AllocateReply, FileError> {
        let id = self.who.id;
        let end = offset.checked_add(len).ok_or(FileError::Invalid)?;
        let stat = self.file()?.stat(id).map_err(file_error)?;
        if end > stat.size {
            self.changing(id, end, u64::MAX);
            self.file()?.truncate(id, end, now()).map_err(file_error)?;
        }
        Ok(file::AllocateReply {})
    }

    #[inline(never)]
    fn set_modified(&mut self, modified_ns: u64) -> Result<file::SetModifiedReply, FileError> {
        let id = self.who.id;
        self.file()?.set_modified(id, modified_ns).map_err(file_error)?;
        Ok(file::SetModifiedReply {})
    }

    #[inline(never)]
    fn restrict(&mut self, rights: u32) -> Result<file::RestrictReply<Handle>, FileError> {
        let who = self.who;
        let file = Who { scopes: who.scopes & u64::from(rights) & 0b11, ..who }.mint(self.endpoint).ok_or(FileError::NoRoom)?;
        Ok(file::RestrictReply { file })
    }
}

impl<H: Host> Server<H> {
    #[inline(never)]
    fn lock_range_inner(
        &mut self,
        offset: u64,
        len: u64,
        shared: bool,
        holder: Handle,
        wait: bool,
    ) -> Result<file::LockRangeReply<Handle>, FileError> {
        let id = self.who.id;
        self.file()?.stat(id).map_err(file_error)?;
        let note = sys::inspect_slot(slots::SPACE, holder.cap().0).ok().flatten().ok_or(FileError::Invalid)?;
        if note.ty != ObjectType::Notification || note.rights.0 & Rights::WRITE.0 == 0 {
            return Err(FileError::Invalid);
        }
        let notice = Handle::new(Cap(free_slot().ok_or(FileError::NoRoom)?));
        sys::cap_notice(holder.cap(), self.listen, notice.cap(), self.unlocked).map_err(|_| FileError::NoRoom)?;
        let held = self
            .locks
            .lock_range(id, offset, len, shared, Holder { _notice: notice, note: holder, object: note.object }, wait)
            .map_err(|e| match e {
                Refused::Twice => FileError::Invalid,
                Refused::NoRoom => FileError::NoRoom,
            })?;
        Ok(file::LockRangeReply { held, service: Handle::mint(self.listen, Rights(0), 0) })
    }
}

pub const MOUNT_LABEL: u64 = 16;

#[cfg(test)]
mod tests {
    use super::*;
    use silica_idl_rt::{Caller, CapList, Capability, Header, Status};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FakeCap(u32);
    impl Capability for FakeCap {
        fn object_type(&self) -> Option<&str> {
            Some("Notification")
        }
    }

    struct DummyFile {
        scopes: u64,
    }

    impl file::Server<FakeCap> for DummyFile {
        fn stat(&mut self) -> Result<file::StatReply, FileError> {
            Err(FileError::Invalid)
        }
        fn read(&mut self, _: u64, _: u32) -> Result<file::ReadReply<'_>, FileError> {
            Err(FileError::Invalid)
        }
        fn write(&mut self, _: u64, _: &[u8]) -> Result<file::WriteReply, FileError> {
            Err(FileError::Invalid)
        }
        fn read_frame(&mut self, _: u64, _: FakeCap, _: u32, _: u32) -> Result<file::ReadFrameReply, FileError> {
            Err(FileError::Invalid)
        }
        fn write_frame(&mut self, _: u64, _: FakeCap, _: u32, _: u32) -> Result<file::WriteFrameReply, FileError> {
            Err(FileError::Invalid)
        }
        fn truncate(&mut self, _: u64) -> Result<file::TruncateReply, FileError> {
            Err(FileError::Invalid)
        }
        fn sync(&mut self) -> Result<file::SyncReply, FileError> {
            Err(FileError::Invalid)
        }
        fn restrict(&mut self, _: u32) -> Result<file::RestrictReply<FakeCap>, FileError> {
            Err(FileError::Invalid)
        }
        fn lock(&mut self, _shared: bool, _holder: FakeCap, _wait: bool) -> Result<file::LockReply<FakeCap>, FileError> {
            Ok(file::LockReply { held: true, service: FakeCap(99) })
        }
        fn lock_range(
            &mut self,
            _offset: u64,
            _len: u64,
            shared: bool,
            _holder: FakeCap,
            _wait: bool,
        ) -> Result<file::LockRangeReply<FakeCap>, FileError> {
            if !shared && self.scopes & file::scope::WRITE == 0 {
                return Err(FileError::ReadOnly);
            }
            Ok(file::LockRangeReply { held: true, service: FakeCap(99) })
        }
        fn map_ro(&mut self, _: u64, _: u64) -> Result<file::MapRoReply<FakeCap>, FileError> {
            Err(FileError::Invalid)
        }
        fn sync_range(&mut self, _: u64, _: u64) -> Result<file::SyncRangeReply, FileError> {
            Err(FileError::Invalid)
        }
        fn allocate(&mut self, _: u64, _: u64) -> Result<file::AllocateReply, FileError> {
            Err(FileError::Invalid)
        }
        fn set_modified(&mut self, _: u64) -> Result<file::SetModifiedReply, FileError> {
            Err(FileError::Invalid)
        }
    }

    #[test]
    fn ro_caller_shared_lock_range_succeeds_and_exclusive_rejected() {
        let mut srv = DummyFile { scopes: file::scope::READ };
        let mut req_buf = [0u8; 64];
        let mut req_caps = CapList::new();
        let req_len = file::LockRangeRequest { offset: 0, len: 0, shared: true, holder: FakeCap(7), wait: false }
            .encode_message(&mut req_buf, &mut req_caps)
            .unwrap();
        let mut rep_buf = [0u8; 64];
        let mut rep_caps = CapList::new();
        let rep_len =
            file::dispatch_scoped(&mut srv, Caller(file::scope::READ), &req_buf[..req_len], req_caps, &mut rep_buf, &mut rep_caps);
        let hdr = Header::decode(&rep_buf[..rep_len]).unwrap();
        assert_eq!(hdr.status, Status::Ok, "RO caller must be able to acquire a shared lock_range");

        let mut req_caps = CapList::new();
        let req_len = file::LockRangeRequest { offset: 0, len: 0, shared: false, holder: FakeCap(8), wait: false }
            .encode_message(&mut req_buf, &mut req_caps)
            .unwrap();
        let mut rep_caps = CapList::new();
        let rep_len =
            file::dispatch_scoped(&mut srv, Caller(file::scope::READ), &req_buf[..req_len], req_caps, &mut rep_buf, &mut rep_caps);
        let hdr = Header::decode(&rep_buf[..rep_len]).unwrap();
        assert_eq!(hdr.status, Status::Error);
        let res = silica_idl_rt::decode_reply::<FakeCap, file::LockRangeReply<FakeCap>, FileError>(
            &rep_buf[..rep_len],
            rep_caps,
            file::LockRangeRequest::<FakeCap>::ORDINAL,
        );
        assert_eq!(res, Err(silica_idl_rt::CallError::Error(FileError::ReadOnly)));
    }
}
