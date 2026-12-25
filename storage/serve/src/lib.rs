//! A volume served as `silica.fs.Directory` and `silica.fs.File`: the one
//! server the filesystem service (the machine's own volume) and each
//! foreign volume's process (`volfs`) run over whatever implements
//! [`silica_fs::Volume`].
//!
//! # Capabilities are the handles
//!
//! A capability to a directory or a file is a capability to the server's
//! endpoint whose badge says which object and which rights ([`Who`]); the
//! server keeps nothing for it. So there is no table of open files to
//! fill, a capability costs its holder a slot and the server nothing, and
//! a capability handed out before the server was restarted names the same
//! object after. Only the server (and whoever made its endpoint: the
//! service manager, a volume's supervisor) badges that endpoint, and the
//! kernel badges an unbadged capability once, so a holder cannot make
//! itself a capability to another object or with more rights. Taking one
//! back is the kernel's `CapRevoke`, by whoever handed it on.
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

/// Most bytes of a file one `read_frame` or `write_frame` moves:
/// a call that asks for more is answered with this much, and asks again, so no
/// caller holds the server for longer than this takes.
const CALL_MAX: usize = 1 << 20;
/// Directories watched for changes, for all clients together.
const WATCHERS: usize = 64;

/// Whom a capability's badge says the caller is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    /// The object's number.
    pub id: u64,
    /// Whether it is a file or a directory.
    pub kind: Kind,
    /// What the holder may do with it (`silica.fs.Directory`'s scopes; a
    /// file has the first two).
    pub scopes: u64,
}

impl Who {
    /// Bit 63: one of the server's own badges. Below it, the object's
    /// number (57 bits), whether it is a file, and five bits of scopes.
    const OWN: u64 = 1 << 63;
    const ID_MAX: u64 = (1 << 57) - 1;

    /// The root with `scopes`: what a volume's supervisor hands out.
    pub const fn root(scopes: u64) -> Who {
        Who { id: ROOT, kind: Kind::Directory, scopes: scopes & 0x1f }
    }

    /// Whom `badge` names.
    pub fn of(badge: u64) -> Who {
        if badge & Who::OWN == 0 {
            // The service manager's capability for a consumer: the root,
            // with the scopes the consumer declared (none: none).
            return Who::root(scope::of(badge));
        }
        let kind = if badge >> 5 & 1 == 1 { Kind::File } else { Kind::Directory };
        Who { id: badge >> 6 & Who::ID_MAX, kind, scopes: badge & 0x1f }
    }

    /// The badge that says this (`None`: the object's number does not fit
    /// one).
    pub fn badge(&self) -> Option<u64> {
        (self.id <= Who::ID_MAX).then_some(Who::OWN | self.id << 6 | u64::from(self.kind == Kind::File) << 5 | self.scopes & 0x1f)
    }

    /// A capability to `endpoint` that says this, made as the reply that
    /// carries it is delivered (`Handle::mint`).
    pub fn mint(&self, endpoint: Cap) -> Option<Handle> {
        Some(Handle::mint(endpoint, Rights(Rights::WRITE.0 | Rights::GRANT.0), self.badge()?))
    }
}

/// An engine's error, as a directory's caller sees it.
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

/// Why there is no volume, as a file's caller sees it.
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

/// When a change is made, for the object's metadata: the wall clock when
/// the machine knows the time, else time since boot.
fn now() -> u64 {
    silica_rt::time::now().map_or_else(|| silica_rt::clock().now(), |wall| wall.ns)
}

/// What a [`Server`] serves: a volume, when there is one, and what only
/// some volumes can do.
pub trait Host {
    /// The volume's engine.
    type Volume: Volume + ?Sized;

    /// The volume, or what every call is answered while there is none
    /// (`no_volume`; `corrupt`, `io` or `invalid` when one was found and
    /// could not be mounted).
    fn volume(&mut self) -> Result<&mut Self::Volume, DirError>;

    /// `silica.fs.Directory`'s `check`.
    fn check(&mut self, _data: bool) -> Result<dir::CheckReply, DirError> {
        Err(DirError::Invalid)
    }

    /// `recovery_key`: the new key, appended to `key` (which the server
    /// wipes once the reply has gone).
    fn recovery_key(&mut self, _key: &mut Vec<u8>) -> Result<(), DirError> {
        Err(DirError::Invalid)
    }

    /// `recover`.
    fn recover(&mut self, _key: &[u8]) -> Result<(), DirError> {
        Err(DirError::Invalid)
    }
}

/// A lock's holder: the notification its owner lent, and the kernel's word
/// for when that goes.
struct Holder {
    /// Declared first, so it goes first: letting go of `note` here signals
    /// nothing.
    _notice: Handle,
    note: Handle,
    /// The kernel's number for the notification.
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

/// The server of one volume.
pub struct Server<H: Host> {
    /// What it serves.
    pub host: H,
    /// The endpoint its capabilities are made of.
    endpoint: Cap,
    /// What every capability to that endpoint has for `object`.
    object: u64,
    who: Who,
    /// Directories watched, and whom to signal.
    watchers: Vec<(u64, Handle)>,
    /// Files locked, and who waits for them.
    locks: Locks<Holder>,
    /// What `map_ro` lends.
    windows: Windows<SharedMemory>,
    /// Signalled with `unlocked` when a lock's holder goes.
    listen: Cap,
    unlocked: u64,
    buf: Vec<u8>,
    /// `buf` holds a key just returned: wiped before the next call.
    key_in_buf: bool,
}

impl<H: Host> Server<H> {
    /// A server of `host` whose clients call `endpoint`, and which is to
    /// have its [`Server::unlocked`] called when `listen` is signalled with
    /// the bits `unlocked`. It keeps up to `windows` bytes of files to lend.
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

    /// Memory is short: take back most of what files are lent in.
    pub fn shrink(&mut self) {
        self.windows.shrink();
    }

    /// Bytes `from` to `to` of file `id` are about to change; what lies
    /// between its end and `from`, if anything, becomes zeros. Said before
    /// it is done, so that what fails halfway leaves nothing old behind.
    fn changing(&mut self, id: u64, from: u64, to: u64) {
        if self.windows.has(id) {
            let size = self.host.volume().ok().and_then(|v| v.stat(id).ok()).map_or(0, |s| s.size);
            self.windows.changed(id, from.min(size), to);
        }
    }

    /// The file `name` in directory `dir`, if any of it is lent.
    fn lent_file(&mut self, dir: u64, name: &str) -> Option<u64> {
        if self.windows.is_empty() {
            return None;
        }
        let (id, _) = self.host.volume().ok()?.lookup(dir, name).ok()?;
        self.windows.has(id).then_some(id)
    }

    /// `file` was removed, or replaced by another, unless it is still there.
    fn removed(&mut self, file: Option<u64>) {
        if let Some(id) = file
            && self.host.volume().is_ok_and(|v| v.stat(id).is_err())
        {
            self.windows.removed(id);
        }
    }

    /// The holder of some lock is gone: give it to who waits.
    pub fn unlocked(&mut self) {
        self.locks.settle(None);
    }

    /// Directory `id` changed: tell whoever watches it. A watcher whose
    /// notification is gone is forgotten.
    pub fn changed(&mut self, id: u64) {
        self.watchers.retain(|(dir, note)| *dir != id || sys::signal(note.cap()).is_ok());
    }

    /// Answer the request that arrived through a capability with `badge`
    /// (what `silica_rt::ipc::Events::call` is given): returns the reply's
    /// length.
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
        // What the caller passed must be one of this server's own
        // capabilities, to a directory, that lets its holder add to it.
        let slot = sys::inspect_slot(slots::SPACE, to.cap().0).ok().flatten().ok_or(DirError::Invalid)?;
        if slot.ty != ObjectType::Endpoint || slot.object != self.object {
            return Err(DirError::Invalid);
        }
        let target = Who::of(slot.badge);
        if target.kind != Kind::Directory || target.scopes & dir::scope::CREATE == 0 {
            return Err(DirError::Invalid);
        }
        let from = self.who.id;
        // This server serializes mutations. No client can insert an entry
        // between the lookup and rename in this single dispatch.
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

    /// A frame a caller lent, mapped; and how much of `len` from `at` lies
    /// in it and in one call.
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
        // What fits a message beside its framing: names, and 28 bytes an
        // entry.
        let listed = self.host.volume().and_then(|fs| fs.list(id, req.cursor, 2400).map_err(dir_error));
        // The reply buffer is asked for once the listing (and the calls it
        // made) is done.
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
        // The root is watched with no volume too: for the volume.
        match self.host.volume() {
            Ok(fs) => {
                fs.stat(id).map_err(dir_error)?;
            }
            Err(e) if id != ROOT => return Err(e),
            Err(_) => {}
        }
        if self.watchers.len() >= WATCHERS {
            // Those whose notification is gone make room.
            self.watchers.retain(|(_, note)| sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten().is_some());
        }
        if self.watchers.len() >= WATCHERS {
            return Err(DirError::NoRoom);
        }
        self.watchers.push((id, changed));
        Ok(dir::WatchReply {})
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
        // Wiped before the next call whether or not the key was set: the
        // host may have written it before it failed.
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
        // Bytes in one block go into the reply from where the volume keeps
        // them: one copy fewer.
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
        // The caller can change its frame while it is read: what is
        // written is what was copied out, piece by piece.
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
        // One that cannot be signalled could not be told of its lock.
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
        // It can do nothing with this one but see it go.
        Ok(file::LockRangeReply { held, service: Handle::mint(self.listen, Rights(0), 0) })
    }
}

/// Label of the message a foreign volume's process sends its parent (as it
/// sends its exit) once it has tried to mount its volume, before its first
/// wait for calls: word 0 is the volume's format as `silica.fs.Volumes`
/// numbers it, or 0 when there is none to serve (its directory then says
/// why to every call).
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
    }

    #[test]
    fn ro_caller_shared_lock_range_succeeds_and_exclusive_rejected() {
        let mut srv = DummyFile { scopes: file::scope::READ };
        // Shared lock_range under READ-only scope succeeds.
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

        // Exclusive lock_range under READ-only scope fails with ReadOnly.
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
