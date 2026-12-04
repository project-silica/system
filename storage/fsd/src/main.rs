//! The filesystem service: a `silica-fs` volume on the machine's data
//! partition, served as `silica.fs.Directory` and `silica.fs.File`.
//!
//! # Capabilities are the handles
//!
//! A capability to a directory or a file is a capability to this service's
//! endpoint whose badge says which object and which rights ([`Who`]); the
//! service keeps nothing for it. So there is no table of open files to
//! fill, a capability costs its holder a slot and the service nothing, and
//! a capability handed out before the service was restarted names the same
//! object after. Only this service badges its endpoint (the kernel badges
//! an unbadged capability once), so a holder cannot make itself a
//! capability to another object or with more rights. Taking one back is
//! the kernel's `CapRevoke`, by whoever handed it on.
//!
//! # The volume
//!
//! It lies on the partition whose GPT type is [`DATA`], opened through the
//! block server. Its key is wrapped under the service's own key (`key`:
//! made from the machine's secret, on no disk), so the partition read on
//! another machine, or by a program that reaches the disk's blocks, is
//! noise; the address space is isolated (`secrets`). A partition of that
//! type whose first two blocks are zeros has never held a volume and is
//! given one. A partition that holds anything else is left alone: the
//! service says why and answers every call `no_volume`.
//!
//! # When the device fails
//!
//! The engine stops writing at the first write that fails and the service
//! ends; the service manager starts it again and the volume is mounted as
//! its last commit left it. Nothing that `sync` returned for is lost.
#![no_std]
#![no_main]

extern crate alloc;

mod store;

use alloc::vec::Vec;
use silica_block::client::Disk;
use silica_block::partitions;
use silica_fs::{Access, Config, Error as FsError, Fs, Kind, ROOT};
use silica_idl_rt::{Array, Caller, CapList, Header, Status, encode_error_reply, status_reply};
use silica_protocols::device::manager;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_protocols::scope;
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{Lent, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use store::Store;

silica_rt::main!(main);

/// Grants: the service's endpoint, the block server, the device manager
/// (to hear of disks), the service's key.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const PARTITIONS: Cap = Cap(slots::FIRST_GRANT + 1);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 2);
const KEY: u64 = slots::FIRST_GRANT + 3;

const NO_PARTITION: &str = "no disk has a Silica data partition";
const LOCKED: &str = "the volume on the data partition is sealed to another key; it is left as it is";
/// The key slots of a volume: the machine's, and its recovery key's.
const MACHINE_SLOT: usize = 0;
const RECOVERY_SLOT: usize = 1;

/// The GPT type of a Silica data partition.
const DATA: &str = "53494c49-4341-4653-8000-646174615f31";

/// Most bytes of a file one `read_frame` or `write_frame` moves: a call
/// that asks for more is answered with this much, and asks again, so no
/// caller holds the service for longer than this takes.
const CALL_MAX: usize = 1 << 20;
/// Directories watched for changes, for all clients together.
const WATCHERS: usize = 64;

/// Whom a capability's badge says the caller is.
#[derive(Clone, Copy)]
struct Who {
    id: u64,
    kind: Kind,
    scopes: u64,
}

impl Who {
    /// Bit 63: one of this service's own badges. Below it, the object's
    /// number (57 bits), whether it is a file, and five bits of scopes.
    const OWN: u64 = 1 << 63;
    const ID_MAX: u64 = (1 << 57) - 1;

    fn of(badge: u64) -> Who {
        if badge & Who::OWN == 0 {
            // The service manager's capability for a consumer: the root,
            // with the scopes the consumer declared (none: none).
            return Who { id: ROOT, kind: Kind::Directory, scopes: scope::of(badge) & 0x1f };
        }
        let kind = if badge >> 5 & 1 == 1 { Kind::File } else { Kind::Directory };
        Who { id: badge >> 6 & Who::ID_MAX, kind, scopes: badge & 0x1f }
    }

    fn badge(&self) -> Option<u64> {
        (self.id <= Who::ID_MAX).then_some(Who::OWN | self.id << 6 | u64::from(self.kind == Kind::File) << 5 | self.scopes & 0x1f)
    }

    /// A capability that says this.
    fn mint(&self) -> Option<Handle> {
        let badge = self.badge()?;
        let slot = free_slot()?;
        if sys::cap_duplicate(slots::SPACE, slot, ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge).is_err() {
            release_slot(slot);
            return None;
        }
        Some(Handle::new(Cap(slot)))
    }
}

fn dir_error(e: FsError) -> DirError {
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
    }
}

fn file_error(e: FsError) -> FileError {
    match e {
        FsError::NotFound => FileError::Gone,
        FsError::NoSpace => FileError::NoSpace,
        FsError::Io | FsError::Locked => FileError::Io,
        FsError::Corrupt => FileError::Corrupt,
        FsError::ReadOnly => FileError::ReadOnly,
        _ => FileError::Invalid,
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

struct Server {
    fs: Option<Fs<Store>>,
    who: Who,
    /// What every capability to this service's endpoint has for `object`.
    endpoint: u64,
    /// Directories watched, and whom to signal.
    watchers: Vec<(u64, Handle)>,
    buf: Vec<u8>,
    /// `buf` holds a key just returned: wiped before the next call.
    key_in_buf: bool,
}

impl Server {
    fn dir(&mut self) -> Result<&mut Fs<Store>, DirError> {
        self.fs.as_mut().ok_or(DirError::NoVolume)
    }

    fn file(&mut self) -> Result<&mut Fs<Store>, FileError> {
        self.fs.as_mut().ok_or(FileError::NoVolume)
    }

    /// Directory `id` changed: tell whoever watches it. A watcher whose
    /// notification is gone is forgotten.
    fn changed(&mut self, id: u64) {
        self.watchers.retain(|(dir, note)| *dir != id || sys::signal(note.cap()).is_ok());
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

    fn answer_entries(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let fail = |reply: &mut [u8], reply_caps: &mut CapList<Handle>, status| {
            status_reply(reply, reply_caps, dir::EntriesRequest::ORDINAL, dir::VERSION, status)
        };
        let req = match dir::EntriesRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(_) => return fail(reply, reply_caps, Status::MalformedRequest),
        };
        let id = self.who.id;
        // What fits a message beside its framing: names, and 28 bytes an
        // entry.
        let listed = self.dir().and_then(|fs| fs.list(id, req.cursor, 2400).map_err(dir_error));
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

impl dir::Server<Handle> for Server {
    fn stat(&mut self) -> Result<dir::StatReply, DirError> {
        let id = self.who.id;
        let s = self.dir()?.stat(id).map_err(dir_error)?;
        Ok(dir::StatReply {
            stat: dir::Stat { id: s.id, kind: wire(s.kind), size: s.size, generation: s.generation, modified_ns: s.modified_ns },
        })
    }

    fn open_file(&mut self, name: &str, rights: u32) -> Result<dir::OpenFileReply<Handle>, DirError> {
        let who = self.who;
        let (id, kind) = self.dir()?.lookup(who.id, name).map_err(dir_error)?;
        if kind != Kind::File {
            return Err(DirError::NotAFile);
        }
        let file = Who { id, kind, scopes: who.scopes & u64::from(rights) & 0b11 }.mint().ok_or(DirError::NoRoom)?;
        Ok(dir::OpenFileReply { file })
    }

    fn open_dir(&mut self, name: &str, rights: u32) -> Result<dir::OpenDirReply<Handle>, DirError> {
        let who = self.who;
        let (id, kind) = self.dir()?.lookup(who.id, name).map_err(dir_error)?;
        if kind != Kind::Directory {
            return Err(DirError::NotADirectory);
        }
        let dir = Who { id, kind, scopes: who.scopes & u64::from(rights) }.mint().ok_or(DirError::NoRoom)?;
        Ok(dir::OpenDirReply { dir })
    }

    fn create_file(&mut self, name: &str) -> Result<dir::CreateFileReply<Handle>, DirError> {
        let who = self.who;
        let id = self.dir()?.create(who.id, name, Kind::File, now()).map_err(dir_error)?;
        self.changed(who.id);
        let file = Who { id, kind: Kind::File, scopes: who.scopes & 0b11 }.mint().ok_or(DirError::NoRoom)?;
        Ok(dir::CreateFileReply { file })
    }

    fn create_dir(&mut self, name: &str) -> Result<dir::CreateDirReply<Handle>, DirError> {
        let who = self.who;
        let id = self.dir()?.create(who.id, name, Kind::Directory, now()).map_err(dir_error)?;
        self.changed(who.id);
        let dir = Who { id, kind: Kind::Directory, scopes: who.scopes }.mint().ok_or(DirError::NoRoom)?;
        Ok(dir::CreateDirReply { dir })
    }

    fn unlink(&mut self, name: &str) -> Result<dir::UnlinkReply, DirError> {
        let id = self.who.id;
        self.dir()?.unlink(id, name, now()).map_err(dir_error)?;
        self.changed(id);
        Ok(dir::UnlinkReply {})
    }

    fn rename(&mut self, old_name: &str, new_name: &str) -> Result<dir::RenameReply, DirError> {
        let id = self.who.id;
        self.dir()?.rename(id, old_name, id, new_name, now()).map_err(dir_error)?;
        self.changed(id);
        Ok(dir::RenameReply {})
    }

    fn sync(&mut self) -> Result<dir::SyncReply, DirError> {
        self.dir()?.sync().map_err(dir_error)?;
        Ok(dir::SyncReply {})
    }

    fn stats(&mut self) -> Result<dir::StatsReply, DirError> {
        let u = self.dir()?.usage();
        Ok(dir::StatsReply { total_blocks: u.total_blocks, free_blocks: u.free_blocks, generation: u.generation })
    }

    fn entries(&mut self, _cursor: u64) -> Result<dir::EntriesReply<'_>, DirError> {
        unreachable!("entries is answered by Server::answer_entries")
    }

    fn rename_to(&mut self, name: &str, to: Handle, new_name: &str) -> Result<dir::RenameToReply, DirError> {
        // What the caller passed must be one of this service's own
        // capabilities, to a directory, that lets its holder add to it.
        let slot = sys::inspect_slot(slots::SPACE, to.cap().0).ok().flatten().ok_or(DirError::Invalid)?;
        if slot.ty != ObjectType::Endpoint || slot.object != self.endpoint {
            return Err(DirError::Invalid);
        }
        let target = Who::of(slot.badge);
        if target.kind != Kind::Directory || target.scopes & dir::scope::CREATE == 0 {
            return Err(DirError::Invalid);
        }
        let from = self.who.id;
        self.dir()?.rename(from, name, target.id, new_name, now()).map_err(dir_error)?;
        self.changed(from);
        self.changed(target.id);
        Ok(dir::RenameToReply {})
    }

    fn restrict(&mut self, rights: u32) -> Result<dir::RestrictReply<Handle>, DirError> {
        let who = self.who;
        let dir = Who { scopes: who.scopes & u64::from(rights), ..who }.mint().ok_or(DirError::NoRoom)?;
        Ok(dir::RestrictReply { dir })
    }

    fn watch(&mut self, changed: Handle) -> Result<dir::WatchReply, DirError> {
        let id = self.who.id;
        // The root is watched with no volume too: for the volume.
        if let Some(fs) = self.fs.as_mut() {
            fs.stat(id).map_err(dir_error)?;
        } else if id != ROOT {
            return Err(DirError::NoVolume);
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

    fn check(&mut self, data: bool) -> Result<dir::CheckReply, DirError> {
        let a = self.dir()?.audit(data).map_err(dir_error)?;
        Ok(dir::CheckReply { files: a.files, directories: a.directories, data_blocks: a.data_blocks, tree_blocks: a.tree_blocks })
    }

    fn recovery_key(&mut self) -> Result<dir::RecoveryKeyReply<'_>, DirError> {
        let fs = self.fs.as_mut().ok_or(DirError::NoVolume)?;
        let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
        silica_rt::random::fill(&mut key);
        silica_rt::random::fill(&mut nonce);
        // Both superblocks carry the new slot before the key leaves: a
        // key returned always opens, and the one before it no longer does.
        let set = fs.set_slot(RECOVERY_SLOT, Some(Access::Kek(&key, nonce)));
        self.buf.clear();
        self.buf.extend_from_slice(&key);
        silica_crypto::wipe(&mut key);
        self.key_in_buf = true;
        set.map_err(dir_error)?;
        println!("fsd: the volume has a new recovery key");
        Ok(dir::RecoveryKeyReply { key: &self.buf })
    }

    fn recover(&mut self, key: &[u8]) -> Result<dir::RecoverReply, DirError> {
        if self.fs.is_some() {
            return Err(DirError::AlreadyExists);
        }
        let key: &[u8; 32] = key.try_into().map_err(|_| DirError::WrongKey)?;
        match volume(Some(key)) {
            Ok(fs) => {
                self.fs = Some(fs);
                self.changed(ROOT);
                Ok(dir::RecoverReply {})
            }
            Err(LOCKED) => Err(DirError::WrongKey),
            Err(why) => {
                println!("fsd: no volume to recover: {why}");
                Err(DirError::NoVolume)
            }
        }
    }
}

impl file::Server<Handle> for Server {
    fn stat(&mut self) -> Result<file::StatReply, FileError> {
        let id = self.who.id;
        let s = self.file()?.stat(id).map_err(file_error)?;
        Ok(file::StatReply { stat: file::Stat { id: s.id, size: s.size, generation: s.generation, modified_ns: s.modified_ns } })
    }

    fn read(&mut self, offset: u64, len: u32) -> Result<file::ReadReply<'_>, FileError> {
        let id = self.who.id;
        let fs = self.fs.as_mut().ok_or(FileError::NoVolume)?;
        self.buf.resize((len as usize).min(3584), 0);
        let n = fs.read(id, offset, &mut self.buf).map_err(file_error)?;
        Ok(file::ReadReply { data: &self.buf[..n] })
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<file::WriteReply, FileError> {
        let id = self.who.id;
        self.file()?.write(id, offset, data, now()).map_err(file_error)?;
        Ok(file::WriteReply { written: data.len() as u32 })
    }

    fn read_frame(&mut self, offset: u64, frame: Handle, frame_offset: u32, len: u32) -> Result<file::ReadFrameReply, FileError> {
        let id = self.who.id;
        let (lent, len) = Server::lent(&frame, frame_offset, len, Rights(Rights::READ.0 | Rights::WRITE.0))?;
        let region = lent.region();
        let read = self
            .file()?
            .read_with(id, offset, len, |at, piece| region.write_bytes(frame_offset as usize + at, piece))
            .map_err(file_error)?;
        Ok(file::ReadFrameReply { read: read as u32 })
    }

    fn write_frame(&mut self, offset: u64, frame: Handle, frame_offset: u32, len: u32) -> Result<file::WriteFrameReply, FileError> {
        let id = self.who.id;
        let (lent, len) = Server::lent(&frame, frame_offset, len, Rights::READ)?;
        let fs = self.fs.as_mut().ok_or(FileError::NoVolume)?;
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

    fn truncate(&mut self, size: u64) -> Result<file::TruncateReply, FileError> {
        let id = self.who.id;
        self.file()?.truncate(id, size, now()).map_err(file_error)?;
        Ok(file::TruncateReply {})
    }

    fn sync(&mut self) -> Result<file::SyncReply, FileError> {
        self.file()?.sync().map_err(file_error)?;
        Ok(file::SyncReply {})
    }

    fn restrict(&mut self, rights: u32) -> Result<file::RestrictReply<Handle>, FileError> {
        let who = self.who;
        let file = Who { scopes: who.scopes & u64::from(rights) & 0b11, ..who }.mint().ok_or(FileError::NoRoom)?;
        Ok(file::RestrictReply { file })
    }
}

/// The service's own key, when the machine has a secret to make it from.
fn key() -> Option<[u8; 32]> {
    let info = sys::inspect_slot(slots::SPACE, KEY).ok()??;
    let lent = Lent::map(Cap(KEY), info.bits, Rights::READ).ok()?;
    let mut key = [0u8; 32];
    if lent.region().len() < key.len() {
        return None;
    }
    lent.region().read_bytes(0, &mut key);
    Some(key)
}

/// The data partition, if the machine has one.
fn data_partition() -> Result<u32, &'static str> {
    let mut server = partitions::Client::<Channel, Handle>::from(Channel::new(PARTITIONS));
    let mut from = 0;
    loop {
        let page = server.list(from).map_err(|_| "the block server does not answer")?;
        if let Some(p) = page.partitions.iter().find(|p| p.kind.eq_ignore_ascii_case(DATA)) {
            return Ok(p.id);
        }
        if page.next == 0 || page.next <= from {
            return Err(NO_PARTITION);
        }
        from = page.next;
    }
}

/// Mount the machine's volume, making it first on a partition that never
/// held one. With `recovery`: the volume there, which the machine's key
/// does not open, opened with its recovery key and sealed to the
/// machine's key from now on (the key it was sealed to before no longer
/// opens it).
fn volume(recovery: Option<&[u8; 32]>) -> Result<Fs<Store>, &'static str> {
    let id = data_partition()?;
    let disk = Disk::open_partition(PARTITIONS, id).map_err(|_| "the data partition cannot be opened")?;
    let mut store = Store::new(disk)?;
    let mut key = key();
    // The engine's share of the memory the service was started with
    // (`memory` in its declaration, the one number to change): nine
    // sixteenths of what is left beside the device's buffers, which with
    // what the engine keeps around each block is some seven tenths. The
    // engine holds no more whatever its clients do (its
    // `tests/memory.rs`); the rest is the service's own.
    let sixteenth = (silica_rt::mem::available() / silica_fs::BLOCK as u64 / 16) as usize;
    if sixteenth < 32 {
        return Err("the service has too little memory for a volume");
    }
    let cfg = Config { nodes: 2 * sixteenth, pages: 4 * sixteenth, dirty_pages: sixteenth, dirty_nodes: 2 * sixteenth };
    let blank = store.blank().map_err(|_| "the data partition cannot be read")?;
    // The volume is sealed to this machine's key. A machine whose image
    // says so (`clear`) has one anyone can read instead; a sealed machine
    // never takes a volume in the clear for its own, or whoever can write
    // the disk could give it one.
    let mut nonce = [0u8; 12];
    silica_rt::random::fill(&mut nonce);
    let access = match (&key, silica_rt::option("clear")) {
        (_, Some(_)) => Access::Clear,
        (Some(key), None) => Access::Kek(key, nonce),
        (None, None) => return Err("the machine has no secret to seal a volume with (clear=1 makes one anyone can read)"),
    };
    let fs = if let Some(recovery) = recovery {
        if blank {
            return Err("the data partition holds no volume");
        }
        let mut again = [0u8; 12];
        silica_rt::random::fill(&mut again);
        let mut fs = Fs::mount(store, Access::Kek(recovery, again), cfg).map_err(|e| match e {
            FsError::Locked => LOCKED,
            FsError::Io => "the data partition cannot be read",
            _ => "the volume on the data partition is damaged; it is left as it is",
        })?;
        fs.set_slot(MACHINE_SLOT, Some(access))
            .map_err(|_| "the volume cannot be sealed to this machine: the data partition cannot be written")?;
        println!("fsd: the volume was opened with its recovery key and is sealed to this machine now");
        fs
    } else if blank {
        let mut volume = [0u8; 32];
        let mut uuid = [0u8; 16];
        silica_rt::random::fill(&mut volume);
        silica_rt::random::fill(&mut uuid);
        let fs = Fs::format(store, uuid, volume, access, cfg);
        silica_crypto::wipe(&mut volume);
        let fs = fs.map_err(|_| "the data partition is too small or cannot be written")?;
        println!("fsd: new volume on partition {id:#x}");
        fs
    } else {
        Fs::mount(store, access, cfg).map_err(|e| match e {
            FsError::Locked => LOCKED,
            FsError::Io => "the data partition cannot be read",
            FsError::Corrupt => "the volume on the data partition is damaged; it is left as it is",
            _ => "the data partition holds no volume and is not empty; it is left as it is",
        })?
    };
    if let Some(key) = key.as_mut() {
        silica_crypto::wipe(key);
    }
    let usage = fs.usage();
    println!("fsd: volume mounted: {} of {} blocks free, commit {}", usage.free_blocks, usage.total_blocks, usage.generation);
    Ok(fs)
}

impl Events for Server {
    fn call(&mut self, badge: u64, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        if core::mem::take(&mut self.key_in_buf) {
            silica_crypto::wipe(&mut self.buf);
        }
        let who = Who::of(badge);
        self.who = who;
        let caller = Caller(who.scopes);
        let n = match who.kind {
            Kind::Directory => {
                let entries = Header::decode(request).is_ok_and(|h| !h.reply && h.ordinal == dir::EntriesRequest::ORDINAL);
                if entries && who.scopes & dir::scope::READ != 0 {
                    self.answer_entries(request, caps, reply, reply_caps)
                } else {
                    dir::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
                }
            }
            Kind::File => file::dispatch_scoped(self, caller, request, caps, reply, reply_caps),
        };
        if self.fs.as_ref().is_some_and(Fs::failed) {
            println!("ERROR: fsd: the device failed under a write; starting again from the last commit");
            silica_rt::exit(1);
        }
        n
    }

    /// The device manager's word that a disk gained or lost its driver:
    /// the data partition may be there now.
    fn signals(&mut self, _signals: u64) {
        if self.fs.is_none() {
            self.mount(false);
        }
    }
}

impl Server {
    /// Mount the volume if its partition is there. A machine whose disks
    /// are still on their way has none yet, which is said only when
    /// `first`; whoever watches the root hears when it comes.
    fn mount(&mut self, first: bool) {
        match volume(None) {
            Ok(fs) => {
                self.fs = Some(fs);
                self.changed(ROOT);
            }
            Err(why) if first || why != NO_PARTITION => println!("fsd: no volume: {why}"),
            Err(_) => {}
        }
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    // Told of disks from before the first look for the partition, so none
    // arrives between the look and the wait.
    let Ok(changed) = Object::new(ObjectType::Notification, 0) else {
        println!("ERROR: fsd: no memory for a notification");
        return 1;
    };
    if let Some(slot) = free_slot() {
        if sys::cap_derive(slots::SPACE, slot, changed.cap(), Rights::WRITE, 1).is_ok() {
            let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
            let _ = devices.watch(manager::Class::Block, Handle::new(Cap(slot)));
        } else {
            release_slot(slot);
        }
    }
    let endpoint = sys::inspect_slot(slots::SPACE, ENDPOINT.0).ok().flatten().map_or(0, |s| s.object);
    let mut server = Server { fs: None, who: Who::of(0), endpoint, watchers: Vec::new(), buf: Vec::new(), key_in_buf: false };
    server.mount(true);
    serve_events(ENDPOINT, changed.cap(), &mut server)
}
