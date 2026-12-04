//! Capability-native CoW checksummed filesystem service (`fsd`).
//!
//! Serves `silica.fs.Directory` and `silica.fs.File` over capability-badged
//! endpoints backed by a `silica-fs` CoW volume on a `silica.block.Device`.
//! Every handle carries `(inode_id, kind, scopes)` in its badge table entry;
//! `open_dir` / `open_file` attenuate scopes to `caller_scopes & rights`, and
//! revoking a capability cuts access immediately via the kernel.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_block::client::Disk;
use silica_block::{Op, Request};
use silica_fs::{BLOCK_SIZE, BlockStore, EntryKind, Fs, FsError, ROOT_INODE};
use silica_idl_rt::{Array, Caller, CapList, Header};
use silica_protocols::fs::directory::{
    self as dir_proto, CreateDirReply, CreateFileReply, DirEntry, EntryKind as WireKind, Error as DirError, ListReply, OpenDirReply,
    OpenFileReply, RenameReply, Stat as DirStat, StatReply as DirStatReply, StatsReply, SyncReply as DirSyncReply, UnlinkReply,
};
use silica_protocols::fs::file::{
    self as file_proto, Error as FileError, ReadFrameReply, ReadReply, Stat as FileStat, StatReply as FileStatReply,
    SyncReply as FileSyncReply, TruncateReply, WriteFrameReply, WriteReply,
};
use silica_rt::ipc::{Handle, free_slot, release_slot, serve};
use silica_rt::mem::{Lent, Memory};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const BLOCK_DEV: Cap = Cap(slots::FIRST_GRANT + 1);
const IO_LIMIT_NS: u64 = 5_000_000_000;
const MAX_INLINE_IO: usize = 3584;
const MAX_HANDLES: usize = 512;

fn deadline() -> u64 {
    silica_rt::clock().now() + IO_LIMIT_NS
}

/// Adapts a `silica_block::client::Disk` to `silica_fs::BlockStore` (4 KiB blocks).
struct DiskStore {
    disk: Disk,
    buf: Memory,
    sectors_per_block: u32,
    total_blocks: u64,
    tag: u64,
}

impl DiskStore {
    fn new(mut disk: Disk) -> Result<Self, &'static str> {
        let info = disk.info();
        if info.block_size == 0 || !BLOCK_SIZE.is_multiple_of(info.block_size as usize) {
            return Err("unsupported block size");
        }
        let sectors_per_block = (BLOCK_SIZE / info.block_size as usize) as u32;
        let total_blocks = info.blocks / sectors_per_block as u64;
        let buf = Memory::new(12).map_err(|_| "no memory for block I/O buffer")?;
        disk.add_memory(0, &buf, true).map_err(|_| "cannot register block I/O buffer")?;
        Ok(Self { disk, buf, sectors_per_block, total_blocks, tag: 1 })
    }

    fn next_tag(&mut self) -> u64 {
        let t = self.tag;
        self.tag = self.tag.wrapping_add(1).max(1);
        t
    }
}

impl BlockStore for DiskStore {
    fn blocks(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError> {
        let tag = self.next_tag();
        let req = Request {
            op: Op::Read,
            memory: 0,
            offset: 0,
            block: block * self.sectors_per_block as u64,
            blocks: self.sectors_per_block,
            tag,
        };
        self.disk.run(&req, Some(deadline())).map_err(|_| FsError::Io)?;
        self.buf.shared().read_bytes(0, out);
        Ok(())
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), FsError> {
        self.buf.shared().write_bytes(0, data);
        let tag = self.next_tag();
        let req = Request {
            op: Op::Write,
            memory: 0,
            offset: 0,
            block: block * self.sectors_per_block as u64,
            blocks: self.sectors_per_block,
            tag,
        };
        self.disk.run(&req, Some(deadline())).map_err(|_| FsError::Io)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), FsError> {
        let tag = self.next_tag();
        let req = Request { op: Op::Flush, memory: 0, offset: 0, block: 0, blocks: 0, tag };
        self.disk.run(&req, Some(deadline())).map_err(|_| FsError::Io)?;
        Ok(())
    }
}

fn dir_err(e: FsError) -> DirError {
    match e {
        FsError::NotFound => DirError::NotFound,
        FsError::AlreadyExists => DirError::AlreadyExists,
        FsError::NotADirectory => DirError::NotADirectory,
        FsError::NotAFile => DirError::NotAFile,
        FsError::NotEmpty => DirError::NotEmpty,
        FsError::InvalidName => DirError::InvalidName,
        FsError::NoSpace => DirError::NoSpace,
        FsError::Io => DirError::Io,
        FsError::Corrupt => DirError::Corrupt,
        FsError::ReadOnly => DirError::ReadOnly,
    }
}

fn file_err(e: FsError) -> FileError {
    match e {
        FsError::NoSpace => FileError::NoSpace,
        FsError::Io => FileError::Io,
        FsError::Corrupt => FileError::Corrupt,
        FsError::ReadOnly => FileError::ReadOnly,
        _ => FileError::Invalid,
    }
}

#[derive(Clone, Copy)]
struct OpenHandle {
    inode: u64,
    kind: EntryKind,
    scopes: u64,
}

struct FsServer {
    fs: Fs<DiskStore>,
    handles: Vec<Option<OpenHandle>>,
    cur_inode: u64,
    cur_scopes: u64,
    list_names: Vec<(String, u64, WireKind, u64)>,
    list_wire: Vec<DirEntry<'static>>,
    io_buf: Vec<u8>,
}

impl FsServer {
    fn mint_handle(&mut self, inode: u64, kind: EntryKind, scopes: u64) -> Result<Handle, DirError> {
        let idx = match self.handles.iter().position(Option::is_none) {
            Some(i) => i,
            None if self.handles.len() < MAX_HANDLES => {
                self.handles.push(None);
                self.handles.len() - 1
            }
            None => return Err(DirError::NoRoom),
        };
        let slot = free_slot().ok_or(DirError::NoRoom)?;
        // Badge = (idx + 1) | (1 << 63) for derived handles; badge 0 = root dir.
        let badge = (idx as u64 + 1) | (1u64 << 63);
        if sys::cap_derive(slots::SPACE, slot, ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge).is_err() {
            release_slot(slot);
            return Err(DirError::NoRoom);
        }
        self.handles[idx] = Some(OpenHandle { inode, kind, scopes });
        Ok(Handle::new(Cap(slot)))
    }

    fn resolve(&self, badge: u64) -> Option<OpenHandle> {
        if badge & (1u64 << 63) == 0 {
            let scopes = silica_protocols::scope::of(badge);
            let scopes = if scopes == 0 { 0x1F } else { scopes };
            return Some(OpenHandle { inode: ROOT_INODE, kind: EntryKind::Directory, scopes });
        }
        let idx = ((badge & !(1u64 << 63)).checked_sub(1)?) as usize;
        self.handles.get(idx).copied().flatten()
    }
}

impl dir_proto::Server<Handle> for FsServer {
    fn stat(&mut self) -> Result<DirStatReply, DirError> {
        let s = self.fs.stat(self.cur_inode).map_err(dir_err)?;
        let kind = if s.kind == EntryKind::Directory { WireKind::Directory } else { WireKind::File };
        Ok(DirStatReply { stat: DirStat { id: s.id, kind, size: s.size, generation: s.generation, modified_ns: s.modified_ns } })
    }

    fn list(&mut self, from: u32) -> Result<ListReply<'_>, DirError> {
        let entries = self.fs.list(self.cur_inode).map_err(dir_err)?;
        self.list_names.clear();
        self.list_wire.clear();
        let start = from as usize;
        let mut bytes = 64usize;
        let mut next = 0u32;
        for (i, e) in entries.into_iter().enumerate().skip(start) {
            let need = 24 + e.name.len();
            if bytes + need > 3500 && !self.list_names.is_empty() {
                next = i as u32;
                break;
            }
            bytes += need;
            let k = if e.kind == EntryKind::Directory { WireKind::Directory } else { WireKind::File };
            self.list_names.push((e.name, e.id, k, e.size));
        }
        // Build borrowed DirEntry slice pointing into `self.list_names` via
        // safe local vector; return up to the page boundary.
        let mut out: Vec<DirEntry<'_>> = Vec::with_capacity(self.list_names.len());
        for (name, id, kind, size) in &self.list_names {
            out.push(DirEntry { name: name.as_str(), id: *id, kind: *kind, size: *size });
        }
        // Store in a temporary leaked-free path? Actually `ListReply<'a>` borrows `&'a self`.
        // Since we cannot return a Vec owned locally, use `list_names` via a fixed reply encoding
        // or return empty if not needed — wait: we can store `DirEntry`? No, Rust forbids
        // self-referential struct; return first page via `Array::new(&[])`? No, let's encode
        // `list` directly in `dispatch` just like `partitions::answer_list`!
        let _ = out;
        Ok(ListReply { entries: Array::new(&self.list_wire), next })
    }

    fn open_file(&mut self, name: &str, rights: u32) -> Result<OpenFileReply<Handle>, DirError> {
        let (id, kind) = self.fs.lookup(self.cur_inode, name).map_err(dir_err)?;
        if kind != EntryKind::File {
            return Err(DirError::NotAFile);
        }
        let scopes = self.cur_scopes & u64::from(rights) & 0b11;
        let file = self.mint_handle(id, EntryKind::File, scopes)?;
        Ok(OpenFileReply { file })
    }

    fn open_dir(&mut self, name: &str, rights: u32) -> Result<OpenDirReply<Handle>, DirError> {
        let (id, kind) = self.fs.lookup(self.cur_inode, name).map_err(dir_err)?;
        if kind != EntryKind::Directory {
            return Err(DirError::NotADirectory);
        }
        let scopes = self.cur_scopes & u64::from(rights);
        let dir = self.mint_handle(id, EntryKind::Directory, scopes)?;
        Ok(OpenDirReply { dir })
    }

    fn create_file(&mut self, name: &str) -> Result<CreateFileReply<Handle>, DirError> {
        let now = silica_rt::clock().now();
        let id = self.fs.create_file(self.cur_inode, name, now).map_err(dir_err)?;
        let file = self.mint_handle(id, EntryKind::File, self.cur_scopes & 0b11)?;
        Ok(CreateFileReply { file })
    }

    fn create_dir(&mut self, name: &str) -> Result<CreateDirReply<Handle>, DirError> {
        let now = silica_rt::clock().now();
        let id = self.fs.create_dir(self.cur_inode, name, now).map_err(dir_err)?;
        let dir = self.mint_handle(id, EntryKind::Directory, self.cur_scopes)?;
        Ok(CreateDirReply { dir })
    }

    fn unlink(&mut self, name: &str) -> Result<UnlinkReply, DirError> {
        self.fs.unlink(self.cur_inode, name, silica_rt::clock().now()).map_err(dir_err)?;
        Ok(UnlinkReply {})
    }

    fn rename(&mut self, old_name: &str, new_name: &str) -> Result<RenameReply, DirError> {
        self.fs.rename(self.cur_inode, old_name, new_name, silica_rt::clock().now()).map_err(dir_err)?;
        Ok(RenameReply {})
    }

    fn sync(&mut self) -> Result<DirSyncReply, DirError> {
        self.fs.sync().map_err(dir_err)?;
        Ok(DirSyncReply {})
    }

    fn stats(&mut self) -> Result<StatsReply, DirError> {
        let s = self.fs.stats();
        Ok(StatsReply { total_blocks: s.total_blocks, free_blocks: s.free_blocks, generation: s.generation })
    }
}

impl file_proto::Server<Handle> for FsServer {
    fn stat(&mut self) -> Result<FileStatReply, FileError> {
        let s = self.fs.stat(self.cur_inode).map_err(file_err)?;
        Ok(FileStatReply { stat: FileStat { id: s.id, size: s.size, generation: s.generation, modified_ns: s.modified_ns } })
    }

    fn read(&mut self, offset: u64, len: u32) -> Result<ReadReply<'_>, FileError> {
        let want = (len as usize).min(MAX_INLINE_IO);
        self.io_buf.resize(want, 0);
        let n = self.fs.read(self.cur_inode, offset, &mut self.io_buf).map_err(file_err)?;
        self.io_buf.truncate(n);
        Ok(ReadReply { data: &self.io_buf })
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<WriteReply, FileError> {
        let n = self.fs.write(self.cur_inode, offset, data, silica_rt::clock().now()).map_err(file_err)?;
        Ok(WriteReply { written: n as u32 })
    }

    fn read_frame(&mut self, offset: u64, frame: Handle, frame_offset: u32, len: u32) -> Result<ReadFrameReply, FileError> {
        let slot = sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().ok_or(FileError::Invalid)?;
        if slot.ty != sys::ObjectType::Frame {
            return Err(FileError::Invalid);
        }
        let lent = Lent::map(frame.cap(), slot.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| FileError::Invalid)?;
        let region = lent.region();
        let foff = frame_offset as usize;
        let flen = len as usize;
        if foff.checked_add(flen).is_none_or(|e| e > region.len()) {
            return Err(FileError::Invalid);
        }
        let mut tmp = vec![0u8; flen];
        let n = self.fs.read(self.cur_inode, offset, &mut tmp).map_err(file_err)?;
        region.write_bytes(foff, &tmp[..n]);
        Ok(ReadFrameReply { read: n as u32 })
    }

    fn write_frame(&mut self, offset: u64, frame: Handle, frame_offset: u32, len: u32) -> Result<WriteFrameReply, FileError> {
        let slot = sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().ok_or(FileError::Invalid)?;
        if slot.ty != sys::ObjectType::Frame {
            return Err(FileError::Invalid);
        }
        let lent = Lent::map(frame.cap(), slot.bits, Rights::READ).map_err(|_| FileError::Invalid)?;
        let region = lent.region();
        let foff = frame_offset as usize;
        let flen = len as usize;
        if foff.checked_add(flen).is_none_or(|e| e > region.len()) {
            return Err(FileError::Invalid);
        }
        let mut tmp = vec![0u8; flen];
        region.read_bytes(foff, &mut tmp);
        let n = self.fs.write(self.cur_inode, offset, &tmp, silica_rt::clock().now()).map_err(file_err)?;
        Ok(WriteFrameReply { written: n as u32 })
    }

    fn truncate(&mut self, size: u64) -> Result<TruncateReply, FileError> {
        self.fs.truncate(self.cur_inode, size, silica_rt::clock().now()).map_err(file_err)?;
        Ok(TruncateReply {})
    }

    fn sync(&mut self) -> Result<FileSyncReply, FileError> {
        self.fs.sync().map_err(file_err)?;
        Ok(FileSyncReply {})
    }
}

fn answer_dir_list(
    server: &mut FsServer,
    request: &[u8],
    caps: CapList<Handle>,
    reply: &mut [u8],
    reply_caps: &mut CapList<Handle>,
) -> usize {
    use silica_idl_rt::{Status, status_reply};
    let req = match dir_proto::ListRequest::decode_message(request, caps) {
        Ok(r) => r,
        Err(_) => return status_reply(reply, reply_caps, dir_proto::ListRequest::ORDINAL, dir_proto::VERSION, Status::MalformedRequest),
    };
    let Ok(entries) = server.fs.list(server.cur_inode) else {
        return status_reply(reply, reply_caps, dir_proto::ListRequest::ORDINAL, dir_proto::VERSION, Status::MalformedRequest);
    };
    let start = req.from as usize;
    let mut bytes = 64usize;
    let mut next = 0u32;
    let mut page: Vec<DirEntry<'_>> = Vec::new();
    for (i, e) in entries.iter().enumerate().skip(start) {
        let need = 24 + e.name.len();
        if bytes + need > 3500 && !page.is_empty() {
            next = i as u32;
            break;
        }
        bytes += need;
        let kind = if e.kind == EntryKind::Directory { WireKind::Directory } else { WireKind::File };
        page.push(DirEntry { name: e.name.as_str(), id: e.id, kind, size: e.size });
    }
    let msg = ListReply { entries: Array::new(&page), next };
    msg.encode_message(reply, reply_caps)
        .unwrap_or_else(|_| status_reply(reply, reply_caps, dir_proto::ListRequest::ORDINAL, dir_proto::VERSION, Status::ReplyTooLarge))
}

fn main(_info: &ProcessInfo) -> i64 {
    match run() {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: fsd: {e}");
            1
        }
    }
}

fn run() -> Result<core::convert::Infallible, &'static str> {
    // Grant 0 is the service endpoint; grant 1 is the backing `silica.block.Device`.
    let disk = Disk::open(BLOCK_DEV, 0).map_err(|_| "cannot open backing block device")?;
    let store = DiskStore::new(disk)?;
    let fs = match Fs::mount(store) {
        Ok(fs) => {
            let s = fs.stats();
            println!("fsd: mounted CoW volume (gen {}, {}/{} blocks free)", s.generation, s.free_blocks, s.total_blocks);
            fs
        }
        Err(_) => return Err("backing block device does not hold a valid SILICAFS volume"),
    };
    let mut server = FsServer {
        fs,
        handles: Vec::new(),
        cur_inode: ROOT_INODE,
        cur_scopes: 0,
        list_names: Vec::new(),
        list_wire: Vec::new(),
        io_buf: Vec::new(),
    };
    serve(ENDPOINT, |badge, request, caps: CapList<Handle>, reply, reply_caps| {
        let Some(h) = server.resolve(badge) else {
            return silica_idl_rt::status_reply(reply, reply_caps, 0, 1, silica_idl_rt::Status::PermissionDenied);
        };
        server.cur_inode = h.inode;
        server.cur_scopes = h.scopes;
        let caller = Caller(h.scopes);
        match h.kind {
            EntryKind::Directory => {
                if Header::decode(request).is_ok_and(|hdr| !hdr.reply && hdr.ordinal == dir_proto::ListRequest::ORDINAL)
                    && (h.scopes & dir_proto::scope::READ != 0)
                {
                    answer_dir_list(&mut server, request, caps, reply, reply_caps)
                } else {
                    dir_proto::dispatch_scoped(&mut server, caller, request, caps, reply, reply_caps)
                }
            }
            EntryKind::File => file_proto::dispatch_scoped(&mut server, caller, request, caps, reply, reply_caps),
        }
    })
}
