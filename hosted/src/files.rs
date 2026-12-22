//! Descriptors, and the directories the program was given.
//!
//! A program has no file system of its own to name things in: only the
//! directories its parent granted, each under a name (the option
//! `dirs=<name>:<grant>,...`, the grant being the number of a capability
//! the parent gave, from `slots::FIRST_GRANT`). `/<name>/a/b` is `a/b` in
//! the directory granted as `<name>`; a relative path is in the first one
//! (the option `cwd=<name>` names another); `/` lists the names. A path is
//! walked one name at a time through the directory service, which refuses
//! `..` itself; here `..` is taken back lexically and refused where it
//! would leave the granted directory. So a program reaches exactly what it
//! was given, as the capabilities allow (a grant narrowed to reading
//! refuses writes), and nothing more once its parent revokes them: every
//! call through a revoked capability fails (`EACCES`).
//!
//! A descriptor is a number for one of: nothing to read (standard input),
//! the program's log (standard output and error), a file, a directory, `/`.

use crate::errno::*;
use crate::pipe::{self, ReadEnd, WriteEnd};
use crate::sync::Lock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::Memory;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};

pub type Dir = dir::Client<Channel, Handle>;
pub type File = file::Client<Channel, Handle>;

/// Rights bits, as the directory service's scopes.
const READ: u32 = 1;
const WRITE: u32 = 2;
const ALL: u32 = 0x1f;
/// The most a message carries of a file's bytes.
pub const CHUNK: usize = 4096;
/// Size of the per-file lent frame for bulk `read_frame` / `write_frame` I/O (64 KiB).
const BULK_BITS: u8 = 16;

pub const O_ACCMODE: i32 = 3;
pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_TRUNC: i32 = 0o1000;
pub const O_APPEND: i32 = 0o2000;
pub const O_DIRECTORY: i32 = 0o200000;

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

pub enum Obj {
    /// Standard input: nothing to read.
    Empty,
    /// Standard output and error: the program's log.
    Log,
    File {
        f: File,
        pos: u64,
        append: bool,
        bulk: Option<Memory>,
    },
    Dir {
        d: Dir,
        cursor: u64,
        done: bool,
        pending: VecDeque<Entry>,
    },
    /// `/`: the names of the granted directories.
    Names {
        next: usize,
        pending: VecDeque<Entry>,
    },
    /// Read end of an in-process byte pipe (`pipe`).
    PipeRead(ReadEnd),
    /// Write end of an in-process byte pipe (`pipe`).
    PipeWrite(WriteEnd),
}

pub type Fd = Arc<Lock<Obj>>;

/// The descriptor table.
static FDS: Lock<Vec<Option<Fd>>> = Lock::new(Vec::new());

/// The granted directories: name and capability.
static DIRS: Lock<Vec<(String, Cap)>> = Lock::new(Vec::new());
/// The one relative paths start in.
static CWD: Lock<Option<Cap>> = Lock::new(None);

/// At start: standard input, output and error, and the granted directories.
pub fn start() {
    {
        let mut fds = FDS.lock();
        fds.push(Some(Arc::new(Lock::new(Obj::Empty))));
        fds.push(Some(Arc::new(Lock::new(Obj::Log))));
        fds.push(Some(Arc::new(Lock::new(Obj::Log))));
    }
    let mut dirs = DIRS.lock();
    if let Some(list) = silica_rt::option("dirs") {
        for item in list.split(',') {
            let Some((name, n)) = item.split_once(':') else { continue };
            let Ok(n) = n.parse::<u64>() else { continue };
            if !name.is_empty() && !name.contains('/') && n < 64 {
                dirs.push((String::from(name), Cap(slots::FIRST_GRANT + n)));
            }
        }
    }
    let cwd = silica_rt::option("cwd").and_then(|c| dirs.iter().find(|d| d.0 == c)).or(dirs.first()).map(|d| d.1);
    *CWD.lock() = cwd;
}

/// The descriptor `fd`.
pub fn get(fd: i32) -> Result<Fd, i32> {
    let fds = FDS.lock();
    usize::try_from(fd).ok().and_then(|i| fds.get(i)).and_then(|f| f.clone()).ok_or(EBADF)
}

/// A new descriptor for `obj`: the lowest free number.
pub fn add(obj: Obj) -> i32 {
    let fd = Arc::new(Lock::new(obj));
    let mut fds = FDS.lock();
    if let Some(i) = fds.iter().position(Option::is_none) {
        fds[i] = Some(fd);
        return i as i32;
    }
    fds.push(Some(fd));
    fds.len() as i32 - 1
}

pub fn close(fd: i32) -> Result<(), i32> {
    let taken = {
        let mut fds = FDS.lock();
        let slot = usize::try_from(fd).ok().and_then(|i| fds.get_mut(i)).ok_or(EBADF)?;
        slot.take().ok_or(EBADF)?
    };
    drop(taken);
    Ok(())
}

/// Create an in-process capability-scoped byte pipe: `(read_fd, write_fd)`.
pub fn pipe() -> (i32, i32) {
    let (r, w) = pipe::pair();
    let rfd = add(Obj::PipeRead(r));
    let wfd = add(Obj::PipeWrite(w));
    (rfd, wfd)
}

/// Derive a temporary capability copy with `rights`, owned by a `Handle`.
fn lend_cap(cap: Cap, rights: Rights) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

/// Read from an open file into `out`, using a reused 64 KiB lent `Frame`
/// (`silica.fs.File::read_frame`) when `out.len() > CHUNK` and falling back
/// cleanly to 4 KiB IPC `read` for small reads or if frame allocation fails.
pub fn read_file(f: &mut File, pos: &mut u64, bulk: &mut Option<Memory>, out: &mut [u8]) -> Result<usize, i32> {
    if out.is_empty() {
        return Ok(0);
    }
    let mut done = 0;
    while done < out.len() {
        let rem = out.len() - done;
        if rem > CHUNK {
            if bulk.is_none() {
                *bulk = Memory::new(BULK_BITS).ok();
            }
            if let Some(mem) = bulk.as_ref()
                && let Some(frame) = lend_cap(mem.frame(), Rights(Rights::READ.0 | Rights::WRITE.0))
            {
                let n = rem.min(mem.len());
                let got = (f.read_frame(*pos, frame, 0, n as u32).map_err(file_error)?.read as usize).min(n);
                if got == 0 {
                    break;
                }
                mem.shared().read_bytes(0, &mut out[done..done + got]);
                *pos += got as u64;
                done += got;
                if got < n {
                    break;
                }
                continue;
            }
        }
        let want = rem.min(CHUNK) as u32;
        let r = f.read(*pos, want).map_err(file_error)?;
        let got = r.data.len().min(rem);
        if got == 0 {
            break;
        }
        out[done..done + got].copy_from_slice(&r.data[..got]);
        *pos += got as u64;
        done += got;
        if got < want as usize {
            break;
        }
    }
    Ok(done)
}

/// Write `bytes` to an open file, using a reused 64 KiB lent `Frame`
/// (`silica.fs.File::write_frame`) when `bytes.len() > CHUNK` and falling back
/// cleanly to 4 KiB IPC `write` for small writes or if frame allocation fails.
pub fn write_file(f: &mut File, pos: &mut u64, append: bool, bulk: &mut Option<Memory>, bytes: &[u8]) -> Result<usize, i32> {
    if append {
        *pos = stat_file(f)?.size;
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut done = 0;
    while done < bytes.len() {
        let rem = bytes.len() - done;
        if rem > CHUNK {
            if bulk.is_none() {
                *bulk = Memory::new(BULK_BITS).ok();
            }
            if let Some(mem) = bulk.as_ref()
                && let Some(frame) = lend_cap(mem.frame(), Rights::READ)
            {
                let n = rem.min(mem.len());
                mem.shared().write_bytes(0, &bytes[done..done + n]);
                let w = (f.write_frame(*pos, frame, 0, n as u32).map_err(file_error)?.written as usize).min(n);
                *pos += w as u64;
                done += w;
                if w == 0 {
                    break;
                }
                continue;
            }
        }
        let end = (done + CHUNK).min(bytes.len());
        let w = f.write(*pos, &bytes[done..end]).map_err(file_error)?.written as usize;
        *pos += w as u64;
        done += w;
        if w == 0 {
            break;
        }
    }
    Ok(done)
}

fn write_log(bytes: &[u8]) {
    if !silica_rt::log::write(bytes) {
        let text = String::from_utf8_lossy(bytes);
        let _ = core::fmt::Write::write_str(&mut silica_rt::Debug, &text);
    }
}

/// Read from descriptor `fd`.
pub fn read(fd: i32, out: &mut [u8]) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::PipeRead(p) => {
            // A pipe waits for its other end, so not under the lock.
            let p = p.pipe();
            drop(o);
            p.read(out)
        }
        Obj::PipeWrite(_) => Err(EBADF),
        Obj::Empty | Obj::Log => Ok(0),
        Obj::File { f, pos, bulk, .. } => read_file(f, pos, bulk, out),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

/// Write to descriptor `fd`.
pub fn write(fd: i32, bytes: &[u8]) -> Result<usize, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::PipeWrite(p) => {
            let p = p.pipe();
            drop(o);
            p.write(bytes)
        }
        Obj::PipeRead(_) | Obj::Empty => Err(EBADF),
        Obj::Log => {
            write_log(bytes);
            Ok(bytes.len())
        }
        Obj::File { f, pos, append, bulk } => write_file(f, pos, *append, bulk, bytes),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

/// Move file `fd`'s position: where it is now.
pub fn seek(fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    let Obj::File { f, pos, .. } = &mut *o else { return Err(ESPIPE) };
    let from = match whence {
        SEEK_SET => 0,
        SEEK_CUR => *pos as i64,
        SEEK_END => stat_file(f)?.size as i64,
        _ => return Err(EINVAL),
    };
    let at = from.checked_add(offset).filter(|a| *a >= 0).ok_or(EINVAL)?;
    *pos = at as u64;
    Ok(at)
}

/// Make what was written to file `fd` durable.
pub fn sync(fd: i32) -> Result<(), i32> {
    match &mut *get(fd)?.lock() {
        Obj::File { f, .. } => f.sync().map(drop).map_err(file_error),
        _ => Ok(()),
    }
}

/// Resize an open file descriptor via `silica.fs.File::truncate`.
pub fn truncate(fd: i32, size: u64) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => f.truncate(size).map(drop).map_err(file_error),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        Obj::Empty | Obj::Log | Obj::PipeRead(_) | Obj::PipeWrite(_) => Err(EINVAL),
    }
}

pub fn dir_error(e: CallError<DirError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            DirError::NotFound => ENOENT,
            DirError::AlreadyExists => EEXIST,
            DirError::NotADirectory => ENOTDIR,
            DirError::NotAFile => EISDIR,
            DirError::NotEmpty => ENOTEMPTY,
            DirError::InvalidName | DirError::Invalid => EINVAL,
            DirError::NoSpace => ENOSPC,
            DirError::ReadOnly => EROFS,
            DirError::NoRoom => EMFILE,
            DirError::WrongKey => EACCES,
            _ => EIO,
        },
        CallError::Transport(t) => transport_error(t),
    }
}

pub fn file_error(e: CallError<FileError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            FileError::Invalid => EINVAL,
            FileError::NoSpace => ENOSPC,
            FileError::ReadOnly => EROFS,
            FileError::NoRoom => EMFILE,
            _ => EIO,
        },
        CallError::Transport(t) => transport_error(t),
    }
}

/// A capability that was revoked, or that does not allow the call: the
/// program has no authority for it (`EACCES`).
fn transport_error(t: TransportError) -> i32 {
    match t {
        TransportError::Revoked | TransportError::PermissionDenied => EACCES,
        _ => EIO,
    }
}

/// A directory a path is walked from or ends at.
pub enum Base {
    /// `/`.
    Names,
    /// A granted directory (the program's capability).
    Granted(Cap),
    /// One opened on the way.
    Opened(Handle),
}

impl Base {
    pub fn client(&self) -> Option<Dir> {
        match self {
            Base::Names => None,
            Base::Granted(c) => Some(Dir::from(Channel::new(*c))),
            Base::Opened(h) => Some(Dir::from(Channel::new(h.cap()))),
        }
    }

    /// The directory as a descriptor's object.
    pub fn into_obj(self) -> Obj {
        match self {
            Base::Names => Obj::Names { next: 0, pending: VecDeque::new() },
            Base::Granted(c) => Obj::Dir { d: Dir::from(Channel::new(c)), cursor: 0, done: false, pending: VecDeque::new() },
            Base::Opened(h) => Obj::Dir { d: Dir::from(Channel::owned(h)), cursor: 0, done: false, pending: VecDeque::new() },
        }
    }
}

/// Result of lexically normalizing a path against the granted-directory model.
#[derive(Debug, PartialEq, Eq)]
pub enum Normalized<'a> {
    /// `/` itself: lists the granted directory names.
    RootList,
    /// Relative to the default granted directory (`cwd`), with components under it.
    Relative(Vec<&'a str>),
    /// Absolute under `/<grant>/...`, with grant name and components under it.
    Absolute { grant: &'a str, parts: Vec<&'a str> },
}

/// Lexically normalize `path`, rejecting invalid UTF-8 (`EINVAL`) and any `..`
/// that would escape a granted directory root (`EACCES`).
pub fn normalize_path(path: &[u8]) -> Result<Normalized<'_>, i32> {
    let path = core::str::from_utf8(path).map_err(|_| EINVAL)?;
    if path.starts_with('/') {
        let mut names: Vec<&str> = Vec::new();
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    // Never escape above a granted directory (`/work/..`) or `/`.
                    if names.len() <= 1 {
                        return Err(EACCES);
                    }
                    names.pop();
                }
                n => names.push(n),
            }
        }
        if names.is_empty() {
            Ok(Normalized::RootList)
        } else {
            let grant = names.remove(0);
            Ok(Normalized::Absolute { grant, parts: names })
        }
    } else {
        let mut names: Vec<&str> = Vec::new();
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    // Never escape above the default granted directory.
                    if names.pop().is_none() {
                        return Err(EACCES);
                    }
                }
                n => names.push(n),
            }
        }
        Ok(Normalized::Relative(names))
    }
}

fn walk_from(root: Cap, parents: &[&str]) -> Result<Base, i32> {
    let mut base = Base::Granted(root);
    for &n in parents {
        let Some(mut d) = base.client() else { return Err(ENOENT) };
        let next = d.open_dir(n, ALL).map_err(dir_error)?.dir;
        base = Base::Opened(next);
    }
    Ok(base)
}

/// Walk `path` to the directory its last name is in: that directory and
/// the name (`None` when the path names the directory itself).
pub fn walk(path: &[u8]) -> Result<(Base, Option<String>), i32> {
    let (root, mut parts) = match normalize_path(path)? {
        Normalized::RootList => return Ok((Base::Names, None)),
        Normalized::Absolute { grant, parts } => {
            let dirs = DIRS.lock();
            let cap = dirs.iter().find(|d| d.0 == grant).map(|d| d.1).ok_or(ENOENT)?;
            (cap, parts)
        }
        Normalized::Relative(parts) => (CWD.lock().ok_or(ENOENT)?, parts),
    };
    let Some(last) = parts.pop() else { return Ok((Base::Granted(root), None)) };
    let base = walk_from(root, &parts)?;
    Ok((base, Some(String::from(last))))
}

fn resolve_for_rename(p: &[u8]) -> Result<(Cap, Vec<&str>), i32> {
    match normalize_path(p)? {
        Normalized::RootList => Err(EACCES),
        Normalized::Absolute { grant, parts } => {
            let dirs = DIRS.lock();
            let cap = dirs.iter().find(|d| d.0 == grant).map(|d| d.1).ok_or(EACCES)?;
            Ok((cap, parts))
        }
        Normalized::Relative(parts) => Ok((CWD.lock().ok_or(EACCES)?, parts)),
    }
}

/// Rename `old_path` to `new_path` strictly within granted directory
/// capabilities: rejects `..` escape (`EACCES`), ungranted roots (`EACCES`),
/// renaming a grant root itself (`EACCES`), and moving across different
/// granted roots (`EXDEV`).
pub fn rename(old_path: &[u8], new_path: &[u8]) -> Result<(), i32> {
    let (old_root, mut old_parts) = resolve_for_rename(old_path)?;
    let (new_root, mut new_parts) = resolve_for_rename(new_path)?;
    let Some(old_name) = old_parts.pop() else { return Err(EACCES) };
    let Some(new_name) = new_parts.pop() else { return Err(EACCES) };
    if old_root != new_root {
        return Err(EXDEV);
    }
    if old_parts == new_parts {
        let parent = walk_from(old_root, &old_parts)?;
        let Some(mut d) = parent.client() else { return Err(EACCES) };
        return d.rename(old_name, new_name).map(drop).map_err(dir_error);
    }
    let old_parent = walk_from(old_root, &old_parts)?;
    let new_parent = walk_from(new_root, &new_parts)?;
    let to_handle = match new_parent {
        Base::Opened(h) => h,
        Base::Granted(cap) => lend_cap(cap, Rights(Rights::WRITE.0 | Rights::GRANT.0)).ok_or(EMFILE)?,
        Base::Names => return Err(EACCES),
    };
    let Some(mut old_dir) = old_parent.client() else { return Err(EACCES) };
    old_dir.rename_to(old_name, to_handle, new_name).map(drop).map_err(dir_error)
}

/// Open `path` as `open(2)` would, with the flags the hosted ABI defines.
pub fn open(path: &[u8], flags: i32) -> Result<i32, i32> {
    let (base, last) = walk(path)?;
    let acc = flags & O_ACCMODE;
    let Some(name) = last else {
        if acc != O_RDONLY {
            return Err(EISDIR);
        }
        return Ok(add(base.into_obj()));
    };
    let Some(mut d) = base.client() else { return Err(ENOENT) };
    if flags & O_DIRECTORY != 0 {
        let h = d.open_dir(&name, ALL).map_err(dir_error)?.dir;
        return Ok(add(Base::Opened(h).into_obj()));
    }
    // Writing asks for reading too, which the directory gives where it
    // can: seeking from the end and appending need the size.
    let rights = if acc == O_RDONLY { READ } else { READ | WRITE };
    let opened = if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        d.create_file(&name).map(|r| r.file)
    } else {
        match d.open_file(&name, rights) {
            Err(CallError::Error(DirError::NotFound)) if flags & O_CREAT != 0 => d.create_file(&name).map(|r| r.file),
            Err(CallError::Error(DirError::NotAFile)) if acc == O_RDONLY => {
                let h = d.open_dir(&name, ALL).map_err(dir_error)?.dir;
                return Ok(add(Base::Opened(h).into_obj()));
            }
            r => r.map(|r| r.file),
        }
    };
    let mut f = File::from(Channel::owned(opened.map_err(dir_error)?));
    if flags & O_TRUNC != 0 && acc != O_RDONLY {
        f.truncate(0).map_err(file_error)?;
    }
    Ok(add(Obj::File { f, pos: 0, append: flags & O_APPEND != 0, bulk: None }))
}

/// What `stat` reports.
pub struct Info {
    pub id: u64,
    pub dir: bool,
    pub size: u64,
    pub modified_ns: u64,
}

pub fn stat_path(path: &[u8]) -> Result<Info, i32> {
    let (base, last) = walk(path)?;
    let Some(name) = last else { return stat_base(&base) };
    let Some(mut d) = base.client() else { return Err(ENOENT) };
    match d.open_file(&name, READ) {
        Ok(r) => stat_file(&mut File::from(Channel::owned(r.file))),
        Err(CallError::Error(DirError::NotAFile)) => {
            let h = d.open_dir(&name, READ).map_err(dir_error)?.dir;
            stat_base(&Base::Opened(h))
        }
        Err(e) => Err(dir_error(e)),
    }
}

fn stat_base(b: &Base) -> Result<Info, i32> {
    let Some(mut d) = b.client() else { return Ok(Info { id: 0, dir: true, size: DIRS.lock().len() as u64, modified_ns: 0 }) };
    stat_dir(&mut d)
}

pub fn stat_dir(d: &mut Dir) -> Result<Info, i32> {
    let s = d.stat().map_err(dir_error)?.stat;
    Ok(Info { id: s.id, dir: true, size: s.size, modified_ns: s.modified_ns })
}

pub fn stat_file(f: &mut File) -> Result<Info, i32> {
    let s = f.stat().map_err(file_error)?.stat;
    Ok(Info { id: s.id, dir: false, size: s.size, modified_ns: s.modified_ns })
}

/// What to do with a path's last name.
pub enum Change {
    MakeDir,
    Remove,
}

pub fn change(path: &[u8], what: Change) -> Result<(), i32> {
    let (base, last) = walk(path)?;
    let name = last.ok_or(EEXIST)?;
    let Some(mut d) = base.client() else { return Err(EACCES) };
    match what {
        Change::MakeDir => d.create_dir(&name).map(drop).map_err(dir_error),
        Change::Remove => d.unlink(&name).map(drop).map_err(dir_error),
    }
}

/// One directory entry.
pub struct Entry {
    pub name: String,
    pub id: u64,
    pub dir: bool,
}

/// The entries of a directory descriptor not yet read, fetched a page at
/// a time (empty at its end).
pub fn entries(obj: &mut Obj) -> Result<&mut VecDeque<Entry>, i32> {
    match obj {
        Obj::Dir { d, cursor, done, pending } => {
            if pending.is_empty() && !*done {
                let page = d.entries(*cursor).map_err(dir_error)?;
                for e in page.entries.iter() {
                    pending.push_back(Entry { name: String::from(e.name), id: e.id, dir: matches!(e.kind, EntryKind::Directory) });
                }
                *done = page.next == 0 || pending.is_empty();
                *cursor = page.next;
            }
            Ok(pending)
        }
        Obj::Names { next, pending } => {
            let dirs = DIRS.lock();
            pending.extend(dirs.iter().skip(*next).map(|d| Entry { name: d.0.clone(), id: 0, dir: true }));
            *next = dirs.len();
            Ok(pending)
        }
        _ => Err(ENOTDIR),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn normalize_relative_and_escape() {
        assert_eq!(normalize_path(b""), Ok(Normalized::Relative(vec![])));
        assert_eq!(normalize_path(b"."), Ok(Normalized::Relative(vec![])));
        assert_eq!(normalize_path(b"a/b/../c"), Ok(Normalized::Relative(vec!["a", "c"])));
        assert_eq!(normalize_path(b"../escape"), Err(EACCES));
        assert_eq!(normalize_path(b"a/../../escape"), Err(EACCES));
        assert_eq!(normalize_path(b".."), Err(EACCES));
    }

    #[test]
    fn normalize_absolute_and_escape() {
        assert_eq!(normalize_path(b"/"), Ok(Normalized::RootList));
        assert_eq!(normalize_path(b"///."), Ok(Normalized::RootList));
        assert_eq!(normalize_path(b"/work"), Ok(Normalized::Absolute { grant: "work", parts: vec![] }));
        assert_eq!(normalize_path(b"/work/sub/../file.txt"), Ok(Normalized::Absolute { grant: "work", parts: vec!["file.txt"] }));
        // Escaping a granted root (`/work/..` or `/work/../ro/x`) must fail EACCES.
        assert_eq!(normalize_path(b"/.."), Err(EACCES));
        assert_eq!(normalize_path(b"/work/.."), Err(EACCES));
        assert_eq!(normalize_path(b"/work/../ro/readme.txt"), Err(EACCES));
        assert_eq!(normalize_path(b"/work/a/../../ro/readme.txt"), Err(EACCES));
    }

    #[test]
    fn normalize_invalid_utf8() {
        assert_eq!(normalize_path(&[0xff, 0xfe]), Err(EINVAL));
    }

    #[test]
    fn rename_rejects_escape_and_ungranted() {
        assert_eq!(rename(b"out.txt", b"../escape"), Err(EACCES));
        assert_eq!(rename(b"../escape", b"out.txt"), Err(EACCES));
        assert_eq!(rename(b"/work/a", b"/work/../ro/b"), Err(EACCES));
        assert_eq!(rename(b"/", b"/work/b"), Err(EACCES));
        assert_eq!(rename(b"/ungranted/a", b"/ungranted/b"), Err(EACCES));
    }
}
