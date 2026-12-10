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
use crate::pipe::{self, ReadEnd, ShmReadEnd, ShmWriteEnd, WriteEnd};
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
        cap: Cap,
        name: String,
        cursor: u64,
        done: bool,
        pending: VecDeque<Entry>,
    },
    /// `/`: the names of the granted directories.
    Names {
        next: usize,
        pending: VecDeque<Entry>,
    },
    /// A TCP socket (`net`).
    Socket(crate::net::Socket),
    /// Read end of an in-process byte pipe (`pipe`).
    PipeRead(ReadEnd),
    /// Write end of an in-process byte pipe (`pipe`).
    PipeWrite(WriteEnd),
    /// Read end of a cross-process shared-memory byte pipe (`pipe`).
    ShmPipeRead(ShmReadEnd),
    /// Write end of a cross-process shared-memory byte pipe (`pipe`).
    ShmPipeWrite(ShmWriteEnd),
}

pub type Fd = Arc<Lock<Obj>>;

/// The descriptor table.
static FDS: Lock<Vec<Option<Fd>>> = Lock::new(Vec::new());

/// The granted directories: name and capability.
static DIRS: Lock<Vec<(String, Cap)>> = Lock::new(Vec::new());
/// The one relative paths start in: name and capability.
static CWD: Lock<Option<(String, Cap)>> = Lock::new(None);
/// Lexical subdirectory path components under the active `CWD` grant (empty = grant root).
static CWD_SUBPATH: Lock<Vec<String>> = Lock::new(Vec::new());

/// At start: standard input, output and error (binding cross-process
/// shared-memory stdio pipes when granted via `stdin`/`stdout`/`stderr`
/// options), and the granted directories.
pub fn start() {
    let stdin = silica_rt::option("stdin")
        .and_then(pipe::parse_pipe_spec)
        .and_then(|(r, rn, wn)| ShmReadEnd::attach(r, rn, wn))
        .map_or(Obj::Empty, Obj::ShmPipeRead);
    let stdout = silica_rt::option("stdout")
        .and_then(pipe::parse_pipe_spec)
        .and_then(|(r, rn, wn)| ShmWriteEnd::attach(r, rn, wn))
        .map_or(Obj::Log, Obj::ShmPipeWrite);
    let stderr = silica_rt::option("stderr")
        .and_then(pipe::parse_pipe_spec)
        .and_then(|(r, rn, wn)| ShmWriteEnd::attach(r, rn, wn))
        .map_or(Obj::Log, Obj::ShmPipeWrite);
    {
        let mut fds = FDS.lock();
        fds.push(Some(Arc::new(Lock::new(stdin))));
        fds.push(Some(Arc::new(Lock::new(stdout))));
        fds.push(Some(Arc::new(Lock::new(stderr))));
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
    let cwd = silica_rt::option("cwd").and_then(|c| dirs.iter().find(|d| d.0 == c)).or(dirs.first()).cloned();
    *CWD.lock() = cwd;
    CWD_SUBPATH.lock().clear();
}

/// Close all open cross-process shared-memory write pipe ends so peers receive
/// a clean EOF before this program exits.
pub fn close_stdio_pipes() {
    let fds = FDS.lock();
    for entry in fds.iter().flatten() {
        let mut o = entry.lock();
        if let Obj::ShmPipeWrite(w) = &mut *o {
            w.close();
        }
    }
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

/// Another number for descriptor `fd`.
pub fn dup(fd: i32) -> Result<i32, i32> {
    let f = get(fd)?;
    let mut fds = FDS.lock();
    if let Some(i) = fds.iter().position(Option::is_none) {
        fds[i] = Some(f);
        return Ok(i as i32);
    }
    fds.push(Some(f));
    Ok(fds.len() as i32 - 1)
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
pub(crate) fn lend_cap(cap: Cap, rights: Rights) -> Option<Handle> {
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

/// Resize an open file descriptor via `silica.fs.File::truncate`.
pub fn truncate(fd: i32, size: u64) -> Result<(), i32> {
    let f = get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::File { f, .. } => f.truncate(size).map(drop).map_err(file_error),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
        Obj::Empty | Obj::Log | Obj::Socket(_) | Obj::PipeRead(_) | Obj::PipeWrite(_) | Obj::ShmPipeRead(_) | Obj::ShmPipeWrite(_) => {
            Err(EINVAL)
        }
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
    /// A granted directory (the program's capability and its grant name).
    Granted(Cap, String),
    /// One opened on the way (its capability and basename).
    Opened(Handle, String),
}

impl Base {
    pub fn client(&self) -> Option<Dir> {
        match self {
            Base::Names => None,
            Base::Granted(c, _) => Some(Dir::from(Channel::new(*c))),
            Base::Opened(h, _) => Some(Dir::from(Channel::new(h.cap()))),
        }
    }

    /// The directory as a descriptor's object.
    pub fn into_obj(self) -> Obj {
        match self {
            Base::Names => Obj::Names { next: 0, pending: VecDeque::new() },
            Base::Granted(cap, name) => {
                Obj::Dir { d: Dir::from(Channel::new(cap)), cap, name, cursor: 0, done: false, pending: VecDeque::new() }
            }
            Base::Opened(h, name) => {
                let cap = h.cap();
                Obj::Dir { d: Dir::from(Channel::owned(h)), cap, name, cursor: 0, done: false, pending: VecDeque::new() }
            }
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

/// Result of lexically normalizing a path against the granted-directory model
/// and active `CWD_SUBPATH`.
#[derive(Debug, PartialEq, Eq)]
pub enum ResolvedPath {
    /// `/` itself: lists the granted directory names.
    RootList,
    /// Relative to the active granted directory (`CWD`), with components under its root.
    Relative(Vec<String>),
    /// Absolute under `/<grant>/...`, with grant name and components under its root.
    Absolute { grant: String, parts: Vec<String> },
}

/// Lexically normalize `path` against `cwd_subpath`, rejecting invalid UTF-8
/// (`EINVAL`) and any `..` that would escape a granted directory root (`EACCES`).
pub fn normalize_path_from(path: &[u8], cwd_subpath: &[String]) -> Result<ResolvedPath, i32> {
    let path = core::str::from_utf8(path).map_err(|_| EINVAL)?;
    if path.starts_with('/') {
        let mut names: Vec<String> = Vec::new();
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
                n => names.push(String::from(n)),
            }
        }
        if names.is_empty() {
            Ok(ResolvedPath::RootList)
        } else {
            let grant = names.remove(0);
            Ok(ResolvedPath::Absolute { grant, parts: names })
        }
    } else {
        let mut names: Vec<String> = cwd_subpath.to_vec();
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    // Never escape above the active granted directory root.
                    if names.pop().is_none() {
                        return Err(EACCES);
                    }
                }
                n => names.push(String::from(n)),
            }
        }
        Ok(ResolvedPath::Relative(names))
    }
}

fn snapshot_cwd() -> (Option<(String, Cap)>, Vec<String>) {
    let cwd = CWD.lock();
    let sub = CWD_SUBPATH.lock();
    (cwd.clone(), sub.clone())
}

fn format_grant_path(grant: &str, parts: &[String]) -> String {
    let cap = 1 + grant.len() + parts.iter().map(|s| s.len() + 1).sum::<usize>();
    let mut out = String::with_capacity(cap);
    out.push('/');
    out.push_str(grant);
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    out
}

/// Return the current capability-scoped working directory (`/<grant>` or
/// `/<grant>/a/b`), or `ENOENT` if no directories were granted.
pub fn getcwd() -> Result<String, i32> {
    let (cwd, sub) = snapshot_cwd();
    let Some((grant, _)) = cwd else { return Err(ENOENT) };
    Ok(format_grant_path(&grant, &sub))
}

/// Change the lexical working directory to `path` (absolute `/<grant>/...` or
/// relative to current `CWD` + `CWD_SUBPATH`), rejecting `..` escape past a
/// grant root (`EACCES`), missing directories (`ENOENT`), and non-directories
/// (`ENOTDIR`).
pub fn chdir(path: &[u8]) -> Result<(), i32> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    let (cwd_root, cwd_sub) = snapshot_cwd();
    let (target_grant, target_cap, target_parts) = match normalize_path_from(path, &cwd_sub)? {
        ResolvedPath::RootList => return Err(EACCES),
        ResolvedPath::Absolute { grant, parts } => {
            let dirs = DIRS.lock();
            let cap = dirs.iter().find(|d| d.0 == grant).map(|d| d.1).ok_or(ENOENT)?;
            (grant, cap, parts)
        }
        ResolvedPath::Relative(parts) => {
            let (grant, cap) = cwd_root.ok_or(ENOENT)?;
            (grant, cap, parts)
        }
    };
    let canonical = format_grant_path(&target_grant, &target_parts);
    let info = stat_path(canonical.as_bytes())?;
    if !info.dir {
        return Err(ENOTDIR);
    }
    let mut cwd = CWD.lock();
    let mut sub = CWD_SUBPATH.lock();
    *cwd = Some((target_grant, target_cap));
    *sub = target_parts;
    Ok(())
}

fn walk_from(root: Cap, root_name: &str, parents: &[String]) -> Result<Base, i32> {
    let mut base = Base::Granted(root, String::from(root_name));
    for n in parents {
        let Some(mut d) = base.client() else { return Err(ENOENT) };
        let next = d.open_dir(n, ALL).map_err(dir_error)?.dir;
        base = Base::Opened(next, n.clone());
    }
    Ok(base)
}

/// Walk `path` to the directory its last name is in: that directory and
/// the name (`None` when the path names the directory itself).
pub fn walk(path: &[u8]) -> Result<(Base, Option<String>), i32> {
    let (cwd_root, cwd_sub) = snapshot_cwd();
    let (root_name, root, mut parts) = match normalize_path_from(path, &cwd_sub)? {
        ResolvedPath::RootList => return Ok((Base::Names, None)),
        ResolvedPath::Absolute { grant, parts } => {
            let dirs = DIRS.lock();
            let cap = dirs.iter().find(|d| d.0 == grant).map(|d| d.1).ok_or(ENOENT)?;
            (grant, cap, parts)
        }
        ResolvedPath::Relative(parts) => {
            let (name, cap) = cwd_root.ok_or(ENOENT)?;
            (name, cap, parts)
        }
    };
    let Some(last) = parts.pop() else { return Ok((Base::Granted(root, root_name), None)) };
    let base = walk_from(root, &root_name, &parts)?;
    Ok((base, Some(last)))
}

fn resolve_for_rename(p: &[u8]) -> Result<(String, Cap, Vec<String>), i32> {
    let (cwd_root, cwd_sub) = snapshot_cwd();
    match normalize_path_from(p, &cwd_sub)? {
        ResolvedPath::RootList => Err(EACCES),
        ResolvedPath::Absolute { grant, parts } => {
            let dirs = DIRS.lock();
            let cap = dirs.iter().find(|d| d.0 == grant).map(|d| d.1).ok_or(EACCES)?;
            Ok((grant, cap, parts))
        }
        ResolvedPath::Relative(parts) => {
            let (name, cap) = cwd_root.ok_or(EACCES)?;
            Ok((name, cap, parts))
        }
    }
}

/// Open a read-only `silica.fs.File` capability for a program path strictly
/// within this process's granted directories (ungranted roots and `..` escapes
/// fail with `EACCES`).
pub fn open_program_file(path: &[u8]) -> Result<Handle, i32> {
    let (root_name, root, mut parts) = resolve_for_rename(path)?;
    let Some(name) = parts.pop() else { return Err(EISDIR) };
    let base = walk_from(root, &root_name, &parts)?;
    let Some(mut d) = base.client() else { return Err(EACCES) };
    d.open_file(&name, READ).map(|r| r.file).map_err(dir_error)
}

/// Derive a capability to pass to a child process for an open directory fd,
/// returning `(derived_cap, directory_name)`.
pub fn dir_cap_and_name(fd: i32) -> Result<(Handle, String), i32> {
    let f = get(fd)?;
    let o = f.lock();
    let Obj::Dir { cap, name, .. } = &*o else { return Err(ENOTDIR) };
    let call = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let h = lend_cap(*cap, call).ok_or(EMFILE)?;
    Ok((h, name.clone()))
}

/// Rename `old_path` to `new_path` strictly within granted directory
/// capabilities: rejects `..` escape (`EACCES`), ungranted roots (`EACCES`),
/// renaming a grant root itself (`EACCES`), and moving across different
/// granted roots (`EXDEV`).
pub fn rename(old_path: &[u8], new_path: &[u8]) -> Result<(), i32> {
    let (old_root_name, old_root, mut old_parts) = resolve_for_rename(old_path)?;
    let (new_root_name, new_root, mut new_parts) = resolve_for_rename(new_path)?;
    let Some(old_name) = old_parts.pop() else { return Err(EACCES) };
    let Some(new_name) = new_parts.pop() else { return Err(EACCES) };
    if old_root != new_root {
        return Err(EXDEV);
    }
    if old_parts == new_parts {
        let parent = walk_from(old_root, &old_root_name, &old_parts)?;
        let Some(mut d) = parent.client() else { return Err(EACCES) };
        return d.rename(&old_name, &new_name).map(drop).map_err(dir_error);
    }
    let old_parent = walk_from(old_root, &old_root_name, &old_parts)?;
    let new_parent = walk_from(new_root, &new_root_name, &new_parts)?;
    let to_handle = match new_parent {
        Base::Opened(h, _) => h,
        Base::Granted(cap, _) => lend_cap(cap, Rights(Rights::WRITE.0 | Rights::GRANT.0)).ok_or(EMFILE)?,
        Base::Names => return Err(EACCES),
    };
    let Some(mut old_dir) = old_parent.client() else { return Err(EACCES) };
    old_dir.rename_to(&old_name, to_handle, &new_name).map(drop).map_err(dir_error)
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
        return Ok(add(Base::Opened(h, name).into_obj()));
    }
    // Writing asks for reading too, which the directory gives where it
    // can: `fstat` and appending need the size, as on every system.
    let rights = if acc == O_RDONLY { READ } else { READ | WRITE };
    let opened = if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        d.create_file(&name).map(|r| r.file)
    } else {
        match d.open_file(&name, rights) {
            Err(CallError::Error(DirError::NotFound)) if flags & O_CREAT != 0 => d.create_file(&name).map(|r| r.file),
            Err(CallError::Error(DirError::NotAFile)) if acc == O_RDONLY => {
                let h = d.open_dir(&name, ALL).map_err(dir_error)?.dir;
                return Ok(add(Base::Opened(h, name).into_obj()));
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
            stat_base(&Base::Opened(h, name))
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

/// `mkdir`, `unlink` and `rmdir`: what to do with the last name.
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

/// One directory entry, for `getdents64`.
pub struct Entry {
    pub name: String,
    pub id: u64,
    pub dir: bool,
}

/// The entries of a directory descriptor not yet read, fetched a page at
/// a time (empty at its end).
pub fn entries(obj: &mut Obj) -> Result<&mut VecDeque<Entry>, i32> {
    match obj {
        Obj::Dir { d, cursor, done, pending, .. } => {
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

    #[test]
    fn normalize_path_from_cwd_subpath_and_escape() {
        let sub = vec![String::from("a"), String::from("b")];
        assert_eq!(normalize_path_from(b".", &sub), Ok(ResolvedPath::Relative(vec![String::from("a"), String::from("b")])));
        assert_eq!(
            normalize_path_from(b"file.txt", &sub),
            Ok(ResolvedPath::Relative(vec![String::from("a"), String::from("b"), String::from("file.txt")]))
        );
        // `..` climbs within CWD_SUBPATH down to grant root.
        assert_eq!(normalize_path_from(b"..", &sub), Ok(ResolvedPath::Relative(vec![String::from("a")])));
        assert_eq!(normalize_path_from(b"../c", &sub), Ok(ResolvedPath::Relative(vec![String::from("a"), String::from("c")])));
        assert_eq!(normalize_path_from(b"../..", &sub), Ok(ResolvedPath::Relative(vec![])));
        // Any `..` past grant root MUST fail EACCES.
        assert_eq!(normalize_path_from(b"../../..", &sub), Err(EACCES));
        assert_eq!(normalize_path_from(b"../../../ro", &sub), Err(EACCES));
        assert_eq!(normalize_path_from(b"/work/../../ro", &sub), Err(EACCES));
        assert_eq!(normalize_path_from(b"/work/..", &sub), Err(EACCES));
    }

    #[test]
    fn chdir_and_getcwd_reject_escape_and_no_grants() {
        assert_eq!(getcwd(), Err(ENOENT));
        assert_eq!(chdir(b""), Err(ENOENT));
        assert_eq!(chdir(b"/"), Err(EACCES));
        assert_eq!(chdir(b".."), Err(EACCES));
        assert_eq!(chdir(b"/work/../../ro"), Err(EACCES));
        assert_eq!(chdir(b"/work/.."), Err(EACCES));
        assert_eq!(chdir(b"/ungranted"), Err(ENOENT));
        assert_eq!(chdir(&[0xff, 0xfe]), Err(EINVAL));
    }
}
