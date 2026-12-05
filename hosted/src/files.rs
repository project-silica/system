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
use crate::sync::Lock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::slots;
use silica_rt::sys::Cap;

pub type Dir = dir::Client<Channel, Handle>;
pub type File = file::Client<Channel, Handle>;

/// Rights bits, as the directory service's scopes.
const READ: u32 = 1;
const WRITE: u32 = 2;
const ALL: u32 = 0x1f;
/// The most a message carries of a file's bytes.
pub const CHUNK: usize = 4096;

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
    /// A TCP socket (`net`).
    Socket(crate::net::Socket),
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
    let mut fds = FDS.lock();
    let slot = usize::try_from(fd).ok().and_then(|i| fds.get_mut(i)).ok_or(EBADF)?;
    slot.take().map(drop).ok_or(EBADF)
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

/// Walk `path` to the directory its last name is in: that directory and
/// the name (`None` when the path names the directory itself).
pub fn walk(path: &[u8]) -> Result<(Base, Option<String>), i32> {
    let path = core::str::from_utf8(path).map_err(|_| EINVAL)?;
    let mut names: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                // Never above where the path starts: the granted directory
                // (or, for an absolute path, its name under `/`).
                if names.pop().is_none() {
                    return Err(EACCES);
                }
            }
            n => names.push(n),
        }
    }
    let mut base = if path.starts_with('/') {
        if names.is_empty() {
            return Ok((Base::Names, None));
        }
        let first = names.remove(0);
        let dirs = DIRS.lock();
        Base::Granted(dirs.iter().find(|d| d.0 == first).map(|d| d.1).ok_or(ENOENT)?)
    } else {
        Base::Granted(CWD.lock().ok_or(ENOENT)?)
    };
    let Some(last) = names.pop() else { return Ok((base, None)) };
    for n in names {
        let Some(mut d) = base.client() else { return Err(ENOENT) };
        let next = d.open_dir(n, ALL).map_err(dir_error)?.dir;
        base = Base::Opened(next);
    }
    Ok((base, Some(String::from(last))))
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
    // can: `fstat` and appending need the size, as on every system.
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
    Ok(add(Obj::File { f, pos: 0, append: flags & O_APPEND != 0 }))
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
