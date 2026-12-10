//! WASI 0.2's interfaces over this program's capabilities.
//!
//! Each import is one function of WASI 0.2's WIT as the canonical ABI
//! lowers it to a core function: handles are `i32`s into this host's
//! table of resources; strings and lists are a pointer and a length into
//! the program's memory; a result that does not flatten to one value is
//! written where the last argument points, laid out as the canonical ABI
//! lays it out (its discriminant first, its payload at the payload's
//! alignment). A list the host returns is put in memory the program
//! allocates (its `cabi_realloc` export).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Wait};
use silica_wasm::{Machine, Module, Trap, ValType};

type Dir = dir::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;
/// A directory, and a name in it.
type Place = (Rc<RefCell<Dir>>, String);
/// A directory, and the flags of the descriptor it is.
type Held = (Rc<RefCell<Dir>>, u8);

/// The most a message carries of a file's bytes.
const CHUNK: usize = 4096;
/// Maximum live resource handles a program may hold at once.
const MAX_HANDLES: usize = 4096;
/// Maximum pollables accepted by a single `poll` call.
const MAX_POLL: usize = 1024;
/// The directory service's scopes.
const READ: u32 = 1;
const WRITE: u32 = 2;
const ALL: u32 = 0x1f;

/// `wasi:filesystem/types`' `error-code`.
mod code {
    pub const ACCESS: u8 = 0;
    pub const BAD_DESCRIPTOR: u8 = 3;
    pub const EXIST: u8 = 7;
    pub const INVALID: u8 = 12;
    pub const IO: u8 = 13;
    pub const IS_DIRECTORY: u8 = 14;
    pub const NO_ENTRY: u8 = 20;
    pub const INSUFFICIENT_MEMORY: u8 = 22;
    pub const INSUFFICIENT_SPACE: u8 = 23;
    pub const NOT_DIRECTORY: u8 = 24;
    pub const NOT_EMPTY: u8 = 25;
    pub const NOT_PERMITTED: u8 = 31;
    pub const READ_ONLY: u8 = 33;
}

/// `descriptor-type`.
const TYPE_DIRECTORY: u8 = 3;
const TYPE_REGULAR_FILE: u8 = 6;
/// `descriptor-flags`.
const FLAG_READ: u8 = 1;
const FLAG_WRITE: u8 = 2;
const FLAG_MUTATE_DIRECTORY: u8 = 32;
/// `open-flags`.
const OPEN_CREATE: u32 = 1;
const OPEN_DIRECTORY: u32 = 2;
const OPEN_EXCLUSIVE: u32 = 4;
const OPEN_TRUNCATE: u32 = 8;

fn dir_code(e: CallError<DirError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            DirError::NotFound => code::NO_ENTRY,
            DirError::AlreadyExists => code::EXIST,
            DirError::NotADirectory => code::NOT_DIRECTORY,
            DirError::NotAFile => code::IS_DIRECTORY,
            DirError::NotEmpty => code::NOT_EMPTY,
            DirError::InvalidName | DirError::Invalid => code::INVALID,
            DirError::NoSpace => code::INSUFFICIENT_SPACE,
            DirError::ReadOnly => code::READ_ONLY,
            DirError::NoRoom => code::INSUFFICIENT_MEMORY,
            DirError::WrongKey => code::ACCESS,
            _ => code::IO,
        },
        CallError::Transport(t) => transport_code(t),
    }
}

fn file_code(e: CallError<FileError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            FileError::Invalid => code::INVALID,
            FileError::NoSpace => code::INSUFFICIENT_SPACE,
            FileError::ReadOnly => code::READ_ONLY,
            FileError::NoRoom => code::INSUFFICIENT_MEMORY,
            _ => code::IO,
        },
        CallError::Transport(t) => transport_code(t),
    }
}

/// A capability revoked, or one that does not allow the call: no
/// authority (`access`).
fn transport_code(t: TransportError) -> u8 {
    match t {
        TransportError::Revoked | TransportError::PermissionDenied => code::ACCESS,
        _ => code::IO,
    }
}

/// What a handle names.
enum Res {
    Dir {
        d: Rc<RefCell<Dir>>,
        flags: u8,
    },
    File {
        f: Rc<RefCell<File>>,
        flags: u8,
    },
    DirStream {
        d: Rc<RefCell<Dir>>,
        cursor: u64,
        done: bool,
        pending: VecDeque<(u8, String)>,
    },
    In(In),
    Out(Out),
    /// `wasi:io/error`: what failed.
    Error(String),
    /// Ready at this monotonic time (0: now).
    Pollable(u64),
}

enum In {
    /// Standard input: nothing.
    Empty,
    File {
        f: Rc<RefCell<File>>,
        at: u64,
    },
}

enum Out {
    /// Standard output and error: the log, a line at a time.
    Log,
    File {
        f: Rc<RefCell<File>>,
        at: u64,
        append: bool,
    },
}

/// One of WASI 0.2's functions, as an import names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum F {
    ReadViaStream,
    WriteViaStream,
    AppendViaStream,
    GetType,
    GetFlags,
    Stat,
    StatAt,
    OpenAt,
    Read,
    Write,
    ReadDirectory,
    CreateDirectoryAt,
    RemoveDirectoryAt,
    UnlinkFileAt,
    RenameAt,
    Sync,
    SetSize,
    IsSameObject,
    MetadataHash,
    MetadataHashAt,
    DropDescriptor,
    ReadDirectoryEntry,
    DropDirStream,
    FilesystemErrorCode,
    GetDirectories,
    InRead,
    InSkip,
    InSubscribe,
    DropIn,
    CheckWrite,
    OutWrite,
    OutFlush,
    OutSubscribe,
    WriteZeroes,
    DropOut,
    ErrorToDebugString,
    DropError,
    PollableReady,
    PollableBlock,
    DropPollable,
    Poll,
    MonotonicNow,
    MonotonicResolution,
    SubscribeInstant,
    SubscribeDuration,
    WallNow,
    WallResolution,
    RandomBytes,
    RandomU64,
    InsecureSeed,
    GetEnvironment,
    GetArguments,
    InitialCwd,
    Exit,
    GetStdin,
    GetStdout,
    GetStderr,
    NoTerminal,
    DropTerminal,
    Missing,
}

/// The function `module`'s `name` is, for a WASI 0.2 interface.
fn function(module: &str, name: &str) -> Result<F, &'static str> {
    let Some((interface, version)) = module.split_once('@') else { return Err("not a WASI 0.2 interface") };
    if !version.starts_with("0.2.") {
        return Err("another version of WASI");
    }
    use F::*;
    Ok(match (interface, name) {
        ("wasi:filesystem/types", n) => match n {
            "[method]descriptor.read-via-stream" => ReadViaStream,
            "[method]descriptor.write-via-stream" => WriteViaStream,
            "[method]descriptor.append-via-stream" => AppendViaStream,
            "[method]descriptor.get-type" => GetType,
            "[method]descriptor.get-flags" => GetFlags,
            "[method]descriptor.stat" => Stat,
            "[method]descriptor.stat-at" => StatAt,
            "[method]descriptor.open-at" => OpenAt,
            "[method]descriptor.read" => Read,
            "[method]descriptor.write" => Write,
            "[method]descriptor.read-directory" => ReadDirectory,
            "[method]descriptor.create-directory-at" => CreateDirectoryAt,
            "[method]descriptor.remove-directory-at" => RemoveDirectoryAt,
            "[method]descriptor.unlink-file-at" => UnlinkFileAt,
            "[method]descriptor.rename-at" => RenameAt,
            "[method]descriptor.sync" | "[method]descriptor.sync-data" => Sync,
            "[method]descriptor.set-size" => SetSize,
            "[method]descriptor.is-same-object" => IsSameObject,
            "[method]descriptor.metadata-hash" => MetadataHash,
            "[method]descriptor.metadata-hash-at" => MetadataHashAt,
            "[resource-drop]descriptor" => DropDescriptor,
            "[method]directory-entry-stream.read-directory-entry" => ReadDirectoryEntry,
            "[resource-drop]directory-entry-stream" => DropDirStream,
            "filesystem-error-code" => FilesystemErrorCode,
            _ => return Err("not provided: links, symbolic links, times and advice have no place here"),
        },
        ("wasi:filesystem/preopens", "get-directories") => GetDirectories,
        ("wasi:io/streams", n) => match n {
            "[method]input-stream.read" | "[method]input-stream.blocking-read" => InRead,
            "[method]input-stream.skip" | "[method]input-stream.blocking-skip" => InSkip,
            "[method]input-stream.subscribe" => InSubscribe,
            "[resource-drop]input-stream" => DropIn,
            "[method]output-stream.check-write" => CheckWrite,
            "[method]output-stream.write" | "[method]output-stream.blocking-write-and-flush" => OutWrite,
            "[method]output-stream.flush" | "[method]output-stream.blocking-flush" => OutFlush,
            "[method]output-stream.subscribe" => OutSubscribe,
            "[method]output-stream.write-zeroes" | "[method]output-stream.blocking-write-zeroes-and-flush" => WriteZeroes,
            "[resource-drop]output-stream" => DropOut,
            _ => return Err("not provided: splice"),
        },
        ("wasi:io/error", "[method]error.to-debug-string") => ErrorToDebugString,
        ("wasi:io/error", "[resource-drop]error") => DropError,
        ("wasi:io/poll", "[method]pollable.ready") => PollableReady,
        ("wasi:io/poll", "[method]pollable.block") => PollableBlock,
        ("wasi:io/poll", "[resource-drop]pollable") => DropPollable,
        ("wasi:io/poll", "poll") => Poll,
        ("wasi:clocks/monotonic-clock", "now") => MonotonicNow,
        ("wasi:clocks/monotonic-clock", "resolution") => MonotonicResolution,
        ("wasi:clocks/monotonic-clock", "subscribe-instant") => SubscribeInstant,
        ("wasi:clocks/monotonic-clock", "subscribe-duration") => SubscribeDuration,
        ("wasi:clocks/wall-clock", "now") => WallNow,
        ("wasi:clocks/wall-clock", "resolution") => WallResolution,
        ("wasi:random/random", "get-random-bytes") | ("wasi:random/insecure", "get-insecure-random-bytes") => RandomBytes,
        ("wasi:random/random", "get-random-u64") | ("wasi:random/insecure", "get-insecure-random-u64") => RandomU64,
        ("wasi:random/insecure-seed", "insecure-seed") => InsecureSeed,
        ("wasi:cli/environment", "get-environment") => GetEnvironment,
        ("wasi:cli/environment", "get-arguments") => GetArguments,
        ("wasi:cli/environment", "initial-cwd") => InitialCwd,
        ("wasi:cli/exit", "exit") => Exit,
        ("wasi:cli/stdin", "get-stdin") => GetStdin,
        ("wasi:cli/stdout", "get-stdout") => GetStdout,
        ("wasi:cli/stderr", "get-stderr") => GetStderr,
        ("wasi:cli/terminal-stdin", "get-terminal-stdin")
        | ("wasi:cli/terminal-stdout", "get-terminal-stdout")
        | ("wasi:cli/terminal-stderr", "get-terminal-stderr") => NoTerminal,
        ("wasi:cli/terminal-input", "[resource-drop]terminal-input") | ("wasi:cli/terminal-output", "[resource-drop]terminal-output") => {
            DropTerminal
        }
        _ => return Err("not an interface or function this host provides"),
    })
}

/// The exact core WebAssembly signature `(params, results)` that the
/// canonical ABI lowers each WASI 0.2 function to.
fn signature(f: F) -> (&'static [ValType], &'static [ValType]) {
    use F::*;
    use ValType::{I32, I64};
    match f {
        ReadViaStream | WriteViaStream => (&[I32, I64, I32], &[]),
        AppendViaStream | GetType | GetFlags | Stat | ReadDirectory | ReadDirectoryEntry | Sync | MetadataHash | FilesystemErrorCode
        | CheckWrite | OutFlush | ErrorToDebugString => (&[I32, I32], &[]),
        StatAt | MetadataHashAt => (&[I32, I32, I32, I32, I32], &[]),
        OpenAt => (&[I32, I32, I32, I32, I32, I32, I32], &[]),
        Read => (&[I32, I64, I64, I32], &[]),
        Write => (&[I32, I32, I32, I64, I32], &[]),
        CreateDirectoryAt | RemoveDirectoryAt | UnlinkFileAt => (&[I32, I32, I32, I32], &[]),
        RenameAt => (&[I32, I32, I32, I32, I32, I32, I32], &[]),
        SetSize => (&[I32, I64, I32], &[]),
        IsSameObject => (&[I32, I32], &[I32]),
        DropDescriptor | DropDirStream | DropIn | DropOut | DropError | DropPollable | PollableBlock | Exit | DropTerminal => (&[I32], &[]),
        GetDirectories | WallNow | WallResolution | InsecureSeed | GetEnvironment | GetArguments | InitialCwd | NoTerminal => (&[I32], &[]),
        InRead | InSkip | WriteZeroes => (&[I32, I64, I32], &[]),
        InSubscribe | OutSubscribe | PollableReady => (&[I32], &[I32]),
        OutWrite => (&[I32, I32, I32, I32], &[]),
        Poll => (&[I32, I32, I32], &[]),
        MonotonicNow | MonotonicResolution | RandomU64 => (&[], &[I64]),
        SubscribeInstant | SubscribeDuration => (&[I64], &[I32]),
        RandomBytes => (&[I64, I32], &[]),
        GetStdin | GetStdout | GetStderr => (&[], &[I32]),
        Missing => (&[], &[]),
    }
}

/// A path's names, walked from a directory: never above it, never from
/// anywhere else.
fn names(path: &str) -> Result<Vec<&str>, u8> {
    if path.starts_with('/') {
        return Err(code::NOT_PERMITTED);
    }
    let mut names = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                names.pop().ok_or(code::NOT_PERMITTED)?;
            }
            n => names.push(n),
        }
    }
    Ok(names)
}

pub struct Host {
    funcs: Vec<F>,
    missing: Vec<(String, &'static str)>,
    res: Vec<Option<Res>>,
    preopens: Vec<(u32, String)>,
    args: Vec<String>,
    realloc: Option<u32>,
    /// True while invoking the program's `cabi_realloc`: reentrant WASI
    /// host calls are forbidden by the canonical ABI.
    in_alloc: bool,
    /// What standard output and error hold of a line not yet ended.
    line: Vec<u8>,
    /// What failed last, for a trap's message.
    why: String,
    /// What a timer waits on.
    note: Option<silica_rt::mem::Object>,
}

impl Host {
    pub fn new(module: &Module, name: &str) -> Host {
        let mut funcs = Vec::new();
        let mut missing = Vec::new();
        for (idx, i) in module.imports.iter().enumerate() {
            match function(&i.module, &i.name) {
                Ok(f) => {
                    let (params, results) = signature(f);
                    let ty = module.func_type(idx as u32);
                    if ty.params.as_slice() == params && ty.results.as_slice() == results {
                        funcs.push(f);
                    } else {
                        funcs.push(F::Missing);
                        missing.push((format!("{}#{}", i.module, i.name), "import signature does not match WASI 0.2"));
                    }
                }
                Err(why) => {
                    funcs.push(F::Missing);
                    missing.push((format!("{}#{}", i.module, i.name), why));
                }
            }
        }
        let realloc = module.export_func("cabi_realloc").filter(|&f| {
            let ty = module.func_type(f);
            ty.params.as_slice() == [ValType::I32; 4] && ty.results.as_slice() == [ValType::I32]
        });
        let mut h = Host {
            funcs,
            missing,
            res: Vec::new(),
            preopens: Vec::new(),
            args: Vec::new(),
            realloc,
            in_alloc: false,
            line: Vec::new(),
            why: String::new(),
            note: None,
        };
        h.args.push(String::from(name));
        if let Some(a) = silica_rt::option("args") {
            h.args.extend(a.split(',').filter(|s| !s.is_empty()).map(String::from));
        }
        if let Some(list) = silica_rt::option("dirs") {
            for item in list.split(',') {
                let mut parts = item.split(':');
                let (Some(n), Some(g)) = (parts.next(), parts.next()) else { continue };
                let Some(g) = g.parse::<u64>().ok().filter(|&g| g < 64) else { continue };
                if n.is_empty() {
                    continue;
                }
                // What the parent granted: `:r`, to read only. The
                // directory service holds to what the capability allows
                // whatever this says; this makes WASI's descriptor flags
                // say it, so a program is refused at open, as WASI says.
                let flags = if parts.next() == Some("r") { FLAG_READ } else { FLAG_READ | FLAG_WRITE | FLAG_MUTATE_DIRECTORY };
                let d = Dir::from(Channel::new(Cap(slots::FIRST_GRANT + g)));
                if let Ok(handle) = h.add(Res::Dir { d: Rc::new(RefCell::new(d)), flags }) {
                    h.preopens.push((handle, String::from(n)));
                }
            }
        }
        h
    }

    /// The imports this host does not provide, and why.
    pub fn missing(&self) -> impl Iterator<Item = &(String, &'static str)> {
        self.missing.iter()
    }

    /// Why the last trap the host made happened (empty: not the host's).
    pub fn why(&self) -> String {
        if self.why.is_empty() { String::new() } else { format!(" ({})", self.why) }
    }

    /// Put out what standard output holds of a line.
    pub fn flush(&mut self) {
        if !self.line.is_empty() {
            let mut line = core::mem::take(&mut self.line);
            line.push(b'\n');
            print(&line);
        }
    }

    fn add(&mut self, r: Res) -> Result<u32, Trap> {
        if let Some(i) = self.res.iter().position(Option::is_none) {
            self.res[i] = Some(r);
            return Ok(i as u32 + 1);
        }
        if self.res.len() >= MAX_HANDLES {
            return Err(self.refuse("too many open handles"));
        }
        self.res.try_reserve(1).map_err(|_| self.refuse("too many open handles"))?;
        self.res.push(Some(r));
        Ok(self.res.len() as u32)
    }

    fn get(&mut self, h: u64) -> Result<&mut Res, Trap> {
        let i = (h as u32 as usize).wrapping_sub(1);
        match self.res.get_mut(i) {
            Some(Some(r)) => Ok(r),
            _ => Err(self.refuse("a handle that names nothing")),
        }
    }

    fn take(&mut self, h: u64) -> Result<Res, Trap> {
        let i = (h as u32 as usize).wrapping_sub(1);
        match self.res.get_mut(i).and_then(Option::take) {
            Some(r) => Ok(r),
            None => Err(self.refuse("dropping a handle that names nothing")),
        }
    }

    fn refuse(&mut self, why: &str) -> Trap {
        self.why = String::from(why);
        Trap::Host(1)
    }

    /// `n` bytes of the program's memory of its own, aligned to `align`
    /// (its `cabi_realloc`).
    fn alloc(&mut self, m: &mut Machine, n: u32, align: u32) -> Result<u32, Trap> {
        if n == 0 {
            return Ok(align);
        }
        let Some(f) = self.realloc else { return Err(self.refuse("the program exports no cabi_realloc to return a list in")) };
        if self.in_alloc {
            self.why = String::from("reentrant host call inside cabi_realloc");
            return Err(Trap::StackExhausted);
        }
        self.in_alloc = true;
        let r = m.invoke(self, f, &[0, 0, align as u64, n as u64]);
        self.in_alloc = false;
        let r = r?;
        let p = r.first().copied().unwrap_or(0) as u32;
        // What it gave must be its memory.
        m.bytes(p, n)?;
        Ok(p)
    }

    /// `bytes`, put in the program's memory: where, and how many.
    fn list(&mut self, m: &mut Machine, bytes: &[u8]) -> Result<(u32, u32), Trap> {
        let p = self.alloc(m, bytes.len() as u32, 1)?;
        m.bytes_mut(p, bytes.len() as u32)?.copy_from_slice(bytes);
        Ok((p, bytes.len() as u32))
    }

    fn string<'m>(&mut self, m: &'m Machine, p: u64, n: u64) -> Result<&'m str, Trap> {
        let b = m.bytes(p as u32, n as u32)?;
        match core::str::from_utf8(b) {
            Ok(s) => Ok(s),
            Err(_) => Err(self.refuse("a string that is not UTF-8")),
        }
    }

    fn dir(&mut self, h: u64) -> Result<Result<Rc<RefCell<Dir>>, u8>, Trap> {
        self.dir_flags(h).map(|r| r.map(|(d, _)| d))
    }

    /// Descriptor `h`'s directory and its flags.
    fn dir_flags(&mut self, h: u64) -> Result<Result<Held, u8>, Trap> {
        Ok(match self.get(h)? {
            Res::Dir { d, flags } => Ok((d.clone(), *flags)),
            Res::File { .. } => Err(code::NOT_DIRECTORY),
            _ => return Err(self.refuse("a handle that is not a descriptor")),
        })
    }

    fn file(&mut self, h: u64, want: u8) -> Result<Result<Rc<RefCell<File>>, u8>, Trap> {
        Ok(match self.get(h)? {
            Res::File { f, flags } if *flags & want == want => Ok(f.clone()),
            Res::File { .. } => Err(code::BAD_DESCRIPTOR),
            Res::Dir { .. } => Err(code::IS_DIRECTORY),
            _ => return Err(self.refuse("a handle that is not a descriptor")),
        })
    }

    /// Walk `names` but the last from `d`: the directory the last is in.
    fn walk(d: &Rc<RefCell<Dir>>, names: &[&str]) -> Result<Rc<RefCell<Dir>>, u8> {
        let mut cur = d.clone();
        for n in names {
            let h = cur.borrow_mut().open_dir(n, ALL).map_err(dir_code)?.dir;
            cur = Rc::new(RefCell::new(Dir::from(Channel::owned(h))));
        }
        Ok(cur)
    }

    /// The directory `path` is in, from descriptor `h`, and its last name.
    fn at(&mut self, m: &Machine, h: u64, p: u64, n: u64) -> Result<Result<Place, u8>, Trap> {
        let path = self.string(m, p, n)?;
        let d = match self.dir(h)? {
            Ok(d) => d,
            Err(e) => return Ok(Err(e)),
        };
        Ok((|| {
            let names = names(path)?;
            let Some((last, parents)) = names.split_last() else { return Err(code::INVALID) };
            Ok((Self::walk(&d, parents)?, String::from(*last)))
        })())
    }

    /// As [`Host::at`], for a change to the directory: refused where the
    /// descriptor may not change it.
    fn mutable(&mut self, m: &Machine, h: u64, p: u64, n: u64) -> Result<Result<Place, u8>, Trap> {
        match self.dir_flags(h)? {
            Ok((_, flags)) if flags & FLAG_MUTATE_DIRECTORY == 0 => Ok(Err(code::NOT_PERMITTED)),
            _ => self.at(m, h, p, n),
        }
    }

    fn open_at(&mut self, m: &Machine, h: u64, p: u64, n: u64, open: u32, flags: u8) -> Result<Result<u32, u8>, Trap> {
        let path = self.string(m, p, n)?;
        let (d, held) = match self.dir_flags(h)? {
            Ok(d) => d,
            Err(e) => return Ok(Err(e)),
        };
        // Never more than the directory it is opened at allows: writing a
        // file asks for `write`, making or emptying one for
        // `mutate-directory`.
        if flags & !held & (FLAG_WRITE | FLAG_MUTATE_DIRECTORY) != 0
            || (open & (OPEN_CREATE | OPEN_TRUNCATE) != 0 && held & FLAG_MUTATE_DIRECTORY == 0)
        {
            return Ok(Err(code::NOT_PERMITTED));
        }
        let flags = flags & held;
        let r = (|| -> Result<Res, u8> {
            let names = names(path)?;
            let Some((last, parents)) = names.split_last() else {
                // The directory itself: another handle to it.
                if open & (OPEN_CREATE | OPEN_EXCLUSIVE) != 0 {
                    return Err(code::EXIST);
                }
                let h = d.borrow_mut().restrict(ALL).map_err(dir_code)?.dir;
                return Ok(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(h)))), flags });
            };
            let parent = Self::walk(&d, parents)?;
            let mut parent = parent.borrow_mut();
            if open & OPEN_DIRECTORY != 0 {
                if open & OPEN_CREATE != 0 {
                    return Err(code::INVALID);
                }
                let h = parent.open_dir(last, ALL).map_err(dir_code)?.dir;
                return Ok(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(h)))), flags });
            }
            let rights = if flags & FLAG_WRITE != 0 { READ | WRITE } else { READ };
            let opened = if open & OPEN_CREATE != 0 && open & OPEN_EXCLUSIVE != 0 {
                parent.create_file(last).map(|r| r.file)
            } else {
                match parent.open_file(last, rights) {
                    Err(CallError::Error(DirError::NotFound)) if open & OPEN_CREATE != 0 => parent.create_file(last).map(|r| r.file),
                    Err(CallError::Error(DirError::NotAFile)) if flags & FLAG_WRITE == 0 => {
                        let h = parent.open_dir(last, ALL).map_err(dir_code)?.dir;
                        return Ok(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(h)))), flags });
                    }
                    r => r.map(|r| r.file),
                }
            };
            let mut f = File::from(Channel::owned(opened.map_err(dir_code)?));
            if open & OPEN_TRUNCATE != 0 {
                if flags & FLAG_WRITE == 0 {
                    return Err(code::NOT_PERMITTED);
                }
                f.truncate(0).map_err(file_code)?;
            }
            Ok(Res::File { f: Rc::new(RefCell::new(f)), flags })
        })();
        match r {
            Ok(res) => Ok(Ok(self.add(res)?)),
            Err(e) => Ok(Err(e)),
        }
    }

    /// `descriptor-stat` for descriptor `r`: its type, size and time.
    fn stat_of(r: &Res) -> Result<(u8, u64, u64), u8> {
        match r {
            Res::Dir { d, .. } => {
                let s = d.borrow_mut().stat().map_err(dir_code)?.stat;
                Ok((TYPE_DIRECTORY, s.size, s.modified_ns))
            }
            Res::File { f, .. } => {
                let s = f.borrow_mut().stat().map_err(file_code)?.stat;
                Ok((TYPE_REGULAR_FILE, s.size, s.modified_ns))
            }
            _ => Err(code::BAD_DESCRIPTOR),
        }
    }

    fn stat_at(&mut self, m: &Machine, h: u64, p: u64, n: u64) -> Result<Result<(u8, u64, u64), u8>, Trap> {
        let (parent, last) = match self.at(m, h, p, n)? {
            Ok(x) => x,
            Err(e) => return Ok(Err(e)),
        };
        let mut parent = parent.borrow_mut();
        Ok(match parent.open_file(&last, READ) {
            Ok(r) => Self::stat_of(&Res::File { f: Rc::new(RefCell::new(File::from(Channel::owned(r.file)))), flags: FLAG_READ }),
            Err(CallError::Error(DirError::NotAFile)) => match parent.open_dir(&last, READ) {
                Ok(r) => Self::stat_of(&Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(r.dir)))), flags: FLAG_READ }),
                Err(e) => Err(dir_code(e)),
            },
            Err(e) => Err(dir_code(e)),
        })
    }

    /// The next entry of a directory stream, `None` past the last.
    fn next_entry(&mut self, h: u64) -> Result<Result<Option<(u8, String)>, u8>, Trap> {
        let Res::DirStream { d, cursor, done, pending } = self.get(h)? else {
            return Err(self.refuse("a handle that is not a directory-entry-stream"));
        };
        if pending.is_empty() && !*done {
            let mut d = d.borrow_mut();
            let page = match d.entries(*cursor) {
                Ok(p) => p,
                Err(e) => return Ok(Err(dir_code(e))),
            };
            for e in page.entries.iter() {
                let t = if matches!(e.kind, EntryKind::Directory) { TYPE_DIRECTORY } else { TYPE_REGULAR_FILE };
                pending.push_back((t, String::from(e.name)));
            }
            *done = page.next == 0 || pending.is_empty();
            *cursor = page.next;
        }
        Ok(Ok(pending.pop_front()))
    }

    /// Up to `len` bytes of input stream `h`; `None` at its end.
    fn read_in(&mut self, h: u64, len: u64) -> Result<Result<Option<Vec<u8>>, String>, Trap> {
        let Res::In(i) = self.get(h)? else { return Err(self.refuse("a handle that is not an input-stream")) };
        Ok(match i {
            In::Empty => Ok(None),
            In::File { f, at } => match f.borrow_mut().read(*at, len.min(CHUNK as u64) as u32) {
                Ok(r) if r.data.is_empty() && len > 0 => Ok(None),
                Ok(r) => {
                    *at = at.saturating_add(r.data.len() as u64);
                    Ok(Some(r.data.to_vec()))
                }
                Err(e) => Err(format!("reading a file: error-code {}", file_code(e))),
            },
        })
    }

    /// Write `bytes` to output stream `h`.
    fn write_out(&mut self, h: u64, bytes: &[u8]) -> Result<Result<(), String>, Trap> {
        let Res::Out(o) = self.get(h)? else { return Err(self.refuse("a handle that is not an output-stream")) };
        match o {
            Out::Log => {
                for chunk in bytes.chunks(CHUNK) {
                    self.line.extend_from_slice(chunk);
                    while let Some(i) = self.line.iter().position(|&b| b == b'\n') {
                        let rest = self.line.split_off(i + 1);
                        let line = core::mem::replace(&mut self.line, rest);
                        print(&line);
                    }
                    if self.line.len() > CHUNK {
                        self.flush();
                    }
                }
                Ok(Ok(()))
            }
            Out::File { f, at, append } => {
                let mut f = f.borrow_mut();
                if *append {
                    match f.stat() {
                        Ok(s) => *at = s.stat.size,
                        Err(e) => return Ok(Err(format!("appending to a file: error-code {}", file_code(e)))),
                    }
                }
                for chunk in bytes.chunks(CHUNK) {
                    match f.write(*at, chunk) {
                        Ok(r) if r.written as usize == chunk.len() => *at = at.saturating_add(chunk.len() as u64),
                        Ok(_) => return Ok(Err(String::from("writing a file: a short write"))),
                        Err(e) => return Ok(Err(format!("writing a file: error-code {}", file_code(e)))),
                    }
                }
                Ok(Ok(()))
            }
        }
    }

    fn sleep_until(&mut self, t: u64) {
        if monotonic() >= t {
            return;
        }
        if self.note.is_none() {
            self.note = silica_rt::mem::Object::new(silica_rt::sys::ObjectType::Notification, 0).ok();
        }
        let Some(note) = &self.note else { return };
        while monotonic() < t {
            let _ = sys::recv(note.cap(), Wait::Until(t.max(2)));
        }
    }

    /// A list of `n` records of `size` bytes, aligned to `align`, made by
    /// `put(i, at)`: where it is.
    fn records(
        &mut self,
        m: &mut Machine,
        n: usize,
        size: u32,
        align: u32,
        mut put: impl FnMut(&mut Self, &mut Machine, usize, u32) -> Result<(), Trap>,
    ) -> Result<u32, Trap> {
        let count = u32::try_from(n).map_err(|_| Trap::MemoryOutOfBounds)?;
        let total = count.checked_mul(size).ok_or(Trap::MemoryOutOfBounds)?;
        let base = self.alloc(m, total, align)?;
        for i in 0..n {
            let off = (i as u32).checked_mul(size).and_then(|o| base.checked_add(o)).ok_or(Trap::MemoryOutOfBounds)?;
            put(self, m, i, off)?;
        }
        Ok(base)
    }
}

/// A bounds-checked slice of guest linear memory for writing a lowered ABI
/// return or record struct without `u32` offset overflow.
struct Put<'a>(&'a mut [u8]);

impl<'a> Put<'a> {
    fn at(m: &'a mut Machine, base: u32, size: u32) -> Result<Self, Trap> {
        Ok(Self(m.bytes_mut(base, size)?))
    }

    fn zero(&mut self) {
        self.0.fill(0);
    }

    fn u8(&mut self, off: usize, v: u8) {
        self.0[off] = v;
    }

    fn u32(&mut self, off: usize, v: u32) {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, off: usize, v: u64) {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

/// A stream's failure, written at `off` as `stream-error`'s
/// `last-operation-failed`, or `closed` when `err` is `None`.
fn put_stream_error(p: &mut Put<'_>, off: usize, err: Option<u32>) {
    match err {
        Some(e) => {
            p.u8(off, 0);
            p.u32(off + 4, e);
        }
        None => p.u8(off, 1),
    }
}

/// `result<_, error-code>` at `at`.
fn put_unit(m: &mut Machine, at: u32, r: Result<(), u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, at, 2)?;
    match r {
        Ok(()) => p.u8(0, 0),
        Err(e) => {
            p.u8(0, 1);
            p.u8(1, e);
        }
    }
    Ok(())
}

/// `result<T, error-code>` at `at` for a 4-byte `T` (a handle).
fn put_u32(m: &mut Machine, at: u32, r: Result<u32, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, at, 8)?;
    match r {
        Ok(v) => {
            p.u8(0, 0);
            p.u32(4, v);
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(4, e);
        }
    }
    Ok(())
}

/// `result<T, error-code>` at `at` for an 8-byte `T`.
fn put_u64(m: &mut Machine, at: u32, r: Result<u64, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, at, 16)?;
    match r {
        Ok(v) => {
            p.u8(0, 0);
            p.u64(8, v);
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(8, e);
        }
    }
    Ok(())
}

/// `result<u8-sized T, error-code>` at `at`.
fn put_byte(m: &mut Machine, at: u32, r: Result<u8, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, at, 2)?;
    let (d, v) = match r {
        Ok(v) => (0, v),
        Err(e) => (1, e),
    };
    p.u8(0, d);
    p.u8(1, v);
    Ok(())
}

/// `result<descriptor-stat, error-code>` at `at`: the type, one link, the
/// size, and the time of the last change (no access or status times).
fn put_stat(m: &mut Machine, at: u32, r: Result<(u8, u64, u64), u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, at, 104)?;
    match r {
        Ok((t, size, modified)) => {
            p.zero();
            p.u8(0, 0);
            p.u8(8, t);
            p.u64(16, 1);
            p.u64(24, size);
            // data-modification-timestamp: some(datetime).
            p.u8(56, 1);
            p.u64(64, modified / 1_000_000_000);
            p.u32(72, (modified % 1_000_000_000) as u32);
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(8, e);
        }
    }
    Ok(())
}

/// A line, its end with it, to the log.
fn print(line: &[u8]) {
    if !silica_rt::log::write(line) {
        silica_rt::print!("{}", String::from_utf8_lossy(line));
    }
}

/// Monotonic time and wall time.
fn monotonic() -> u64 {
    silica_rt::clock().now()
}

impl silica_wasm::Host for Host {
    fn call(&mut self, m: &mut Machine, import: u32, a: &[u64], out: &mut [u64]) -> Result<(), Trap> {
        if self.in_alloc {
            self.why = String::from("reentrant host call inside cabi_realloc");
            return Err(Trap::StackExhausted);
        }
        let f = self.funcs.get(import as usize).copied().unwrap_or(F::Missing);
        let arg = |i: usize| a.get(i).copied().unwrap_or(0);
        // The result pointer: the last argument, where there is one.
        let ret = a.last().copied().unwrap_or(0) as u32;
        use F::*;
        match f {
            Missing => {
                let i = &m.module.imports[import as usize];
                let w = format!("called {}#{}, which this host does not provide", i.module, i.name);
                return Err(self.refuse(&w));
            }
            GetDirectories => {
                let pre = self.preopens.clone();
                let base = self.records(m, pre.len(), 12, 4, |h, m, i, at| {
                    let (s, n) = h.list(m, pre[i].1.as_bytes())?;
                    let mut p = Put::at(m, at, 12)?;
                    p.u32(0, pre[i].0);
                    p.u32(4, s);
                    p.u32(8, n);
                    Ok(())
                })?;
                let mut p = Put::at(m, ret, 8)?;
                p.u32(0, base);
                p.u32(4, pre.len() as u32);
            }
            OpenAt => {
                let r = self.open_at(m, arg(0), arg(2), arg(3), arg(4) as u32, arg(5) as u8)?;
                put_u32(m, ret, r)?;
            }
            ReadViaStream | WriteViaStream | AppendViaStream => {
                let want = if f == ReadViaStream { FLAG_READ } else { FLAG_WRITE };
                let r = match self.file(arg(0), want)? {
                    Ok(file) => Ok(self.add(match f {
                        ReadViaStream => Res::In(In::File { f: file, at: arg(1) }),
                        WriteViaStream => Res::Out(Out::File { f: file, at: arg(1), append: false }),
                        _ => Res::Out(Out::File { f: file, at: 0, append: true }),
                    })?),
                    Err(e) => Err(e),
                };
                put_u32(m, ret, r)?;
            }
            GetType => {
                let r = match self.get(arg(0))? {
                    Res::Dir { .. } => Ok(TYPE_DIRECTORY),
                    Res::File { .. } => Ok(TYPE_REGULAR_FILE),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_byte(m, ret, r)?;
            }
            GetFlags => {
                let r = match self.get(arg(0))? {
                    Res::Dir { flags, .. } | Res::File { flags, .. } => Ok(*flags),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_byte(m, ret, r)?;
            }
            Stat => {
                let r = Self::stat_of(self.get(arg(0))?);
                put_stat(m, ret, r)?;
            }
            StatAt => {
                let r = self.stat_at(m, arg(0), arg(2), arg(3))?;
                put_stat(m, ret, r)?;
            }
            Read => {
                let r = match self.file(arg(0), FLAG_READ)? {
                    Ok(f) => {
                        let want = arg(1).min(CHUNK as u64) as u32;
                        f.borrow_mut().read(arg(2), want).map(|r| r.data.to_vec()).map_err(file_code)
                    }
                    Err(e) => Err(e),
                };
                match r {
                    Ok(data) => {
                        let (ptr, n) = self.list(m, &data)?;
                        let mut p = Put::at(m, ret, 16)?;
                        p.u8(0, 0);
                        p.u32(4, ptr);
                        p.u32(8, n);
                        p.u8(12, ((n as u64) < arg(1).min(CHUNK as u64)) as u8);
                    }
                    Err(e) => {
                        let mut p = Put::at(m, ret, 16)?;
                        p.u8(0, 1);
                        p.u8(4, e);
                    }
                }
            }
            Write => {
                let r = {
                    let data = m.bytes(arg(1) as u32, arg(2) as u32)?;
                    match self.file(arg(0), FLAG_WRITE)? {
                        Ok(f) => {
                            let mut f = f.borrow_mut();
                            let mut done = 0u64;
                            let mut r = Ok(0);
                            for chunk in data.chunks(CHUNK) {
                                let Some(off) = arg(3).checked_add(done) else {
                                    r = if done > 0 { Ok(done) } else { Err(code::INVALID) };
                                    break;
                                };
                                match f.write(off, chunk) {
                                    Ok(w) => {
                                        done += w.written as u64;
                                        r = Ok(done);
                                        if (w.written as usize) < chunk.len() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        r = if done > 0 { Ok(done) } else { Err(file_code(e)) };
                                        break;
                                    }
                                }
                            }
                            r
                        }
                        Err(e) => Err(e),
                    }
                };
                put_u64(m, ret, r)?;
            }
            ReadDirectory => {
                let r = match self.dir(arg(0))? {
                    Ok(d) => Ok(self.add(Res::DirStream { d, cursor: 0, done: false, pending: VecDeque::new() })?),
                    Err(e) => Err(e),
                };
                put_u32(m, ret, r)?;
            }
            ReadDirectoryEntry => match self.next_entry(arg(0))? {
                Ok(Some((t, name))) => {
                    let (ptr, n) = self.list(m, name.as_bytes())?;
                    let mut p = Put::at(m, ret, 20)?;
                    p.u8(0, 0);
                    p.u8(4, 1);
                    p.u8(8, t);
                    p.u32(12, ptr);
                    p.u32(16, n);
                }
                Ok(None) => {
                    let mut p = Put::at(m, ret, 20)?;
                    p.u8(0, 0);
                    p.u8(4, 0);
                }
                Err(e) => {
                    let mut p = Put::at(m, ret, 20)?;
                    p.u8(0, 1);
                    p.u8(4, e);
                }
            },
            CreateDirectoryAt | RemoveDirectoryAt | UnlinkFileAt => {
                let r = match self.mutable(m, arg(0), arg(1), arg(2))? {
                    Ok((d, name)) => {
                        let mut d = d.borrow_mut();
                        match f {
                            CreateDirectoryAt => d.create_dir(&name).map(drop).map_err(dir_code),
                            // The directory service removes either; the
                            // kind is checked first, as WASI says.
                            RemoveDirectoryAt => match d.open_dir(&name, READ) {
                                Ok(_) => d.unlink(&name).map(drop).map_err(dir_code),
                                Err(e) => Err(dir_code(e)),
                            },
                            _ => match d.open_file(&name, READ) {
                                Ok(_) => d.unlink(&name).map(drop).map_err(dir_code),
                                Err(e) => Err(dir_code(e)),
                            },
                        }
                    }
                    Err(e) => Err(e),
                };
                put_unit(m, ret, r)?;
            }
            RenameAt => {
                let from = self.mutable(m, arg(0), arg(1), arg(2))?;
                let to = self.mutable(m, arg(3), arg(4), arg(5))?;
                let r = match (from, to) {
                    (Ok((d1, n1)), Ok((d2, n2))) => {
                        if Rc::ptr_eq(&d1, &d2) {
                            d1.borrow_mut().rename(&n1, &n2).map(drop).map_err(dir_code)
                        } else {
                            // Across directories: the target's own
                            // capability, lent for the call.
                            match d2.borrow_mut().restrict(ALL) {
                                Ok(r) => d1.borrow_mut().rename_to(&n1, r.dir, &n2).map(drop).map_err(dir_code),
                                Err(e) => Err(dir_code(e)),
                            }
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
                put_unit(m, ret, r)?;
            }
            Sync => {
                let r = match self.get(arg(0))? {
                    Res::File { f, .. } => f.borrow_mut().sync().map(drop).map_err(file_code),
                    Res::Dir { d, .. } => d.borrow_mut().sync().map(drop).map_err(dir_code),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_unit(m, ret, r)?;
            }
            SetSize => {
                let r = match self.file(arg(0), FLAG_WRITE)? {
                    Ok(f) => f.borrow_mut().truncate(arg(1)).map(drop).map_err(file_code),
                    Err(e) => Err(e),
                };
                put_unit(m, ret, r)?;
            }
            IsSameObject => {
                let a0 = self.get(arg(0)).map(|r| Self::stat_id(r))?;
                let a1 = self.get(arg(1)).map(|r| Self::stat_id(r))?;
                out[0] = (a0.is_some() && a0 == a1) as u64;
            }
            MetadataHash => {
                let id = Self::stat_id(self.get(arg(0))?);
                Self::put_hash(m, ret, id)?;
            }
            MetadataHashAt => {
                let r = self.stat_at(m, arg(0), arg(2), arg(3))?;
                Self::put_hash(m, ret, r.ok().map(|(t, s, t2)| (t as u64) ^ s.rotate_left(17) ^ t2))?;
            }
            DropDescriptor | DropDirStream | DropIn | DropOut | DropError | DropPollable => {
                let r = self.take(arg(0))?;
                let ok = matches!(
                    (f, &r),
                    (DropDescriptor, Res::Dir { .. } | Res::File { .. })
                        | (DropDirStream, Res::DirStream { .. })
                        | (DropIn, Res::In(_))
                        | (DropOut, Res::Out(_))
                        | (DropError, Res::Error(_))
                        | (DropPollable, Res::Pollable(_))
                );
                if matches!(r, Res::Out(Out::Log)) {
                    self.flush();
                }
                if !ok {
                    return Err(self.refuse("dropping a handle as a resource it is not"));
                }
            }
            DropTerminal => {}
            FilesystemErrorCode => {
                let Res::Error(w) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not an error")) };
                // "error-code N": the code it carries.
                let c = w.rsplit_once("error-code ").and_then(|(_, n)| n.parse::<u8>().ok());
                let mut p = Put::at(m, ret, 2)?;
                match c {
                    Some(c) => {
                        p.u8(0, 1);
                        p.u8(1, c);
                    }
                    None => p.u8(0, 0),
                }
            }
            InRead => match self.read_in(arg(0), arg(1))? {
                Ok(Some(data)) => {
                    let (ptr, n) = self.list(m, &data)?;
                    let mut p = Put::at(m, ret, 12)?;
                    p.u8(0, 0);
                    p.u32(4, ptr);
                    p.u32(8, n);
                }
                Ok(None) => {
                    let mut p = Put::at(m, ret, 12)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 4, None);
                }
                Err(w) => {
                    let e = self.add(Res::Error(w))?;
                    let mut p = Put::at(m, ret, 12)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 4, Some(e));
                }
            },
            InSkip => match self.read_in(arg(0), arg(1))? {
                Ok(Some(data)) => {
                    let mut p = Put::at(m, ret, 16)?;
                    p.u8(0, 0);
                    p.u64(8, data.len() as u64);
                }
                Ok(None) => {
                    let mut p = Put::at(m, ret, 16)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 8, None);
                }
                Err(w) => {
                    let e = self.add(Res::Error(w))?;
                    let mut p = Put::at(m, ret, 16)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 8, Some(e));
                }
            },
            InSubscribe | OutSubscribe => {
                // Files and the log are always ready.
                self.get(arg(0))?;
                out[0] = self.add(Res::Pollable(0))? as u64;
            }
            CheckWrite => {
                self.get(arg(0))?;
                let mut p = Put::at(m, ret, 16)?;
                p.u8(0, 0);
                p.u64(8, 1 << 20);
            }
            OutWrite => {
                let res = {
                    let data = m.bytes(arg(1) as u32, arg(2) as u32)?;
                    self.write_out(arg(0), data)?
                };
                match res {
                    Ok(()) => {
                        let mut p = Put::at(m, ret, 12)?;
                        p.u8(0, 0);
                    }
                    Err(w) => {
                        let e = self.add(Res::Error(w))?;
                        let mut p = Put::at(m, ret, 12)?;
                        p.u8(0, 1);
                        put_stream_error(&mut p, 4, Some(e));
                    }
                }
            }
            WriteZeroes => {
                static ZEROES: [u8; CHUNK] = [0; CHUNK];
                let mut left = arg(1).min(1 << 24) as usize;
                let mut res = if left == 0 { self.write_out(arg(0), &[])? } else { Ok(()) };
                while left > 0 {
                    let n = left.min(CHUNK);
                    match self.write_out(arg(0), &ZEROES[..n])? {
                        Ok(()) => left -= n,
                        Err(w) => {
                            res = Err(w);
                            break;
                        }
                    }
                }
                match res {
                    Ok(()) => {
                        let mut p = Put::at(m, ret, 12)?;
                        p.u8(0, 0);
                    }
                    Err(w) => {
                        let e = self.add(Res::Error(w))?;
                        let mut p = Put::at(m, ret, 12)?;
                        p.u8(0, 1);
                        put_stream_error(&mut p, 4, Some(e));
                    }
                }
            }
            OutFlush => {
                self.get(arg(0))?;
                let mut p = Put::at(m, ret, 12)?;
                p.u8(0, 0);
            }
            ErrorToDebugString => {
                let Res::Error(w) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not an error")) };
                let w = w.clone();
                let (ptr, n) = self.list(m, w.as_bytes())?;
                let mut p = Put::at(m, ret, 8)?;
                p.u32(0, ptr);
                p.u32(4, n);
            }
            PollableReady => {
                let Res::Pollable(t) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not a pollable")) };
                out[0] = (monotonic() >= *t) as u64;
            }
            PollableBlock => {
                let Res::Pollable(t) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not a pollable")) };
                let t = *t;
                self.sleep_until(t);
            }
            Poll => {
                let (p, n) = (arg(0) as u32, arg(1) as u32);
                if n == 0 {
                    return Err(self.refuse("poll of nothing"));
                }
                if n as usize > MAX_POLL {
                    return Err(self.refuse("poll list too large"));
                }
                let byte_len = n.checked_mul(4).ok_or(Trap::MemoryOutOfBounds)?;
                let mut until = Vec::new();
                until.try_reserve_exact(n as usize).map_err(|_| self.refuse("out of memory in poll"))?;
                {
                    let raw = m.bytes(p, byte_len)?;
                    for chunk in raw.as_chunks::<4>().0 {
                        let h = u32::from_le_bytes(*chunk);
                        let Res::Pollable(t) = self.get(h as u64)? else { return Err(self.refuse("a handle that is not a pollable")) };
                        until.push(*t);
                    }
                }
                let first = until.iter().copied().min().unwrap_or(0);
                self.sleep_until(first);
                let now = monotonic();
                let mut ready = Vec::new();
                ready.try_reserve_exact(until.len()).map_err(|_| self.refuse("out of memory in poll"))?;
                for (i, &t) in until.iter().enumerate() {
                    if t <= now {
                        ready.push(i as u32);
                    }
                }
                let base = self.records(m, ready.len(), 4, 4, |_, m, i, at| m.write_u32(at, ready[i]))?;
                let mut r = Put::at(m, ret, 8)?;
                r.u32(0, base);
                r.u32(4, ready.len() as u32);
            }
            MonotonicNow => out[0] = monotonic(),
            MonotonicResolution => out[0] = 1,
            SubscribeInstant => out[0] = self.add(Res::Pollable(arg(0)))? as u64,
            SubscribeDuration => out[0] = self.add(Res::Pollable(monotonic().saturating_add(arg(0))))? as u64,
            WallNow | WallResolution => {
                let ns = if f == WallNow { silica_rt::time::now().map_or(0, |w| w.ns) } else { 1 };
                let mut p = Put::at(m, ret, 16)?;
                p.u64(0, ns / 1_000_000_000);
                p.u32(8, (ns % 1_000_000_000) as u32);
            }
            RandomBytes => {
                let n = arg(0).min(1 << 20) as u32;
                let ptr = self.alloc(m, n, 1)?;
                silica_rt::random::fill(m.bytes_mut(ptr, n)?);
                let mut p = Put::at(m, ret, 8)?;
                p.u32(0, ptr);
                p.u32(4, n);
            }
            RandomU64 => out[0] = silica_rt::random::u64(),
            InsecureSeed => {
                let mut p = Put::at(m, ret, 16)?;
                p.u64(0, silica_rt::random::u64());
                p.u64(8, silica_rt::random::u64());
            }
            GetEnvironment => {
                let env: Vec<(&str, &str)> = silica_rt::options().split_ascii_whitespace().filter_map(|w| w.split_once('=')).collect();
                let base = self.records(m, env.len(), 16, 4, |h, m, i, at| {
                    let (k, kn) = h.list(m, env[i].0.as_bytes())?;
                    let (v, vn) = h.list(m, env[i].1.as_bytes())?;
                    let mut p = Put::at(m, at, 16)?;
                    p.u32(0, k);
                    p.u32(4, kn);
                    p.u32(8, v);
                    p.u32(12, vn);
                    Ok(())
                })?;
                let mut p = Put::at(m, ret, 8)?;
                p.u32(0, base);
                p.u32(4, env.len() as u32);
            }
            GetArguments => {
                let args = self.args.clone();
                let base = self.records(m, args.len(), 8, 4, |h, m, i, at| {
                    let (ptr, n) = h.list(m, args[i].as_bytes())?;
                    let mut p = Put::at(m, at, 8)?;
                    p.u32(0, ptr);
                    p.u32(4, n);
                    Ok(())
                })?;
                let mut p = Put::at(m, ret, 8)?;
                p.u32(0, base);
                p.u32(4, args.len() as u32);
            }
            InitialCwd => {
                let mut p = Put::at(m, ret, 12)?;
                p.u8(0, 0);
            }
            Exit => {
                self.flush();
                return Err(Trap::Exit(if arg(0) as u32 == 0 { 0 } else { 1 }));
            }
            GetStdin => out[0] = self.add(Res::In(In::Empty))? as u64,
            GetStdout | GetStderr => out[0] = self.add(Res::Out(Out::Log))? as u64,
            NoTerminal => {
                let mut p = Put::at(m, ret, 8)?;
                p.u8(0, 0);
            }
        }
        Ok(())
    }
}

impl Host {
    /// What identifies descriptor `r`'s object, where it can be asked.
    fn stat_id(r: &Res) -> Option<u64> {
        match r {
            Res::Dir { d, .. } => d.borrow_mut().stat().ok().map(|s| s.stat.id),
            Res::File { f, .. } => f.borrow_mut().stat().ok().map(|s| s.stat.id ^ 1 << 63),
            _ => None,
        }
    }

    /// `result<metadata-hash-value, error-code>` at `at`.
    fn put_hash(m: &mut Machine, at: u32, h: Option<u64>) -> Result<(), Trap> {
        let mut p = Put::at(m, at, 24)?;
        match h {
            Some(h) => {
                p.u8(0, 0);
                p.u64(8, h);
                p.u64(16, h.rotate_left(32));
            }
            None => {
                p.u8(0, 1);
                p.u8(8, code::IO);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec;
    use silica_wasm::Limits;

    fn leb_u32(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn leb_s32(out: &mut Vec<u8>, mut v: i32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
            if !done {
                b |= 0x80;
            }
            out.push(b);
            if done {
                break;
            }
        }
    }

    fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
        out.push(id);
        leb_u32(out, body.len() as u32);
        out.extend_from_slice(body);
    }

    fn name(out: &mut Vec<u8>, s: &str) {
        leb_u32(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn wrong_signature_wasi_import_is_rejected() {
        // Import `wasi:clocks/monotonic-clock@0.2.0#now` with WRONG signature `() -> ()`
        // (0 results instead of `[I64]`), and call it from `run`.
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        // type 0: () -> ()
        section(&mut w, 1, &[1, 0x60, 0, 0]);
        // import 0: monotonic-clock#now with type 0
        let mut imp = vec![1];
        name(&mut imp, "wasi:clocks/monotonic-clock@0.2.0");
        name(&mut imp, "now");
        imp.extend([0, 0]);
        section(&mut w, 2, &imp);
        // func 1: () -> ()
        section(&mut w, 3, &[1, 0]);
        // export "run" -> 1
        let mut exp = vec![1];
        name(&mut exp, "run");
        exp.extend([0, 1]);
        section(&mut w, 7, &exp);
        // body: call 0; end
        section(&mut w, 10, &[1, 4, 0, 0x10, 0, 0x0b]);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "test");
        let missing: Vec<_> = host.missing().collect();
        assert_eq!(missing.len(), 1);
        assert!(missing[0].0.contains("monotonic-clock@0.2.0#now"));
        assert!(missing[0].1.contains("signature"));

        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let run = module.export_func("run").unwrap();
        // Must trap cleanly via F::Missing, NOT panic indexing out[0] OOB.
        assert_eq!(mach.invoke(&mut host, run, &[]), Err(Trap::Host(1)));
        assert!(host.why().contains("does not provide"));
    }

    #[test]
    fn ret_pointer_overflow_traps_memory_out_of_bounds() {
        // Module with 1 page of memory importing:
        //   0: wasi:clocks/wall-clock@0.2.0#resolution (i32) -> ()
        //   1: wasi:cli/environment@0.2.0#get-arguments (i32) -> ()
        //   2: wasi:io/poll@0.2.0#poll (i32, i32, i32) -> ()
        //   3: wasi:clocks/monotonic-clock@0.2.0#subscribe-instant (i64) -> (i32)
        //   4: wasi:cli/stdout@0.2.0#get-stdout () -> (i32)
        //   5: wasi:io/streams@0.2.0#[method]output-stream.write (i32, i32, i32, i32) -> ()
        //   6: wasi:io/streams@0.2.0#[method]output-stream.check-write (i32, i32) -> ()
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        // types:
        // 0: (i32) -> ()
        // 1: (i32, i32, i32) -> ()
        // 2: (i64) -> (i32)
        // 3: () -> (i32)
        // 4: (i32, i32, i32, i32) -> ()
        // 5: (i32, i32, i32, i32) -> (i32)  (cabi_realloc)
        // 6: (i32, i32) -> ()
        let mut tys = vec![7];
        tys.extend([0x60, 1, 0x7f, 0]);
        tys.extend([0x60, 3, 0x7f, 0x7f, 0x7f, 0]);
        tys.extend([0x60, 1, 0x7e, 1, 0x7f]);
        tys.extend([0x60, 0, 1, 0x7f]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        tys.extend([0x60, 2, 0x7f, 0x7f, 0]);
        section(&mut w, 1, &tys);

        let mut imp = vec![7];
        for (m, n, ty) in [
            ("wasi:clocks/wall-clock@0.2.0", "resolution", 0u8),
            ("wasi:cli/environment@0.2.0", "get-arguments", 0),
            ("wasi:io/poll@0.2.0", "poll", 1),
            ("wasi:clocks/monotonic-clock@0.2.0", "subscribe-instant", 2),
            ("wasi:cli/stdout@0.2.0", "get-stdout", 3),
            ("wasi:io/streams@0.2.0", "[method]output-stream.write", 4),
            ("wasi:io/streams@0.2.0", "[method]output-stream.check-write", 6),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);

        // func 7: cabi_realloc -> returns address 128
        section(&mut w, 3, &[1, 5]);
        // 1 page of memory
        section(&mut w, 5, &[1, 0x00, 1]);

        let mut exp = vec![8];
        for (idx, ename) in
            [(0u8, "wall"), (1, "args"), (2, "poll"), (3, "sub"), (4, "stdout"), (5, "write"), (6, "check_write"), (7, "cabi_realloc")]
        {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);
        // cabi_realloc body: i32.const 128; end
        let mut realloc_body = vec![0, 0x41];
        leb_s32(&mut realloc_body, 128);
        realloc_body.push(0x0b);
        let mut code = vec![1];
        leb_u32(&mut code, realloc_body.len() as u32);
        code.extend(realloc_body);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "test");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();

        let wall = module.export_func("wall").unwrap();
        let args = module.export_func("args").unwrap();
        let poll = module.export_func("poll").unwrap();
        let sub = module.export_func("sub").unwrap();
        let stdout = module.export_func("stdout").unwrap();
        let write = module.export_func("write").unwrap();
        let check_write = module.export_func("check_write").unwrap();
        let out_h = mach.invoke(&mut host, stdout, &[]).unwrap()[0];

        for bad_ret in [u32::MAX, u32::MAX - 2, u32::MAX - 4, u32::MAX - 8, 65532, 65536] {
            assert_eq!(mach.invoke(&mut host, wall, &[bad_ret as u64]), Err(Trap::MemoryOutOfBounds), "wall ret={bad_ret:#x}");
            assert_eq!(mach.invoke(&mut host, args, &[bad_ret as u64]), Err(Trap::MemoryOutOfBounds), "args ret={bad_ret:#x}");
            assert_eq!(
                mach.invoke(&mut host, check_write, &[out_h, bad_ret as u64]),
                Err(Trap::MemoryOutOfBounds),
                "check_write ret={bad_ret:#x}"
            );
        }
        // Valid ret succeeds and writes into low memory without touching anything else.
        assert_eq!(mach.invoke(&mut host, wall, &[0]), Ok(vec![]));
        assert_eq!(mach.invoke(&mut host, args, &[16]), Ok(vec![]));
        assert!(mach.invoke(&mut host, check_write, &[32, 32]).is_err()); // bad handle
        assert_eq!(mach.invoke(&mut host, check_write, &[out_h, 32]), Ok(vec![]));

        // Poll with wrapping input pointer `p = u32::MAX - 2, n = 2` traps cleanly instead of wrapping to low memory.
        assert_eq!(mach.invoke(&mut host, poll, &[(u32::MAX - 2) as u64, 2, 0]), Err(Trap::MemoryOutOfBounds));
        // Poll with valid handle but overflowing ret traps cleanly.
        let p_handle = mach.invoke(&mut host, sub, &[0]).unwrap()[0] as u32;
        mach.write_u32(64, p_handle).unwrap();
        assert_eq!(mach.invoke(&mut host, poll, &[64, 1, (u32::MAX - 2) as u64]), Err(Trap::MemoryOutOfBounds));

        // Output stream write with bad ret traps cleanly.
        assert_eq!(mach.invoke(&mut host, write, &[out_h, 0, 4, (u32::MAX - 2) as u64]), Err(Trap::MemoryOutOfBounds));
    }

    #[test]
    fn reentrant_cabi_realloc_traps_cleanly() {
        // Module imports `wasi:cli/environment@0.2.0#get-arguments` (i32) -> ()
        // and exports `cabi_realloc` (i32, i32, i32, i32) -> (i32) whose body
        // reentrantly calls `get-arguments(0)`.
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        // type 0: (i32) -> ()
        // type 1: (i32, i32, i32, i32) -> (i32)
        // type 2: () -> ()
        let mut tys = vec![3];
        tys.extend([0x60, 1, 0x7f, 0]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        tys.extend([0x60, 0, 0]);
        section(&mut w, 1, &tys);

        let mut imp = vec![1];
        name(&mut imp, "wasi:cli/environment@0.2.0");
        name(&mut imp, "get-arguments");
        imp.extend([0, 0]);
        section(&mut w, 2, &imp);

        // func 1: cabi_realloc (type 1); func 2: run (type 2)
        section(&mut w, 3, &[2, 1, 2]);
        // 1 page of memory
        section(&mut w, 5, &[1, 0x00, 1]);

        let mut exp = vec![2];
        name(&mut exp, "cabi_realloc");
        exp.extend([0, 1]);
        name(&mut exp, "run");
        exp.extend([0, 2]);
        section(&mut w, 7, &exp);

        // cabi_realloc: i32.const 0; call 0 (get-arguments); i32.const 64; end
        let b_realloc = [0, 0x41, 0, 0x10, 0, 0x41, 64, 0x0b];
        // run: i32.const 0; call 0 (get-arguments); end
        let b_run = [0, 0x41, 0, 0x10, 0, 0x0b];
        let mut code = vec![2];
        code.push(b_realloc.len() as u8);
        code.extend(b_realloc);
        code.push(b_run.len() as u8);
        code.extend(b_run);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "reenter");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let run = module.export_func("run").unwrap();

        assert_eq!(mach.invoke(&mut host, run, &[]), Err(Trap::StackExhausted));
        assert!(host.why().contains("reentrant"), "why={}", host.why());
        // Guard is reset after trap: host is not permanently wedged.
        assert!(!host.in_alloc);
    }

    #[test]
    fn handle_table_flood_traps_cleanly() {
        // Module imports:
        //   0: wasi:clocks/monotonic-clock@0.2.0#subscribe-duration (i64) -> (i32)
        //   1: wasi:io/poll@0.2.0#[resource-drop]pollable (i32) -> ()
        // Exports "flood" calling subscribe-duration in a loop 5000 times.
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![3];
        tys.extend([0x60, 1, 0x7e, 1, 0x7f]); // 0: (i64) -> (i32)
        tys.extend([0x60, 1, 0x7f, 0]); // 1: (i32) -> ()
        tys.extend([0x60, 0, 0]); // 2: () -> ()
        section(&mut w, 1, &tys);

        let mut imp = vec![2];
        name(&mut imp, "wasi:clocks/monotonic-clock@0.2.0");
        name(&mut imp, "subscribe-duration");
        imp.extend([0, 0]);
        name(&mut imp, "wasi:io/poll@0.2.0");
        name(&mut imp, "[resource-drop]pollable");
        imp.extend([0, 1]);
        section(&mut w, 2, &imp);

        // func 2: flood () -> ()
        section(&mut w, 3, &[1, 2]);

        let mut exp = vec![3];
        name(&mut exp, "sub");
        exp.extend([0, 0]);
        name(&mut exp, "drop");
        exp.extend([0, 1]);
        name(&mut exp, "flood");
        exp.extend([0, 2]);
        section(&mut w, 7, &exp);

        // flood: local 0 = 5000; loop { call sub(0); drop; local0 -= 1; br_if 0 }
        let mut body = Vec::new();
        body.extend([1, 1, 0x7f]); // 1 local of i32
        body.push(0x41);
        leb_s32(&mut body, (MAX_HANDLES + 100) as i32);
        body.extend([0x21, 0]); // local.set 0
        body.extend([0x03, 0x40]); // loop
        body.extend([0x42, 0, 0x10, 0, 0x1a]); // i64.const 0; call 0; drop
        body.extend([0x20, 0, 0x41, 1, 0x6b, 0x22, 0]); // local.tee 0 (local0 - 1)
        body.extend([0x0d, 0]); // br_if 0
        body.extend([0x0b, 0x0b]); // end loop; end func
        let mut code = vec![1];
        leb_u32(&mut code, body.len() as u32);
        code.extend(body);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "flood");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let flood = module.export_func("flood").unwrap();
        let sub = module.export_func("sub").unwrap();
        let drop_p = module.export_func("drop").unwrap();

        assert_eq!(mach.invoke(&mut host, flood, &[]), Err(Trap::Host(1)));
        assert!(host.why().contains("too many open handles"), "why={}", host.why());
        assert_eq!(host.res.len(), MAX_HANDLES);

        // Dropping a handle frees a slot so a subsequent allocation succeeds.
        assert_eq!(mach.invoke(&mut host, drop_p, &[1]), Ok(vec![]));
        assert_eq!(mach.invoke(&mut host, sub, &[0]), Ok(vec![1]));
    }

    #[test]
    fn poll_limit_and_streaming_write_zeroes_hold() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![4];
        tys.extend([0x60, 3, 0x7f, 0x7f, 0x7f, 0]); // 0: poll
        tys.extend([0x60, 0, 1, 0x7f]); // 1: get-stdout
        tys.extend([0x60, 3, 0x7f, 0x7e, 0x7f, 0]); // 2: write-zeroes
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 3: out-write
        section(&mut w, 1, &tys);

        let mut imp = vec![4];
        for (m, n, ty) in [
            ("wasi:io/poll@0.2.0", "poll", 0u8),
            ("wasi:cli/stdout@0.2.0", "get-stdout", 1),
            ("wasi:io/streams@0.2.0", "[method]output-stream.write-zeroes", 2),
            ("wasi:io/streams@0.2.0", "[method]output-stream.write", 3),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);
        section(&mut w, 5, &[1, 0x00, 1]); // 1 page

        let mut exp = vec![4];
        for (idx, ename) in [(0u8, "poll"), (1, "stdout"), (2, "zeroes"), (3, "write")] {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "stream");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();

        let poll = module.export_func("poll").unwrap();
        let stdout = module.export_func("stdout").unwrap();
        let zeroes = module.export_func("zeroes").unwrap();
        let write = module.export_func("write").unwrap();

        // Poll > MAX_POLL traps cleanly.
        assert_eq!(mach.invoke(&mut host, poll, &[0, (MAX_POLL + 1) as u64, 0]), Err(Trap::Host(1)));
        assert!(host.why().contains("poll list too large"));
        // Poll 0 traps cleanly.
        assert_eq!(mach.invoke(&mut host, poll, &[0, 0, 0]), Err(Trap::Host(1)));

        // Streaming WriteZeroes (64 KiB) and OutWrite (64 KiB) keep host.line bounded.
        let out_h = mach.invoke(&mut host, stdout, &[]).unwrap()[0];
        assert_eq!(mach.invoke(&mut host, zeroes, &[out_h, 65536, 0]), Ok(vec![]));
        assert!(host.line.len() <= CHUNK);
        assert_eq!(mach.invoke(&mut host, write, &[out_h, 0, 65536, 0]), Ok(vec![]));
        assert!(host.line.len() <= CHUNK);
    }
}
