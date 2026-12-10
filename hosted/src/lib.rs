//! The hosted ABI: C functions a program written for another runtime
//! links against, over Silica's own protocols and the kernel's objects.
//!
//! Two kinds of program use it:
//! - Rust programs that use `std`, built for a target whose `os` is
//!   `hermit` (os/targets: `x86_64-silica-hosted.json`). Rust's std is the
//!   toolchain's own, unmodified: its Hermit platform layer calls the
//!   `sys_*` functions here (the `hermit-abi` crate's names and types), and
//!   std's `fs`, `io`, `thread`, `sync`, `time` and `env` work.
//! - C programs (include/silica.h), through the same functions.
//!
//! A program gets what its parent gives it and nothing else: memory from
//! its own Untyped, the directories it was granted (`files`), its log for
//! standard output and error, its options as its environment (`key=value`
//! words). No path names anything outside the granted directories, and a
//! capability the parent revokes fails every later call through it, which
//! the program sees as an error (`EACCES`), not a crash.
//!
//! The library starts the program: `silica_rt` takes the start-up record,
//! the first thread gets its thread-local data (`threads`), and then
//! Rust's `runtime_entry` (std) or C's `main` runs with `argv` holding the
//! program's name and `envp` its options.
#![no_std]
#![cfg_attr(not(test), feature(linkage))]
#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

mod arch;
pub mod c;
pub mod errno;
pub mod files;
pub mod net;
pub mod pipe;
pub mod proc;
pub mod sync;
pub mod threads;

#[cfg(not(test))]
use alloc::vec::Vec;
use core::alloc::Layout;
#[cfg(not(test))]
use core::ffi::c_int;
use core::ffi::{CStr, c_char};
use errno::*;
use files::Obj;
#[cfg(not(test))]
use silica_rt::ProcessInfo;

#[cfg(not(test))]
silica_rt::main!(start);

#[cfg(not(test))]
type Entry = unsafe extern "C" fn(c_int, *const *const c_char, *const *const c_char) -> !;
#[cfg(not(test))]
type Main = unsafe extern "C" fn(c_int, *const *const c_char, *const *const c_char) -> c_int;

#[cfg(not(test))]
unsafe extern "C" {
    /// Rust std's start (its Hermit layer), when the program is one.
    #[linkage = "extern_weak"]
    static runtime_entry: Option<Entry>;
    /// A C program's start, when there is no `runtime_entry`.
    #[linkage = "extern_weak"]
    static main: Option<Main>;
}

#[cfg(not(test))]
fn start(_info: &'static ProcessInfo) -> i64 {
    threads::start_main();
    files::start();
    // argv: the program's name. envp: its options, each a C string.
    let mut strings: Vec<Vec<u8>> = Vec::new();
    let name = silica_rt::option("name").unwrap_or("program");
    strings.push(c_string(name.as_bytes()));
    for w in silica_rt::options().split_ascii_whitespace() {
        strings.push(c_string(w.as_bytes()));
    }
    let strings = strings.leak();
    let argv: &'static [*const c_char] = Vec::leak(alloc::vec![strings[0].as_ptr().cast(), core::ptr::null()]);
    let mut env: Vec<*const c_char> = strings[1..].iter().map(|s| s.as_ptr().cast()).collect();
    env.push(core::ptr::null());
    let envp = env.leak();
    // SAFETY: weak symbols, null when the program does not define them;
    // each takes the arguments C's `main` does, which live for good.
    let status = unsafe {
        if let Some(entry) = runtime_entry {
            entry(1, argv.as_ptr(), envp.as_ptr());
        }
        match main {
            Some(m) => i64::from(m(1, argv.as_ptr(), envp.as_ptr())),
            None => -1,
        }
    };
    files::close_stdio_pipes();
    status
}

#[cfg(not(test))]
fn c_string(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.len() + 1);
    v.extend_from_slice(b);
    v.push(0);
    v
}

/// A result as the ABI returns it: the value, or the error negated (and
/// recorded for `sys_get_errno`).
fn ret(r: Result<i64, i32>) -> i64 {
    match r {
        Ok(v) => v,
        Err(e) => {
            threads::set_errno(e);
            -i64::from(e)
        }
    }
}

/// A C string argument.
unsafe fn path<'a>(p: *const c_char) -> Result<&'a [u8], i32> {
    if p.is_null() {
        return Err(EFAULT);
    }
    // SAFETY: the caller passes a NUL-terminated string.
    Ok(unsafe { CStr::from_ptr(p) }.to_bytes())
}

// ---- the program ----------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn sys_exit(status: i32) -> ! {
    files::close_stdio_pipes();
    silica_rt::exit(i64::from(status))
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_abort() -> ! {
    silica_rt::exit(-2)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_get_errno() -> i32 {
    threads::me().errno.load(core::sync::atomic::Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_errno() -> i32 {
    sys_get_errno()
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_getpid() -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_getpagesize() -> i32 {
    4096
}

/// One: a program's threads share the one scheduling context its parent
/// gave it, on one processor.
#[unsafe(no_mangle)]
pub extern "C" fn sys_available_parallelism() -> usize {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_get_processor_count() -> usize {
    1
}

// ---- memory -----------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn sys_malloc(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size.max(1), align.max(1)) {
        // SAFETY: a layout of non-zero size.
        Ok(l) => unsafe { alloc::alloc::alloc(l) },
        Err(_) => core::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_alloc(size: usize, align: usize) -> *mut u8 {
    sys_malloc(size, align)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size.max(1), align.max(1)) {
        // SAFETY: a layout of non-zero size.
        Ok(l) => unsafe { alloc::alloc::alloc_zeroed(l) },
        Err(_) => core::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_realloc(ptr: *mut u8, size: usize, align: usize, new_size: usize) -> *mut u8 {
    match Layout::from_size_align(size.max(1), align.max(1)) {
        // SAFETY: `ptr` was allocated with this layout (the caller's word).
        Ok(l) => unsafe { alloc::alloc::realloc(ptr, l, new_size.max(1)) },
        Err(_) => core::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_free(ptr: *mut u8, size: usize, align: usize) {
    if let Ok(l) = Layout::from_size_align(size.max(1), align.max(1)) {
        // SAFETY: `ptr` was allocated with this layout (the caller's word).
        unsafe { alloc::alloc::dealloc(ptr, l) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_dealloc(ptr: *mut u8, size: usize, align: usize) {
    // SAFETY: as for `sys_free`.
    unsafe { sys_free(ptr, size, align) }
}

// ---- threads, futexes, time ------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn sys_spawn2(func: extern "C" fn(usize), arg: usize, _prio: u8, stack_size: usize, _core_id: isize) -> u32 {
    threads::spawn(func, arg, stack_size)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_join(id: u32) -> i32 {
    threads::join(id)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_yield() {
    silica_rt::sys::yield_now();
}

#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i32,
}

fn ns_of(t: &Timespec) -> Option<u64> {
    let s = u64::try_from(t.tv_sec).ok()?;
    let n = u64::try_from(t.tv_nsec).ok()?;
    s.checked_mul(1_000_000_000)?.checked_add(n)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_futex_wait(address: *mut u32, expected: u32, timeout: *const Timespec, _flags: u32) -> i32 {
    // SAFETY: the caller's timeout, if it passes one.
    let t = if timeout.is_null() { None } else { Some(ns_of(unsafe { &*timeout }).unwrap_or(u64::MAX)) };
    threads::futex_wait(address as usize, expected, t)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_futex_wake(address: *mut u32, count: i32) -> i32 {
    threads::futex_wake(address as usize, count)
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_usleep(usecs: u64) {
    threads::sleep(usecs.saturating_mul(1000));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_nanosleep(req: *const Timespec) -> i32 {
    if req.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller's request.
    match ns_of(unsafe { &*req }) {
        Some(ns) => {
            threads::sleep(ns);
            0
        }
        None => -EINVAL,
    }
}

const CLOCK_REALTIME: i32 = 1;
const CLOCK_MONOTONIC: i32 = 4;

/// The monotonic clock counts from boot. The real-time clock is the time
/// page's, when the machine knows the time; when it does not, the
/// monotonic clock (as if the machine had started in 1970).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_clock_gettime(clockid: i32, tp: *mut Timespec) -> i32 {
    let ns = match clockid {
        CLOCK_MONOTONIC => threads::now(),
        CLOCK_REALTIME => silica_rt::time::now().map_or_else(threads::now, |w| w.ns),
        _ => return -EINVAL,
    };
    if tp.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller's result.
    unsafe { tp.write(Timespec { tv_sec: (ns / 1_000_000_000) as i64, tv_nsec: (ns % 1_000_000_000) as i32 }) };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_read_entropy(buf: *mut u8, len: usize, _flags: u32) -> isize {
    if buf.is_null() {
        return -EFAULT as isize;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    silica_rt::random::fill(unsafe { core::slice::from_raw_parts_mut(buf, len) });
    len as isize
}

// ---- descriptors -------------------------------------------------------------

fn write_log(bytes: &[u8]) {
    if !silica_rt::log::write(bytes) {
        let text = alloc::string::String::from_utf8_lossy(bytes);
        let _ = core::fmt::Write::write_str(&mut silica_rt::Debug, &text);
    }
}

fn read_fd(fd: i32, out: &mut [u8]) -> Result<i64, i32> {
    let f = files::get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::Socket(_) => {
            drop(o);
            net::recv(fd, out, 0).map(|n| n as i64)
        }
        Obj::PipeRead(p) => {
            let p = p.pipe();
            drop(o);
            p.read(out).map(|n| n as i64)
        }
        Obj::ShmPipeRead(p) => p.read(out).map(|n| n as i64),
        Obj::PipeWrite(_) | Obj::ShmPipeWrite(_) => Err(EBADF),
        Obj::Empty | Obj::Log => Ok(0),
        Obj::File { f, pos, bulk, .. } => files::read_file(f, pos, bulk, out).map(|n| n as i64),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

fn write_fd(fd: i32, bytes: &[u8]) -> Result<i64, i32> {
    let f = files::get(fd)?;
    let mut o = f.lock();
    match &mut *o {
        Obj::Socket(_) => {
            drop(o);
            net::send(fd, bytes).map(|n| n as i64)
        }
        Obj::PipeWrite(p) => {
            let p = p.pipe();
            drop(o);
            p.write(bytes).map(|n| n as i64)
        }
        Obj::ShmPipeWrite(p) => p.write(bytes).map(|n| n as i64),
        Obj::PipeRead(_) | Obj::ShmPipeRead(_) | Obj::Empty => Err(EBADF),
        Obj::Log => {
            write_log(bytes);
            Ok(bytes.len() as i64)
        }
        Obj::File { f, pos, append, bulk } => files::write_file(f, pos, *append, bulk, bytes).map(|n| n as i64),
        Obj::Dir { .. } | Obj::Names { .. } => Err(EISDIR),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_read(fd: i32, buf: *mut u8, len: usize) -> isize {
    if buf.is_null() && len != 0 {
        return -EFAULT as isize;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    let out = if len == 0 { &mut [][..] } else { unsafe { core::slice::from_raw_parts_mut(buf, len) } };
    ret(read_fd(fd, out)) as isize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_write(fd: i32, buf: *const u8, len: usize) -> isize {
    if buf.is_null() && len != 0 {
        return -EFAULT as isize;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    let bytes = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(buf, len) } };
    ret(write_fd(fd, bytes)) as isize
}

#[repr(C)]
pub struct Iovec {
    pub base: *mut u8,
    pub len: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_readv(fd: i32, iov: *const Iovec, iovcnt: usize) -> isize {
    let mut total = 0isize;
    for i in 0..iovcnt {
        // SAFETY: the caller's `iovcnt` buffers.
        let v = unsafe { &*iov.add(i) };
        // SAFETY: one of the caller's buffers.
        let n = unsafe { sys_read(fd, v.base, v.len) };
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if (n as usize) < v.len {
            break;
        }
    }
    total
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_writev(fd: i32, iov: *const Iovec, iovcnt: usize) -> isize {
    let mut total = 0isize;
    for i in 0..iovcnt {
        // SAFETY: the caller's `iovcnt` buffers.
        let v = unsafe { &*iov.add(i) };
        // SAFETY: one of the caller's buffers.
        let n = unsafe { sys_write(fd, v.base, v.len) };
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if (n as usize) < v.len {
            break;
        }
    }
    total
}

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

#[unsafe(no_mangle)]
pub extern "C" fn sys_lseek(fd: i32, offset: isize, whence: i32) -> isize {
    let r = (|| {
        let f = files::get(fd)?;
        let mut o = f.lock();
        let Obj::File { f, pos, .. } = &mut *o else { return Err(ESPIPE) };
        let from = match whence {
            SEEK_SET => 0,
            SEEK_CUR => *pos as i64,
            SEEK_END => files::stat_file(f)?.size as i64,
            _ => return Err(EINVAL),
        };
        let at = from.checked_add(offset as i64).filter(|a| *a >= 0).ok_or(EINVAL)?;
        *pos = at as u64;
        Ok(at)
    })();
    ret(r) as isize
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_close(fd: i32) -> i32 {
    ret(files::close(fd).map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_dup(fd: i32) -> i32 {
    ret(files::dup(fd).map(i64::from)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_fsync(fd: i32) -> i32 {
    let r = (|| {
        let f = files::get(fd)?;
        let mut o = f.lock();
        match &mut *o {
            Obj::File { f, .. } => f.sync().map(|_| 0).map_err(files::file_error),
            _ => Ok(0),
        }
    })();
    ret(r) as i32
}

// ---- files and directories -------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_open(name: *const c_char, flags: i32, _mode: i32) -> i32 {
    // SAFETY: the caller's string.
    let r = unsafe { path(name) }.and_then(|p| files::open(p, flags)).map(i64::from);
    ret(r) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_opendir(name: *const c_char) -> i32 {
    // SAFETY: as for `sys_open`.
    unsafe { sys_open(name, files::O_RDONLY | files::O_DIRECTORY, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_mkdir(name: *const c_char, _mode: u32) -> i32 {
    // SAFETY: the caller's string.
    let r = unsafe { path(name) }.and_then(|p| files::change(p, files::Change::MakeDir)).map(|()| 0);
    ret(r) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_unlink(name: *const c_char) -> i32 {
    // SAFETY: the caller's string.
    let r = unsafe { path(name) }.and_then(|p| files::change(p, files::Change::Remove)).map(|()| 0);
    ret(r) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_rmdir(name: *const c_char) -> i32 {
    // SAFETY: as for `sys_unlink`.
    unsafe { sys_unlink(name) }
}

/// `struct stat` as the hosted ABI has it (hermit-abi's).
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atim: Timespec,
    pub st_mtim: Timespec,
    pub st_ctim: Timespec,
}

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;

unsafe fn put_stat(out: *mut Stat, i: &files::Info) -> Result<i64, i32> {
    if out.is_null() {
        return Err(EFAULT);
    }
    let t = |ns: u64| Timespec { tv_sec: (ns / 1_000_000_000) as i64, tv_nsec: (ns % 1_000_000_000) as i32 };
    let s = Stat {
        st_dev: 0,
        st_ino: i.id,
        st_nlink: 1,
        st_mode: if i.dir { S_IFDIR | 0o755 } else { S_IFREG | 0o644 },
        st_uid: 0,
        st_gid: 0,
        st_rdev: 0,
        st_size: i.size as i64,
        st_blksize: 4096,
        st_blocks: i.size.div_ceil(512) as i64,
        st_atim: t(i.modified_ns),
        st_mtim: t(i.modified_ns),
        st_ctim: t(i.modified_ns),
    };
    // SAFETY: the caller's result.
    unsafe { out.write(s) };
    Ok(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_stat(name: *const c_char, stat: *mut Stat) -> i32 {
    // SAFETY: the caller's string and result.
    let r = unsafe { path(name) }.and_then(files::stat_path).and_then(|i| unsafe { put_stat(stat, &i) });
    ret(r) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_lstat(name: *const c_char, stat: *mut Stat) -> i32 {
    // SAFETY: as for `sys_stat` (there are no links).
    unsafe { sys_stat(name, stat) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_fstat(fd: i32, stat: *mut Stat) -> i32 {
    let r = (|| {
        let f = files::get(fd)?;
        let mut o = f.lock();
        let info = match &mut *o {
            Obj::File { f, .. } => files::stat_file(f)?,
            Obj::Dir { d, .. } => files::stat_dir(d)?,
            Obj::Names { .. } => files::Info { id: 0, dir: true, size: 0, modified_ns: 0 },
            Obj::Empty | Obj::Log | Obj::Socket(_) | Obj::PipeRead(_) | Obj::PipeWrite(_) | Obj::ShmPipeRead(_) | Obj::ShmPipeWrite(_) => {
                files::Info { id: 0, dir: false, size: 0, modified_ns: 0 }
            }
        };
        // SAFETY: the caller's result.
        unsafe { put_stat(stat, &info) }
    })();
    ret(r) as i32
}

/// Entries of a directory descriptor as `getdents64` packs them: each
/// record 8-byte aligned, `d_reclen` long, its name NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_getdents64(fd: i32, dirp: *mut u8, count: usize) -> i64 {
    const NAME_AT: usize = 19;
    let r = (|| {
        let f = files::get(fd)?;
        let mut o = f.lock();
        let mut used = 0usize;
        loop {
            let pending = files::entries(&mut o)?;
            let Some(e) = pending.front() else { break };
            let len = (NAME_AT + e.name.len() + 1).next_multiple_of(8);
            if used + len > count {
                if used == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            // SAFETY: inside the caller's buffer of `count` bytes.
            unsafe {
                let p = dirp.add(used);
                core::ptr::write_bytes(p, 0, len);
                (p as *mut u64).write_unaligned(e.id);
                (p.add(8) as *mut i64).write_unaligned((used + len) as i64);
                (p.add(16) as *mut u16).write_unaligned(len as u16);
                p.add(18).write(if e.dir { 4 } else { 8 });
                core::ptr::copy_nonoverlapping(e.name.as_ptr(), p.add(NAME_AT), e.name.len());
            }
            used += len;
            pending.pop_front();
        }
        Ok(used as i64)
    })();
    ret(r)
}

// ---- what this system does not have ---------------------------------------

/// What this system does not have: `ENOSYS`.
macro_rules! none {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($(_: $ty),*) -> $ret {
            threads::set_errno(ENOSYS);
            -(ENOSYS as $ret)
        }
    )*};
}

// ---- TCP (net) -------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn sys_socket(domain: i32, ty: i32, protocol: i32) -> i32 {
    ret(net::socket(domain, ty, protocol).map(i64::from)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_bind(fd: i32, addr: *const u8, len: u32) -> i32 {
    // SAFETY: the caller's address of `len` bytes.
    ret(unsafe { net::bind(fd, addr, len) }.map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_listen(fd: i32, _backlog: i32) -> i32 {
    ret(net::listen(fd).map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_accept(fd: i32, addr: *mut u8, len: *mut u32) -> i32 {
    // SAFETY: the caller's address buffer and its length.
    ret(unsafe { net::accept(fd, addr, len) }.map(i64::from)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_connect(fd: i32, addr: *const u8, len: u32) -> i32 {
    // SAFETY: the caller's address of `len` bytes.
    ret(unsafe { net::connect(fd, addr, len) }.map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize {
    if buf.is_null() && len != 0 {
        return -EFAULT as isize;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    let out = if len == 0 { &mut [][..] } else { unsafe { core::slice::from_raw_parts_mut(buf, len) } };
    ret(net::recv(fd, out, flags).map(|n| n as i64)) as isize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_recvfrom(fd: i32, buf: *mut u8, len: usize, flags: i32, addr: *mut u8, alen: *mut u32) -> isize {
    // SAFETY: passed on, as the caller gave them.
    let n = unsafe { sys_recv(fd, buf, len, flags) };
    if n >= 0 && !addr.is_null() {
        // SAFETY: the caller's address buffer and its length.
        if let Err(e) = unsafe { net::name(fd, addr, alen, true) } {
            return ret(Err(e)) as isize;
        }
    }
    n
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_send(fd: i32, buf: *const u8, len: usize, _flags: i32) -> isize {
    // SAFETY: as `sys_write`.
    unsafe { sys_write(fd, buf, len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_sendto(fd: i32, buf: *const u8, len: usize, flags: i32, _addr: *const u8, _alen: u32) -> isize {
    // SAFETY: as `sys_write`; a stream goes to its own peer.
    unsafe { sys_send(fd, buf, len, flags) }
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_shutdown(fd: i32, how: i32) -> i32 {
    ret(net::shutdown(fd, how).map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_shutdown_socket(fd: i32, how: i32) -> i32 {
    sys_shutdown(fd, how)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_getpeername(fd: i32, addr: *mut u8, len: *mut u32) -> i32 {
    // SAFETY: the caller's address buffer and its length.
    ret(unsafe { net::name(fd, addr, len, true) }.map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_getsockname(fd: i32, addr: *mut u8, len: *mut u32) -> i32 {
    // SAFETY: the caller's address buffer and its length.
    ret(unsafe { net::name(fd, addr, len, false) }.map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_getsockopt(fd: i32, level: i32, name: i32, v: *mut u8, len: *mut u32) -> i32 {
    // SAFETY: the caller's value buffer and its length.
    ret(unsafe { net::getsockopt(fd, level, name, v, len) }.map(|()| 0)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_setsockopt(fd: i32, level: i32, name: i32, v: *const u8, len: u32) -> i32 {
    // SAFETY: the caller's value of `len` bytes.
    ret(unsafe { net::setsockopt(fd, level, name, v, len) }.map(|()| 0)) as i32
}

/// `FIONBIO` on a TCP socket, and nothing else (`-ENOSYS` for every other
/// opcode or non-socket fd): unmodified Rust `std`'s Hermit PAL
/// (`Socket::set_nonblocking`) requires `FIONBIO`; no device controls exist.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sys_ioctl(fd: i32, cmd: i32, arg: *mut u8) -> i32 {
    // SAFETY: the caller's argument.
    ret(unsafe { net::ioctl(fd, cmd, arg) }.map(|()| 0)) as i32
}

/// No names: an address is written out (`getaddrinfo`'s "no such name").
#[unsafe(no_mangle)]
pub extern "C" fn sys_getaddrinfo(_node: *const c_char, _service: *const c_char, _hints: *const u8, _res: *mut *mut u8) -> i32 {
    8
}

none! {
    sys_fcntl(a: i32, b: i32, c: i32) -> i32;
    sys_poll(a: *mut u8, b: usize, c: i32) -> i32;
    sys_eventfd(a: u64, b: i16) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn sys_freeaddrinfo(_ai: *mut u8) {}
