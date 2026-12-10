//! The C interface (include/silica.h): the hosted ABI under names and
//! types a C program is written against. Every function that can fail
//! returns the error negated (`SILICA_E*`, Linux's numbers).

use crate::errno::*;
use crate::{files, proc, threads};
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_int};
use files::Obj;

/// Flag for [`silica_spawn_ex`]: explicitly delegate the caller's `launcher`
/// capability to the child (0 = child receives NO launcher capability).
pub const SILICA_SPAWN_PASS_LAUNCHER: u32 = 1 << 0;

const MAX_CSTR_ARRAY: usize = 16384;

unsafe fn read_cstr_array<'a>(arr: *const *const c_char) -> Result<Vec<&'a [u8]>, i32> {
    let mut out = Vec::new();
    if arr.is_null() {
        return Ok(out);
    }
    loop {
        if out.len() >= MAX_CSTR_ARRAY {
            return Err(EINVAL);
        }
        // SAFETY: caller provides a NULL-terminated array of C string pointers.
        let p = unsafe { arr.add(out.len()).read() };
        if p.is_null() {
            break;
        }
        // SAFETY: non-null NUL-terminated C string entry.
        out.push(unsafe { CStr::from_ptr(p) }.to_bytes());
    }
    Ok(out)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_open(path: *const c_char, flags: c_int) -> c_int {
    // SAFETY: the caller's string.
    unsafe { crate::sys_open(path, flags, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_read(fd: c_int, buf: *mut u8, len: usize) -> isize {
    // SAFETY: the caller's buffer.
    unsafe { crate::sys_read(fd, buf, len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_write(fd: c_int, buf: *const u8, len: usize) -> isize {
    // SAFETY: the caller's buffer.
    unsafe { crate::sys_write(fd, buf, len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_seek(fd: c_int, offset: i64, whence: c_int) -> i64 {
    crate::sys_lseek(fd, offset as isize, whence) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_close(fd: c_int) -> c_int {
    crate::sys_close(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_sync(fd: c_int) -> c_int {
    crate::sys_fsync(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_truncate(fd: c_int, size: u64) -> c_int {
    files::truncate(fd, size).map_or_else(|e| -e, |()| 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_mkdir(path: *const c_char) -> c_int {
    // SAFETY: the caller's string.
    unsafe { crate::sys_mkdir(path, 0o755) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_remove(path: *const c_char) -> c_int {
    // SAFETY: the caller's string.
    unsafe { crate::sys_unlink(path) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_rename(old_path: *const c_char, new_path: *const c_char) -> c_int {
    if old_path.is_null() || new_path.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller passes NUL-terminated C strings.
    let old = unsafe { CStr::from_ptr(old_path) }.to_bytes();
    // SAFETY: the caller passes NUL-terminated C strings.
    let new = unsafe { CStr::from_ptr(new_path) }.to_bytes();
    files::rename(old, new).map_or_else(|e| -e, |()| 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_getcwd(buf: *mut c_char, len: usize) -> c_int {
    if buf.is_null() {
        return -EFAULT;
    }
    let cwd = match files::getcwd() {
        Ok(s) => s,
        Err(e) => return -e,
    };
    let bytes = cwd.as_bytes();
    if len < bytes.len() + 1 {
        return -ERANGE;
    }
    // SAFETY: `buf` is non-null with space for at least `bytes.len() + 1` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), bytes.len());
        buf.add(bytes.len()).write(0);
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_chdir(path: *const c_char) -> c_int {
    if path.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller passes a NUL-terminated C string.
    let p = unsafe { CStr::from_ptr(path) }.to_bytes();
    files::chdir(p).map_or_else(|e| -e, |()| 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_pipe(fds: *mut c_int) -> c_int {
    if fds.is_null() {
        return -EFAULT;
    }
    let (r, w) = files::pipe();
    // SAFETY: the caller passes a writable 2-element `int` array.
    unsafe {
        fds.write(r);
        fds.add(1).write(w);
    }
    0
}

/// Spawn a capability-scoped child process via `silica.proc.Launcher`.
/// Returns `proc_id >= 0`, or a negated `-SILICA_E*` error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_spawn(
    program_path: *const c_char,
    name: *const c_char,
    options: *const c_char,
    memory_bits: u8,
    dir_fds: *const c_int,
    dir_count: usize,
    stdout_fd: *mut c_int,
    stderr_fd: *mut c_int,
) -> c_int {
    if program_path.is_null() || name.is_null() || (dir_count > 0 && dir_fds.is_null()) {
        return -EFAULT;
    }
    // SAFETY: the caller passes NUL-terminated C strings and a slice of `dir_count` ints.
    let path_bytes = unsafe { CStr::from_ptr(program_path) }.to_bytes();
    // SAFETY: checked non-null above.
    let Ok(name_str) = unsafe { CStr::from_ptr(name) }.to_str() else { return -EINVAL };
    // SAFETY: null means empty options; non-null is a NUL-terminated C string.
    let opts_str = if options.is_null() {
        ""
    } else {
        match unsafe { CStr::from_ptr(options) }.to_str() {
            Ok(s) => s,
            Err(_) => return -EINVAL,
        }
    };
    // SAFETY: `dir_count == 0` uses an empty slice; otherwise `dir_fds` points to `dir_count` ints.
    let dirs: &[i32] = if dir_count == 0 { &[] } else { unsafe { core::slice::from_raw_parts(dir_fds, dir_count) } };
    match proc::spawn(path_bytes, name_str, opts_str, memory_bits, dirs, !stdout_fd.is_null(), !stderr_fd.is_null()) {
        Ok((pid, out_fd, err_fd)) => {
            if let Some(fd) = out_fd {
                // SAFETY: `stdout_fd` was checked non-null.
                unsafe { stdout_fd.write(fd) };
            }
            if let Some(fd) = err_fd {
                // SAFETY: `stderr_fd` was checked non-null.
                unsafe { stderr_fd.write(fd) };
            }
            pid
        }
        Err(e) => -e,
    }
}

/// Extended capability-scoped spawn via `silica.proc.Launcher`: supports lent
/// `argv` and `envp` frames, parent->child `stdin_fd` pipe, and explicit
/// `SILICA_SPAWN_PASS_LAUNCHER` delegation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_spawn_ex(
    program_path: *const c_char,
    name: *const c_char,
    options: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    memory_bits: u8,
    dir_fds: *const c_int,
    dir_count: usize,
    flags: u32,
    stdin_fd: *mut c_int,
    stdout_fd: *mut c_int,
    stderr_fd: *mut c_int,
) -> c_int {
    if program_path.is_null() || name.is_null() || (dir_count > 0 && dir_fds.is_null()) {
        return -EFAULT;
    }
    if flags & !SILICA_SPAWN_PASS_LAUNCHER != 0 {
        return -EINVAL;
    }
    // SAFETY: checked non-null above.
    let path_bytes = unsafe { CStr::from_ptr(program_path) }.to_bytes();
    // SAFETY: checked non-null above.
    let Ok(name_str) = unsafe { CStr::from_ptr(name) }.to_str() else { return -EINVAL };
    // SAFETY: null means empty options; non-null is a NUL-terminated C string.
    let opts_str = if options.is_null() {
        ""
    } else {
        match unsafe { CStr::from_ptr(options) }.to_str() {
            Ok(s) => s,
            Err(_) => return -EINVAL,
        }
    };
    // SAFETY: caller provides NULL-terminated arrays or NULL.
    let argv_list = match unsafe { read_cstr_array(argv) } {
        Ok(v) => v,
        Err(e) => return -e,
    };
    // SAFETY: caller provides NULL-terminated arrays or NULL.
    let envp_list = match unsafe { read_cstr_array(envp) } {
        Ok(v) => v,
        Err(e) => return -e,
    };
    // SAFETY: `dir_count == 0` uses an empty slice; otherwise `dir_fds` points to `dir_count` ints.
    let dirs: &[i32] = if dir_count == 0 { &[] } else { unsafe { core::slice::from_raw_parts(dir_fds, dir_count) } };
    let pass_launcher = flags & SILICA_SPAWN_PASS_LAUNCHER != 0;
    match proc::spawn_ex(
        path_bytes,
        name_str,
        opts_str,
        &argv_list,
        &envp_list,
        memory_bits,
        dirs,
        pass_launcher,
        !stdin_fd.is_null(),
        !stdout_fd.is_null(),
        !stderr_fd.is_null(),
    ) {
        Ok((pid, in_fd, out_fd, err_fd)) => {
            if let Some(fd) = in_fd {
                // SAFETY: `stdin_fd` was checked non-null.
                unsafe { stdin_fd.write(fd) };
            }
            if let Some(fd) = out_fd {
                // SAFETY: `stdout_fd` was checked non-null.
                unsafe { stdout_fd.write(fd) };
            }
            if let Some(fd) = err_fd {
                // SAFETY: `stderr_fd` was checked non-null.
                unsafe { stderr_fd.write(fd) };
            }
            pid
        }
        Err(e) => -e,
    }
}

/// Wait for child `proc_id` to exit or fault (zero polling), reaping its
/// launcher record and writing `status_out` / `faulted_out` when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_wait(proc_id: c_int, status_out: *mut i64, faulted_out: *mut c_int) -> c_int {
    match proc::wait(proc_id) {
        Ok((status, faulted)) => {
            if !status_out.is_null() {
                // SAFETY: non-null writable `int64_t *`.
                unsafe { status_out.write(status) };
            }
            if !faulted_out.is_null() {
                // SAFETY: non-null writable `int *`.
                unsafe { faulted_out.write(c_int::from(faulted)) };
            }
            0
        }
        Err(e) => -e,
    }
}

/// Terminate child `proc_id` immediately via O(1) `CapRevoke` on its Untyped.
#[unsafe(no_mangle)]
pub extern "C" fn silica_kill(proc_id: c_int) -> c_int {
    proc::kill(proc_id).map_or_else(|e| -e, |()| 0)
}

/// `struct silica_stat`.
#[repr(C)]
pub struct Stat {
    pub id: u64,
    pub size: u64,
    pub modified_ns: u64,
    pub directory: c_int,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_stat(path: *const c_char, out: *mut Stat) -> c_int {
    if path.is_null() || out.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller's string.
    let p = unsafe { CStr::from_ptr(path) }.to_bytes();
    match files::stat_path(p) {
        Ok(i) => {
            // SAFETY: the caller's result.
            unsafe { out.write(Stat { id: i.id, size: i.size, modified_ns: i.modified_ns, directory: c_int::from(i.dir) }) };
            0
        }
        Err(e) => -e,
    }
}

/// `struct silica_entry`.
#[repr(C)]
pub struct Entry {
    pub id: u64,
    pub directory: c_int,
    pub name: [c_char; 256],
}

/// The next entry of directory descriptor `fd`: 1, or 0 at its end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_next_entry(fd: c_int, out: *mut Entry) -> c_int {
    if out.is_null() {
        return -EFAULT;
    }
    let r = (|| {
        let f = files::get(fd)?;
        let mut o = f.lock();
        if !matches!(&*o, Obj::Dir { .. } | Obj::Names { .. }) {
            return Err(ENOTDIR);
        }
        let pending = files::entries(&mut o)?;
        let Some(e) = pending.pop_front() else { return Ok(0) };
        let mut name = [0 as c_char; 256];
        for (d, s) in name.iter_mut().zip(e.name.bytes().take(255)) {
            *d = s as c_char;
        }
        // SAFETY: the caller's result.
        unsafe { out.write(Entry { id: e.id, directory: c_int::from(e.dir), name }) };
        Ok(1)
    })();
    r.unwrap_or_else(|e| -e)
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_thread_start(f: extern "C" fn(usize), arg: usize, stack: usize) -> u32 {
    threads::spawn(f, arg, stack)
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_thread_join(tid: u32) -> c_int {
    threads::join(tid)
}

/// Wait while `*word` is `expected`: 0 when woken, `-SILICA_EAGAIN` when
/// it was not, `-SILICA_ETIMEDOUT` after `timeout_ns` (negative: none).
#[unsafe(no_mangle)]
pub extern "C" fn silica_futex_wait(word: *mut u32, expected: u32, timeout_ns: i64) -> c_int {
    if word.is_null() || !(word as usize).is_multiple_of(4) {
        return -EINVAL;
    }
    threads::futex_wait(word as usize, expected, u64::try_from(timeout_ns).ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_futex_wake(word: *mut u32, count: c_int) -> c_int {
    threads::futex_wake(word as usize, count)
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_clock_ns() -> u64 {
    threads::now()
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_sleep_ns(ns: u64) {
    threads::sleep(ns);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_random(buf: *mut u8, len: usize) {
    // SAFETY: the caller's buffer.
    unsafe { crate::sys_read_entropy(buf, len, 0) };
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_alloc(size: usize, align: usize) -> *mut u8 {
    crate::sys_malloc(size, align)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_free(ptr: *mut u8, size: usize, align: usize) {
    // SAFETY: the caller's allocation.
    unsafe { crate::sys_free(ptr, size, align) }
}

/// The value of option `key` (NUL-terminated), or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_option(key: *const c_char) -> *const c_char {
    if key.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's string.
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else { return core::ptr::null() };
    let Some(v) = silica_rt::option(k) else { return core::ptr::null() };
    // A copy that lives as long as the program: options do not change.
    let mut s = alloc::vec::Vec::with_capacity(v.len() + 1);
    s.extend_from_slice(v.as_bytes());
    s.push(0);
    s.leak().as_ptr().cast()
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_exit(status: c_int) -> ! {
    crate::sys_exit(status)
}

/// `strlen`, which C code expects and which `CStr::from_ptr` (Rust's
/// `std` too) calls. Counted byte by byte with reads the compiler may not
/// turn back into a call to `strlen`: written with `CStr` it was itself,
/// and every program spun in it at its first option.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string: every byte up to the
    // NUL is readable.
    while unsafe { s.add(n).read_volatile() } != 0 {
        n += 1;
    }
    n
}
