use crate::errno::*;
use crate::{files, threads};
use core::alloc::Layout;
use core::ffi::{CStr, c_char, c_int};
use files::Obj;

unsafe fn string<'a>(p: *const c_char) -> Result<&'a [u8], i32> {
    if p.is_null() {
        return Err(EFAULT);
    }
    Ok(unsafe { CStr::from_ptr(p) }.to_bytes())
}

fn done(r: Result<(), i32>) -> c_int {
    r.map_or_else(|e| -e, |()| 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_open(path: *const c_char, flags: c_int) -> c_int {
    unsafe { string(path) }.and_then(|p| files::open(p, flags)).unwrap_or_else(|e| -e)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_read(fd: c_int, buf: *mut u8, len: usize) -> isize {
    if buf.is_null() && len != 0 {
        return -EFAULT as isize;
    }
    let out = if len == 0 { &mut [][..] } else { unsafe { core::slice::from_raw_parts_mut(buf, len) } };
    files::read(fd, out).map_or_else(|e| -e as isize, |n| n as isize)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_write(fd: c_int, buf: *const u8, len: usize) -> isize {
    if buf.is_null() && len != 0 {
        return -EFAULT as isize;
    }
    let bytes = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(buf, len) } };
    files::write(fd, bytes).map_or_else(|e| -e as isize, |n| n as isize)
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_seek(fd: c_int, offset: i64, whence: c_int) -> i64 {
    files::seek(fd, offset, whence).unwrap_or_else(|e| -i64::from(e))
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_close(fd: c_int) -> c_int {
    done(files::close(fd))
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_sync(fd: c_int) -> c_int {
    done(files::sync(fd))
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_truncate(fd: c_int, size: u64) -> c_int {
    done(files::truncate(fd, size))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_mkdir(path: *const c_char) -> c_int {
    done(unsafe { string(path) }.and_then(|p| files::change(p, files::Change::MakeDir)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_remove(path: *const c_char) -> c_int {
    done(unsafe { string(path) }.and_then(|p| files::change(p, files::Change::Remove)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_rename(old_path: *const c_char, new_path: *const c_char) -> c_int {
    let (old, new) = unsafe { (string(old_path), string(new_path)) };
    done(old.and_then(|old| files::rename(old, new?)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_pipe(fds: *mut c_int) -> c_int {
    if fds.is_null() {
        return -EFAULT;
    }
    let (r, w) = files::pipe();
    unsafe {
        fds.write(r);
        fds.add(1).write(w);
    }
    0
}

#[repr(C)]
pub struct Stat {
    pub id: u64,
    pub size: u64,
    pub modified_ns: u64,
    pub directory: c_int,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_stat(path: *const c_char, out: *mut Stat) -> c_int {
    if out.is_null() {
        return -EFAULT;
    }
    match unsafe { string(path) }.and_then(files::stat_path) {
        Ok(i) => {
            unsafe { out.write(Stat { id: i.id, size: i.size, modified_ns: i.modified_ns, directory: c_int::from(i.dir) }) };
            0
        }
        Err(e) => -e,
    }
}

#[repr(C)]
pub struct Entry {
    pub id: u64,
    pub directory: c_int,
    pub name: [c_char; 256],
}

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
    if len != 0 {
        silica_rt::random::fill(unsafe { core::slice::from_raw_parts_mut(buf, len) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_alloc(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size.max(1), align.max(1)) {
        Ok(l) => unsafe { alloc::alloc::alloc(l) },
        Err(_) => core::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_free(ptr: *mut u8, size: usize, align: usize) {
    if ptr.is_null() {
        return;
    }
    if let Ok(l) = Layout::from_size_align(size.max(1), align.max(1)) {
        unsafe { alloc::alloc::dealloc(ptr, l) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn silica_option(key: *const c_char) -> *const c_char {
    if key.is_null() {
        return core::ptr::null();
    }
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else { return core::ptr::null() };
    let Some(v) = silica_rt::option(k) else { return core::ptr::null() };
    let mut s = alloc::vec::Vec::with_capacity(v.len() + 1);
    s.extend_from_slice(v.as_bytes());
    s.push(0);
    s.leak().as_ptr().cast()
}

#[unsafe(no_mangle)]
pub extern "C" fn silica_exit(status: c_int) -> ! {
    silica_rt::exit(i64::from(status))
}
