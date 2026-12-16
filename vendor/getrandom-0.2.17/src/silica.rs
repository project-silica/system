//! Implementation for Silica (`*-unknown-silica`) using mlibc's `getrandom(2)`.
use crate::Error;
use core::mem::MaybeUninit;

unsafe extern "C" {
    fn getrandom(buf: *mut core::ffi::c_void, buflen: usize, flags: core::ffi::c_uint) -> isize;
}

pub fn getrandom_inner(dest: &mut [MaybeUninit<u8>]) -> Result<(), Error> {
    let mut off = 0usize;
    while off < dest.len() {
        // SAFETY: `dest.as_mut_ptr().add(off)` is valid for `dest.len() - off` bytes.
        let n = unsafe { getrandom(dest.as_mut_ptr().add(off) as *mut _, dest.len() - off, 0) };
        if n <= 0 {
            return Err(Error::UNSUPPORTED);
        }
        off += n as usize;
    }
    Ok(())
}
