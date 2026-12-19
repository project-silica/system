//! Architecture-specific volatile byte copies for [`crate::mmio::Mmio`].
//!
//! Uses 256-bit aligned volatile loads/stores on `x86_64` with AVX2
//! (`x86-64-v3` baseline), and 128-bit aligned volatile loads/stores
//! elsewhere, ensuring each byte is read/written exactly once.
#![allow(unsafe_code)]

/// Copy `len` bytes from volatile mapped address `base` into `dst`, reading
/// each byte once.
///
/// # Safety
/// `[base, base + len)` must be valid mapped memory and `[dst, dst + len)`
/// must be valid writable memory.
#[inline]
pub(crate) unsafe fn read_bytes(base: usize, dst: *mut u8, len: usize) {
    let mut i = 0usize;
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::__m256i;
        let align = 32usize;
        let lead = (align.wrapping_sub(base & (align - 1)) & (align - 1)).min(len);
        while i < lead {
            // SAFETY: caller guarantees `[base, base + len)` and `[dst, dst + len)`.
            unsafe { *dst.add(i) = core::ptr::read_volatile(base.wrapping_add(i) as *const u8) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
            // SAFETY: `base + i` is 32-byte aligned and `i + 64 <= len`.
            unsafe {
                let src = base.wrapping_add(i) as *const __m256i;
                let d = dst.add(i) as *mut __m256i;
                let a = core::ptr::read_volatile(src);
                let b = core::ptr::read_volatile(src.add(1));
                core::ptr::write_unaligned(d, a);
                core::ptr::write_unaligned(d.add(1), b);
            }
            i = i.wrapping_add(64);
        }
        while len.wrapping_sub(i) >= 32 {
            // SAFETY: `base + i` is 32-byte aligned and `i + 32 <= len`.
            unsafe {
                let v = core::ptr::read_volatile(base.wrapping_add(i) as *const __m256i);
                core::ptr::write_unaligned(dst.add(i) as *mut __m256i, v);
            }
            i = i.wrapping_add(32);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        let align = core::mem::align_of::<u128>();
        let lead = (align.wrapping_sub(base & (align - 1)) & (align - 1)).min(len);
        while i < lead {
            // SAFETY: caller guarantees `[base, base + len)` and `[dst, dst + len)`.
            unsafe { *dst.add(i) = core::ptr::read_volatile(base.wrapping_add(i) as *const u8) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
            // SAFETY: `base + i` is 16-byte aligned and `i + 64 <= len`.
            unsafe {
                let src = base.wrapping_add(i) as *const u128;
                let d = dst.add(i) as *mut u128;
                let a = core::ptr::read_volatile(src);
                let b = core::ptr::read_volatile(src.add(1));
                let c = core::ptr::read_volatile(src.add(2));
                let e = core::ptr::read_volatile(src.add(3));
                core::ptr::write_unaligned(d, a);
                core::ptr::write_unaligned(d.add(1), b);
                core::ptr::write_unaligned(d.add(2), c);
                core::ptr::write_unaligned(d.add(3), e);
            }
            i = i.wrapping_add(64);
        }
    }
    while len.wrapping_sub(i) >= 16 {
        // SAFETY: `base + i` is at least 16-byte aligned and `i + 16 <= len`.
        unsafe {
            let v = core::ptr::read_volatile(base.wrapping_add(i) as *const u128);
            core::ptr::write_unaligned(dst.add(i) as *mut u128, v);
        }
        i = i.wrapping_add(16);
    }
    while i < len {
        // SAFETY: `i < len`, inside the checked range.
        unsafe { *dst.add(i) = core::ptr::read_volatile(base.wrapping_add(i) as *const u8) };
        i = i.wrapping_add(1);
    }
}

/// Copy `len` bytes from `src` to volatile mapped address `base`, writing each
/// byte once.
///
/// # Safety
/// `[base, base + len)` must be valid writable mapped memory and
/// `[src, src + len)` must be valid readable memory.
#[inline]
pub(crate) unsafe fn write_bytes(base: usize, src: *const u8, len: usize) {
    let mut i = 0usize;
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::__m256i;
        let align = 32usize;
        let lead = (align.wrapping_sub(base & (align - 1)) & (align - 1)).min(len);
        while i < lead {
            // SAFETY: caller guarantees `[base, base + len)` and `[src, src + len)`.
            unsafe { core::ptr::write_volatile(base.wrapping_add(i) as *mut u8, *src.add(i)) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
            // SAFETY: `base + i` is 32-byte aligned and `i + 64 <= len`.
            unsafe {
                let s = src.add(i) as *const __m256i;
                let dst = base.wrapping_add(i) as *mut __m256i;
                let a = core::ptr::read_unaligned(s);
                let b = core::ptr::read_unaligned(s.add(1));
                core::ptr::write_volatile(dst, a);
                core::ptr::write_volatile(dst.add(1), b);
            }
            i = i.wrapping_add(64);
        }
        while len.wrapping_sub(i) >= 32 {
            // SAFETY: `base + i` is 32-byte aligned and `i + 32 <= len`.
            unsafe {
                let v = core::ptr::read_unaligned(src.add(i) as *const __m256i);
                core::ptr::write_volatile(base.wrapping_add(i) as *mut __m256i, v);
            }
            i = i.wrapping_add(32);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        let align = core::mem::align_of::<u128>();
        let lead = (align.wrapping_sub(base & (align - 1)) & (align - 1)).min(len);
        while i < lead {
            // SAFETY: caller guarantees `[base, base + len)` and `[src, src + len)`.
            unsafe { core::ptr::write_volatile(base.wrapping_add(i) as *mut u8, *src.add(i)) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
            // SAFETY: `base + i` is 16-byte aligned and `i + 64 <= len`.
            unsafe {
                let s = src.add(i) as *const u128;
                let dst = base.wrapping_add(i) as *mut u128;
                let a = core::ptr::read_unaligned(s);
                let b = core::ptr::read_unaligned(s.add(1));
                let c = core::ptr::read_unaligned(s.add(2));
                let e = core::ptr::read_unaligned(s.add(3));
                core::ptr::write_volatile(dst, a);
                core::ptr::write_volatile(dst.add(1), b);
                core::ptr::write_volatile(dst.add(2), c);
                core::ptr::write_volatile(dst.add(3), e);
            }
            i = i.wrapping_add(64);
        }
    }
    while len.wrapping_sub(i) >= 16 {
        // SAFETY: `base + i` is at least 16-byte aligned and `i + 16 <= len`.
        unsafe {
            let v = core::ptr::read_unaligned(src.add(i) as *const u128);
            core::ptr::write_volatile(base.wrapping_add(i) as *mut u128, v);
        }
        i = i.wrapping_add(16);
    }
    while i < len {
        // SAFETY: `i < len`, inside the checked range.
        unsafe { core::ptr::write_volatile(base.wrapping_add(i) as *mut u8, *src.add(i)) };
        i = i.wrapping_add(1);
    }
}
