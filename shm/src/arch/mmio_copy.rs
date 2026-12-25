#![allow(unsafe_code)]

#[inline]
pub(crate) unsafe fn read_bytes(base: usize, dst: *mut u8, len: usize) {
    let mut i = 0usize;
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::__m256i;
        let align = 32usize;
        let lead = (align.wrapping_sub(base & (align - 1)) & (align - 1)).min(len);
        while i < lead {
            unsafe { *dst.add(i) = core::ptr::read_volatile(base.wrapping_add(i) as *const u8) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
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
            unsafe { *dst.add(i) = core::ptr::read_volatile(base.wrapping_add(i) as *const u8) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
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
        unsafe {
            let v = core::ptr::read_volatile(base.wrapping_add(i) as *const u128);
            core::ptr::write_unaligned(dst.add(i) as *mut u128, v);
        }
        i = i.wrapping_add(16);
    }
    while i < len {
        unsafe { *dst.add(i) = core::ptr::read_volatile(base.wrapping_add(i) as *const u8) };
        i = i.wrapping_add(1);
    }
}

#[inline]
pub(crate) unsafe fn write_bytes(base: usize, src: *const u8, len: usize) {
    let mut i = 0usize;
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::__m256i;
        let align = 32usize;
        let lead = (align.wrapping_sub(base & (align - 1)) & (align - 1)).min(len);
        while i < lead {
            unsafe { core::ptr::write_volatile(base.wrapping_add(i) as *mut u8, *src.add(i)) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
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
            unsafe { core::ptr::write_volatile(base.wrapping_add(i) as *mut u8, *src.add(i)) };
            i = i.wrapping_add(1);
        }
        while len.wrapping_sub(i) >= 64 {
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
        unsafe {
            let v = core::ptr::read_unaligned(src.add(i) as *const u128);
            core::ptr::write_volatile(base.wrapping_add(i) as *mut u128, v);
        }
        i = i.wrapping_add(16);
    }
    while i < len {
        unsafe { core::ptr::write_volatile(base.wrapping_add(i) as *mut u8, *src.add(i)) };
        i = i.wrapping_add(1);
    }
}
