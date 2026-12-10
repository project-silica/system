//! Architecture-specific write-combining (WC) streaming memory copy.
//!
//! Separated under `arch/` so architecture `#[cfg(target_arch)]` gates stay
//! inside the HAL/arch boundary (`tools/test.sh` `arch_boundary`).
#![allow(unsafe_code)]

/// Stream `len` bytes from `src` into write-combining device memory `dst`.
///
/// # Safety
/// Both `[src, src + len)` and `[dst, dst + len)` must lie within valid mapped
/// memory regions and remain valid for the duration of the call.
pub(crate) unsafe fn copy_wc(dst: usize, src: usize, len: usize) {
    let mut i = 0usize;

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::{__m256i, _mm_sfence, _mm256_loadu_si256, _mm256_stream_si256};
        // Peel to 32-byte destination alignment for vmovntdq.
        let lead = ((32 - (dst & 31)) & 31).min(len);
        while i < lead {
            // SAFETY: `i < len`, within both caller-checked mapped ranges.
            unsafe { core::ptr::write_volatile((dst + i) as *mut u8, core::ptr::read_volatile((src + i) as *const u8)) };
            i += 1;
        }
        while len - i >= 64 {
            // SAFETY: `dst + i` is 32-byte aligned and `i + 64 <= len` in both checked ranges.
            unsafe {
                let v0 = _mm256_loadu_si256((src + i) as *const __m256i);
                let v1 = _mm256_loadu_si256((src + i + 32) as *const __m256i);
                _mm256_stream_si256((dst + i) as *mut __m256i, v0);
                _mm256_stream_si256((dst + i + 32) as *mut __m256i, v1);
            }
            i += 64;
        }
        while len - i >= 32 {
            // SAFETY: `dst + i` is 32-byte aligned and `i + 32 <= len` in both checked ranges.
            unsafe {
                let v0 = _mm256_loadu_si256((src + i) as *const __m256i);
                _mm256_stream_si256((dst + i) as *mut __m256i, v0);
            }
            i += 32;
        }
        while i < len {
            // SAFETY: `i < len`, within both caller-checked mapped ranges.
            unsafe { core::ptr::write_volatile((dst + i) as *mut u8, core::ptr::read_volatile((src + i) as *const u8)) };
            i += 1;
        }
        // SAFETY: Orders all non-temporal WC stores globally before return.
        unsafe { _mm_sfence() };
    }

    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        let lead = ((8 - (dst & 7)) & 7).min(len);
        while i < lead {
            // SAFETY: `i < len`, within both caller-checked mapped ranges.
            unsafe { core::ptr::write_volatile((dst + i) as *mut u8, core::ptr::read_volatile((src + i) as *const u8)) };
            i += 1;
        }
        while len - i >= 64 {
            // SAFETY: `dst + i` is 8-byte aligned and `i + 64 <= len` in both checked ranges.
            unsafe {
                let s = (src + i) as *const u64;
                let d = (dst + i) as *mut u64;
                let w0 = core::ptr::read_unaligned(s);
                let w1 = core::ptr::read_unaligned(s.add(1));
                let w2 = core::ptr::read_unaligned(s.add(2));
                let w3 = core::ptr::read_unaligned(s.add(3));
                let w4 = core::ptr::read_unaligned(s.add(4));
                let w5 = core::ptr::read_unaligned(s.add(5));
                let w6 = core::ptr::read_unaligned(s.add(6));
                let w7 = core::ptr::read_unaligned(s.add(7));
                core::ptr::write_volatile(d, w0);
                core::ptr::write_volatile(d.add(1), w1);
                core::ptr::write_volatile(d.add(2), w2);
                core::ptr::write_volatile(d.add(3), w3);
                core::ptr::write_volatile(d.add(4), w4);
                core::ptr::write_volatile(d.add(5), w5);
                core::ptr::write_volatile(d.add(6), w6);
                core::ptr::write_volatile(d.add(7), w7);
            }
            i += 64;
        }
        while len - i >= 8 {
            // SAFETY: `dst + i` is 8-byte aligned and `i + 8 <= len` in both checked ranges.
            unsafe {
                let w = core::ptr::read_unaligned((src + i) as *const u64);
                core::ptr::write_volatile((dst + i) as *mut u64, w);
            }
            i += 8;
        }
        while i < len {
            // SAFETY: `i < len`, within both caller-checked mapped ranges.
            unsafe { core::ptr::write_volatile((dst + i) as *mut u8, core::ptr::read_volatile((src + i) as *const u8)) };
            i += 1;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}
