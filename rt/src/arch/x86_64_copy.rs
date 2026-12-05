//! `memcpy` and `memmove` for every program, through 32-byte vector
//! registers (every Silica x86_64 processor has AVX2: the user target is
//! x86-64-v3).
//!
//! The ones `compiler_builtins` gives are `rep movsb` forward, and
//! backward `std; rep movsb; ...; cld`. Measured on the benchmark host
//! (Alder Lake): forward, `rep movsb` takes 6.6 ns for 256 bytes where this
//! loop takes 2.9, 30 ns for a page whose source and destination are not
//! equally placed in a cache line where this takes 26 (a page read lands
//! 24 bytes into a message, behind its header and length), and on an
//! efficiency core twice as long as this everywhere. Backward, the
//! direction flag leaves the fast-string path: about 45 ns before the
//! first byte. Every insertion into a sorted array moves backward: a
//! `BTreeMap`'s node, `Vec::insert`, a filesystem leaf's slots. (The
//! `compiler_builtins` symbols are weak; these take their place.)
//!
//! Up to 64 bytes, everything is loaded before anything is stored: either
//! direction, overlapping or not. Past that, the destination's blocks are
//! written 32-byte aligned, the ends (loaded first) last.
#![allow(unsafe_code)]

use core::arch::asm;
#[cfg(target_os = "silica")]
use core::ffi::c_void;

/// # Safety
/// The C contract: `src` is readable and `dest` writable for `n` bytes,
/// and the two do not overlap.
#[cfg(target_os = "silica")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    // SAFETY: the caller's contract, passed on (a forward copy of ranges
    // that do not overlap is one of ranges that may).
    unsafe { move_bytes(dest.cast(), src.cast(), n).cast() }
}

/// # Safety
/// The C contract: `src` is readable and `dest` writable for `n` bytes.
#[cfg(target_os = "silica")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    // SAFETY: the caller's contract, passed on.
    unsafe { move_bytes(dest.cast(), src.cast(), n).cast() }
}

/// [`memmove`]'s work, on the host too (its tests).
///
/// # Safety
/// As [`memmove`]; the processor has AVX2.
#[cfg_attr(not(any(test, target_os = "silica")), allow(dead_code))]
#[target_feature(enable = "avx2")]
unsafe fn move_bytes(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // Forward when `dest` is below `src` or past its end: a block is read
    // before any store reaches it, as every store lies below what is read
    // after it. Backward otherwise, mirrored.
    let forward = (dest as usize).wrapping_sub(src as usize) >= n;
    // SAFETY: the caller's contract; every access lies within `n` bytes of
    // `src` or `dest` (blocks of 32 are taken only when `n` is at least
    // 64, and the aligned ones stop short of the ends); the direction
    // flag is not touched.
    unsafe {
        asm!(
            "cmp {n}, 32",
            "jb 20f",
            "vmovdqu ymm0, [{s}]",
            "vmovdqu ymm1, [{s} + {n} - 32]",
            "cmp {n}, 64",
            "jbe 50f",
            "test {fwd:l}, {fwd:l}",
            "jz 40f",
            // Forward: from the first 32-aligned destination byte on.
            "mov {t}, {d}",
            "neg {t}",
            "and {t}, 31",
            "lea {p}, [{d} + {t}]",
            "lea {q}, [{s} + {t}]",
            "mov {l}, {n}",
            "sub {l}, {t}",
            "cmp {l}, 128",
            "jb 52f",
            "51:",
            "vmovdqu ymm2, [{q}]",
            "vmovdqu ymm3, [{q} + 32]",
            "vmovdqu ymm4, [{q} + 64]",
            "vmovdqu ymm5, [{q} + 96]",
            "vmovdqa [{p}], ymm2",
            "vmovdqa [{p} + 32], ymm3",
            "vmovdqa [{p} + 64], ymm4",
            "vmovdqa [{p} + 96], ymm5",
            "add {p}, 128",
            "add {q}, 128",
            "sub {l}, 128",
            "cmp {l}, 128",
            "jae 51b",
            "52:",
            "cmp {l}, 32",
            "jb 50f",
            "53:",
            "vmovdqu ymm2, [{q}]",
            "vmovdqa [{p}], ymm2",
            "add {p}, 32",
            "add {q}, 32",
            "sub {l}, 32",
            "cmp {l}, 32",
            "jae 53b",
            // The ends, loaded before anything was stored.
            "50:",
            "vmovdqu [{d}], ymm0",
            "vmovdqu [{d} + {n} - 32], ymm1",
            "vzeroupper",
            "jmp 30f",
            // Backward: from the last 32-aligned destination byte down.
            "40:",
            "lea {t}, [{d} + {n}]",
            "and {t}, 31",
            "mov {l}, {n}",
            "sub {l}, {t}",
            "lea {p}, [{d} + {l}]",
            "lea {q}, [{s} + {l}]",
            "cmp {l}, 128",
            "jb 42f",
            "41:",
            "sub {p}, 128",
            "sub {q}, 128",
            "vmovdqu ymm2, [{q} + 96]",
            "vmovdqu ymm3, [{q} + 64]",
            "vmovdqu ymm4, [{q} + 32]",
            "vmovdqu ymm5, [{q}]",
            "vmovdqa [{p} + 96], ymm2",
            "vmovdqa [{p} + 64], ymm3",
            "vmovdqa [{p} + 32], ymm4",
            "vmovdqa [{p}], ymm5",
            "sub {l}, 128",
            "cmp {l}, 128",
            "jae 41b",
            "42:",
            "cmp {l}, 32",
            "jb 50b",
            "43:",
            "sub {p}, 32",
            "sub {q}, 32",
            "vmovdqu ymm2, [{q}]",
            "vmovdqa [{p}], ymm2",
            "sub {l}, 32",
            "cmp {l}, 32",
            "jae 43b",
            "jmp 50b",
            // Under 32 bytes: the first and last pieces of a size, which
            // overlap or meet.
            "20:",
            "cmp {n}, 16",
            "jb 21f",
            "vmovdqu xmm0, [{s}]",
            "vmovdqu xmm1, [{s} + {n} - 16]",
            "vmovdqu [{d}], xmm0",
            "vmovdqu [{d} + {n} - 16], xmm1",
            "jmp 30f",
            "21:",
            "cmp {n}, 8",
            "jb 22f",
            "mov {t}, [{s}]",
            "mov {p}, [{s} + {n} - 8]",
            "mov [{d}], {t}",
            "mov [{d} + {n} - 8], {p}",
            "jmp 30f",
            "22:",
            "cmp {n}, 4",
            "jb 23f",
            "mov {t:e}, [{s}]",
            "mov {p:e}, [{s} + {n} - 4]",
            "mov [{d}], {t:e}",
            "mov [{d} + {n} - 4], {p:e}",
            "jmp 30f",
            // One to three: the first, the middle, the last.
            "23:",
            "test {n}, {n}",
            "jz 30f",
            "mov {l}, {n}",
            "shr {l}, 1",
            "movzx {t:e}, byte ptr [{s}]",
            "movzx {q:e}, byte ptr [{s} + {l}]",
            "movzx {p:e}, byte ptr [{s} + {n} - 1]",
            "mov byte ptr [{d}], {t:l}",
            "mov byte ptr [{d} + {l}], {q:l}",
            "mov byte ptr [{d} + {n} - 1], {p:l}",
            "30:",
            n = in(reg) n,
            s = in(reg) src,
            d = in(reg) dest,
            fwd = in(reg) u64::from(forward),
            t = out(reg) _,
            p = out(reg) _,
            q = out(reg) _,
            l = out(reg) _,
            out("ymm0") _,
            out("ymm1") _,
            out("ymm2") _,
            out("ymm3") _,
            out("ymm4") _,
            out("ymm5") _,
            options(nostack, preserves_flags),
        );
    }
    dest
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    /// Every length to 600 bytes, from three placements of the source,
    /// moved by every distance to 80 either way within one buffer (both
    /// directions, overlapping and not, every alignment of the
    /// destination), comes out as a copy through a second buffer would,
    /// and nothing beside it changes.
    #[test]
    fn moves_as_a_copy_would() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        let start: Vec<u8> = (0..800u32).map(|i| (i * 7 + 3) as u8).collect();
        for n in 0..600 {
            for from in [80usize, 81, 111] {
                for d in -80isize..=80 {
                    let to = (from as isize + d) as usize;
                    let mut got = start.clone();
                    let mut want = start.clone();
                    let piece = start[from..from + n].to_vec();
                    want[to..to + n].copy_from_slice(&piece);
                    // SAFETY: both ranges lie in `got`; the processor has
                    // AVX2 (checked above).
                    let r = unsafe { super::move_bytes(got.as_mut_ptr().add(to), got.as_ptr().add(from), n) };
                    assert_eq!(r, got.as_mut_ptr().wrapping_add(to));
                    assert!(got == want, "{n} bytes from {from} to {to}");
                }
            }
        }
    }

    /// Between two buffers: a page, at every relative placement in a
    /// cache line.
    #[test]
    fn copies_a_page_at_every_placement() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        let src: Vec<u8> = (0..4096 + 64u32).map(|i| (i * 13 + 1) as u8).collect();
        for so in 0..64 {
            for dof in [0usize, 1, 24, 31, 32, 63] {
                let mut dst = std::vec![0u8; 4096 + 128];
                // SAFETY: both ranges lie in their buffers.
                unsafe { super::move_bytes(dst.as_mut_ptr().add(dof), src.as_ptr().add(so), 4096) };
                assert!(dst[dof..dof + 4096] == src[so..so + 4096], "from {so} to {dof}");
                assert!(dst[..dof].iter().chain(&dst[dof + 4096..]).all(|b| *b == 0), "from {so} to {dof}: beside it");
            }
        }
    }
}
