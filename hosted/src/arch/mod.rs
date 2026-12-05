//! Where a thread's thread-local data lies against its thread pointer:
//! the one thing of the hosted runtime that differs between machines.

/// For a thread whose block and data start at `base` (aligned to
/// `align`), with `mem` bytes of thread-local data aligned to `tls_align`:
/// the thread pointer and where the data goes.
#[cfg(target_arch = "x86_64")]
pub fn tls_place(base: usize, mem: usize, tls_align: usize, _align: usize) -> (usize, usize) {
    // Variant II: the data ends at the thread pointer.
    let size = mem.next_multiple_of(tls_align);
    (base + size, base)
}

/// See the x86_64 one.
#[cfg(target_arch = "aarch64")]
pub fn tls_place(base: usize, _mem: usize, tls_align: usize, align: usize) -> (usize, usize) {
    // Variant I: the block's words below the thread pointer, then 16
    // reserved bytes above it, then the data.
    let tp = base + silica_rt::sys::block::BLOCK_BELOW.next_multiple_of(align);
    (tp, tp + 16usize.next_multiple_of(tls_align))
}
