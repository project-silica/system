#[cfg(target_arch = "x86_64")]
pub fn tls_place(base: usize, mem: usize, tls_align: usize, _align: usize) -> (usize, usize) {
    let size = mem.next_multiple_of(tls_align);
    (base + size, base)
}

#[cfg(target_arch = "aarch64")]
pub fn tls_place(base: usize, _mem: usize, tls_align: usize, align: usize) -> (usize, usize) {
    let tp = base + silica_rt::sys::block::BLOCK_BELOW.next_multiple_of(align);
    (tp, tp + 16usize.next_multiple_of(tls_align))
}

#[cfg(target_arch = "riscv64")]
pub fn tls_place(base: usize, _mem: usize, tls_align: usize, align: usize) -> (usize, usize) {
    let tp = base + silica_rt::sys::block::BLOCK_BELOW.next_multiple_of(align.max(tls_align));
    (tp, tp)
}
