#[cfg(target_arch = "x86_64")]
pub const BREAKPOINT: u64 = 13;
#[cfg(target_arch = "x86_64")]
pub fn breakpoint_detail(error: u64) -> bool {
    error == (3 << 3 | 2)
}

#[cfg(target_arch = "aarch64")]
pub const BREAKPOINT: u64 = 0;
#[cfg(target_arch = "aarch64")]
pub fn breakpoint_detail(esr: u64) -> bool {
    esr == 0xf200_0051
}

#[cfg(target_arch = "riscv64")]
pub const BREAKPOINT: u64 = 0;
#[cfg(target_arch = "riscv64")]
pub fn breakpoint_detail(cause: u64) -> bool {
    cause == 3
}
