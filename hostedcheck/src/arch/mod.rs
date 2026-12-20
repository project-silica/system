//! Architecture-specific details of the deliberate breakpoint in hosted-std.

// Gate 3 is privileged, so INT3 produces #GP with an IDT selector error.
#[cfg(target_arch = "x86_64")]
pub const BREAKPOINT: u64 = 13;
#[cfg(target_arch = "x86_64")]
pub fn breakpoint_detail(error: u64) -> bool {
    error == (3 << 3 | 2)
}

// BRK does not define FAR_EL1. Its immediate is part of ESR_EL1.
#[cfg(target_arch = "aarch64")]
pub const BREAKPOINT: u64 = 0;
#[cfg(target_arch = "aarch64")]
pub fn breakpoint_detail(esr: u64) -> bool {
    esr == 0xf200_0051
}
