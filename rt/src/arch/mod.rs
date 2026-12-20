//! What the runtime does differently on each processor architecture.

#[cfg(target_arch = "x86_64")]
mod amd64_copy;

/// Silica port name used by applications and the SDK.
#[cfg(target_arch = "x86_64")]
pub const ARCH: &str = "amd64";
#[cfg(target_arch = "aarch64")]
pub const ARCH: &str = "aarch64";
#[cfg(target_arch = "riscv64")]
pub const ARCH: &str = "riscv64";
