#[cfg(target_arch = "x86_64")]
mod of {
    pub const TARGET: &str = "amd64-projectsilica-silica";
    pub const KERNEL_TARGET: &str = "x86_64-unknown-none";
    pub const MARCH: &str = "x86-64-v3";
}

#[cfg(target_arch = "aarch64")]
mod of {
    pub const TARGET: &str = "aarch64-projectsilica-silica";
    pub const KERNEL_TARGET: &str = "aarch64-unknown-none-softfloat";
    pub const MARCH: &str = "armv8-a";
}

pub use of::*;
