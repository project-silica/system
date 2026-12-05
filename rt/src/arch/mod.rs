//! What the runtime does differently on each processor architecture.

#[cfg(target_arch = "x86_64")]
mod x86_64_copy;
