//! What the runtime does differently on each processor architecture.

pub(crate) mod wc_copy;
#[cfg(target_arch = "x86_64")]
mod x86_64_copy;
