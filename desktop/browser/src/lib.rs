//! Capability-isolated multi-process browser primitives (`browser-net`, `browser-content`, `browser-shell`).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod html;
pub mod http;
pub mod origin;
