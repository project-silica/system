//! The WASI 0.2 host library: exposed for both the `wasi` program and host
//! unit tests.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod host;
pub mod http;
mod sockets;
