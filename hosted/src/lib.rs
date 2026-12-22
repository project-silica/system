//! The hosted ABI: C functions a program links against, over Silica's own protocols and the kernel's objects.
//!
//! C programs that want no C library use it (include/silica.h). Rust's `std`
//! and C with a library stand on mlibc instead.
//!
//! A program gets what its parent gives it and nothing else: memory from
//! its own Untyped, the directories it was granted (`files`), its log for
//! standard output and error, its options as its environment (`key=value`
//! words). No path names anything outside the granted directories, and a
//! capability the parent revokes fails every later call through it, which
//! the program sees as an error (`EACCES`), not a crash.
//!
//! The library starts the program: `silica_rt` takes the start-up record,
//! the first thread gets its thread-local data (`threads`), and then `main`
//! runs with `argv` holding the program's name and `envp` its options.
#![no_std]
#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

mod arch;
pub mod c;
pub mod errno;
pub mod files;
pub mod pipe;
pub mod sync;
pub mod threads;

#[cfg(not(test))]
use alloc::vec::Vec;
#[cfg(not(test))]
use core::ffi::{c_char, c_int};
#[cfg(not(test))]
use silica_rt::ProcessInfo;

#[cfg(not(test))]
silica_rt::main!(start);

#[cfg(not(test))]
unsafe extern "C" {
    /// The program's start.
    fn main(argc: c_int, argv: *const *const c_char, envp: *const *const c_char) -> c_int;
}

#[cfg(not(test))]
fn start(_info: &'static ProcessInfo) -> i64 {
    threads::start_main();
    files::start();
    // argv: the program's name. envp: its options, each a C string.
    let mut strings: Vec<Vec<u8>> = Vec::new();
    let name = silica_rt::option("name").unwrap_or("program");
    strings.push(c_string(name.as_bytes()));
    for w in silica_rt::options().split_ascii_whitespace() {
        strings.push(c_string(w.as_bytes()));
    }
    let strings = strings.leak();
    let argv: &'static [*const c_char] = Vec::leak(alloc::vec![strings[0].as_ptr().cast(), core::ptr::null()]);
    let mut env: Vec<*const c_char> = strings[1..].iter().map(|s| s.as_ptr().cast()).collect();
    env.push(core::ptr::null());
    let envp = env.leak();
    // SAFETY: C's `main`, whose arguments live for good.
    i64::from(unsafe { main(1, argv.as_ptr(), envp.as_ptr()) })
}

#[cfg(not(test))]
fn c_string(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.len() + 1);
    v.extend_from_slice(b);
    v.push(0);
    v
}
