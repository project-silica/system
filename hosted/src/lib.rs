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
    fn main(argc: c_int, argv: *const *const c_char, envp: *const *const c_char) -> c_int;
}

#[cfg(not(test))]
fn start(_info: &'static ProcessInfo) -> i64 {
    threads::start_main();
    files::start();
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
    i64::from(unsafe { main(1, argv.as_ptr(), envp.as_ptr()) })
}

#[cfg(not(test))]
fn c_string(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.len() + 1);
    v.extend_from_slice(b);
    v.push(0);
    v
}
