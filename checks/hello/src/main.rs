#![no_std]
#![no_main]

use silica_rt::{ProcessInfo, println, slots, sys};

silica_rt::main!(main);

fn main(info: &'static ProcessInfo) -> i64 {
    if let Some(s) = silica_rt::option("fail_after").and_then(|v| v.parse::<u64>().ok()) {
        let until = silica_rt::clock().now() + s * 1_000_000_000;
        while silica_rt::clock().now() < until {
            let _ = sys::recv(slots::EVENTS, sys::Wait::Until(until));
        }
        println!("hello: failing after {s} s, having served nobody");
        return 1;
    }
    if info.args[1] == 1 {
        return silica_rt::clock().now() as i64;
    }
    if info.args[1] == 2 {
        return silica_rt::random::u64() as i64;
    }
    println!("hello: a program in its own address space, with {} slots and 2^{} bytes to its name", info.capspace_slots, info.untyped_bits);
    info.args[0] as i64
}
