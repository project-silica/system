//! The fuzzer's bytes as a volume someone else made: someone who has the
//! key, or a volume whose key is in the clear, can put any bytes in any
//! block and have them pass their tag.
//!
//! The input builds a volume by operations, then overwrites bytes anywhere
//! in it (under `cfg(fuzzing)` nothing is sealed, so the bytes are what
//! the decoders see), then the volume is mounted, read, audited and
//! changed. Any of that may fail. None of it may panic, loop, or read
//! outside a block.
#![no_main]

mod common;

libfuzzer_sys::fuzz_target!(|data: &[u8]| common::run_image(data));
