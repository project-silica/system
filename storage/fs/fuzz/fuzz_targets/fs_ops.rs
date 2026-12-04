//! The fuzzer's bytes as a program's life on a volume: operations, syncs,
//! and cuts of power that keep any of the writes not yet flushed.
//!
//! After every cut the volume mounts, passes its audit, and holds what it
//! held at some moment since the last sync that returned: nothing synced
//! is lost, nothing is half there.
#![no_main]

mod common;

libfuzzer_sys::fuzz_target!(|data: &[u8]| common::run_ops(data));
