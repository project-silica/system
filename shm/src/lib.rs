//! Memory shared with another program or a device, as every Silica runtime
//! reaches it: [`mmio::Mmio`] (checked, volatile, word-at-a-time access to a
//! mapped range) and [`ring`] (single-producer, single-consumer record and
//! byte rings over such a range, safe against a hostile peer).
//!
//! It makes no system calls and holds no global state, so the native
//! runtime (`silica_rt`, which re-exports both modules) and the `std` bridge
//! (`silica_native`) share one implementation of each ring protocol instead
//! of each declaring the header layout again.
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

mod arch;
pub mod mmio;
pub mod ring;
pub mod seqlock;
