#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

mod arch;
pub mod mmio;
pub mod ring;
pub mod seqlock;
