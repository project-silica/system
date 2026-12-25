#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod code;
pub mod component;
mod exec;
mod module;
mod num;
mod read;

pub use component::{Component, ComponentHost, ComponentInstance, is_component};
pub use exec::{Host, Limits, Machine};
pub use module::{Export, ExternKind, Import, Module, module_len};

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    FuncRef,
    ExternRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

pub const NULL: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    NotWasm,
    Malformed(&'static str),
    Invalid(&'static str),
    Unsupported(&'static str),
    TooBig(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    Unreachable,
    MemoryOutOfBounds,
    TableOutOfBounds,
    DivideByZero,
    IntegerOverflow,
    InvalidConversion,
    UninitializedElement,
    IndirectCallType,
    StackExhausted,
    Host(u32),
    Exit(u32),
}

impl core::fmt::Display for Trap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Trap::Unreachable => f.write_str("unreachable executed"),
            Trap::MemoryOutOfBounds => f.write_str("memory access out of bounds"),
            Trap::TableOutOfBounds => f.write_str("table access out of bounds"),
            Trap::DivideByZero => f.write_str("integer divide by zero"),
            Trap::IntegerOverflow => f.write_str("integer overflow"),
            Trap::InvalidConversion => f.write_str("invalid conversion to integer"),
            Trap::UninitializedElement => f.write_str("uninitialized element"),
            Trap::IndirectCallType => f.write_str("indirect call type mismatch"),
            Trap::StackExhausted => f.write_str("call stack exhausted"),
            Trap::Host(n) => write!(f, "host function refused ({n})"),
            Trap::Exit(s) => write!(f, "exited with status {s}"),
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated => f.write_str("the module ends early"),
            Error::NotWasm => f.write_str("not a WebAssembly module"),
            Error::Malformed(w) => write!(f, "malformed: {w}"),
            Error::Invalid(w) => write!(f, "invalid: {w}"),
            Error::Unsupported(w) => write!(f, "unsupported: {w}"),
            Error::TooBig(w) => write!(f, "too big: {w}"),
        }
    }
}
