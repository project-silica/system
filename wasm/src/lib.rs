//! A WebAssembly interpreter (core specification 2.0: the MVP with
//! sign extension, saturating conversions, multiple values, bulk memory
//! and reference types, which compilers emit by default; no SIMD,
//! threads, exceptions or tail calls).
//!
//! A module is read and validated whole ([`Module::parse`]), each function
//! body turned into [`code::Op`]s whose branches name where they go and
//! how much of the stack they keep, and run by [`Machine`]: its own linear
//! memory, tables and globals, and nothing else. What a module may do
//! beyond computing on them is call the functions it imports, each linked
//! by the embedder to a host function ([`Host`]) or refused at link time.
//!
//! Nothing a module holds is reached without a bounds check, and every
//! fault is a [`Trap`]: the interpreter has no `unsafe` and never panics on
//! a module's account (the fuzz target, `fuzz/fuzz_targets/module.rs`,
//! holds it to that). What a module can make the embedder allocate is
//! bounded: its memory by [`Limits::memory_pages`], its stacks by
//! [`Limits::values`] and [`Limits::frames`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![feature(core_float_math)]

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

/// A value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    FuncRef,
    ExternRef,
}

/// A function's type.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

/// The null reference, as a value.
pub const NULL: u64 = u64::MAX;

/// Why a module could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes end inside something.
    Truncated,
    /// Not a WebAssembly module (magic number or version).
    NotWasm,
    /// Malformed: a section, an encoding, a number out of range.
    Malformed(&'static str),
    /// Well formed, but not valid (types do not match, an index names
    /// nothing, ...).
    Invalid(&'static str),
    /// Valid, but uses what this interpreter does not run.
    Unsupported(&'static str),
    /// Bigger than [`Limits`] allow.
    TooBig(&'static str),
}

/// Why a running module stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    Unreachable,
    MemoryOutOfBounds,
    TableOutOfBounds,
    DivideByZero,
    IntegerOverflow,
    InvalidConversion,
    /// call_indirect: the element is null.
    UninitializedElement,
    /// call_indirect: the function's type is not the one asked for.
    IndirectCallType,
    /// The value or call stack would pass its [`Limits`].
    StackExhausted,
    /// A host function refused; the number is the host's.
    Host(u32),
    /// The program asked to end, with this status (a host function's way
    /// out of the module, as WASI's exit).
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
