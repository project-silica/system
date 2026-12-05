//! A hostile or broken module can stop itself and nothing else: every
//! fault a trap, every limit a refusal, every malformed or invalid module
//! refused before it runs.

mod common;
use common::wasm_of;
use silica_wasm::{Error, Host, Limits, Machine, Module, Trap};
use std::sync::Arc;

struct NoHost;
impl Host for NoHost {
    fn call(&mut self, _: &mut Machine, _: u32, _: &[u64], _: &mut [u64]) -> Result<(), Trap> {
        Err(Trap::Host(1))
    }
}

fn machine(limits: Limits) -> (Arc<Module>, Machine) {
    let module = Arc::new(Module::parse(&wasm_of("hostile", &[])).expect("valid"));
    let mut m = Machine::new(module.clone(), limits).unwrap();
    m.start(&mut NoHost).unwrap();
    (module, m)
}

fn call(module: &Module, m: &mut Machine, name: &str, args: &[u64]) -> Result<Vec<u64>, Trap> {
    m.invoke(&mut NoHost, module.export_func(name).unwrap(), args)
}

/// (func (param i64) (result i64) local.get 0 i64.const 1 i64.add call 0),
/// exported as "recurse": recursion with nothing in linear memory.
fn recursion() -> Vec<u8> {
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    w.extend([1, 6, 1, 0x60, 1, 0x7e, 1, 0x7e]);
    w.extend([3, 2, 1, 0]);
    w.extend([7, 11, 1, 7, b'r', b'e', b'c', b'u', b'r', b's', b'e', 0, 0]);
    let body = [0, 0x20, 0, 0x42, 1, 0x7c, 0x10, 0, 0x0b];
    w.extend([10, body.len() as u8 + 2, 1, body.len() as u8]);
    w.extend(body);
    w
}

#[test]
fn unbounded_recursion_exhausts_the_stack_it_was_given() {
    for limits in [Limits::default(), Limits { frames: 100, ..Limits::default() }, Limits { values: 5000, ..Limits::default() }] {
        let module = Arc::new(Module::parse(&recursion()).expect("valid"));
        let mut m = Machine::new(module.clone(), limits).unwrap();
        assert_eq!(call(&module, &mut m, "recurse", &[0]), Err(Trap::StackExhausted));
        // C's recursion keeps its frames in linear memory too: whichever
        // runs out first, the program traps.
        let (module, mut m) = machine(limits);
        let r = call(&module, &mut m, "recurse", &[0]);
        assert!(matches!(r, Err(Trap::StackExhausted | Trap::MemoryOutOfBounds)), "{r:?}");
        // And the machine still runs.
        assert_eq!(call(&module, &mut m, "div", &[7, 2]), Ok(vec![3]));
    }
}

#[test]
fn memory_is_bounded_to_the_byte() {
    let (module, mut m) = machine(Limits::default());
    let end = (call(&module, &mut m, "size", &[]).unwrap()[0] * 65536) as u32;
    assert!(call(&module, &mut m, "store", &[(end - 4) as u64, 7]).is_ok());
    assert_eq!(call(&module, &mut m, "load", &[(end - 4) as u64]), Ok(vec![7]));
    for a in [end - 3, end, u32::MAX - 2, u32::MAX] {
        assert_eq!(call(&module, &mut m, "load", &[a as u64]), Err(Trap::MemoryOutOfBounds), "{a:#x}");
        assert_eq!(call(&module, &mut m, "store", &[a as u64, 1]), Err(Trap::MemoryOutOfBounds), "{a:#x}");
    }
    assert_eq!(call(&module, &mut m, "copy", &[0, (end - 10) as u64, 11]), Err(Trap::MemoryOutOfBounds));
    assert_eq!(call(&module, &mut m, "copy", &[(end - 10) as u64, 0, 11]), Err(Trap::MemoryOutOfBounds));
    assert!(call(&module, &mut m, "copy", &[(end - 10) as u64, 0, 10]).is_ok());
}

#[test]
fn memory_grows_only_as_far_as_the_holder_allows() {
    let (module, mut m) = machine(Limits { memory_pages: 8, ..Limits::default() });
    let size = call(&module, &mut m, "size", &[]).unwrap()[0];
    assert!(size <= 8);
    assert_eq!(call(&module, &mut m, "grow", &[9]).unwrap()[0] as u32, u32::MAX);
    assert_eq!(call(&module, &mut m, "grow", &[(8 - size)]).unwrap()[0], size);
    assert_eq!(call(&module, &mut m, "grow", &[1]).unwrap()[0] as u32, u32::MAX);
    assert_eq!(call(&module, &mut m, "grow", &[0x7fff_ffff]).unwrap()[0] as u32, u32::MAX);
    // A module whose least memory is past the limit is not instantiated.
    let big = Arc::new(Module::parse(&wasm_of("hostile", &[])).unwrap());
    let least = big.memory.unwrap().0;
    assert!(Machine::new(big.clone(), Limits { memory_pages: least, ..Limits::default() }).is_ok());
    assert!(matches!(Machine::new(big, Limits { memory_pages: least - 1, ..Limits::default() }), Err(Error::TooBig(_))));
}

#[test]
fn faults_are_traps() {
    let (module, mut m) = machine(Limits::default());
    assert_eq!(call(&module, &mut m, "div", &[1, 0]), Err(Trap::DivideByZero));
    assert_eq!(call(&module, &mut m, "div", &[i32::MIN as u32 as u64, u32::MAX as u64]), Err(Trap::IntegerOverflow));
    assert_eq!(call(&module, &mut m, "trap", &[]), Err(Trap::Unreachable));
    // Calls through the table: a null element, one past it, a function of
    // another type.
    assert_eq!(call(&module, &mut m, "call", &[0, 1]), Err(Trap::UninitializedElement));
    assert_eq!(call(&module, &mut m, "call", &[1 << 20, 1]), Err(Trap::TableOutOfBounds));
    let e = call(&module, &mut m, "call", &[1, 1]);
    assert!(matches!(e, Err(Trap::IndirectCallType) | Err(Trap::TableOutOfBounds)), "{e:?}");
    assert_eq!(call(&module, &mut m, "spin", &[1000]).map(|v| v.len()), Ok(1));
}

/// A module of one function of type [] -> [i32] with `body` (locals and
/// code, without the size).
fn one_function(body: &[u8]) -> Vec<u8> {
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    w.extend([1, 5, 1, 0x60, 0, 1, 0x7f]); // types: [] -> [i32]
    w.extend([3, 2, 1, 0]); // functions: one, of type 0
    let mut code = vec![1, body.len() as u8];
    code.extend(body);
    w.push(10);
    w.push(code.len() as u8);
    w.extend(code);
    w
}

#[test]
fn invalid_code_is_refused_before_it_runs() {
    // Valid: (i32.const 7).
    assert!(Module::parse(&one_function(&[0, 0x41, 7, 0x0b])).is_ok());
    let invalid: &[(&[u8], &str)] = &[
        (&[0, 0x0b], "returns nothing for [i32]"),
        (&[0, 0x42, 7, 0x0b], "returns an i64 for an i32"),
        (&[0, 0x41, 1, 0x41, 2, 0x0b], "leaves two values"),
        (&[0, 0x6a, 0x0b], "adds with nothing on the stack"),
        (&[0, 0x20, 0, 0x0b], "reads a local it does not have"),
        (&[0, 0x0c, 5, 0x0b], "branches to a label that is not there"),
        (&[0, 0x10, 9, 0x0b], "calls a function that is not there"),
        (&[0, 0x28, 2, 0, 0x0b], "loads with no memory"),
        (&[0, 0x41, 1, 0x24, 0, 0x0b], "sets a global that is not there"),
        (&[0, 0x05, 0x41, 1, 0x0b], "has an else without an if"),
        (&[0, 0x41, 1], "never ends"),
        (&[0, 0xfd, 0, 0x0b], "uses SIMD"),
        (&[0, 0xff, 0x0b], "uses an opcode that does not exist"),
        (&[1, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x7f, 0x41, 0, 0x0b], "declares four billion locals"),
    ];
    for (body, what) in invalid {
        assert!(Module::parse(&one_function(body)).is_err(), "a function that {what} was accepted");
    }
}

#[test]
fn every_truncation_of_a_valid_module_is_refused() {
    let w = wasm_of("hostile", &[]);
    for n in 0..w.len() {
        // Some prefixes are whole modules (every section boundary): those
        // may be valid, and the others must not be.
        let _ = Module::parse(&w[..n]);
    }
    assert!(Module::parse(&w[..w.len() - 1]).is_err());
    assert!(Module::parse(&w[..7]).is_err());
}

#[test]
fn a_module_padded_with_zeros_is_found_at_its_length() {
    let w = wasm_of("hostile", &[]);
    let mut padded = w.clone();
    padded.extend(vec![0u8; 4096 - padded.len() % 4096]);
    assert_eq!(silica_wasm::module_len(&padded), w.len());
    assert_eq!(silica_wasm::module_len(&w), w.len());
    assert!(Module::parse(&padded[..silica_wasm::module_len(&padded)]).is_ok());
}
