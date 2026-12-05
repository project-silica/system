//! The interpreter against the processor: tests/programs/differential.c
//! built by clang for the host and for wasm32; each export, run by the
//! interpreter, must give the bits the host's build printed.

use silica_wasm::{Host, Limits, Machine, Module, Trap};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

struct NoHost;
impl Host for NoHost {
    fn call(&mut self, _: &mut Machine, _: u32, _: &[u64], _: &mut [u64]) -> Result<(), Trap> {
        Err(Trap::Host(1))
    }
}

mod common;
use common::{run, wasm_of};

#[test]
fn every_export_gives_the_processors_bits() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("wasm-programs");
    std::fs::create_dir_all(&dir).unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/programs/differential.c");
    let native = dir.join("differential");
    run(Command::new("clang").args(["-O2", "-ffp-contract=off"]).arg(&src).arg("-o").arg(&native).arg("-lm"));
    let want = String::from_utf8(Command::new(&native).output().unwrap().stdout).unwrap();

    let module = Arc::new(Module::parse(&wasm_of("differential", &[])).expect("the module is valid"));
    let mut m = Machine::new(module.clone(), Limits::default()).unwrap();
    m.start(&mut NoHost).unwrap();
    let mut got = String::new();
    for s in 1u64..4 {
        let mut call = |name: &str, arg: u64| -> u64 {
            let f = module.export_func(name).unwrap_or_else(|| panic!("no export {name}"));
            let arg = if module.func_type(f).params[0] == silica_wasm::ValType::I32 { arg as u32 as u64 } else { arg };
            m.invoke(&mut NoHost, f, &[arg]).unwrap_or_else(|t| panic!("{name}: {t}"))[0]
        };
        let k = s.wrapping_mul(0x9e3779b97f4a7c15);
        got += &format!(
            "{} {} {} {} {}\n",
            call("fib", 18 + s) as u32 as i32,
            call("ints", k),
            call("floats", k),
            call("mem", s),
            call("indirect", s)
        );
    }
    assert_eq!(got, want);
}
