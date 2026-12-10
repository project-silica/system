//! Any bytes as a WebAssembly Component Model binary: parsed structurally,
//! and if valid, instantiated with small limits and every exported run entry
//! invoked. Must refuse, trap or return: never panic, never exceed limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_wasm::{Component, ComponentHost, ComponentInstance, FuncType, Limits, Machine, Trap};

struct FuzzComponentHost;

impl ComponentHost for FuzzComponentHost {
    fn resolve(&mut self, _interface: &str, _name: &str, _ty: &FuncType) -> Result<u32, &'static str> {
        Ok(0)
    }

    fn call(
        &mut self,
        m: &mut Machine,
        _id: u32,
        memory_idx: u32,
        _realloc: Option<u32>,
        args: &[u64],
        results: &mut [u64],
    ) -> Result<(), Trap> {
        if let Some(&a) = args.first() {
            let _ = m.bytes_in(memory_idx, a as u32, args.get(1).copied().unwrap_or(0) as u32 & 0xfff);
        }
        for (r, a) in results.iter_mut().zip(args.iter().chain(core::iter::repeat(&0))) {
            *r = *a;
        }
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(component) = Component::parse(data) else { return };
    let limits = Limits { memory_pages: 16, table_elems: 4096, values: 1 << 14, frames: 512 };
    let mut host = FuzzComponentHost;
    let Ok(mut inst) = ComponentInstance::new(&component, limits, &mut host) else { return };
    if inst.start(&mut host).is_err() {
        return;
    }
    if let Some(run) = inst.find_wasi_run() {
        let _ = inst.invoke(&mut host, run, &[]);
    }
});
