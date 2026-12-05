//! Any bytes as a module: read and validated, and if valid, instantiated
//! with small limits and every exported function called with zeros. The
//! interpreter must refuse, trap or return: never panic, never hold more
//! than its limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_wasm::{ExternKind, Host, Limits, Machine, Module, Trap};
use std::sync::Arc;

struct Echo;
impl Host for Echo {
    fn call(&mut self, m: &mut Machine, import: u32, args: &[u64], results: &mut [u64]) -> Result<(), Trap> {
        // Touch memory as a host would, at addresses the module chose.
        if let Some(&a) = args.first() {
            let _ = m.bytes(a as u32, args.get(1).copied().unwrap_or(0) as u32 & 0xffff);
        }
        if import % 7 == 3 {
            return Err(Trap::Host(import));
        }
        for (r, a) in results.iter_mut().zip(args.iter().chain(core::iter::repeat(&0))) {
            *r = *a;
        }
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(module) = Module::parse(data) else { return };
    let module = Arc::new(module);
    let limits = Limits { memory_pages: 16, table_elems: 4096, values: 1 << 14, frames: 512 };
    let Ok(mut m) = Machine::new(module.clone(), limits) else { return };
    if m.start(&mut Echo).is_err() {
        return;
    }
    for e in module.exports.iter().filter(|e| e.kind == ExternKind::Func) {
        let args = vec![0u64; module.func_type(e.index).params.len()];
        let _ = m.invoke(&mut Echo, e.index, &args);
    }
});
