#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use silica_rt::mem::Lent;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use silica_wasm::{Component, ComponentInstance, Limits, Machine, Module, Trap, is_component};
use wasi::host;

silica_rt::main!(main);

fn grant(n: &str) -> Option<Cap> {
    n.parse::<u64>().ok().filter(|&n| n < 64).map(|n| Cap(slots::FIRST_GRANT + n))
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let name = silica_rt::option("name").unwrap_or("main");
    let Some(module_cap) = silica_rt::option("module").and_then(grant) else {
        println!("wasi: no module= option names the program's frame");
        return 2;
    };
    let bytes = {
        let Some(info) = sys::inspect_slot(slots::SPACE, module_cap.0).ok().flatten().filter(|i| i.ty == ObjectType::Frame) else {
            println!("wasi: {name}: the program's grant is not a frame");
            return 2;
        };
        let Ok(lent) = Lent::map(module_cap, info.bits, Rights::READ) else {
            println!("wasi: {name}: the program's frame cannot be mapped");
            return 2;
        };
        let mut b = vec![0u8; lent.region().len()];
        lent.region().read_bytes(0, &mut b);
        let n = silica_wasm::module_len(&b);
        b.truncate(n);
        b
    };
    let pages = silica_rt::option("pages").and_then(|p| p.parse().ok()).unwrap_or(256);
    let limits = Limits { memory_pages: pages, ..Limits::default() };

    if is_component(&bytes) {
        let component = match Component::parse(&bytes) {
            Ok(c) => c,
            Err(e) => {
                println!("wasi: {name}: not a component this host runs: {e}");
                return 2;
            }
        };
        drop(bytes);
        let mut host = host::Host::new_for_component(name);
        let mut inst = match ComponentInstance::new(&component, limits, &mut host) {
            Ok(i) => i,
            Err(e) => {
                println!("wasi: {name}: component cannot be instantiated: {e}");
                return 2;
            }
        };
        for (import, why) in inst.missing() {
            println!("wasi: {name}: imports {import}, which this host does not provide ({why}): calling it traps");
        }
        let Some(entry) = inst.find_wasi_run() else {
            println!("wasi: {name}: component exports no wasi:cli/run entry");
            return 2;
        };
        let result = inst.start(&mut host).and_then(|()| inst.invoke(&mut host, entry, &[]));
        host.finish();
        return match result {
            Ok(r) if r.first().is_some_and(|&v| v as u32 != 0) => 1,
            Ok(_) => 0,
            Err(Trap::Exit(s)) => s as i64,
            Err(t) => {
                println!("wasi: {name}: trapped: {t}{}", host.why());
                3
            }
        };
    }

    let module = match Module::parse(&bytes) {
        Ok(m) => Arc::new(m),
        Err(e) => {
            println!("wasi: {name}: not a program this host runs: {e}");
            return 2;
        }
    };
    drop(bytes);
    let mut machine = match Machine::new(module.clone(), limits) {
        Ok(m) => m,
        Err(e) => {
            println!("wasi: {name}: cannot be instantiated: {e}");
            return 2;
        }
    };
    let mut host = host::Host::new(&module, name);
    for (import, why) in host.missing() {
        println!("wasi: {name}: imports {import}, which this host does not provide ({why}): calling it traps");
    }
    let run = module
        .exports
        .iter()
        .find(|e| e.kind == silica_wasm::ExternKind::Func && e.name.starts_with("wasi:cli/run@0.2") && e.name.ends_with("#run"));
    let entry = run.map(|e| e.index).or_else(|| module.export_func("_start"));
    let Some(entry) = entry else {
        println!("wasi: {name}: exports neither wasi:cli/run's run nor _start");
        return 2;
    };
    let result = machine.start(&mut host).and_then(|()| machine.invoke(&mut host, entry, &[]));
    host.finish();
    match result {
        Ok(r) if run.is_some() && r.first().is_some_and(|&v| v as u32 != 0) => 1,
        Ok(_) => 0,
        Err(Trap::Exit(s)) => s as i64,
        Err(t) => {
            println!("wasi: {name}: trapped: {t}{}", host.why());
            3
        }
    }
}
