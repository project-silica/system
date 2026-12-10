//! The WASI host: runs one WebAssembly program, given as a frame, with
//! the interfaces of WASI 0.2 (Preview 2) its imports name, each in the
//! form the component model's canonical ABI lowers it to (a module built
//! against WASI 0.2's WIT imports `wasi:filesystem/types@0.2.0`'s
//! `[method]descriptor.open-at`, and so on).
//!
//! Every resource the program holds is one of this program's
//! capabilities, and nothing else reaches it: a WASI directory is a
//! `silica.fs.Directory` its parent granted (a preopen) or one opened
//! through one, a file one opened through those, a stream a view of a
//! file or of this program's log. A path is walked one name at a time
//! from the directory it is opened at and never above it: `..` past it
//! and absolute paths are `not-permitted`. When its parent revokes a
//! grant, every resource made through it fails (`access`): there is
//! nothing here to keep it working. The program's memory, stack and
//! calls are bounded (`silica_wasm::Limits`) by what this program was
//! given.
//!
//! Options:
//! - `module=<grant>`: the program, a frame (zeros may follow it).
//! - `dirs=<name>:<grant>[:r],...`: the directories, preopened under those
//!   names, in that order; `:r` where the grant is to read only (the
//!   descriptor's flags say so, and opening it to write is refused).
//! - `args=<a>,<b>,...`: its arguments, after its name (`name=`, else
//!   `main`).
//! - `pages=<n>`: the most 64 KiB pages its memory may have (256), held
//!   from the start: the memory this program was given must hold them.
//!
//! The program's environment is this program's options. It ends with the
//! status it exits with (`wasi:cli/exit`), 0 when it returns, 1 when its
//! `run` says it failed, 3 when it traps (the log says why), 2 when it
//! cannot be run at all.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use silica_rt::mem::Lent;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use silica_wasm::{Limits, Machine, Module, Trap};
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
    let module = match Module::parse(&bytes) {
        Ok(m) => Arc::new(m),
        Err(e) => {
            println!("wasi: {name}: not a program this host runs: {e}");
            return 2;
        }
    };
    drop(bytes);
    let pages = silica_rt::option("pages").and_then(|p| p.parse().ok()).unwrap_or(256);
    let limits = Limits { memory_pages: pages, ..Limits::default() };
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
    host.flush();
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
