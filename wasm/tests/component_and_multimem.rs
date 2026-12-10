//! Tests for multi-memory core modules and WASI 0.2 Component Model parsing,
//! instantiation, linking, and hostile inputs.

use silica_wasm::{
    Component, ComponentHost, ComponentInstance, Error, FuncType, Host, Limits, Machine, Module, Trap, is_component, module_len,
};
use std::sync::Arc;

struct NoHost;
impl Host for NoHost {
    fn call(&mut self, _: &mut Machine, _: u32, _: &[u64], _: &mut [u64]) -> Result<(), Trap> {
        Err(Trap::Host(1))
    }
}

fn leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    leb_u32(out, body.len() as u32);
    out.extend_from_slice(body);
}

fn name(out: &mut Vec<u8>, s: &str) {
    leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn extern_name(out: &mut Vec<u8>, s: &str) {
    out.push(0x00);
    name(out, s);
}

#[test]
fn multi_memory_ops_and_summed_page_limits() {
    // Core module with 2 memories (min 1 page each), passive data segment 0 ("ABCD"),
    // active data segment 1 ("XY" at offset 16 in memory 1), and functions testing:
    // - load/store on memory 1 using memarg bit 0x40
    // - memory.size 0 / 1
    // - memory.grow 0 / 1
    // - memory.fill 1
    // - memory.init data=0 mem=1
    // - memory.copy dst=0 src=1
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    // Types:
    // 0: (i32, i32) -> ()   (store1(addr, val))
    // 1: (i32) -> (i32)     (load1(addr), grow0(n), grow1(n))
    // 2: () -> (i32)        (size0, size1, test_bulk)
    let mut tys = vec![3];
    tys.extend([0x60, 2, 0x7f, 0x7f, 0]);
    tys.extend([0x60, 1, 0x7f, 1, 0x7f]);
    tys.extend([0x60, 0, 1, 0x7f]);
    section(&mut w, 1, &tys);

    // 7 functions: store1(0), load1(1), size0(2), size1(3), grow0(4), grow1(5), bulk(6)
    section(&mut w, 3, &[7, 0, 1, 2, 2, 1, 1, 2]);
    // 2 memories: both min=1, no max
    section(&mut w, 5, &[2, 0x00, 1, 0x00, 1]);

    let mut exp = vec![7];
    for (idx, ename) in [(0u8, "store1"), (1, "load1"), (2, "size0"), (3, "size1"), (4, "grow0"), (5, "grow1"), (6, "bulk")] {
        name(&mut exp, ename);
        exp.extend([0, idx]);
    }
    section(&mut w, 7, &exp);
    // DataCount section (section 12): 2 segments
    section(&mut w, 12, &[2]);

    // Function bodies:
    let mut code = vec![7];
    // 0: store1(addr, val): local.get 0; local.get 1; i32.store align=2|0x40 mem=1 offset=0; end
    let b0 = [0, 0x20, 0, 0x20, 1, 0x36, 0x42, 1, 0, 0x0b];
    // 1: load1(addr): local.get 0; i32.load align=2|0x40 mem=1 offset=0; end
    let b1 = [0, 0x20, 0, 0x28, 0x42, 1, 0, 0x0b];
    // 2: size0(): memory.size 0; end
    let b2 = [0, 0x3f, 0, 0x0b];
    // 3: size1(): memory.size 1; end
    let b3 = [0, 0x3f, 1, 0x0b];
    // 4: grow0(n): local.get 0; memory.grow 0; end
    let b4 = [0, 0x20, 0, 0x40, 0, 0x0b];
    // 5: grow1(n): local.get 0; memory.grow 1; end
    let b5 = [0, 0x20, 0, 0x40, 1, 0x0b];
    // 6: bulk():
    //   memory.fill mem=1 (dst=32, val=0x35, len=4)
    //   memory.init data=0 mem=1 (dst=48, src=0, len=4)  -> "ABCD" in mem 1 @ 48
    //   memory.copy dst=0 src=1 (dst=8, src=48, len=4)   -> "ABCD" in mem 0 @ 8
    //   i32.load mem=0 offset=8                          -> 0x44434241
    let b6 = [
        0, // locals
        0x41, 32, 0x41, 0x35, 0x41, 4, 0xfc, 11, 1, // memory.fill 1
        0x41, 48, 0x41, 0, 0x41, 4, 0xfc, 8, 0, 1, // memory.init data=0 mem=1
        0x41, 8, 0x41, 48, 0x41, 4, 0xfc, 10, 0, 1, // memory.copy dst=0 src=1
        0x41, 0, 0x28, 2, 8, // i32.load mem=0 offset=8
        0x0b,
    ];
    for body in [&b0[..], &b1[..], &b2[..], &b3[..], &b4[..], &b5[..], &b6[..]] {
        leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(body);
    }
    section(&mut w, 10, &code);

    // Data section:
    // seg 0: passive "ABCD"
    // seg 1: active mem=1 offset=16 "XY"
    let mut data = vec![2];
    data.extend([1, 4, b'A', b'B', b'C', b'D']);
    data.extend([2, 1, 0x41, 16, 0x0b, 2, b'X', b'Y']);
    section(&mut w, 11, &data);

    let module = Arc::new(Module::parse(&w).expect("valid multi-memory module"));
    assert_eq!(module.memories.len(), 2);

    // Summed min = 2 pages; limit of 1 page must be rejected!
    assert!(matches!(Machine::new(module.clone(), Limits { memory_pages: 1, ..Limits::default() }), Err(Error::TooBig(_))));

    // Limit of 4 pages allows 1+1 initial and at most 2 more pages across BOTH memories.
    let mut m = Machine::new(module.clone(), Limits { memory_pages: 4, ..Limits::default() }).unwrap();
    m.start(&mut NoHost).unwrap();

    // Active data segment initialized memory 1 @ 16 with "XY", NOT memory 0!
    assert_eq!(m.bytes_in(1, 16, 2).unwrap(), b"XY");
    assert_eq!(m.bytes_in(0, 16, 2).unwrap(), &[0, 0]);

    // Store/load on memory 1.
    let store1 = module.export_func("store1").unwrap();
    let load1 = module.export_func("load1").unwrap();
    m.invoke(&mut NoHost, store1, &[100, 0x1234_5678]).unwrap();
    assert_eq!(m.invoke(&mut NoHost, load1, &[100]).unwrap(), vec![0x1234_5678]);
    assert_eq!(m.read_u32(100).unwrap(), 0); // memory 0 untouched!

    // Bulk ops across memories 0 & 1.
    let bulk = module.export_func("bulk").unwrap();
    assert_eq!(m.invoke(&mut NoHost, bulk, &[]).unwrap(), vec![u32::from_le_bytes(*b"ABCD") as u64]);
    assert_eq!(m.bytes_in(1, 32, 4).unwrap(), &[0x35; 4]);
    assert_eq!(m.bytes_in(0, 8, 4).unwrap(), b"ABCD");

    // Summed page limit enforced across grow0 and grow1!
    let grow0 = module.export_func("grow0").unwrap();
    let grow1 = module.export_func("grow1").unwrap();
    let size0 = module.export_func("size0").unwrap();
    let size1 = module.export_func("size1").unwrap();
    assert_eq!(m.invoke(&mut NoHost, grow0, &[1]).unwrap(), vec![1]); // total = 3
    assert_eq!(m.invoke(&mut NoHost, grow1, &[2]).unwrap(), vec![u32::MAX as u64]); // 3+2=5 > 4 refused!
    assert_eq!(m.invoke(&mut NoHost, grow1, &[1]).unwrap(), vec![1]); // total = 4 ok!
    assert_eq!(m.invoke(&mut NoHost, grow0, &[1]).unwrap(), vec![u32::MAX as u64]); // 4+1=5 > 4 refused!
    assert_eq!(m.invoke(&mut NoHost, size0, &[]).unwrap(), vec![2]);
    assert_eq!(m.invoke(&mut NoHost, size1, &[]).unwrap(), vec![2]);
    assert_eq!(m.total_memory_pages(), 4);
}

#[test]
fn invalid_multi_memory_encodings_rejected() {
    // Module with 1 memory referencing memory index 1 in i32.load / memory.size.
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    section(&mut w, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut w, 3, &[1, 0]);
    section(&mut w, 5, &[1, 0x00, 1]);
    // body: i32.const 0; i32.load align=2|0x40 mem=1 offset=0; end
    section(&mut w, 10, &[1, 8, 0, 0x41, 0, 0x28, 0x42, 1, 0, 0x0b]);
    assert!(matches!(Module::parse(&w), Err(Error::Invalid("unknown memory"))));

    // memarg flags >= 128 rejected.
    let mut w2 = b"\0asm\x01\0\0\0".to_vec();
    section(&mut w2, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut w2, 3, &[1, 0]);
    section(&mut w2, 5, &[1, 0x00, 1]);
    // flags = 0x80 (LEB128: 0x80, 0x01)
    section(&mut w2, 10, &[1, 8, 0, 0x41, 0, 0x28, 0x80, 0x01, 0, 0x0b]);
    assert!(Module::parse(&w2).is_err());
}

/// Build a synthetic WASI 0.2 Component Model binary:
/// - Imports `wasi:cli/stdout@0.2.0` (instance) and `wasi:io/streams@0.2.0` (instance)
/// - Aliases `get-stdout` and `[method]output-stream.write`
/// - Uses `wit-component`-style shim + main + fixups so `canon lower` carries
///   `main`'s `memory` and `cabi_realloc`!
/// - Lifts `main`'s `run` and exports `wasi:cli/run@0.2.0` containing `run`.
fn build_synthetic_wasip2_component() -> Vec<u8> {
    let mut comp = b"\0asm\x0d\x00\x01\x00".to_vec();

    // Section 7 (type): 3 component types:
    //   0: empty instance type (for imports)
    //   1: func () -> result<_, _> (for canon lift)
    let mut ty_sec = vec![2];
    ty_sec.extend([0x42, 0]); // type 0: instance {}
    ty_sec.extend([0x40, 0, 0x01, 0]); // type 1: func () -> ()
    section(&mut comp, 7, &ty_sec);

    // Section 10 (import):
    //   instance 0: "wasi:cli/stdout@0.2.0" (instance type 0)
    //   instance 1: "wasi:io/streams@0.2.0" (instance type 0)
    let mut imp_sec = vec![2];
    extern_name(&mut imp_sec, "wasi:cli/stdout@0.2.0");
    imp_sec.extend([0x05, 0]);
    extern_name(&mut imp_sec, "wasi:io/streams@0.2.0");
    imp_sec.extend([0x05, 0]);
    section(&mut comp, 10, &imp_sec);

    // Section 6 (alias):
    //   comp func 0: export 0 "get-stdout"
    //   comp func 1: export 1 "[method]output-stream.write"
    //   comp type 2: export 1 "output-stream" (resource type)
    let mut al0 = vec![3];
    al0.extend([0x01, 0x00, 0]);
    name(&mut al0, "get-stdout");
    al0.extend([0x01, 0x00, 1]);
    name(&mut al0, "[method]output-stream.write");
    al0.extend([0x03, 0x00, 1]);
    name(&mut al0, "output-stream");
    section(&mut comp, 6, &al0);

    // Section 8 (canon):
    //   core func 0: lower func 0 (get-stdout, no memory needed)
    //   core func 1: resource.drop type 2 ([resource-drop]output-stream)
    section(&mut comp, 8, &[2, 0x01, 0x00, 0, 0, 0x03, 2]);

    // Core module 0 (`shim`): 1 table of 1 funcref, exports "$imports" (table 0) and "0" (func 0: call_indirect slot 0).
    let mut shim = b"\0asm\x01\0\0\0".to_vec();
    // type 0: (i32, i32, i32, i32) -> ()
    section(&mut shim, 1, &[1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
    section(&mut shim, 3, &[1, 0]);
    section(&mut shim, 4, &[1, 0x70, 0x00, 1]);
    let mut shim_exp = vec![2];
    name(&mut shim_exp, "$imports");
    shim_exp.extend([1, 0]);
    name(&mut shim_exp, "0");
    shim_exp.extend([0, 0]);
    section(&mut shim, 7, &shim_exp);
    // body: local.get 0..3; i32.const 0; call_indirect ty=0 table=0; end
    section(&mut shim, 10, &[1, 15, 0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x41, 0, 0x11, 0, 0, 0x0b]);
    section(&mut comp, 1, &shim); // core module 0

    // Core module 1 (`main`):
    //   imports:
    //     0: ("env", "get_stdout") () -> (i32)
    //     1: ("env", "write") (i32, i32, i32, i32) -> ()
    //     2: ("env", "drop_out") (i32) -> ()
    //   memory 0: 1 page, active data @ 0 = "hello component!"
    //   exports: "memory", "cabi_realloc", "run"
    let mut main = b"\0asm\x01\0\0\0".to_vec();
    let mut mtys = vec![4];
    mtys.extend([0x60, 0, 1, 0x7f]); // 0: () -> (i32)
    mtys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 1: (i32*4) -> ()
    mtys.extend([0x60, 1, 0x7f, 0]); // 2: (i32) -> ()
    mtys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 3: cabi_realloc
    section(&mut main, 1, &mtys);
    let mut mimp = vec![3];
    for (n, ty) in [("get_stdout", 0u8), ("write", 1), ("drop_out", 2)] {
        name(&mut mimp, "env");
        name(&mut mimp, n);
        mimp.extend([0, ty]);
    }
    section(&mut main, 2, &mimp);
    // func 3: cabi_realloc (ty 3); func 4: run (ty 0: returns 0 for Ok)
    section(&mut main, 3, &[2, 3, 0]);
    section(&mut main, 5, &[1, 0x00, 1]);
    let mut mexp = vec![3];
    name(&mut mexp, "memory");
    mexp.extend([2, 0]);
    name(&mut mexp, "cabi_realloc");
    mexp.extend([0, 3]);
    name(&mut mexp, "run");
    mexp.extend([0, 4]);
    section(&mut main, 7, &mexp);
    // cabi_realloc: i32.const 256; end
    let b_realloc = [0, 0x41, 0x80, 0x02, 0x0b];
    // run: local 0 = call 0 (get_stdout); call 1 (local0, 0, 16, 48); call 2 (local0); i32.const 0; end
    let b_run = [1, 1, 0x7f, 0x10, 0, 0x22, 0, 0x41, 0, 0x41, 16, 0x41, 48, 0x10, 1, 0x20, 0, 0x10, 2, 0x41, 0, 0x0b];
    let mut mcode = vec![2];
    mcode.push(b_realloc.len() as u8);
    mcode.extend(b_realloc);
    mcode.push(b_run.len() as u8);
    mcode.extend(b_run);
    section(&mut main, 10, &mcode);
    let mut mdata = vec![1, 0, 0x41, 0, 0x0b, 16];
    mdata.extend_from_slice(b"hello component!");
    section(&mut main, 11, &mdata);
    section(&mut comp, 1, &main); // core module 1

    // Core module 2 (`fixups`): imports table ("", "$imports") and func ("", "0"), active elem writes func 0 into table 0 @ 0.
    let mut fix = b"\0asm\x01\0\0\0".to_vec();
    section(&mut fix, 1, &[1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
    let mut fimp = vec![2];
    name(&mut fimp, "");
    name(&mut fimp, "$imports");
    fimp.extend([1, 0x70, 0x00, 1]); // table import
    name(&mut fimp, "");
    name(&mut fimp, "0");
    fimp.extend([0, 0]); // func import
    section(&mut fix, 2, &fimp);
    section(&mut fix, 9, &[1, 0, 0x41, 0, 0x0b, 1, 0]); // active elem: table 0 @ 0 = [func 0]
    section(&mut comp, 1, &fix); // core module 2

    // Section 2 (core instance):
    //   core inst 0: instantiate shim (module 0, [])
    section(&mut comp, 2, &[1, 0x00, 0, 0]);

    // Section 6 (alias):
    //   core table 0: core_export 0 "$imports"
    //   core func 2:  core_export 0 "0" (shim write)
    let mut al1 = vec![2];
    al1.extend([0x00, 0x01, 0x01, 0]);
    name(&mut al1, "$imports");
    al1.extend([0x00, 0x00, 0x01, 0]);
    name(&mut al1, "0");
    section(&mut comp, 6, &al1);

    // Section 2 (core instance):
    //   core inst 1: from_exports { "get_stdout": func 0, "write": func 2, "drop_out": func 1 }
    //   core inst 2: instantiate main (module 1, [("env", core inst 1)])
    let mut ci1 = vec![2];
    ci1.extend([0x01, 3]);
    name(&mut ci1, "get_stdout");
    ci1.extend([0x00, 0]);
    name(&mut ci1, "write");
    ci1.extend([0x00, 2]);
    name(&mut ci1, "drop_out");
    ci1.extend([0x00, 1]);
    ci1.extend([0x00, 1, 1]);
    name(&mut ci1, "env");
    ci1.extend([0x12, 1]);
    section(&mut comp, 2, &ci1);

    // Section 6 (alias from main = core inst 2):
    //   core mem 0:  core_export 2 "memory"
    //   core func 3: core_export 2 "cabi_realloc"
    //   core func 4: core_export 2 "run"
    let mut al2 = vec![3];
    al2.extend([0x00, 0x02, 0x01, 2]);
    name(&mut al2, "memory");
    al2.extend([0x00, 0x00, 0x01, 2]);
    name(&mut al2, "cabi_realloc");
    al2.extend([0x00, 0x00, 0x01, 2]);
    name(&mut al2, "run");
    section(&mut comp, 6, &al2);

    // Section 8 (canon):
    //   core func 5: lower comp func 1 (write) with memory=0, realloc=3, utf8
    //   comp func 2: lift core func 4 (run) with memory=0, type 1
    section(&mut comp, 8, &[2, 0x01, 0x00, 1, 3, 0x03, 0, 0x04, 3, 0x00, 0x00, 0x00, 4, 1, 0x03, 0, 1]);

    // Section 2 (core instance):
    //   core inst 3: from_exports { "$imports": table 0, "0": func 5 }
    //   core inst 4: instantiate fixups (module 2, [("", core inst 3)])
    let mut ci2 = vec![2];
    ci2.extend([0x01, 2]);
    name(&mut ci2, "$imports");
    ci2.extend([0x01, 0]);
    name(&mut ci2, "0");
    ci2.extend([0x00, 5]);
    ci2.extend([0x00, 2, 1]);
    name(&mut ci2, "");
    ci2.extend([0x12, 3]);
    section(&mut comp, 2, &ci2);

    // Section 5 (component instance):
    //   comp inst 2: from_exports { "run": comp func 2 }
    let mut cinst = vec![1, 0x01, 1];
    extern_name(&mut cinst, "run");
    cinst.extend([0x01, 2]);
    section(&mut comp, 5, &cinst);

    // Section 11 (export):
    //   export "wasi:cli/run@0.2.0" -> comp inst 2
    let mut cexp = vec![1];
    extern_name(&mut cexp, "wasi:cli/run@0.2.0");
    cexp.extend([0x05, 2, 0x00]);
    section(&mut comp, 11, &cexp);

    comp
}

#[test]
fn synthetic_wasip2_component_with_shim_and_fixups_runs_end_to_end() {
    let bytes = build_synthetic_wasip2_component();
    assert!(is_component(&bytes));
    assert!(!is_component(b"\0asm\x01\0\0\0"));

    // Zero-padding works with module_len for components too.
    let mut padded = bytes.clone();
    padded.extend(vec![0u8; 4096 - padded.len() % 4096]);
    assert_eq!(module_len(&padded), bytes.len());

    let comp = Component::parse(&bytes).expect("valid component");
    assert_eq!(comp.core_modules.len(), 3);
    assert_eq!(comp.imports.len(), 2);
    assert_eq!(comp.exports.len(), 1);

    struct CaptureHost {
        output: Vec<u8>,
        dropped: Vec<u32>,
        realloc_ptr: Option<u32>,
    }

    impl ComponentHost for CaptureHost {
        fn resolve(&mut self, interface: &str, name: &str, _ty: &FuncType) -> Result<u32, &'static str> {
            match (interface, name) {
                ("wasi:cli/stdout@0.2.0", "get-stdout") => Ok(1),
                ("wasi:io/streams@0.2.0", "[method]output-stream.write") => Ok(2),
                ("wasi:io/streams@0.2.0", "[resource-drop]output-stream") => Ok(3),
                _ => Err("unknown"),
            }
        }
        fn call(
            &mut self,
            m: &mut Machine,
            id: u32,
            memory_idx: u32,
            realloc: Option<u32>,
            args: &[u64],
            results: &mut [u64],
        ) -> Result<(), Trap> {
            match id {
                1 => results[0] = 42,
                2 => {
                    assert_eq!(args[0], 42);
                    let data = m.bytes_in(memory_idx, args[1] as u32, args[2] as u32)?;
                    self.output.extend_from_slice(data);
                    // Exercise cabi_realloc passed through canon lower!
                    if let Some(rf) = realloc {
                        struct DummyHost;
                        impl Host for DummyHost {
                            fn call(&mut self, _: &mut Machine, _: u32, _: &[u64], _: &mut [u64]) -> Result<(), Trap> {
                                Err(Trap::Host(99))
                            }
                        }
                        let ptr = m.invoke(&mut DummyHost, rf, &[0, 0, 4, 16])?[0] as u32;
                        self.realloc_ptr = Some(ptr);
                    }
                    m.bytes_mut_in(memory_idx, args[3] as u32, 1)?[0] = 0;
                }
                3 => self.dropped.push(args[0] as u32),
                _ => return Err(Trap::Host(1)),
            }
            Ok(())
        }
    }

    let mut host = CaptureHost { output: Vec::new(), dropped: Vec::new(), realloc_ptr: None };
    let mut inst = ComponentInstance::new(&comp, Limits { memory_pages: 8, ..Limits::default() }, &mut host).expect("instantiate");
    assert!(inst.missing().next().is_none());
    inst.start(&mut host).expect("start");
    let run = inst.find_wasi_run().expect("wasi:cli/run@0.2.0#run exported");
    let res = inst.invoke(&mut host, run, &[]).expect("run ok");
    assert_eq!(res, vec![0]);
    assert_eq!(host.output, b"hello component!");
    assert_eq!(host.dropped, vec![42]);
    assert_eq!(host.realloc_ptr, Some(256));
}

#[test]
fn hostile_malformed_truncated_and_deeply_nested_components_fail_cleanly() {
    // Empty, short, core magic, wrong version/layer -> NotWasm.
    for bad in [&b""[..], b"\0asm", b"\0asm\x01\0\0\0", b"\0asm\x0d\0\x02\0", b"\0asm\x0c\0\x01\0"] {
        assert_eq!(Component::parse(bad).unwrap_err(), Error::NotWasm);
    }

    // Every single prefix truncation of a valid component never panics and non-complete fails.
    let valid = build_synthetic_wasip2_component();
    for n in 0..valid.len() {
        let _ = Component::parse(&valid[..n]);
    }
    assert!(Component::parse(&valid[..valid.len() - 1]).is_err());

    // Deeply nested components: depth 4 succeeds, depth 5 fails with TooBig.
    let make_nested = |depth: usize| -> Vec<u8> {
        let mut cur = b"\0asm\x0d\x00\x01\x00".to_vec();
        for _ in 0..depth {
            let mut outer = b"\0asm\x0d\x00\x01\x00".to_vec();
            section(&mut outer, 4, &cur);
            cur = outer;
        }
        cur
    };
    assert!(Component::parse(&make_nested(4)).is_ok());
    assert!(matches!(Component::parse(&make_nested(5)), Err(Error::TooBig(_))));

    // Unknown section ID (12) -> Malformed.
    let mut bad_sec = b"\0asm\x0d\x00\x01\x00".to_vec();
    section(&mut bad_sec, 12, &[0]);
    assert!(matches!(Component::parse(&bad_sec), Err(Error::Malformed(_))));

    // Section claiming 1 billion items -> Truncated/TooBig without OOM.
    let mut huge_count = b"\0asm\x0d\x00\x01\x00".to_vec();
    section(&mut huge_count, 6, &[0xff, 0xff, 0xff, 0xff, 0x07]);
    assert!(Component::parse(&huge_count).is_err());

    // Multi-core-module component cannot exceed Limits::memory_pages in sum!
    let mut core_mem2 = b"\0asm\x01\0\0\0".to_vec();
    section(&mut core_mem2, 5, &[1, 0x00, 3]); // 3 pages min
    let mut comp = b"\0asm\x0d\x00\x01\x00".to_vec();
    section(&mut comp, 1, &core_mem2); // core module 0 (3 pages)
    section(&mut comp, 1, &core_mem2); // core module 1 (3 pages)
    section(&mut comp, 2, &[2, 0x00, 0, 0, 0x00, 1, 0]); // instantiate both -> 6 pages total
    let parsed = Component::parse(&comp).expect("valid component");

    struct EmptyHost;
    impl ComponentHost for EmptyHost {
        fn resolve(&mut self, _: &str, _: &str, _: &FuncType) -> Result<u32, &'static str> {
            Err("none")
        }
        fn call(&mut self, _: &mut Machine, _: u32, _: u32, _: Option<u32>, _: &[u64], _: &mut [u64]) -> Result<(), Trap> {
            Err(Trap::Host(1))
        }
    }
    assert!(matches!(
        ComponentInstance::new(&parsed, Limits { memory_pages: 5, ..Limits::default() }, &mut EmptyHost),
        Err(Error::TooBig(_))
    ));
    assert!(ComponentInstance::new(&parsed, Limits { memory_pages: 6, ..Limits::default() }, &mut EmptyHost).is_ok());
}
