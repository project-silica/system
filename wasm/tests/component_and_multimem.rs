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
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    let mut tys = vec![3];
    tys.extend([0x60, 2, 0x7f, 0x7f, 0]);
    tys.extend([0x60, 1, 0x7f, 1, 0x7f]);
    tys.extend([0x60, 0, 1, 0x7f]);
    section(&mut w, 1, &tys);

    section(&mut w, 3, &[7, 0, 1, 2, 2, 1, 1, 2]);
    section(&mut w, 5, &[2, 0x00, 1, 0x00, 1]);

    let mut exp = vec![7];
    for (idx, ename) in [(0u8, "store1"), (1, "load1"), (2, "size0"), (3, "size1"), (4, "grow0"), (5, "grow1"), (6, "bulk")] {
        name(&mut exp, ename);
        exp.extend([0, idx]);
    }
    section(&mut w, 7, &exp);
    section(&mut w, 12, &[2]);

    let mut code = vec![7];
    let b0 = [0, 0x20, 0, 0x20, 1, 0x36, 0x42, 1, 0, 0x0b];
    let b1 = [0, 0x20, 0, 0x28, 0x42, 1, 0, 0x0b];
    let b2 = [0, 0x3f, 0, 0x0b];
    let b3 = [0, 0x3f, 1, 0x0b];
    let b4 = [0, 0x20, 0, 0x40, 0, 0x0b];
    let b5 = [0, 0x20, 0, 0x40, 1, 0x0b];
    let b6 = [
        0, 0x41, 32, 0x41, 0x35, 0x41, 4, 0xfc, 11, 1, 0x41, 48, 0x41, 0, 0x41, 4, 0xfc, 8, 0, 1, 0x41, 8, 0x41, 48, 0x41, 4, 0xfc, 10, 0,
        1, 0x41, 0, 0x28, 2, 8, 0x0b,
    ];
    for body in [&b0[..], &b1[..], &b2[..], &b3[..], &b4[..], &b5[..], &b6[..]] {
        leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(body);
    }
    section(&mut w, 10, &code);

    let mut data = vec![2];
    data.extend([1, 4, b'A', b'B', b'C', b'D']);
    data.extend([2, 1, 0x41, 16, 0x0b, 2, b'X', b'Y']);
    section(&mut w, 11, &data);

    let module = Arc::new(Module::parse(&w).expect("valid multi-memory module"));
    assert_eq!(module.memories.len(), 2);

    assert!(matches!(Machine::new(module.clone(), Limits { memory_pages: 1, ..Limits::default() }), Err(Error::TooBig(_))));

    let mut m = Machine::new(module.clone(), Limits { memory_pages: 4, ..Limits::default() }).unwrap();
    m.start(&mut NoHost).unwrap();

    assert_eq!(m.bytes_in(1, 16, 2).unwrap(), b"XY");
    assert_eq!(m.bytes_in(0, 16, 2).unwrap(), &[0, 0]);

    let store1 = module.export_func("store1").unwrap();
    let load1 = module.export_func("load1").unwrap();
    m.invoke(&mut NoHost, store1, &[100, 0x1234_5678]).unwrap();
    assert_eq!(m.invoke(&mut NoHost, load1, &[100]).unwrap(), vec![0x1234_5678]);
    assert_eq!(m.read_u32(100).unwrap(), 0);

    let bulk = module.export_func("bulk").unwrap();
    assert_eq!(m.invoke(&mut NoHost, bulk, &[]).unwrap(), vec![u32::from_le_bytes(*b"ABCD") as u64]);
    assert_eq!(m.bytes_in(1, 32, 4).unwrap(), &[0x35; 4]);
    assert_eq!(m.bytes_in(0, 8, 4).unwrap(), b"ABCD");

    let grow0 = module.export_func("grow0").unwrap();
    let grow1 = module.export_func("grow1").unwrap();
    let size0 = module.export_func("size0").unwrap();
    let size1 = module.export_func("size1").unwrap();
    assert_eq!(m.invoke(&mut NoHost, grow0, &[1]).unwrap(), vec![1]);
    assert_eq!(m.invoke(&mut NoHost, grow1, &[2]).unwrap(), vec![u32::MAX as u64]);
    assert_eq!(m.invoke(&mut NoHost, grow1, &[1]).unwrap(), vec![1]);
    assert_eq!(m.invoke(&mut NoHost, grow0, &[1]).unwrap(), vec![u32::MAX as u64]);
    assert_eq!(m.invoke(&mut NoHost, size0, &[]).unwrap(), vec![2]);
    assert_eq!(m.invoke(&mut NoHost, size1, &[]).unwrap(), vec![2]);
    assert_eq!(m.total_memory_pages(), 4);
}

#[test]
fn invalid_multi_memory_encodings_rejected() {
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    section(&mut w, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut w, 3, &[1, 0]);
    section(&mut w, 5, &[1, 0x00, 1]);
    section(&mut w, 10, &[1, 8, 0, 0x41, 0, 0x28, 0x42, 1, 0, 0x0b]);
    assert!(matches!(Module::parse(&w), Err(Error::Invalid("unknown memory"))));

    let mut w2 = b"\0asm\x01\0\0\0".to_vec();
    section(&mut w2, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut w2, 3, &[1, 0]);
    section(&mut w2, 5, &[1, 0x00, 1]);
    section(&mut w2, 10, &[1, 8, 0, 0x41, 0, 0x28, 0x80, 0x01, 0, 0x0b]);
    assert!(Module::parse(&w2).is_err());
}

fn build_synthetic_wasip2_component() -> Vec<u8> {
    let mut comp = b"\0asm\x0d\x00\x01\x00".to_vec();

    let mut ty_sec = vec![2];
    ty_sec.extend([0x42, 0]);
    ty_sec.extend([0x40, 0, 0x01, 0]);
    section(&mut comp, 7, &ty_sec);

    let mut imp_sec = vec![2];
    extern_name(&mut imp_sec, "wasi:cli/stdout@0.2.0");
    imp_sec.extend([0x05, 0]);
    extern_name(&mut imp_sec, "wasi:io/streams@0.2.0");
    imp_sec.extend([0x05, 0]);
    section(&mut comp, 10, &imp_sec);

    let mut al0 = vec![3];
    al0.extend([0x01, 0x00, 0]);
    name(&mut al0, "get-stdout");
    al0.extend([0x01, 0x00, 1]);
    name(&mut al0, "[method]output-stream.write");
    al0.extend([0x03, 0x00, 1]);
    name(&mut al0, "output-stream");
    section(&mut comp, 6, &al0);

    section(&mut comp, 8, &[2, 0x01, 0x00, 0, 0, 0x03, 2]);

    let mut shim = b"\0asm\x01\0\0\0".to_vec();
    section(&mut shim, 1, &[1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
    section(&mut shim, 3, &[1, 0]);
    section(&mut shim, 4, &[1, 0x70, 0x00, 1]);
    let mut shim_exp = vec![2];
    name(&mut shim_exp, "$imports");
    shim_exp.extend([1, 0]);
    name(&mut shim_exp, "0");
    shim_exp.extend([0, 0]);
    section(&mut shim, 7, &shim_exp);
    section(&mut shim, 10, &[1, 15, 0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x41, 0, 0x11, 0, 0, 0x0b]);
    section(&mut comp, 1, &shim);

    let mut main = b"\0asm\x01\0\0\0".to_vec();
    let mut mtys = vec![4];
    mtys.extend([0x60, 0, 1, 0x7f]);
    mtys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
    mtys.extend([0x60, 1, 0x7f, 0]);
    mtys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    section(&mut main, 1, &mtys);
    let mut mimp = vec![3];
    for (n, ty) in [("get_stdout", 0u8), ("write", 1), ("drop_out", 2)] {
        name(&mut mimp, "env");
        name(&mut mimp, n);
        mimp.extend([0, ty]);
    }
    section(&mut main, 2, &mimp);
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
    let b_realloc = [0, 0x41, 0x80, 0x02, 0x0b];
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
    section(&mut comp, 1, &main);

    let mut fix = b"\0asm\x01\0\0\0".to_vec();
    section(&mut fix, 1, &[1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
    let mut fimp = vec![2];
    name(&mut fimp, "");
    name(&mut fimp, "$imports");
    fimp.extend([1, 0x70, 0x00, 1]);
    name(&mut fimp, "");
    name(&mut fimp, "0");
    fimp.extend([0, 0]);
    section(&mut fix, 2, &fimp);
    section(&mut fix, 9, &[1, 0, 0x41, 0, 0x0b, 1, 0]);
    section(&mut comp, 1, &fix);

    section(&mut comp, 2, &[1, 0x00, 0, 0]);

    let mut al1 = vec![2];
    al1.extend([0x00, 0x01, 0x01, 0]);
    name(&mut al1, "$imports");
    al1.extend([0x00, 0x00, 0x01, 0]);
    name(&mut al1, "0");
    section(&mut comp, 6, &al1);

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

    let mut al2 = vec![3];
    al2.extend([0x00, 0x02, 0x01, 2]);
    name(&mut al2, "memory");
    al2.extend([0x00, 0x00, 0x01, 2]);
    name(&mut al2, "cabi_realloc");
    al2.extend([0x00, 0x00, 0x01, 2]);
    name(&mut al2, "run");
    section(&mut comp, 6, &al2);

    section(&mut comp, 8, &[2, 0x01, 0x00, 1, 3, 0x03, 0, 0x04, 3, 0x00, 0x00, 0x00, 4, 1, 0x03, 0, 1]);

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

    let mut cinst = vec![1, 0x01, 1];
    extern_name(&mut cinst, "run");
    cinst.extend([0x01, 2]);
    section(&mut comp, 5, &cinst);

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
    for bad in [&b""[..], b"\0asm", b"\0asm\x01\0\0\0", b"\0asm\x0d\0\x02\0", b"\0asm\x0c\0\x01\0"] {
        assert_eq!(Component::parse(bad).unwrap_err(), Error::NotWasm);
    }

    let valid = build_synthetic_wasip2_component();
    for n in 0..valid.len() {
        let _ = Component::parse(&valid[..n]);
    }
    assert!(Component::parse(&valid[..valid.len() - 1]).is_err());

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

    let mut bad_sec = b"\0asm\x0d\x00\x01\x00".to_vec();
    section(&mut bad_sec, 12, &[0]);
    assert!(matches!(Component::parse(&bad_sec), Err(Error::Malformed(_))));

    let mut huge_count = b"\0asm\x0d\x00\x01\x00".to_vec();
    section(&mut huge_count, 6, &[0xff, 0xff, 0xff, 0xff, 0x07]);
    assert!(Component::parse(&huge_count).is_err());

    let mut core_mem2 = b"\0asm\x01\0\0\0".to_vec();
    section(&mut core_mem2, 5, &[1, 0x00, 3]);
    let mut comp = b"\0asm\x0d\x00\x01\x00".to_vec();
    section(&mut comp, 1, &core_mem2);
    section(&mut comp, 1, &core_mem2);
    section(&mut comp, 2, &[2, 0x00, 0, 0, 0x00, 1, 0]);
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
