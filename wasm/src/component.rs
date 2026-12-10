//! WebAssembly Component Model binary parser and runtime instantiator.
//!
//! Supports WASI 0.2 (`wasm32-wasip2` / `wasm-tools component new`) components:
//! - Total, zero-panic binary decoder covering sections 0..=11 with bounded
//!   section counts, item counts, type recursion depth, and component nesting
//!   depth (`<= 4`).
//! - Component instantiator that links embedded core modules (main module,
//!   `wit-component` shim/fixups modules, and optional adapters) with
//!   host-resolved WASI imports, shared memory limits, `canon lower`,
//!   `canon lift`, `canon resource.drop`, and `cabi_realloc`.

use crate::exec::EXTERN_FUNC_BIT;
use crate::module::{Const, ExternKind, MOST, Mode, Module};
use crate::read::Reader;
use crate::{Error, FuncType, Host, Limits, Machine, Trap};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Maximum nested component depth (section 4).
pub const MAX_NESTING_DEPTH: usize = 4;
/// Maximum sections allowed in a single component binary.
const MAX_SECTIONS: usize = 4096;
/// Maximum recursive type nesting depth inside section 7.
const MAX_TYPE_DEPTH: usize = 32;
/// Maximum nested cross-instance calls inside a component.
const MAX_CALL_DEPTH: usize = 32;

/// Returns `true` if `bytes` begins with the WebAssembly Component Model
/// header (`\0asm` + version `0x0d 0x00` + layer `0x01 0x00`).
pub fn is_component(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == b"\0asm\x0d\x00\x01\x00"
}

/// Core sort tags used in component sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreSort {
    Func,
    Table,
    Memory,
    Global,
    Type,
    Module,
    Instance,
}

/// Component sort tags used in alias, instance, and export sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    Core(CoreSort),
    Func,
    Value,
    Type,
    Component,
    Instance,
}

/// A core instance expression (section 2).
#[derive(Clone, Debug)]
pub enum CoreInstanceExpr {
    Instantiate { module: u32, args: Vec<(String, u32)> },
    FromExports(Vec<(String, CoreSort, u32)>),
}

/// A component instance expression (section 5).
#[derive(Clone, Debug)]
pub enum ComponentInstanceExpr {
    Instantiate { component: u32, args: Vec<(String, Sort, u32)> },
    FromExports(Vec<(String, Sort, u32)>),
}

/// An alias declaration (section 6).
#[derive(Clone, Debug)]
pub struct Alias {
    pub sort: Sort,
    pub target: AliasTarget,
}

#[derive(Clone, Debug)]
pub enum AliasTarget {
    Export { instance: u32, name: String },
    CoreExport { instance: u32, name: String },
    Outer { count: u32, index: u32 },
}

/// Canonical ABI options on `canon lift` / `canon lower`.
#[derive(Clone, Debug, Default)]
pub struct CanonOpts {
    pub memory: Option<u32>,
    pub realloc: Option<u32>,
    pub post_return: Option<u32>,
    pub encoding: StringEncoding,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StringEncoding {
    #[default]
    Utf8,
    Utf16,
    Latin1Utf16,
}

/// A canonical definition (section 8).
#[derive(Clone, Debug)]
pub enum Canon {
    Lift { core_func: u32, opts: CanonOpts, ty: u32 },
    Lower { func: u32, opts: CanonOpts },
    ResourceNew(u32),
    ResourceDrop(u32),
    ResourceRep(u32),
}

/// A component start section (section 9).
#[derive(Clone, Debug)]
pub struct ComponentStart {
    pub func: u32,
    pub args: Vec<u32>,
    pub results: u32,
}

/// Kind of a component import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternDesc {
    CoreModule(u32),
    Func(u32),
    Value,
    Type,
    Component(u32),
    Instance(u32),
}

/// A component import (section 10).
#[derive(Clone, Debug)]
pub struct ComponentImport {
    pub name: String,
    pub desc: ExternDesc,
}

/// A component export (section 11).
#[derive(Clone, Debug)]
pub struct ComponentExport {
    pub name: String,
    pub sort: Sort,
    pub index: u32,
}

/// Ordered items recorded during parsing so instantiation replays sections
/// in exact declaration order.
#[derive(Clone, Debug)]
enum Item {
    CoreModule(usize),
    CoreInstance(CoreInstanceExpr),
    Component(usize),
    ComponentInstance(ComponentInstanceExpr),
    Alias(Alias),
    Type,
    Canon(Canon),
    Start(ComponentStart),
    Import(usize),
    Export(usize),
}

/// A parsed WebAssembly Component Model binary.
#[derive(Clone, Debug, Default)]
pub struct Component {
    pub core_modules: Vec<Arc<Module>>,
    pub components: Vec<Arc<Component>>,
    pub imports: Vec<ComponentImport>,
    pub exports: Vec<ComponentExport>,
    items: Vec<Item>,
}

impl Component {
    /// Parse and structurally validate a Component Model binary.
    pub fn parse(bytes: &[u8]) -> Result<Component, Error> {
        parse_component(bytes, 0)
    }
}

fn parse_component(bytes: &[u8], depth: usize) -> Result<Component, Error> {
    if depth > MAX_NESTING_DEPTH {
        return Err(Error::TooBig("component nesting depth"));
    }
    let mut r = Reader::new(bytes);
    if r.take(4).map_err(|_| Error::NotWasm)? != b"\0asm" || r.take(4).map_err(|_| Error::NotWasm)? != [0x0d, 0x00, 0x01, 0x00] {
        return Err(Error::NotWasm);
    }
    let mut c = Component::default();
    let mut sections = 0usize;
    while !r.done() {
        sections += 1;
        if sections > MAX_SECTIONS {
            return Err(Error::TooBig("too many component sections"));
        }
        let id = r.byte()?;
        let len = r.u32()? as usize;
        let body = r.take(len)?;
        match id {
            0 => {
                // Custom section: validate its UTF-8 name, skip payload.
                let mut s = Reader::new(body);
                s.name()?;
            }
            1 => {
                // Core module: embedded core `.wasm`.
                let m = Arc::new(Module::parse(body)?);
                let idx = c.core_modules.len();
                c.core_modules.push(m);
                c.items.push(Item::CoreModule(idx));
            }
            2 => {
                // Core instance section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    let expr = match s.byte()? {
                        0x00 => {
                            let module = s.u32()?;
                            let n = count(&mut s)?;
                            let mut args = Vec::with_capacity(n.min(64));
                            for _ in 0..n {
                                let name = s.name()?.to_string();
                                if s.byte()? != 0x12 {
                                    return Err(Error::Malformed("core instantiate arg sort"));
                                }
                                let inst = s.u32()?;
                                args.push((name, inst));
                            }
                            CoreInstanceExpr::Instantiate { module, args }
                        }
                        0x01 => {
                            let n = count(&mut s)?;
                            let mut exps = Vec::with_capacity(n.min(64));
                            for _ in 0..n {
                                let name = s.name()?.to_string();
                                let sort = read_core_sort(&mut s)?;
                                let idx = s.u32()?;
                                exps.push((name, sort, idx));
                            }
                            CoreInstanceExpr::FromExports(exps)
                        }
                        _ => return Err(Error::Malformed("core instance expr")),
                    };
                    c.items.push(Item::CoreInstance(expr));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            3 => {
                // Core type section: skipped safely (bounds already checked by r.take).
            }
            4 => {
                // Nested component (bounded depth <= MAX_NESTING_DEPTH).
                let nested = Arc::new(parse_component(body, depth + 1)?);
                let idx = c.components.len();
                c.components.push(nested);
                c.items.push(Item::Component(idx));
            }
            5 => {
                // Component instance section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    let expr = match s.byte()? {
                        0x00 => {
                            let component = s.u32()?;
                            let n = count(&mut s)?;
                            let mut args = Vec::with_capacity(n.min(64));
                            for _ in 0..n {
                                let name = s.name()?.to_string();
                                let sort = read_sort(&mut s)?;
                                let idx = s.u32()?;
                                args.push((name, sort, idx));
                            }
                            ComponentInstanceExpr::Instantiate { component, args }
                        }
                        0x01 => {
                            let n = count(&mut s)?;
                            let mut exps = Vec::with_capacity(n.min(64));
                            for _ in 0..n {
                                let name = read_extern_name(&mut s)?;
                                let sort = read_sort(&mut s)?;
                                let idx = s.u32()?;
                                exps.push((name, sort, idx));
                            }
                            ComponentInstanceExpr::FromExports(exps)
                        }
                        _ => return Err(Error::Malformed("component instance expr")),
                    };
                    c.items.push(Item::ComponentInstance(expr));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            6 => {
                // Alias section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    let alias = read_alias(&mut s)?;
                    c.items.push(Item::Alias(alias));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            7 => {
                // Component type section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    skip_deftype(&mut s, 0)?;
                    c.items.push(Item::Type);
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            8 => {
                // Canon section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    let canon = match s.byte()? {
                        0x00 => {
                            if s.byte()? != 0x00 {
                                return Err(Error::Malformed("canon lift kind"));
                            }
                            let core_func = s.u32()?;
                            let opts = read_canon_opts(&mut s)?;
                            let ty = s.u32()?;
                            Canon::Lift { core_func, opts, ty }
                        }
                        0x01 => {
                            if s.byte()? != 0x00 {
                                return Err(Error::Malformed("canon lower kind"));
                            }
                            let func = s.u32()?;
                            let opts = read_canon_opts(&mut s)?;
                            Canon::Lower { func, opts }
                        }
                        0x02 => Canon::ResourceNew(s.u32()?),
                        0x03 => Canon::ResourceDrop(s.u32()?),
                        0x04 => Canon::ResourceRep(s.u32()?),
                        _ => return Err(Error::Malformed("canon kind")),
                    };
                    c.items.push(Item::Canon(canon));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            9 => {
                // Start section.
                let mut s = Reader::new(body);
                let func = s.u32()?;
                let n = count(&mut s)?;
                let mut args = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    args.push(s.u32()?);
                }
                let results = s.u32()?;
                if results as usize > MOST {
                    return Err(Error::TooBig("start results"));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
                c.items.push(Item::Start(ComponentStart { func, args, results }));
            }
            10 => {
                // Import section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    let name = read_extern_name(&mut s)?;
                    let desc = read_extern_desc(&mut s, 0)?;
                    let idx = c.imports.len();
                    c.imports.push(ComponentImport { name, desc });
                    c.items.push(Item::Import(idx));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            11 => {
                // Export section.
                let mut s = Reader::new(body);
                for _ in 0..count(&mut s)? {
                    let name = read_extern_name(&mut s)?;
                    let sort = read_sort(&mut s)?;
                    let index = s.u32()?;
                    match s.byte()? {
                        0x00 => {}
                        0x01 => {
                            let _ = read_extern_desc(&mut s, 0)?;
                        }
                        _ => return Err(Error::Malformed("export extern desc")),
                    }
                    let idx = c.exports.len();
                    c.exports.push(ComponentExport { name, sort, index });
                    c.items.push(Item::Export(idx));
                }
                if !s.done() {
                    return Err(Error::Malformed("component section size mismatch"));
                }
            }
            _ => return Err(Error::Malformed("unknown component section")),
        }
    }
    Ok(c)
}

fn count(s: &mut Reader) -> Result<usize, Error> {
    let n = s.u32()? as usize;
    if n > s.bytes.len().saturating_sub(s.at) || n > MOST {
        return Err(if n > MOST { Error::TooBig("count") } else { Error::Truncated });
    }
    Ok(n)
}

fn read_core_sort(s: &mut Reader) -> Result<CoreSort, Error> {
    Ok(match s.byte()? {
        0x00 => CoreSort::Func,
        0x01 => CoreSort::Table,
        0x02 => CoreSort::Memory,
        0x03 => CoreSort::Global,
        0x10 => CoreSort::Type,
        0x11 => CoreSort::Module,
        0x12 => CoreSort::Instance,
        _ => return Err(Error::Malformed("core sort")),
    })
}

fn read_sort(s: &mut Reader) -> Result<Sort, Error> {
    Ok(match s.byte()? {
        0x00 => Sort::Core(read_core_sort(s)?),
        0x01 => Sort::Func,
        0x02 => Sort::Value,
        0x03 => Sort::Type,
        0x04 => Sort::Component,
        0x05 => Sort::Instance,
        _ => return Err(Error::Malformed("component sort")),
    })
}

fn read_extern_name(s: &mut Reader) -> Result<String, Error> {
    match s.byte()? {
        0x00 | 0x01 => Ok(s.name()?.to_string()),
        _ => Err(Error::Malformed("component extern name")),
    }
}

fn read_alias(s: &mut Reader) -> Result<Alias, Error> {
    let sort = read_sort(s)?;
    let target = match s.byte()? {
        0x00 => AliasTarget::Export { instance: s.u32()?, name: s.name()?.to_string() },
        0x01 => AliasTarget::CoreExport { instance: s.u32()?, name: s.name()?.to_string() },
        0x02 => AliasTarget::Outer { count: s.u32()?, index: s.u32()? },
        _ => return Err(Error::Malformed("alias target")),
    };
    Ok(Alias { sort, target })
}

fn read_canon_opts(s: &mut Reader) -> Result<CanonOpts, Error> {
    let mut opts = CanonOpts::default();
    for _ in 0..count(s)? {
        match s.byte()? {
            0x00 => opts.encoding = StringEncoding::Utf8,
            0x01 => opts.encoding = StringEncoding::Utf16,
            0x02 => opts.encoding = StringEncoding::Latin1Utf16,
            0x03 => opts.memory = Some(s.u32()?),
            0x04 => opts.realloc = Some(s.u32()?),
            0x05 => opts.post_return = Some(s.u32()?),
            0x06 => {} // async flag
            0x07 => {
                let _ = s.u32()?; // callback func
            }
            _ => return Err(Error::Malformed("canon option")),
        }
    }
    Ok(opts)
}

fn read_extern_desc(s: &mut Reader, depth: usize) -> Result<ExternDesc, Error> {
    if depth > MAX_TYPE_DEPTH {
        return Err(Error::TooBig("type nesting depth"));
    }
    Ok(match s.byte()? {
        0x00 => match s.byte()? {
            0x11 => ExternDesc::CoreModule(s.u32()?),
            _ => return Err(Error::Malformed("core extern desc")),
        },
        0x01 => ExternDesc::Func(s.u32()?),
        0x02 => {
            match s.byte()? {
                0x00 => {
                    let _ = s.u32()?;
                }
                0x01 => skip_valtype(s)?,
                _ => return Err(Error::Malformed("value bound")),
            }
            ExternDesc::Value
        }
        0x03 => {
            match s.byte()? {
                0x00 => {
                    let _ = s.u32()?;
                }
                0x01 => {} // sub resource
                _ => return Err(Error::Malformed("type bound")),
            }
            ExternDesc::Type
        }
        0x04 => ExternDesc::Component(s.u32()?),
        0x05 => ExternDesc::Instance(s.u32()?),
        _ => return Err(Error::Malformed("extern desc")),
    })
}

fn skip_valtype(s: &mut Reader) -> Result<(), Error> {
    let v = s.s33()?;
    if v >= 0 {
        return Ok(()); // type index
    }
    // Primitive component valtypes: -1 (0x7f bool) .. -13 (0x73 string), -28 (0x64 error-context).
    let b = (v & 0x7f) as u8;
    match b {
        0x73..=0x7f | 0x64 => Ok(()),
        _ => Err(Error::Malformed("component valtype")),
    }
}

fn skip_core_limits(s: &mut Reader) -> Result<(), Error> {
    match s.byte()? {
        0x00 | 0x04 => {
            let _ = s.u32()?;
        }
        0x01 | 0x02 | 0x03 | 0x05 | 0x06 | 0x07 => {
            let _ = s.u32()?;
            let _ = s.u32()?;
        }
        _ => return Err(Error::Malformed("core limits in type")),
    }
    Ok(())
}

fn skip_core_externdesc(s: &mut Reader) -> Result<(), Error> {
    match s.byte()? {
        0x00 => {
            let _ = s.u32()?;
        }
        0x01 => {
            let _ = s.valtype()?;
            skip_core_limits(s)?;
        }
        0x02 => skip_core_limits(s)?,
        0x03 => {
            let _ = s.valtype()?;
            let m = s.byte()?;
            if m > 1 {
                return Err(Error::Malformed("core global mutability"));
            }
        }
        _ => return Err(Error::Malformed("core extern desc")),
    }
    Ok(())
}

fn skip_core_deftype(s: &mut Reader, depth: usize) -> Result<(), Error> {
    if depth > MAX_TYPE_DEPTH {
        return Err(Error::TooBig("core type nesting depth"));
    }
    match s.byte()? {
        0x60 => {
            for _ in 0..count(s)? {
                let _ = s.valtype()?;
            }
            for _ in 0..count(s)? {
                let _ = s.valtype()?;
            }
        }
        0x50 => {
            for _ in 0..count(s)? {
                match s.byte()? {
                    0x00 => {
                        let _ = s.name()?;
                        let _ = s.name()?;
                        skip_core_externdesc(s)?;
                    }
                    0x01 => skip_core_deftype(s, depth + 1)?,
                    0x02 => {
                        let _ = read_alias(s)?;
                    }
                    0x03 => {
                        let _ = s.name()?;
                        skip_core_externdesc(s)?;
                    }
                    _ => return Err(Error::Malformed("core module decl")),
                }
            }
        }
        _ => return Err(Error::Malformed("core deftype")),
    }
    Ok(())
}

fn skip_deftype(s: &mut Reader, depth: usize) -> Result<(), Error> {
    if depth > MAX_TYPE_DEPTH {
        return Err(Error::TooBig("type nesting depth"));
    }
    match s.byte()? {
        // Primitive valtypes.
        0x73..=0x7f | 0x64 => {}
        // Record: vec((label, valtype))
        0x72 => {
            for _ in 0..count(s)? {
                let _ = s.name()?;
                skip_valtype(s)?;
            }
        }
        // Variant: vec((label, opt(valtype), opt(u32)))
        0x71 => {
            for _ in 0..count(s)? {
                let _ = s.name()?;
                match s.byte()? {
                    0x00 => {}
                    0x01 => skip_valtype(s)?,
                    _ => return Err(Error::Malformed("variant payload")),
                }
                match s.byte()? {
                    0x00 => {}
                    0x01 => {
                        let _ = s.u32()?;
                    }
                    _ => return Err(Error::Malformed("variant refines")),
                }
            }
        }
        // List(valtype)
        0x70 => skip_valtype(s)?,
        // Tuple: vec(valtype)
        0x6f => {
            for _ in 0..count(s)? {
                skip_valtype(s)?;
            }
        }
        // Flags / Enum: vec(label)
        0x6e | 0x6d => {
            for _ in 0..count(s)? {
                let _ = s.name()?;
            }
        }
        // Option(valtype)
        0x6b => skip_valtype(s)?,
        // Result(opt(valtype), opt(valtype))
        0x6a => {
            for _ in 0..2 {
                match s.byte()? {
                    0x00 => {}
                    0x01 => skip_valtype(s)?,
                    _ => return Err(Error::Malformed("result type")),
                }
            }
        }
        // Own / Borrow (typeidx)
        0x69 | 0x68 => {
            let _ = s.u32()?;
        }
        // Fixed-size list / future / stream (draft extensions)
        0x67 => {
            skip_valtype(s)?;
            let _ = s.u32()?;
        }
        0x65 | 0x66 => match s.byte()? {
            0x00 => {}
            0x01 => skip_valtype(s)?,
            _ => return Err(Error::Malformed("stream/future type")),
        },
        // Func type
        0x40 => {
            for _ in 0..count(s)? {
                let _ = s.name()?;
                skip_valtype(s)?;
            }
            match s.byte()? {
                0x00 => skip_valtype(s)?,
                0x01 => {
                    for _ in 0..count(s)? {
                        let _ = s.name()?;
                        skip_valtype(s)?;
                    }
                }
                _ => return Err(Error::Malformed("func result list")),
            }
        }
        // Component type
        0x41 => {
            for _ in 0..count(s)? {
                match s.byte()? {
                    0x00 => skip_core_deftype(s, depth + 1)?,
                    0x01 => skip_deftype(s, depth + 1)?,
                    0x02 => {
                        let _ = read_alias(s)?;
                    }
                    0x03 => {
                        let _ = read_extern_name(s)?;
                        let _ = read_extern_desc(s, depth + 1)?;
                    }
                    0x04 => {
                        let _ = read_extern_name(s)?;
                        let _ = read_extern_desc(s, depth + 1)?;
                    }
                    _ => return Err(Error::Malformed("component decl")),
                }
            }
        }
        // Instance type
        0x42 => {
            for _ in 0..count(s)? {
                match s.byte()? {
                    0x00 => skip_core_deftype(s, depth + 1)?,
                    0x01 => skip_deftype(s, depth + 1)?,
                    0x02 => {
                        let _ = read_alias(s)?;
                    }
                    0x04 => {
                        let _ = read_extern_name(s)?;
                        let _ = read_extern_desc(s, depth + 1)?;
                    }
                    _ => return Err(Error::Malformed("instance decl")),
                }
            }
        }
        // Resource type
        0x3f => {
            if s.byte()? != 0x7f {
                return Err(Error::Malformed("resource rep"));
            }
            match s.byte()? {
                0x00 => {}
                0x01 => {
                    let _ = s.u32()?;
                }
                _ => return Err(Error::Malformed("resource dtor")),
            }
        }
        _ => return Err(Error::Malformed("component deftype")),
    }
    Ok(())
}

/// Host interface for resolving and invoking WASI 0.2 component imports.
pub trait ComponentHost {
    /// Resolve an imported function `(interface, name)` whose lowered core
    /// WebAssembly signature is `ty` into a host function ID, or return why
    /// it is unsupported.
    fn resolve(&mut self, interface: &str, name: &str, ty: &FuncType) -> Result<u32, &'static str>;

    /// Invoke host function `id` against `m` (the core `Machine` owning the
    /// canonical ABI linear memory `memory_idx` and `realloc` export).
    fn call(
        &mut self,
        m: &mut Machine,
        id: u32,
        memory_idx: u32,
        realloc: Option<u32>,
        args: &[u64],
        results: &mut [u64],
    ) -> Result<(), Trap>;

    /// Called when the component invokes an unresolved import.
    fn missing_call(&mut self, _interface: &str, _name: &str) -> Trap {
        Trap::Host(1)
    }
}

#[derive(Clone, Debug)]
enum CoreFuncRef {
    Defined {
        inst: usize,
        func: u32,
    },
    Host {
        interface: String,
        name: String,
        memory: Option<(usize, u32)>,
        realloc: Option<(usize, u32)>,
    },
    /// Guest resource.new / resource.rep (identity i32 -> i32).
    Identity,
    /// Guest resource.drop on a local resource (no-op i32 -> ()).
    NoopDrop,
}

#[derive(Clone, Debug)]
enum ResolvedCall {
    Defined { inst: usize, func: u32 },
    Host { id: u32, memory: Option<(usize, u32)>, realloc: Option<(usize, u32)> },
    Missing { interface: String, name: String },
    Identity,
    NoopDrop,
}

#[derive(Clone, Debug)]
enum CoreExtern {
    Func(CoreFuncRef),
    Table { inst: usize, table: u32 },
    Memory { inst: usize, mem: u32 },
    Global { inst: usize, global: u32 },
}

#[derive(Clone, Debug)]
enum CoreInstVal {
    Module(usize),
    Bag(BTreeMap<String, CoreExtern>),
}

#[derive(Clone, Debug)]
enum CompFuncVal {
    Host { interface: String, name: String },
    Lifted { core_func: CoreFuncRef, post_return: Option<CoreFuncRef> },
}

#[derive(Clone, Debug)]
enum CompTypeVal {
    HostResource { interface: String, name: String },
    Local,
}

#[derive(Clone, Debug)]
enum CompExtern {
    Func(CompFuncVal),
    Instance(CompInstVal),
    Type(CompTypeVal),
    Other,
}

#[derive(Clone, Debug)]
enum CompInstVal {
    HostInterface(String),
    Exports(BTreeMap<String, CompExtern>),
}

struct CoreMachine {
    machine: Machine,
    func_links: Vec<ResolvedCall>,
    table_links: Vec<(usize, u32)>,
    mem_links: Vec<(usize, u32)>,
    started: bool,
}

struct ExternTableEntry {
    target: ResolvedCall,
    ty: FuncType,
}

/// An instantiated WebAssembly Component ready to run.
pub struct ComponentInstance {
    machines: Vec<Option<CoreMachine>>,
    extern_table_funcs: Vec<ExternTableEntry>,
    lifted_funcs: Vec<(CoreFuncRef, Option<CoreFuncRef>)>,
    exports: BTreeMap<String, CompExtern>,
    missing: Vec<(String, &'static str)>,
    start_func: Option<u32>,
}

/// Active caller machines currently borrowed on the Rust stack during a
/// cross-instance call (`main -> shim -> host(mem=main)`).
trait ActiveLookup {
    fn get_mut(&mut self, target: usize) -> Option<&mut Machine>;
}

struct NoActive;

impl ActiveLookup for NoActive {
    fn get_mut(&mut self, _target: usize) -> Option<&mut Machine> {
        None
    }
}

struct ActiveNode<'a> {
    idx: usize,
    m: &'a mut Machine,
    prev: &'a mut dyn ActiveLookup,
}

impl ActiveLookup for ActiveNode<'_> {
    fn get_mut(&mut self, target: usize) -> Option<&mut Machine> {
        if self.idx == target { Some(self.m) } else { self.prev.get_mut(target) }
    }
}

struct Bridge<'a> {
    inst_idx: usize,
    machines: &'a mut [Option<CoreMachine>],
    func_links: &'a [ResolvedCall],
    extern_table_funcs: &'a [ExternTableEntry],
    host: &'a mut dyn ComponentHost,
    active: &'a mut dyn ActiveLookup,
    depth: usize,
}

impl Bridge<'_> {
    fn dispatch(&mut self, caller_m: &mut Machine, target: &ResolvedCall, args: &[u64], results: &mut [u64]) -> Result<(), Trap> {
        if self.depth >= MAX_CALL_DEPTH {
            return Err(Trap::StackExhausted);
        }
        match target {
            ResolvedCall::Identity => {
                if let (Some(r), Some(&a)) = (results.first_mut(), args.first()) {
                    *r = a;
                }
                Ok(())
            }
            ResolvedCall::NoopDrop => Ok(()),
            ResolvedCall::Missing { interface, name } => Err(self.host.missing_call(interface, name)),
            ResolvedCall::Host { id, memory, realloc } => {
                let (mem_inst, mem_idx) = memory.unwrap_or((self.inst_idx, 0));
                let realloc_fn = realloc.and_then(|(ri, rf)| if ri == mem_inst { Some(rf) } else { None });
                if mem_inst == self.inst_idx {
                    self.host.call(caller_m, *id, mem_idx, realloc_fn, args, results)
                } else if let Some(cm) = self.machines.get_mut(mem_inst).and_then(Option::as_mut) {
                    self.host.call(&mut cm.machine, *id, mem_idx, realloc_fn, args, results)
                } else if let Some(active_m) = self.active.get_mut(mem_inst) {
                    self.host.call(active_m, *id, mem_idx, realloc_fn, args, results)
                } else {
                    Err(Trap::Host(1))
                }
            }
            ResolvedCall::Defined { inst, func } => {
                let target_inst = *inst;
                if target_inst == self.inst_idx {
                    let mut nested = Bridge {
                        inst_idx: self.inst_idx,
                        machines: self.machines,
                        func_links: self.func_links,
                        extern_table_funcs: self.extern_table_funcs,
                        host: self.host,
                        active: self.active,
                        depth: self.depth + 1,
                    };
                    let out = caller_m.invoke(&mut nested, *func, args)?;
                    if out.len() != results.len() {
                        return Err(Trap::IndirectCallType);
                    }
                    results.copy_from_slice(&out);
                    return Ok(());
                }
                let Some(mut target_cm) = self.machines.get_mut(target_inst).and_then(Option::take) else {
                    return Err(Trap::StackExhausted);
                };
                // Temporarily swap imported memories into the callee if needed.
                let mut swapped_mems: Vec<(usize, usize, u32)> = Vec::new();
                for (slot_i, &(owner_inst, owner_mem)) in target_cm.mem_links.iter().enumerate() {
                    if owner_inst == self.inst_idx {
                        core::mem::swap(&mut target_cm.machine.memories[slot_i], &mut caller_m.memories[owner_mem as usize]);
                        swapped_mems.push((slot_i, owner_inst, owner_mem));
                    } else if let Some(owner_cm) = self.machines.get_mut(owner_inst).and_then(Option::as_mut) {
                        core::mem::swap(&mut target_cm.machine.memories[slot_i], &mut owner_cm.machine.memories[owner_mem as usize]);
                        swapped_mems.push((slot_i, owner_inst, owner_mem));
                    }
                }
                let r = {
                    let mut node = ActiveNode { idx: self.inst_idx, m: caller_m, prev: self.active };
                    let mut nested = Bridge {
                        inst_idx: target_inst,
                        machines: self.machines,
                        func_links: &target_cm.func_links,
                        extern_table_funcs: self.extern_table_funcs,
                        host: self.host,
                        active: &mut node,
                        depth: self.depth + 1,
                    };
                    target_cm.machine.invoke(&mut nested, *func, args)
                };
                // Restore swapped memories.
                for (slot_i, owner_inst, owner_mem) in swapped_mems.into_iter().rev() {
                    if owner_inst == self.inst_idx {
                        core::mem::swap(&mut target_cm.machine.memories[slot_i], &mut caller_m.memories[owner_mem as usize]);
                    } else if let Some(owner_cm) = self.machines.get_mut(owner_inst).and_then(Option::as_mut) {
                        core::mem::swap(&mut target_cm.machine.memories[slot_i], &mut owner_cm.machine.memories[owner_mem as usize]);
                    }
                }
                self.machines[target_inst] = Some(target_cm);
                let out = r?;
                if out.len() != results.len() {
                    return Err(Trap::IndirectCallType);
                }
                results.copy_from_slice(&out);
                Ok(())
            }
        }
    }
}

impl Host for Bridge<'_> {
    fn call(&mut self, m: &mut Machine, import: u32, args: &[u64], results: &mut [u64]) -> Result<(), Trap> {
        let Some(target) = self.func_links.get(import as usize).cloned() else {
            return Err(Trap::Host(1));
        };
        self.dispatch(m, &target, args, results)
    }

    fn call_extern(&mut self, m: &mut Machine, extern_id: u32, ty: &FuncType, args: &[u64], results: &mut [u64]) -> Result<(), Trap> {
        let Some(entry) = self.extern_table_funcs.get(extern_id as usize) else {
            return Err(Trap::IndirectCallType);
        };
        if &entry.ty != ty {
            return Err(Trap::IndirectCallType);
        }
        let target = entry.target.clone();
        self.dispatch(m, &target, args, results)
    }
}

impl ComponentInstance {
    /// Instantiate a parsed [`Component`] within `limits`, resolving WASI
    /// imports against `host`. Memory limits apply across the sum of all
    /// embedded core instances.
    pub fn new(component: &Component, limits: Limits, host: &mut dyn ComponentHost) -> Result<ComponentInstance, Error> {
        let mut core_modules: Vec<Arc<Module>> = Vec::new();
        let mut core_instances: Vec<CoreInstVal> = Vec::new();
        let mut core_funcs: Vec<CoreFuncRef> = Vec::new();
        let mut core_tables: Vec<(usize, u32)> = Vec::new();
        let mut core_memories: Vec<(usize, u32)> = Vec::new();
        let mut core_globals: Vec<(usize, u32)> = Vec::new();

        let mut components: Vec<Arc<Component>> = Vec::new();
        let mut instances: Vec<CompInstVal> = Vec::new();
        let mut funcs: Vec<CompFuncVal> = Vec::new();
        let mut types: Vec<CompTypeVal> = Vec::new();
        let mut values: usize = 0;

        let mut machines: Vec<Option<CoreMachine>> = Vec::new();
        let mut missing: Vec<(String, &'static str)> = Vec::new();
        let mut exports: BTreeMap<String, CompExtern> = BTreeMap::new();
        let mut start_func: Option<u32> = None;
        let mut pages_used: u32 = 0;

        for item in &component.items {
            match item {
                Item::CoreModule(idx) => {
                    core_modules.push(component.core_modules[*idx].clone());
                }
                Item::Component(idx) => {
                    components.push(component.components[*idx].clone());
                }
                Item::Type => {
                    types.push(CompTypeVal::Local);
                }
                Item::Import(idx) => {
                    let imp = &component.imports[*idx];
                    match imp.desc {
                        ExternDesc::Instance(_) => instances.push(CompInstVal::HostInterface(imp.name.clone())),
                        ExternDesc::Func(_) => funcs.push(CompFuncVal::Host { interface: String::new(), name: imp.name.clone() }),
                        ExternDesc::Type => types.push(CompTypeVal::HostResource { interface: String::new(), name: imp.name.clone() }),
                        ExternDesc::CoreModule(_) => return Err(Error::Unsupported("importing a core module")),
                        ExternDesc::Component(_) => return Err(Error::Unsupported("importing a component")),
                        ExternDesc::Value => values += 1,
                    }
                }
                Item::CoreInstance(expr) => match expr {
                    CoreInstanceExpr::FromExports(exps) => {
                        let mut bag = BTreeMap::new();
                        for (name, sort, idx) in exps {
                            let val = match sort {
                                CoreSort::Func => {
                                    CoreExtern::Func(core_funcs.get(*idx as usize).cloned().ok_or(Error::Invalid("unknown core func"))?)
                                }
                                CoreSort::Table => {
                                    let &(inst, table) = core_tables.get(*idx as usize).ok_or(Error::Invalid("unknown core table"))?;
                                    CoreExtern::Table { inst, table }
                                }
                                CoreSort::Memory => {
                                    let &(inst, mem) = core_memories.get(*idx as usize).ok_or(Error::Invalid("unknown core memory"))?;
                                    CoreExtern::Memory { inst, mem }
                                }
                                CoreSort::Global => {
                                    let &(inst, global) = core_globals.get(*idx as usize).ok_or(Error::Invalid("unknown core global"))?;
                                    CoreExtern::Global { inst, global }
                                }
                                _ => return Err(Error::Invalid("unsupported core export sort")),
                            };
                            bag.insert(name.clone(), val);
                        }
                        core_instances.push(CoreInstVal::Bag(bag));
                    }
                    CoreInstanceExpr::Instantiate { module, args } => {
                        let m = core_modules.get(*module as usize).ok_or(Error::Invalid("unknown core module"))?.clone();
                        let mut arg_map: BTreeMap<&str, &CoreInstVal> = BTreeMap::new();
                        for (arg_name, inst_idx) in args {
                            let inst_val = core_instances.get(*inst_idx as usize).ok_or(Error::Invalid("unknown core instance"))?;
                            arg_map.insert(arg_name.as_str(), inst_val);
                        }

                        // Enforce summed memory limit across all core instances in the component.
                        let remaining_pages = limits.memory_pages.saturating_sub(pages_used);
                        let sub_limits = Limits { memory_pages: remaining_pages, ..limits };
                        let mut machine = Machine::new_for_component(m.clone(), sub_limits)?;
                        pages_used = pages_used
                            .checked_add(machine.total_memory_pages())
                            .filter(|&p| p <= limits.memory_pages)
                            .ok_or(Error::TooBig("memory"))?;

                        let resolve_export = |mod_name: &str, exp_name: &str| -> Result<CoreExtern, Error> {
                            let inst = arg_map.get(mod_name).ok_or(Error::Invalid("missing core instantiate argument"))?;
                            match inst {
                                CoreInstVal::Bag(bag) => bag.get(exp_name).cloned().ok_or(Error::Invalid("missing core export")),
                                CoreInstVal::Module(inst_id) => {
                                    let cm = machines[*inst_id].as_ref().ok_or(Error::Invalid("missing core machine"))?;
                                    let exp = cm
                                        .machine
                                        .module
                                        .exports
                                        .iter()
                                        .find(|e| e.name == exp_name)
                                        .ok_or(Error::Invalid("missing core module export"))?;
                                    Ok(match exp.kind {
                                        ExternKind::Func => CoreExtern::Func(CoreFuncRef::Defined { inst: *inst_id, func: exp.index }),
                                        ExternKind::Table => CoreExtern::Table { inst: *inst_id, table: exp.index },
                                        ExternKind::Memory => CoreExtern::Memory { inst: *inst_id, mem: exp.index },
                                        ExternKind::Global => CoreExtern::Global { inst: *inst_id, global: exp.index },
                                    })
                                }
                            }
                        };

                        let mut func_links = Vec::with_capacity(m.imports.len());
                        for (i, imp) in m.imports.iter().enumerate() {
                            let CoreExtern::Func(cf) = resolve_export(&imp.module, &imp.name)? else {
                                return Err(Error::Invalid("core import kind mismatch (expected func)"));
                            };
                            let ty = m.func_type(i as u32);
                            let resolved = resolve_core_func(&cf, ty, host, &mut missing);
                            func_links.push(resolved);
                        }

                        let mut table_links = Vec::with_capacity(m.table_imports.len());
                        for imp in &m.table_imports {
                            let CoreExtern::Table { inst, table } = resolve_export(&imp.module, &imp.name)? else {
                                return Err(Error::Invalid("core import kind mismatch (expected table)"));
                            };
                            table_links.push((inst, table));
                        }

                        let mut mem_links = Vec::with_capacity(m.memory_imports.len());
                        for imp in &m.memory_imports {
                            let CoreExtern::Memory { inst, mem } = resolve_export(&imp.module, &imp.name)? else {
                                return Err(Error::Invalid("core import kind mismatch (expected memory)"));
                            };
                            mem_links.push((inst, mem));
                        }

                        for (i, imp) in m.global_imports.iter().enumerate() {
                            let CoreExtern::Global { inst, global } = resolve_export(&imp.module, &imp.name)? else {
                                return Err(Error::Invalid("core import kind mismatch (expected global)"));
                            };
                            let val = machines[inst]
                                .as_ref()
                                .and_then(|cm| cm.machine.globals.get(global as usize).copied())
                                .ok_or(Error::Invalid("unknown imported global"))?;
                            machine.globals[i] = val;
                        }

                        let inst_id = machines.len();
                        machines.push(Some(CoreMachine { machine, func_links, table_links, mem_links, started: false }));
                        core_instances.push(CoreInstVal::Module(inst_id));
                    }
                },
                Item::ComponentInstance(expr) => match expr {
                    ComponentInstanceExpr::FromExports(exps) => {
                        let mut map = BTreeMap::new();
                        for (name, sort, idx) in exps {
                            let val = lookup_comp_extern(*sort, *idx, &funcs, &instances, &types)?;
                            map.insert(name.clone(), val);
                        }
                        instances.push(CompInstVal::Exports(map));
                    }
                    ComponentInstanceExpr::Instantiate { component: comp_idx, .. } => {
                        if (*comp_idx as usize) >= components.len() {
                            return Err(Error::Invalid("unknown nested component"));
                        }
                        return Err(Error::Unsupported("nested component instantiation"));
                    }
                },
                Item::Alias(alias) => match &alias.target {
                    AliasTarget::CoreExport { instance, name } => {
                        let inst = core_instances.get(*instance as usize).ok_or(Error::Invalid("unknown core instance"))?;
                        let ext = match inst {
                            CoreInstVal::Bag(bag) => bag.get(name).cloned().ok_or(Error::Invalid("unknown core export"))?,
                            CoreInstVal::Module(inst_id) => {
                                let cm = machines[*inst_id].as_ref().ok_or(Error::Invalid("missing core machine"))?;
                                let exp = cm
                                    .machine
                                    .module
                                    .exports
                                    .iter()
                                    .find(|e| e.name == *name)
                                    .ok_or(Error::Invalid("unknown core module export"))?;
                                match exp.kind {
                                    ExternKind::Func => CoreExtern::Func(CoreFuncRef::Defined { inst: *inst_id, func: exp.index }),
                                    ExternKind::Table => CoreExtern::Table { inst: *inst_id, table: exp.index },
                                    ExternKind::Memory => CoreExtern::Memory { inst: *inst_id, mem: exp.index },
                                    ExternKind::Global => CoreExtern::Global { inst: *inst_id, global: exp.index },
                                }
                            }
                        };
                        match (alias.sort, ext) {
                            (Sort::Core(CoreSort::Func), CoreExtern::Func(f)) => core_funcs.push(f),
                            (Sort::Core(CoreSort::Table), CoreExtern::Table { inst, table }) => core_tables.push((inst, table)),
                            (Sort::Core(CoreSort::Memory), CoreExtern::Memory { inst, mem }) => core_memories.push((inst, mem)),
                            (Sort::Core(CoreSort::Global), CoreExtern::Global { inst, global }) => core_globals.push((inst, global)),
                            _ => return Err(Error::Invalid("core alias sort mismatch")),
                        }
                    }
                    AliasTarget::Export { instance, name } => {
                        let inst = instances.get(*instance as usize).ok_or(Error::Invalid("unknown component instance"))?;
                        match inst {
                            CompInstVal::HostInterface(iface) => match alias.sort {
                                Sort::Func => funcs.push(CompFuncVal::Host { interface: iface.clone(), name: name.clone() }),
                                Sort::Type => types.push(CompTypeVal::HostResource { interface: iface.clone(), name: name.clone() }),
                                Sort::Instance => instances.push(CompInstVal::HostInterface(format!("{iface}/{name}"))),
                                Sort::Value => values += 1,
                                _ => return Err(Error::Invalid("unsupported host interface alias sort")),
                            },
                            CompInstVal::Exports(map) => {
                                let ext = map.get(name).cloned().ok_or(Error::Invalid("unknown component export"))?;
                                match (alias.sort, ext) {
                                    (Sort::Func, CompExtern::Func(f)) => funcs.push(f),
                                    (Sort::Instance, CompExtern::Instance(i)) => instances.push(i),
                                    (Sort::Type, CompExtern::Type(t)) => types.push(t),
                                    (Sort::Value, CompExtern::Other) => values += 1,
                                    _ => return Err(Error::Invalid("component alias sort mismatch")),
                                }
                            }
                        }
                    }
                    AliasTarget::Outer { count: ct, index } => {
                        if *ct != 0 {
                            return Err(Error::Unsupported("outer alias past current component"));
                        }
                        match alias.sort {
                            Sort::Type => {
                                let t = types.get(*index as usize).cloned().ok_or(Error::Invalid("unknown outer type"))?;
                                types.push(t);
                            }
                            Sort::Component => {
                                let c = components.get(*index as usize).cloned().ok_or(Error::Invalid("unknown outer component"))?;
                                components.push(c);
                            }
                            Sort::Core(CoreSort::Module) => {
                                let m = core_modules.get(*index as usize).cloned().ok_or(Error::Invalid("unknown outer core module"))?;
                                core_modules.push(m);
                            }
                            _ => return Err(Error::Invalid("unsupported outer alias sort")),
                        }
                    }
                },
                Item::Canon(canon) => match canon {
                    Canon::Lower { func, opts } => {
                        let f = funcs.get(*func as usize).cloned().ok_or(Error::Invalid("unknown component func in canon lower"))?;
                        let memory = match opts.memory {
                            Some(mi) => Some(*core_memories.get(mi as usize).ok_or(Error::Invalid("unknown memory in canon lower"))?),
                            None => None,
                        };
                        let realloc = match opts.realloc {
                            Some(ri) => match core_funcs.get(ri as usize).ok_or(Error::Invalid("unknown realloc in canon lower"))? {
                                CoreFuncRef::Defined { inst, func } => Some((*inst, *func)),
                                _ => return Err(Error::Invalid("realloc must be a defined core func")),
                            },
                            None => None,
                        };
                        match f {
                            CompFuncVal::Host { interface, name } => {
                                core_funcs.push(CoreFuncRef::Host { interface, name, memory, realloc });
                            }
                            CompFuncVal::Lifted { core_func, .. } => {
                                core_funcs.push(core_func);
                            }
                        }
                    }
                    Canon::Lift { core_func, opts, .. } => {
                        let cf = core_funcs.get(*core_func as usize).cloned().ok_or(Error::Invalid("unknown core func in canon lift"))?;
                        let post_return = match opts.post_return {
                            Some(pr) => Some(core_funcs.get(pr as usize).cloned().ok_or(Error::Invalid("unknown post-return func"))?),
                            None => None,
                        };
                        funcs.push(CompFuncVal::Lifted { core_func: cf, post_return });
                    }
                    Canon::ResourceDrop(type_idx) => {
                        let t = types.get(*type_idx as usize).ok_or(Error::Invalid("unknown type in resource.drop"))?;
                        match t {
                            CompTypeVal::HostResource { interface, name } => {
                                core_funcs.push(CoreFuncRef::Host {
                                    interface: interface.clone(),
                                    name: format!("[resource-drop]{name}"),
                                    memory: None,
                                    realloc: None,
                                });
                            }
                            CompTypeVal::Local => core_funcs.push(CoreFuncRef::NoopDrop),
                        }
                    }
                    Canon::ResourceNew(type_idx) | Canon::ResourceRep(type_idx) => {
                        if (*type_idx as usize) >= types.len() {
                            return Err(Error::Invalid("unknown type in resource op"));
                        }
                        core_funcs.push(CoreFuncRef::Identity);
                    }
                },
                Item::Start(st) => {
                    if (st.func as usize) >= funcs.len() {
                        return Err(Error::Invalid("unknown start func"));
                    }
                    start_func = Some(st.func);
                    values = values.saturating_add(st.results as usize);
                }
                Item::Export(idx) => {
                    let exp = &component.exports[*idx];
                    let val = lookup_comp_extern(exp.sort, exp.index, &funcs, &instances, &types)?;
                    // Exports also append to their corresponding index space!
                    match &val {
                        CompExtern::Func(f) => funcs.push(f.clone()),
                        CompExtern::Instance(i) => instances.push(i.clone()),
                        CompExtern::Type(t) => types.push(t.clone()),
                        CompExtern::Other => {}
                    }
                    exports.insert(exp.name.clone(), val);
                }
            }
        }

        let _ = values;
        // Enforce summed memory ceiling across all memory-bearing core instances
        // even under subsequent `memory.grow` calls.
        let mem_bearing = machines.iter().filter(|m| m.as_ref().is_some_and(|c| !c.machine.module.memories.is_empty())).count();
        if mem_bearing > 1 {
            let headroom = limits.memory_pages.saturating_sub(pages_used);
            let share = headroom / mem_bearing as u32;
            let mut rem = headroom % mem_bearing as u32;
            for cm in machines.iter_mut().flatten() {
                if !cm.machine.module.memories.is_empty() {
                    let bonus = if rem > 0 {
                        rem -= 1;
                        1
                    } else {
                        0
                    };
                    cm.machine.limits.memory_pages = cm.machine.total_memory_pages().saturating_add(share + bonus);
                }
            }
        }
        // Collect lifted functions for indexing by ComponentInstance::export_func / invoke.
        let mut lifted_funcs = Vec::new();
        let mut export_map = BTreeMap::new();
        for (name, ext) in exports {
            let mapped = collect_lifted(ext, &mut lifted_funcs);
            export_map.insert(name, mapped);
        }
        let start_lifted = start_func.and_then(|fi| match funcs.get(fi as usize) {
            Some(CompFuncVal::Lifted { core_func, post_return }) => {
                let id = lifted_funcs.len() as u32;
                lifted_funcs.push((core_func.clone(), post_return.clone()));
                Some(id)
            }
            _ => None,
        });

        Ok(ComponentInstance {
            machines,
            extern_table_funcs: Vec::new(),
            lifted_funcs,
            exports: export_map,
            missing,
            start_func: start_lifted,
        })
    }

    /// Imports that the host did not provide (calling them traps cleanly).
    pub fn missing(&self) -> impl Iterator<Item = &(String, &'static str)> {
        self.missing.iter()
    }

    /// Initialize active element/data segments across all core instances
    /// (including cross-instance `wit-component:fixups` table initializations)
    /// and run core/component start functions.
    pub fn start(&mut self, host: &mut dyn ComponentHost) -> Result<(), Trap> {
        for inst_id in 0..self.machines.len() {
            let Some(mut cm) = self.machines[inst_id].take() else { continue };
            if cm.started {
                self.machines[inst_id] = Some(cm);
                continue;
            }
            let module = cm.machine.module.clone();
            let imported_tables = cm.table_links.len();
            let imported_mems = cm.mem_links.len();
            let imported_funcs = module.imports.len() as u32;

            // 1. Apply active elem segments (handling imported tables!).
            for (ei, e) in module.elems.iter().enumerate() {
                match &e.mode {
                    Mode::Active { index, offset } => {
                        let at = cm.machine.constant(*offset) as u32;
                        if (*index as usize) < imported_tables {
                            let (owner_inst, owner_table) = cm.table_links[*index as usize];
                            let Some(owner_cm) = self.machines.get_mut(owner_inst).and_then(Option::as_mut) else {
                                self.machines[inst_id] = Some(cm);
                                return Err(Trap::TableOutOfBounds);
                            };
                            let dst_end = (at as usize).checked_add(e.items.len()).ok_or(Trap::TableOutOfBounds)?;
                            let table = &mut owner_cm.machine.tables.get_mut(owner_table as usize).ok_or(Trap::TableOutOfBounds)?.0;
                            if dst_end > table.len() {
                                self.machines[inst_id] = Some(cm);
                                return Err(Trap::TableOutOfBounds);
                            }
                            for (k, &c) in e.items.iter().enumerate() {
                                let val = match c {
                                    Const::Value(v) => v,
                                    Const::Global(g) => cm.machine.globals.get(g as usize).copied().unwrap_or(0),
                                    Const::Func(f) => {
                                        let target = if f < imported_funcs {
                                            cm.func_links[f as usize].clone()
                                        } else {
                                            ResolvedCall::Defined { inst: inst_id, func: f }
                                        };
                                        let ty = module.func_type(f).clone();
                                        let ext_id = self.extern_table_funcs.len() as u32;
                                        self.extern_table_funcs.push(ExternTableEntry { target, ty });
                                        EXTERN_FUNC_BIT | ext_id as u64
                                    }
                                };
                                table[at as usize + k] = val;
                            }
                        } else {
                            let items = &e.items;
                            let dst_end = (at as usize).checked_add(items.len()).ok_or(Trap::TableOutOfBounds)?;
                            let table = &mut cm.machine.tables.get_mut(*index as usize).ok_or(Trap::TableOutOfBounds)?.0;
                            let out = table.get_mut(at as usize..dst_end).ok_or(Trap::TableOutOfBounds)?;
                            let globals = &cm.machine.globals;
                            for (slot, &c) in out.iter_mut().zip(items.iter()) {
                                *slot = match c {
                                    Const::Value(v) => v,
                                    Const::Global(g) => globals.get(g as usize).copied().unwrap_or(0),
                                    Const::Func(f) => f as u64,
                                };
                            }
                        }
                        cm.machine.dropped_elem[ei] = true;
                    }
                    Mode::Declarative => cm.machine.dropped_elem[ei] = true,
                    Mode::Passive => {}
                }
            }

            // 2. Apply active data segments (handling imported memories!).
            for (di, d) in module.datas.iter().enumerate() {
                if let Mode::Active { index, offset } = &d.mode {
                    let at = cm.machine.constant(*offset) as u32;
                    if (*index as usize) < imported_mems {
                        let (owner_inst, owner_mem) = cm.mem_links[*index as usize];
                        let Some(owner_cm) = self.machines.get_mut(owner_inst).and_then(Option::as_mut) else {
                            self.machines[inst_id] = Some(cm);
                            return Err(Trap::MemoryOutOfBounds);
                        };
                        let res = owner_cm.machine.bytes_mut_in(owner_mem, at, d.bytes.len() as u32);
                        match res {
                            Ok(dst) => dst.copy_from_slice(&d.bytes),
                            Err(t) => {
                                self.machines[inst_id] = Some(cm);
                                return Err(t);
                            }
                        }
                    } else {
                        let res = cm.machine.bytes_mut_in(*index, at, d.bytes.len() as u32);
                        match res {
                            Ok(dst) => dst.copy_from_slice(&d.bytes),
                            Err(t) => {
                                self.machines[inst_id] = Some(cm);
                                return Err(t);
                            }
                        }
                    }
                    cm.machine.dropped_data[di] = true;
                }
            }

            // 3. Run core start function if present.
            if let Some(start_fn) = module.start {
                let mut no_active = NoActive;
                let mut bridge = Bridge {
                    inst_idx: inst_id,
                    machines: &mut self.machines,
                    func_links: &cm.func_links,
                    extern_table_funcs: &self.extern_table_funcs,
                    host,
                    active: &mut no_active,
                    depth: 0,
                };
                let r = cm.machine.invoke(&mut bridge, start_fn, &[]);
                cm.started = true;
                self.machines[inst_id] = Some(cm);
                r?;
            } else {
                cm.started = true;
                self.machines[inst_id] = Some(cm);
            }
        }

        if let Some(sf) = self.start_func {
            self.invoke(host, sf, &[])?;
        }
        Ok(())
    }

    /// Find an exported lifted function, either top-level (`interface == None`)
    /// or inside an exported interface instance (`interface == Some(...)`).
    pub fn export_func(&self, interface: Option<&str>, name: &str) -> Option<u32> {
        match interface {
            None => match self.exports.get(name)? {
                CompExtern::Func(CompFuncVal::Lifted { core_func: CoreFuncRef::Defined { func, .. }, .. }) => Some(*func),
                _ => None,
            },
            Some(iface) => match self.exports.get(iface)? {
                CompExtern::Instance(CompInstVal::Exports(map)) => match map.get(name)? {
                    CompExtern::Func(CompFuncVal::Lifted { core_func: CoreFuncRef::Defined { func, .. }, .. }) => Some(*func),
                    _ => None,
                },
                _ => None,
            },
        }
    }

    /// Find the `wasi:cli/run@0.2.*` entry point (`run` inside an exported
    /// `wasi:cli/run@0.2.*` instance, or top-level `wasi:cli/run@0.2.*#run` / `run`).
    pub fn find_wasi_run(&self) -> Option<u32> {
        for (name, ext) in &self.exports {
            if name.starts_with("wasi:cli/run@0.2") {
                match ext {
                    CompExtern::Instance(CompInstVal::Exports(map)) => {
                        if let Some(CompExtern::Func(CompFuncVal::Lifted { core_func: CoreFuncRef::Defined { func, .. }, .. })) =
                            map.get("run")
                        {
                            return Some(*func);
                        }
                    }
                    CompExtern::Func(CompFuncVal::Lifted { core_func: CoreFuncRef::Defined { func, .. }, .. }) => {
                        return Some(*func);
                    }
                    _ => {}
                }
            }
        }
        self.export_func(None, "run")
    }

    /// Invoke lifted exported function `id` (returned by [`ComponentInstance::export_func`] or
    /// [`ComponentInstance::find_wasi_run`]).
    pub fn invoke(&mut self, host: &mut dyn ComponentHost, id: u32, args: &[u64]) -> Result<Vec<u64>, Trap> {
        let Some((core_func, post_return)) = self.lifted_funcs.get(id as usize).cloned() else {
            return Err(Trap::Host(0));
        };
        let out = self.invoke_core(host, &core_func, args)?;
        if let Some(pr) = post_return {
            let _ = self.invoke_core(host, &pr, &out)?;
        }
        Ok(out)
    }

    fn invoke_core(&mut self, host: &mut dyn ComponentHost, cf: &CoreFuncRef, args: &[u64]) -> Result<Vec<u64>, Trap> {
        match cf {
            CoreFuncRef::Defined { inst, func } => {
                let inst_id = *inst;
                let Some(mut cm) = self.machines.get_mut(inst_id).and_then(Option::take) else {
                    return Err(Trap::Host(1));
                };
                let r = {
                    let mut no_active = NoActive;
                    let mut bridge = Bridge {
                        inst_idx: inst_id,
                        machines: &mut self.machines,
                        func_links: &cm.func_links,
                        extern_table_funcs: &self.extern_table_funcs,
                        host,
                        active: &mut no_active,
                        depth: 0,
                    };
                    cm.machine.invoke(&mut bridge, *func, args)
                };
                self.machines[inst_id] = Some(cm);
                r
            }
            CoreFuncRef::Identity => Ok(args.first().copied().into_iter().collect()),
            CoreFuncRef::NoopDrop => Ok(Vec::new()),
            CoreFuncRef::Host { interface, name, .. } => Err(host.missing_call(interface, name)),
        }
    }
}

fn resolve_core_func(
    cf: &CoreFuncRef,
    ty: &FuncType,
    host: &mut dyn ComponentHost,
    missing: &mut Vec<(String, &'static str)>,
) -> ResolvedCall {
    match cf {
        CoreFuncRef::Defined { inst, func } => ResolvedCall::Defined { inst: *inst, func: *func },
        CoreFuncRef::Identity => ResolvedCall::Identity,
        CoreFuncRef::NoopDrop => ResolvedCall::NoopDrop,
        CoreFuncRef::Host { interface, name, memory, realloc } => match host.resolve(interface, name, ty) {
            Ok(id) => ResolvedCall::Host { id, memory: *memory, realloc: *realloc },
            Err(why) => {
                missing.push((format!("{interface}#{name}"), why));
                ResolvedCall::Missing { interface: interface.clone(), name: name.clone() }
            }
        },
    }
}

fn lookup_comp_extern(
    sort: Sort,
    idx: u32,
    funcs: &[CompFuncVal],
    instances: &[CompInstVal],
    types: &[CompTypeVal],
) -> Result<CompExtern, Error> {
    Ok(match sort {
        Sort::Func => CompExtern::Func(funcs.get(idx as usize).cloned().ok_or(Error::Invalid("unknown component func"))?),
        Sort::Instance => CompExtern::Instance(instances.get(idx as usize).cloned().ok_or(Error::Invalid("unknown component instance"))?),
        Sort::Type => CompExtern::Type(types.get(idx as usize).cloned().ok_or(Error::Invalid("unknown component type"))?),
        _ => CompExtern::Other,
    })
}

fn collect_lifted(ext: CompExtern, lifted: &mut Vec<(CoreFuncRef, Option<CoreFuncRef>)>) -> CompExtern {
    match ext {
        CompExtern::Func(CompFuncVal::Lifted { core_func, post_return }) => {
            let id = lifted.len() as u32;
            lifted.push((core_func, post_return));
            CompExtern::Func(CompFuncVal::Lifted { core_func: CoreFuncRef::Defined { inst: 0, func: id }, post_return: None })
        }
        CompExtern::Instance(CompInstVal::Exports(map)) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k, collect_lifted(v, lifted));
            }
            CompExtern::Instance(CompInstVal::Exports(out))
        }
        other => other,
    }
}
