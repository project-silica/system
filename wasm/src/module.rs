//! A module, read and validated whole.

use crate::code::{self, Body};
use crate::read::Reader;
use crate::{Error, FuncType, NULL, ValType};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// The most functions, globals, tables, segments, exports or imports a
/// module may declare of each, and the most locals a function may have:
/// each item read takes a byte or more, but a count of locals takes five
/// for four billion.
pub const MOST: usize = 1 << 20;
pub const MOST_LOCALS: usize = 50_000;
/// The most pages (64 KiB) a memory may have (the specification's).
pub const MOST_PAGES: u32 = 65_536;

#[derive(Clone, Debug)]
pub struct Import {
    pub module: String,
    pub name: String,
    /// Its type, an index into [`Module::types`].
    pub ty: u32,
}

#[derive(Clone, Debug)]
pub struct TableImport {
    pub module: String,
    pub name: String,
    pub table: Table,
}

#[derive(Clone, Debug)]
pub struct MemoryImport {
    pub module: String,
    pub name: String,
    pub min: u32,
    pub max: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct GlobalImport {
    pub module: String,
    pub name: String,
    pub ty: ValType,
    pub mutable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternKind {
    Func,
    Table,
    Memory,
    Global,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub kind: ExternKind,
    pub index: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Table {
    pub elem: ValType,
    pub min: u32,
    pub max: Option<u32>,
}

/// A constant expression's value: one known, a global's, a function's
/// reference.
#[derive(Clone, Copy, Debug)]
pub enum Const {
    Value(u64),
    Global(u32),
    Func(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Global {
    pub ty: ValType,
    pub mutable: bool,
    pub init: Const,
}

#[derive(Clone, Debug)]
pub enum Mode {
    Passive,
    Active { index: u32, offset: Const },
    Declarative,
}

#[derive(Clone, Debug)]
pub struct Elem {
    pub mode: Mode,
    pub ty: ValType,
    pub items: Vec<Const>,
}

#[derive(Clone, Debug)]
pub struct Data {
    pub mode: Mode,
    pub bytes: Vec<u8>,
}

/// A module: what it declares, and its functions' code.
#[derive(Debug, Default)]
pub struct Module {
    pub types: Vec<FuncType>,
    pub imports: Vec<Import>,
    pub table_imports: Vec<TableImport>,
    pub memory_imports: Vec<MemoryImport>,
    pub global_imports: Vec<GlobalImport>,
    /// Every function's type (an index into `types`): the imported ones
    /// first.
    pub funcs: Vec<u32>,
    /// The code of the functions the module defines (`funcs` past the
    /// imports).
    pub bodies: Vec<Body>,
    pub tables: Vec<Table>,
    /// Each memory's least and most pages (imported ones first).
    pub memories: Vec<(u32, Option<u32>)>,
    pub globals: Vec<Global>,
    pub exports: Vec<Export>,
    pub start: Option<u32>,
    pub elems: Vec<Elem>,
    pub datas: Vec<Data>,
    /// Functions a `ref.func` may name: those in an element segment, an
    /// export or a global's initializer.
    pub refs: Vec<bool>,
}

impl Module {
    /// Read and validate a module.
    pub fn parse(bytes: &[u8]) -> Result<Module, Error> {
        let mut r = Reader::new(bytes);
        if r.take(4).map_err(|_| Error::NotWasm)? != b"\0asm" || r.take(4).map_err(|_| Error::NotWasm)? != [1, 0, 0, 0] {
            return Err(Error::NotWasm);
        }
        let mut m = Module::default();
        let mut declared: Vec<u32> = Vec::new();
        let mut codes: Vec<&[u8]> = Vec::new();
        let mut data_count = None;
        let mut last = 0;
        while !r.done() {
            let id = r.byte()?;
            let len = r.u32()? as usize;
            let body = r.take(len)?;
            let mut s = Reader::new(body);
            // The order sections must come in (custom ones anywhere).
            let rank = match id {
                0 => {
                    s.name()?;
                    continue;
                }
                1..=9 => id,
                12 => 10,
                10 => 11,
                11 => 12,
                _ => return Err(Error::Malformed("unknown section")),
            };
            if rank <= last {
                return Err(Error::Malformed("section out of order or repeated"));
            }
            last = rank;
            match id {
                1 => {
                    for _ in 0..count(&mut s)? {
                        if s.byte()? != 0x60 {
                            return Err(Error::Malformed("function type"));
                        }
                        let params = types(&mut s)?;
                        let results = types(&mut s)?;
                        m.types.push(FuncType { params, results });
                    }
                }
                2 => {
                    for _ in 0..count(&mut s)? {
                        let module = s.name()?.to_string();
                        let name = s.name()?.to_string();
                        match s.byte()? {
                            0 => {
                                let ty = s.u32()?;
                                if ty as usize >= m.types.len() {
                                    return Err(Error::Invalid("unknown type"));
                                }
                                m.imports.push(Import { module, name, ty });
                                m.funcs.push(ty);
                            }
                            1 => {
                                let elem = s.valtype()?;
                                if !matches!(elem, ValType::FuncRef | ValType::ExternRef) {
                                    return Err(Error::Malformed("table element type"));
                                }
                                let (min, max) = limits(&mut s, u32::MAX)?;
                                let table = Table { elem, min, max };
                                m.table_imports.push(TableImport { module, name, table });
                                m.tables.push(table);
                            }
                            2 => {
                                let (min, max) = limits(&mut s, MOST_PAGES)?;
                                m.memory_imports.push(MemoryImport { module, name, min, max });
                                m.memories.push((min, max));
                            }
                            3 => {
                                let ty = s.valtype()?;
                                let mutable = match s.byte()? {
                                    0 => false,
                                    1 => true,
                                    _ => return Err(Error::Malformed("global mutability")),
                                };
                                m.global_imports.push(GlobalImport { module, name, ty, mutable });
                                m.globals.push(Global { ty, mutable, init: Const::Value(0) });
                            }
                            _ => return Err(Error::Malformed("import kind")),
                        }
                    }
                }
                3 => {
                    for _ in 0..count(&mut s)? {
                        let ty = s.u32()?;
                        if ty as usize >= m.types.len() {
                            return Err(Error::Invalid("unknown type"));
                        }
                        declared.push(ty);
                        m.funcs.push(ty);
                    }
                }
                4 => {
                    for _ in 0..count(&mut s)? {
                        let elem = s.valtype()?;
                        if !matches!(elem, ValType::FuncRef | ValType::ExternRef) {
                            return Err(Error::Malformed("table element type"));
                        }
                        let (min, max) = limits(&mut s, u32::MAX)?;
                        m.tables.push(Table { elem, min, max });
                    }
                }
                5 => {
                    for _ in 0..count(&mut s)? {
                        m.memories.push(limits(&mut s, MOST_PAGES)?);
                    }
                }
                6 => {
                    for _ in 0..count(&mut s)? {
                        let ty = s.valtype()?;
                        let mutable = match s.byte()? {
                            0 => false,
                            1 => true,
                            _ => return Err(Error::Malformed("global mutability")),
                        };
                        let init = constant(&mut s, ty, &m)?;
                        m.globals.push(Global { ty, mutable, init });
                    }
                }
                7 => {
                    for _ in 0..count(&mut s)? {
                        let name = s.name()?.to_string();
                        let kind = match s.byte()? {
                            0 => ExternKind::Func,
                            1 => ExternKind::Table,
                            2 => ExternKind::Memory,
                            3 => ExternKind::Global,
                            _ => return Err(Error::Malformed("export kind")),
                        };
                        let index = s.u32()?;
                        let n = match kind {
                            ExternKind::Func => m.funcs.len(),
                            ExternKind::Table => m.tables.len(),
                            ExternKind::Memory => m.memories.len(),
                            ExternKind::Global => m.globals.len(),
                        };
                        if index as usize >= n {
                            return Err(Error::Invalid("export of nothing"));
                        }
                        if m.exports.iter().any(|e| e.name == name) {
                            return Err(Error::Invalid("duplicate export name"));
                        }
                        m.exports.push(Export { name, kind, index });
                    }
                }
                8 => {
                    let f = s.u32()?;
                    let ty = m.funcs.get(f as usize).ok_or(Error::Invalid("unknown start function"))?;
                    let t = &m.types[*ty as usize];
                    if !t.params.is_empty() || !t.results.is_empty() {
                        return Err(Error::Invalid("start function has a type other than [] -> []"));
                    }
                    m.start = Some(f);
                }
                9 => {
                    for _ in 0..count(&mut s)? {
                        let e = elem(&mut s, &m)?;
                        m.elems.push(e);
                    }
                }
                12 => data_count = Some(s.u32()?),
                10 => {
                    let n = count(&mut s)?;
                    if n != declared.len() {
                        return Err(Error::Malformed("function and code section counts differ"));
                    }
                    for _ in 0..n {
                        let len = s.u32()? as usize;
                        codes.push(s.take(len)?);
                    }
                }
                11 => {
                    let n = count(&mut s)?;
                    if data_count.is_some_and(|c| c as usize != n) {
                        return Err(Error::Malformed("data count and data section differ"));
                    }
                    for _ in 0..n {
                        let mode = match s.u32()? {
                            0 => Mode::Active { index: 0, offset: constant(&mut s, ValType::I32, &m)? },
                            1 => Mode::Passive,
                            2 => {
                                let index = s.u32()?;
                                Mode::Active { index, offset: constant(&mut s, ValType::I32, &m)? }
                            }
                            _ => return Err(Error::Malformed("data segment kind")),
                        };
                        if let Mode::Active { index, .. } = mode
                            && index as usize >= m.memories.len()
                        {
                            return Err(Error::Invalid("data segment for no memory"));
                        }
                        let len = s.u32()? as usize;
                        m.datas.push(Data { mode, bytes: s.take(len)?.to_vec() });
                    }
                }
                _ => unreachable!(),
            }
            if !s.done() {
                return Err(Error::Malformed("section size mismatch"));
            }
        }
        if codes.len() != declared.len() {
            return Err(Error::Malformed("function and code section counts differ"));
        }
        if data_count.is_some_and(|c| c as usize != m.datas.len()) {
            return Err(Error::Malformed("data count and data section differ"));
        }
        // What ref.func may name.
        m.refs = vec![false; m.funcs.len()];
        for e in &m.exports {
            if e.kind == ExternKind::Func {
                m.refs[e.index as usize] = true;
            }
        }
        for c in m.globals.iter().map(|g| g.init).chain(m.elems.iter().flat_map(|e| e.items.iter().copied())) {
            if let Const::Func(f) = c {
                m.refs[f as usize] = true;
            }
        }
        let imported = m.imports.len();
        for (i, c) in codes.iter().enumerate() {
            let body = code::compile(&m, (imported + i) as u32, c, data_count)?;
            m.bodies.push(body);
        }
        Ok(m)
    }

    /// The function exported as `name`.
    pub fn export_func(&self, name: &str) -> Option<u32> {
        self.exports.iter().find(|e| e.kind == ExternKind::Func && e.name == name).map(|e| e.index)
    }

    /// The first memory's least and most pages, if any.
    pub fn memory(&self) -> Option<(u32, Option<u32>)> {
        self.memories.first().copied()
    }

    /// Whether this module imports any table, memory, or global.
    pub fn has_non_func_imports(&self) -> bool {
        !self.table_imports.is_empty() || !self.memory_imports.is_empty() || !self.global_imports.is_empty()
    }

    /// Function `f`'s type.
    pub fn func_type(&self, f: u32) -> &FuncType {
        &self.types[self.funcs[f as usize] as usize]
    }
}

fn count(s: &mut Reader) -> Result<usize, Error> {
    let n = s.u32()? as usize;
    // Every item takes a byte or more: a count past the bytes left is a lie.
    if n > s.bytes.len() - s.at || n > MOST {
        return Err(if n > MOST { Error::TooBig("count") } else { Error::Truncated });
    }
    Ok(n)
}

fn types(s: &mut Reader) -> Result<Vec<ValType>, Error> {
    let n = count(s)?;
    (0..n).map(|_| s.valtype()).collect()
}

fn limits(s: &mut Reader, most: u32) -> Result<(u32, Option<u32>), Error> {
    let (min, max) = match s.byte()? {
        0 => (s.u32()?, None),
        1 => (s.u32()?, Some(s.u32()?)),
        2 | 3 => return Err(Error::Unsupported("shared memory")),
        4..=7 => return Err(Error::Unsupported("64-bit memory")),
        _ => return Err(Error::Malformed("limits")),
    };
    if min > most || max.is_some_and(|x| x > most) {
        return Err(Error::Invalid("size past the most"));
    }
    if max.is_some_and(|x| x < min) {
        return Err(Error::Invalid("size minimum must not be greater than maximum"));
    }
    Ok((min, max))
}

/// A constant expression of type `ty`.
fn constant(s: &mut Reader, ty: ValType, m: &Module) -> Result<Const, Error> {
    let (c, t) = match s.byte()? {
        0x41 => (Const::Value(s.s32()? as u32 as u64), ValType::I32),
        0x42 => (Const::Value(s.s64()? as u64), ValType::I64),
        0x43 => (Const::Value(s.f32()? as u64), ValType::F32),
        0x44 => (Const::Value(s.f64()?), ValType::F64),
        0x23 => {
            let g = s.u32()?;
            let gl = m.globals.get(g as usize).ok_or(Error::Invalid("unknown global"))?;
            if gl.mutable {
                return Err(Error::Invalid("constant expression required"));
            }
            (Const::Global(g), gl.ty)
        }
        0xd0 => {
            let t = s.valtype()?;
            if !matches!(t, ValType::FuncRef | ValType::ExternRef) {
                return Err(Error::Malformed("reference type"));
            }
            (Const::Value(NULL), t)
        }
        0xd2 => {
            let f = s.u32()?;
            if f as usize >= m.funcs.len() {
                return Err(Error::Invalid("unknown function"));
            }
            (Const::Func(f), ValType::FuncRef)
        }
        _ => return Err(Error::Invalid("constant expression required")),
    };
    if s.byte()? != 0x0b {
        return Err(Error::Invalid("constant expression required"));
    }
    if t != ty {
        return Err(Error::Invalid("type mismatch"));
    }
    Ok(c)
}

fn elem(s: &mut Reader, m: &Module) -> Result<Elem, Error> {
    let flags = s.u32()?;
    if flags > 7 {
        return Err(Error::Malformed("element segment kind"));
    }
    let mode = if flags & 1 == 0 {
        let index = if flags & 2 != 0 { s.u32()? } else { 0 };
        Mode::Active { index, offset: constant(s, ValType::I32, m)? }
    } else if flags & 2 == 0 {
        Mode::Passive
    } else {
        Mode::Declarative
    };
    let exprs = flags & 4 != 0;
    // The element kind (0: funcref) or type, where the form has one.
    let ty = if flags & 3 != 0 {
        if exprs {
            s.valtype()?
        } else {
            if s.byte()? != 0 {
                return Err(Error::Malformed("element kind"));
            }
            ValType::FuncRef
        }
    } else {
        ValType::FuncRef
    };
    if !matches!(ty, ValType::FuncRef | ValType::ExternRef) {
        return Err(Error::Malformed("element type"));
    }
    let n = count(s)?;
    let mut items = Vec::new();
    for _ in 0..n {
        items.push(if exprs {
            constant(s, ty, m)?
        } else {
            let f = s.u32()?;
            if f as usize >= m.funcs.len() {
                return Err(Error::Invalid("unknown function"));
            }
            Const::Func(f)
        });
    }
    if let Mode::Active { index, .. } = mode {
        let t = m.tables.get(index as usize).ok_or(Error::Invalid("unknown table"))?;
        if t.elem != ty {
            return Err(Error::Invalid("type mismatch"));
        }
    }
    Ok(Elem { mode, ty, items })
}

/// The length of the module at the start of `bytes`, which may run on in
/// zeros (a file of a boot archive comes so, in a frame of its own): its
/// sections up to the first that is two zero bytes, which no module holds
/// (a custom section has a name), or all of `bytes`.
pub fn module_len(bytes: &[u8]) -> usize {
    let mut at = 8;
    while at + 1 < bytes.len() {
        if bytes[at] == 0 && bytes[at + 1] == 0 {
            return at;
        }
        let mut r = Reader::new(&bytes[at + 1..]);
        let Ok(len) = r.u32() else { return bytes.len() };
        match (at + 1 + r.at).checked_add(len as usize) {
            Some(next) if next <= bytes.len() => at = next,
            _ => return bytes.len(),
        }
    }
    bytes.len()
}
