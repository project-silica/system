//! Function bodies: validated (the specification's algorithm, appendix
//! "Validation Algorithm") and turned, in the same pass, into [`Op`]s the
//! interpreter runs. A branch names the op it goes to, how many values it
//! keeps and the stack height it leaves under them: in valid code every
//! height is known before it runs, so nothing is searched for at run time.

use crate::module::{MOST_LOCALS, Module};
use crate::read::{Reader, valtype};
use crate::{Error, FuncType, NULL, ValType};
use alloc::vec;
use alloc::vec::Vec;

/// One instruction, as the interpreter runs it. Heights count values
/// above the frame's locals.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Unreachable,
    /// Go to `to`, keeping the top `keep` values at `height`.
    Br {
        to: u32,
        keep: u32,
        height: u32,
    },
    /// As `Br`, when the popped value is not zero.
    BrIf {
        to: u32,
        keep: u32,
        height: u32,
    },
    /// Go to `to` when the popped value is zero (`if`).
    BrUnless {
        to: u32,
    },
    /// Go to `to` (the end of an `if`'s first arm).
    Jump {
        to: u32,
    },
    /// `targets[at + i]` for the popped `i`, `targets[at + len]` past them.
    BrTable {
        at: u32,
        len: u32,
    },
    Return,
    Call(u32),
    CallIndirect {
        ty: u32,
        table: u32,
    },
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    TableGet(u32),
    TableSet(u32),
    TableSize(u32),
    TableGrow(u32),
    TableFill(u32),
    TableCopy {
        dst: u32,
        src: u32,
    },
    TableInit {
        table: u32,
        elem: u32,
    },
    ElemDrop(u32),
    /// The load opcode (0x28..=0x35), memory index, and offset.
    Load {
        op: u8,
        mem: u32,
        offset: u32,
    },
    /// The store opcode (0x36..=0x3e), memory index, and offset.
    Store {
        op: u8,
        mem: u32,
        offset: u32,
    },
    MemorySize(u32),
    MemoryGrow(u32),
    MemoryInit {
        data: u32,
        mem: u32,
    },
    DataDrop(u32),
    MemoryCopy {
        dst: u32,
        src: u32,
    },
    MemoryFill(u32),
    Const(u64),
    RefIsNull,
    RefFunc(u32),
    /// A numeric instruction: its opcode (0x45..=0xc4), or 0xc5 + n for
    /// the saturating conversion 0xfc n.
    Num(u8),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Target {
    pub to: u32,
    pub keep: u32,
    pub height: u32,
}

/// A function's code.
#[derive(Clone, Debug, Default)]
pub struct Body {
    /// Parameter count (cached from function type for fast dispatch).
    pub params: u32,
    /// Result count (cached from function type for fast return).
    pub results: u32,
    /// Its locals past the parameters (each starts at zero).
    pub locals: u32,
    pub code: Vec<Op>,
    pub targets: Vec<Target>,
    /// The most values its operand stack holds.
    pub max_height: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Block,
    Loop,
    If,
    Else,
    Func,
}

enum Patch {
    Op(usize),
    Target(usize),
}

struct Ctrl {
    kind: Kind,
    params: Vec<ValType>,
    results: Vec<ValType>,
    height: usize,
    unreachable: bool,
    /// Branches out of it, to be pointed at its end.
    patches: Vec<Patch>,
    /// Where a loop starts.
    start: u32,
    /// An `if`'s branch to its `else` arm, until there is one.
    unless: Option<usize>,
}

/// `None` is the unknown type of unreachable code.
type T = Option<ValType>;

struct V<'m> {
    m: &'m Module,
    locals: Vec<ValType>,
    vals: Vec<T>,
    ctrls: Vec<Ctrl>,
    code: Vec<Op>,
    targets: Vec<Target>,
    max: usize,
    data_count: Option<u32>,
}

const MISMATCH: Error = Error::Invalid("type mismatch");

impl V<'_> {
    fn push(&mut self, t: T) {
        self.vals.push(t);
        self.max = self.max.max(self.vals.len());
    }
    fn pop(&mut self) -> Result<T, Error> {
        let c = self.ctrls.last().ok_or(MISMATCH)?;
        if self.vals.len() == c.height {
            return if c.unreachable { Ok(None) } else { Err(MISMATCH) };
        }
        Ok(self.vals.pop().flatten())
    }
    fn pop_t(&mut self, want: ValType) -> Result<T, Error> {
        match self.pop()? {
            Some(t) if t != want => Err(MISMATCH),
            _ => Ok(Some(want)),
        }
    }
    fn pop_ts(&mut self, ts: &[ValType]) -> Result<(), Error> {
        for &t in ts.iter().rev() {
            self.pop_t(t)?;
        }
        Ok(())
    }
    fn push_ts(&mut self, ts: &[ValType]) {
        for &t in ts {
            self.push(Some(t));
        }
    }
    fn pop_ref(&mut self) -> Result<T, Error> {
        match self.pop()? {
            Some(ValType::FuncRef | ValType::ExternRef) | None => Ok(None),
            _ => Err(MISMATCH),
        }
    }
    fn unreachable(&mut self) -> Result<(), Error> {
        let c = self.ctrls.last_mut().ok_or(MISMATCH)?;
        self.vals.truncate(c.height);
        c.unreachable = true;
        Ok(())
    }
    fn label(&self, l: u32) -> Result<&Ctrl, Error> {
        let n = self.ctrls.len();
        if l as usize >= n {
            return Err(Error::Invalid("unknown label"));
        }
        Ok(&self.ctrls[n - 1 - l as usize])
    }
    fn label_types(c: &Ctrl) -> &[ValType] {
        if c.kind == Kind::Loop { &c.params } else { &c.results }
    }
    fn pc(&self) -> u32 {
        self.code.len() as u32
    }
    /// Where a branch to label `l` goes (0 until a forward one is
    /// patched), what it keeps, and the height it leaves.
    fn target(&self, l: u32) -> Result<Target, Error> {
        let c = self.label(l)?;
        let to = if c.kind == Kind::Loop { c.start } else { 0 };
        Ok(Target { to, keep: Self::label_types(c).len() as u32, height: c.height as u32 })
    }
    fn patch_later(&mut self, l: u32, p: Patch) {
        let n = self.ctrls.len();
        let c = &mut self.ctrls[n - 1 - l as usize];
        if c.kind != Kind::Loop {
            c.patches.push(p);
        }
    }
    fn block_type(&self, r: &mut Reader) -> Result<FuncType, Error> {
        let b = *r.bytes.get(r.at).ok_or(Error::Truncated)?;
        if b == 0x40 {
            r.at += 1;
            return Ok(FuncType::default());
        }
        if matches!(b, 0x7f | 0x7e | 0x7d | 0x7c | 0x70 | 0x6f | 0x7b) {
            r.at += 1;
            return Ok(FuncType { params: vec![], results: vec![valtype(b)?] });
        }
        let i = r.s33()?;
        if i < 0 {
            return Err(Error::Malformed("block type"));
        }
        self.m.types.get(i as usize).cloned().ok_or(Error::Invalid("unknown type"))
    }
    fn local(&self, i: u32) -> Result<ValType, Error> {
        self.locals.get(i as usize).copied().ok_or(Error::Invalid("unknown local"))
    }
    fn global(&self, i: u32) -> Result<(ValType, bool), Error> {
        self.m.globals.get(i as usize).map(|g| (g.ty, g.mutable)).ok_or(Error::Invalid("unknown global"))
    }
    fn table(&self, i: u32) -> Result<ValType, Error> {
        self.m.tables.get(i as usize).map(|t| t.elem).ok_or(Error::Invalid("unknown table"))
    }
    fn memory(&self, i: u32) -> Result<(), Error> {
        if i as usize >= self.m.memories.len() {
            return Err(Error::Invalid("unknown memory"));
        }
        Ok(())
    }
    fn data(&self, i: u32) -> Result<(), Error> {
        match self.data_count {
            None => Err(Error::Malformed("data count section required")),
            Some(n) if i >= n => Err(Error::Invalid("unknown data segment")),
            _ => Ok(()),
        }
    }
    fn elem(&self, i: u32) -> Result<ValType, Error> {
        self.m.elems.get(i as usize).map(|e| e.ty).ok_or(Error::Invalid("unknown elem segment"))
    }
    fn memarg(&self, r: &mut Reader, natural: u32) -> Result<(u32, u32), Error> {
        let raw = r.u32()?;
        let (align, mem) = if raw < 64 {
            (raw, 0)
        } else if raw < 128 {
            (raw - 64, r.u32()?)
        } else {
            return Err(Error::Invalid("alignment must not be larger than natural"));
        };
        if align > natural {
            return Err(Error::Invalid("alignment must not be larger than natural"));
        }
        self.memory(mem)?;
        Ok((mem, r.u32()?))
    }
}

/// The types a numeric instruction pops and pushes.
fn num_type(op: u8) -> Option<(&'static [ValType], ValType)> {
    use ValType::*;
    const I: &[ValType] = &[I32];
    const II: &[ValType] = &[I32, I32];
    const L: &[ValType] = &[I64];
    const LL: &[ValType] = &[I64, I64];
    const F: &[ValType] = &[F32];
    const FF: &[ValType] = &[F32, F32];
    const D: &[ValType] = &[F64];
    const DD: &[ValType] = &[F64, F64];
    Some(match op {
        0x45 => (I, I32),
        0x46..=0x4f => (II, I32),
        0x50 => (L, I32),
        0x51..=0x5a => (LL, I32),
        0x5b..=0x60 => (FF, I32),
        0x61..=0x66 => (DD, I32),
        0x67..=0x69 => (I, I32),
        0x6a..=0x78 => (II, I32),
        0x79..=0x7b => (L, I64),
        0x7c..=0x8a => (LL, I64),
        0x8b..=0x91 => (F, F32),
        0x92..=0x98 => (FF, F32),
        0x99..=0x9f => (D, F64),
        0xa0..=0xa6 => (DD, F64),
        0xa7 => (L, I32),
        0xa8 | 0xa9 => (F, I32),
        0xaa | 0xab => (D, I32),
        0xac | 0xad => (I, I64),
        0xae | 0xaf => (F, I64),
        0xb0 | 0xb1 => (D, I64),
        0xb2 | 0xb3 => (I, F32),
        0xb4 | 0xb5 => (L, F32),
        0xb6 => (D, F32),
        0xb7 | 0xb8 => (I, F64),
        0xb9 | 0xba => (L, F64),
        0xbb => (F, F64),
        0xbc => (F, I32),
        0xbd => (D, I64),
        0xbe => (I, F32),
        0xbf => (L, F64),
        0xc0 | 0xc1 => (I, I32),
        0xc2..=0xc4 => (L, I64),
        // 0xfc 0..=7, the saturating conversions.
        0xc5 | 0xc6 => (F, I32),
        0xc7 | 0xc8 => (D, I32),
        0xc9 | 0xca => (F, I64),
        0xcb | 0xcc => (D, I64),
        _ => return None,
    })
}

/// Validate and compile the body of function `f`.
pub fn compile(m: &Module, f: u32, bytes: &[u8], data_count: Option<u32>) -> Result<Body, Error> {
    let mut r = Reader::new(bytes);
    let ty = m.func_type(f).clone();
    let mut locals = ty.params.clone();
    let groups = r.u32()?;
    for _ in 0..groups {
        let n = r.u32()? as usize;
        let t = r.valtype()?;
        if locals.len() + n > MOST_LOCALS {
            return Err(Error::TooBig("locals"));
        }
        locals.extend(core::iter::repeat_n(t, n));
    }
    let extra = (locals.len() - ty.params.len()) as u32;
    let mut v = V { m, locals, vals: Vec::new(), ctrls: Vec::new(), code: Vec::new(), targets: Vec::new(), max: 0, data_count };
    v.ctrls.push(Ctrl {
        kind: Kind::Func,
        params: vec![],
        results: ty.results.clone(),
        height: 0,
        unreachable: false,
        patches: vec![],
        start: 0,
        unless: None,
    });
    use ValType::*;
    while !v.ctrls.is_empty() {
        let op = r.byte()?;
        match op {
            0x00 => {
                v.code.push(Op::Unreachable);
                v.unreachable()?;
            }
            0x01 => {}
            0x02..=0x04 => {
                let bt = v.block_type(&mut r)?;
                if op == 0x04 {
                    v.pop_t(I32)?;
                }
                v.pop_ts(&bt.params)?;
                let height = v.vals.len();
                let unless = (op == 0x04).then(|| {
                    v.code.push(Op::BrUnless { to: 0 });
                    v.code.len() - 1
                });
                let kind = match op {
                    0x02 => Kind::Block,
                    0x03 => Kind::Loop,
                    _ => Kind::If,
                };
                let start = v.pc();
                v.push_ts(&bt.params);
                v.ctrls.push(Ctrl {
                    kind,
                    params: bt.params,
                    results: bt.results,
                    height,
                    unreachable: false,
                    patches: vec![],
                    start,
                    unless,
                });
            }
            0x05 => {
                let c = v.ctrls.last().ok_or(MISMATCH)?;
                if c.kind != Kind::If {
                    return Err(Error::Invalid("else without if"));
                }
                let results = c.results.clone();
                v.pop_ts(&results)?;
                let c = v.ctrls.last().ok_or(MISMATCH)?;
                if v.vals.len() != c.height {
                    return Err(MISMATCH);
                }
                v.code.push(Op::Jump { to: 0 });
                let jump = v.code.len() - 1;
                let pc = v.pc();
                let c = v.ctrls.last_mut().ok_or(MISMATCH)?;
                if let Some(u) = c.unless.take() {
                    v.code[u] = Op::BrUnless { to: pc };
                }
                c.patches.push(Patch::Op(jump));
                c.kind = Kind::Else;
                c.unreachable = false;
                let params = c.params.clone();
                v.push_ts(&params);
            }
            0x0b => {
                let c = v.ctrls.last().ok_or(MISMATCH)?;
                let results = c.results.clone();
                v.pop_ts(&results)?;
                let c = v.ctrls.last().ok_or(MISMATCH)?;
                if v.vals.len() != c.height {
                    return Err(MISMATCH);
                }
                if c.kind == Kind::If && c.params != c.results {
                    return Err(MISMATCH);
                }
                // Branches out of a function go to its return.
                let pc = v.pc();
                if c.kind == Kind::Func {
                    v.code.push(Op::Return);
                }
                let c = v.ctrls.pop().ok_or(MISMATCH)?;
                if let Some(u) = c.unless {
                    v.code[u] = Op::BrUnless { to: pc };
                }
                for p in c.patches {
                    match p {
                        Patch::Op(i) => match &mut v.code[i] {
                            Op::Br { to, .. } | Op::BrIf { to, .. } | Op::Jump { to } => *to = pc,
                            _ => {}
                        },
                        Patch::Target(i) => v.targets[i].to = pc,
                    }
                }
                v.push_ts(&results);
            }
            0x0c => {
                let l = r.u32()?;
                let t = v.target(l)?;
                let ts = V::label_types(v.label(l)?).to_vec();
                v.pop_ts(&ts)?;
                v.code.push(Op::Br { to: t.to, keep: t.keep, height: t.height });
                let i = v.code.len() - 1;
                v.patch_later(l, Patch::Op(i));
                v.unreachable()?;
            }
            0x0d => {
                let l = r.u32()?;
                v.pop_t(I32)?;
                let t = v.target(l)?;
                let ts = V::label_types(v.label(l)?).to_vec();
                v.pop_ts(&ts)?;
                v.push_ts(&ts);
                v.code.push(Op::BrIf { to: t.to, keep: t.keep, height: t.height });
                let i = v.code.len() - 1;
                v.patch_later(l, Patch::Op(i));
            }
            0x0e => {
                let n = r.u32()? as usize;
                if n > bytes.len() {
                    return Err(Error::Truncated);
                }
                let mut ls = Vec::new();
                for _ in 0..=n {
                    ls.push(r.u32()?);
                }
                v.pop_t(I32)?;
                let dflt = *ls.last().ok_or(MISMATCH)?;
                let arity = V::label_types(v.label(dflt)?).len();
                let at = v.targets.len();
                for &l in &ls {
                    let ts = V::label_types(v.label(l)?).to_vec();
                    if ts.len() != arity {
                        return Err(MISMATCH);
                    }
                    v.pop_ts(&ts)?;
                    v.push_ts(&ts);
                    let t = v.target(l)?;
                    v.targets.push(t);
                    let i = v.targets.len() - 1;
                    v.patch_later(l, Patch::Target(i));
                }
                let ts = V::label_types(v.label(dflt)?).to_vec();
                v.pop_ts(&ts)?;
                v.code.push(Op::BrTable { at: at as u32, len: n as u32 });
                v.unreachable()?;
            }
            0x0f => {
                let results = ty.results.clone();
                v.pop_ts(&results)?;
                v.code.push(Op::Return);
                v.unreachable()?;
            }
            0x10 => {
                let callee = r.u32()?;
                if callee as usize >= m.funcs.len() {
                    return Err(Error::Invalid("unknown function"));
                }
                let t = m.func_type(callee).clone();
                v.pop_ts(&t.params)?;
                v.push_ts(&t.results);
                v.code.push(Op::Call(callee));
            }
            0x11 => {
                let tyi = r.u32()?;
                let table = r.u32()?;
                if v.table(table)? != FuncRef {
                    return Err(MISMATCH);
                }
                let t = m.types.get(tyi as usize).ok_or(Error::Invalid("unknown type"))?.clone();
                v.pop_t(I32)?;
                v.pop_ts(&t.params)?;
                v.push_ts(&t.results);
                v.code.push(Op::CallIndirect { ty: tyi, table });
            }
            0x1a => {
                v.pop()?;
                v.code.push(Op::Drop);
            }
            0x1b | 0x1c => {
                let want = if op == 0x1c {
                    if r.u32()? != 1 {
                        return Err(Error::Invalid("invalid result arity"));
                    }
                    Some(r.valtype()?)
                } else {
                    None
                };
                v.pop_t(I32)?;
                let a = v.pop()?;
                let b = v.pop()?;
                let t = match want {
                    Some(w) => {
                        if a.is_some_and(|a| a != w) || b.is_some_and(|b| b != w) {
                            return Err(MISMATCH);
                        }
                        Some(w)
                    }
                    None => {
                        if a.is_some_and(|t| matches!(t, FuncRef | ExternRef)) || b.is_some_and(|t| matches!(t, FuncRef | ExternRef)) {
                            return Err(MISMATCH);
                        }
                        if a.is_some() && b.is_some() && a != b {
                            return Err(MISMATCH);
                        }
                        a.or(b)
                    }
                };
                v.push(t);
                v.code.push(Op::Select);
            }
            0x20 => {
                let i = r.u32()?;
                let t = v.local(i)?;
                v.push(Some(t));
                v.code.push(Op::LocalGet(i));
            }
            0x21 | 0x22 => {
                let i = r.u32()?;
                let t = v.local(i)?;
                v.pop_t(t)?;
                if op == 0x22 {
                    v.push(Some(t));
                    v.code.push(Op::LocalTee(i));
                } else {
                    v.code.push(Op::LocalSet(i));
                }
            }
            0x23 => {
                let i = r.u32()?;
                let (t, _) = v.global(i)?;
                v.push(Some(t));
                v.code.push(Op::GlobalGet(i));
            }
            0x24 => {
                let i = r.u32()?;
                let (t, mutable) = v.global(i)?;
                if !mutable {
                    return Err(Error::Invalid("global is immutable"));
                }
                v.pop_t(t)?;
                v.code.push(Op::GlobalSet(i));
            }
            0x25 => {
                let i = r.u32()?;
                let t = v.table(i)?;
                v.pop_t(I32)?;
                v.push(Some(t));
                v.code.push(Op::TableGet(i));
            }
            0x26 => {
                let i = r.u32()?;
                let t = v.table(i)?;
                v.pop_t(t)?;
                v.pop_t(I32)?;
                v.code.push(Op::TableSet(i));
            }
            0x28..=0x35 => {
                let (natural, t) = match op {
                    0x28 => (2, I32),
                    0x29 => (3, I64),
                    0x2a => (2, F32),
                    0x2b => (3, F64),
                    0x2c | 0x2d => (0, I32),
                    0x2e | 0x2f => (1, I32),
                    0x30 | 0x31 => (0, I64),
                    0x32 | 0x33 => (1, I64),
                    _ => (2, I64),
                };
                let (mem, offset) = v.memarg(&mut r, natural)?;
                v.pop_t(I32)?;
                v.push(Some(t));
                v.code.push(Op::Load { op, mem, offset });
            }
            0x36..=0x3e => {
                let (natural, t) = match op {
                    0x36 => (2, I32),
                    0x37 => (3, I64),
                    0x38 => (2, F32),
                    0x39 => (3, F64),
                    0x3a => (0, I32),
                    0x3b => (1, I32),
                    0x3c => (0, I64),
                    0x3d => (1, I64),
                    _ => (2, I64),
                };
                let (mem, offset) = v.memarg(&mut r, natural)?;
                v.pop_t(t)?;
                v.pop_t(I32)?;
                v.code.push(Op::Store { op, mem, offset });
            }
            0x3f => {
                let mem = r.u32()?;
                v.memory(mem)?;
                v.push(Some(I32));
                v.code.push(Op::MemorySize(mem));
            }
            0x40 => {
                let mem = r.u32()?;
                v.memory(mem)?;
                v.pop_t(I32)?;
                v.push(Some(I32));
                v.code.push(Op::MemoryGrow(mem));
            }
            0x41 => {
                let c = r.s32()?;
                v.push(Some(I32));
                v.code.push(Op::Const(c as u32 as u64));
            }
            0x42 => {
                let c = r.s64()?;
                v.push(Some(I64));
                v.code.push(Op::Const(c as u64));
            }
            0x43 => {
                let c = r.f32()?;
                v.push(Some(F32));
                v.code.push(Op::Const(c as u64));
            }
            0x44 => {
                let c = r.f64()?;
                v.push(Some(F64));
                v.code.push(Op::Const(c));
            }
            0x45..=0xc4 => {
                let (pops, push) = num_type(op).ok_or(Error::Malformed("opcode"))?;
                v.pop_ts(pops)?;
                v.push(Some(push));
                v.code.push(Op::Num(op));
            }
            0xd0 => {
                let t = r.valtype()?;
                if !matches!(t, FuncRef | ExternRef) {
                    return Err(Error::Malformed("reference type"));
                }
                v.push(Some(t));
                v.code.push(Op::Const(NULL));
            }
            0xd1 => {
                v.pop_ref()?;
                v.push(Some(I32));
                v.code.push(Op::RefIsNull);
            }
            0xd2 => {
                let i = r.u32()?;
                if !m.refs.get(i as usize).copied().unwrap_or(false) {
                    return Err(Error::Invalid("undeclared function reference"));
                }
                v.push(Some(FuncRef));
                v.code.push(Op::RefFunc(i));
            }
            0xfc => {
                let sub = r.u32()?;
                match sub {
                    0..=7 => {
                        let op = 0xc5 + sub as u8;
                        let (pops, push) = num_type(op).ok_or(Error::Malformed("opcode"))?;
                        v.pop_ts(pops)?;
                        v.push(Some(push));
                        v.code.push(Op::Num(op));
                    }
                    8 => {
                        let d = r.u32()?;
                        let mem = r.u32()?;
                        v.memory(mem)?;
                        v.data(d)?;
                        v.pop_ts(&[I32, I32, I32])?;
                        v.code.push(Op::MemoryInit { data: d, mem });
                    }
                    9 => {
                        let d = r.u32()?;
                        v.data(d)?;
                        v.code.push(Op::DataDrop(d));
                    }
                    10 => {
                        let dst = r.u32()?;
                        let src = r.u32()?;
                        v.memory(dst)?;
                        v.memory(src)?;
                        v.pop_ts(&[I32, I32, I32])?;
                        v.code.push(Op::MemoryCopy { dst, src });
                    }
                    11 => {
                        let mem = r.u32()?;
                        v.memory(mem)?;
                        v.pop_ts(&[I32, I32, I32])?;
                        v.code.push(Op::MemoryFill(mem));
                    }
                    12 => {
                        let elem = r.u32()?;
                        let table = r.u32()?;
                        if v.elem(elem)? != v.table(table)? {
                            return Err(MISMATCH);
                        }
                        v.pop_ts(&[I32, I32, I32])?;
                        v.code.push(Op::TableInit { table, elem });
                    }
                    13 => {
                        let elem = r.u32()?;
                        v.elem(elem)?;
                        v.code.push(Op::ElemDrop(elem));
                    }
                    14 => {
                        let dst = r.u32()?;
                        let src = r.u32()?;
                        if v.table(dst)? != v.table(src)? {
                            return Err(MISMATCH);
                        }
                        v.pop_ts(&[I32, I32, I32])?;
                        v.code.push(Op::TableCopy { dst, src });
                    }
                    15 => {
                        let i = r.u32()?;
                        let t = v.table(i)?;
                        v.pop_t(I32)?;
                        v.pop_t(t)?;
                        v.push(Some(I32));
                        v.code.push(Op::TableGrow(i));
                    }
                    16 => {
                        let i = r.u32()?;
                        v.table(i)?;
                        v.push(Some(I32));
                        v.code.push(Op::TableSize(i));
                    }
                    17 => {
                        let i = r.u32()?;
                        let t = v.table(i)?;
                        v.pop_t(I32)?;
                        v.pop_t(t)?;
                        v.pop_t(I32)?;
                        v.code.push(Op::TableFill(i));
                    }
                    _ => return Err(Error::Malformed("opcode")),
                }
            }
            0xfd => return Err(Error::Unsupported("SIMD")),
            0x06..=0x09 | 0x18 | 0x19 | 0x1f => return Err(Error::Unsupported("exceptions")),
            0x12 | 0x13 => return Err(Error::Unsupported("tail calls")),
            0xfe => return Err(Error::Unsupported("threads")),
            _ => return Err(Error::Malformed("opcode")),
        }
    }
    if !r.done() {
        return Err(Error::Malformed("section size mismatch"));
    }
    Ok(Body {
        params: ty.params.len() as u32,
        results: ty.results.len() as u32,
        locals: extra,
        code: v.code,
        targets: v.targets,
        max_height: v.max as u32,
    })
}
