//! Running a module: its instance (memory, tables, globals) and the
//! interpreter.

use crate::code::Op;
use crate::module::{Const, Mode, Module};
use crate::{Error, NULL, Trap, num};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub const PAGE: usize = 65_536;
/// Maximum nested host-call depth (bounds native Rust stack recursion when
/// a host function re-enters the module, e.g. `cabi_realloc`).
const MAX_HOST_DEPTH: usize = 16;

/// How much a module may make its embedder hold: what the embedder pays
/// for (its memory), so it says how much.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Linear memory, in 64 KiB pages.
    pub memory_pages: u32,
    /// Total elements across all tables.
    pub table_elems: u32,
    /// Values on the stack (locals and operands of every frame), 8 bytes
    /// each.
    pub values: usize,
    /// Calls in progress.
    pub frames: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { memory_pages: 1024, table_elems: 1 << 20, values: 1 << 20, frames: 20_000 }
    }
}

/// What a module's imported functions are, to the embedder.
pub trait Host {
    /// Call import `import` (an index into [`Module::imports`]) with
    /// `args`, writing its results to `results`. `m` is the module's
    /// machine: its memory to read and write, its functions to call back
    /// (an allocator, say).
    fn call(&mut self, m: &mut Machine, import: u32, args: &[u64], results: &mut [u64]) -> Result<(), Trap>;
}

/// A module's instance.
pub struct Machine {
    pub module: Arc<Module>,
    /// Its linear memory.
    pub memory: Vec<u8>,
    max_pages: u32,
    pub globals: Vec<u64>,
    tables: Vec<(Vec<u64>, u32)>,
    total_table_elems: u32,
    dropped_data: Vec<bool>,
    dropped_elem: Vec<bool>,
    stack: Vec<u64>,
    limits: Limits,
    /// Calls in progress, across host functions calling back in.
    depth: usize,
    /// Nested host calls in progress.
    host_depth: usize,
}

struct Frame {
    f: u32,
    pc: u32,
    fp: u32,
}

impl Machine {
    /// Instantiate `module` within `limits`: its memory, tables and
    /// globals, its active segments in place. The start function is not
    /// run ([`Machine::start`]).
    pub fn new(module: Arc<Module>, limits: Limits) -> Result<Machine, Error> {
        // All the memory it may grow to is held from the start: growing
        // never fails below its limit and never moves it, and what the
        // limit costs is paid when the machine is made, by its maker.
        let (memory, max_pages) = match module.memory {
            Some((min, max)) => {
                let most = max.unwrap_or(u32::MAX).min(limits.memory_pages);
                if min > most {
                    return Err(Error::TooBig("memory"));
                }
                let mut mem = Vec::new();
                mem.try_reserve_exact(most as usize * PAGE).map_err(|_| Error::TooBig("memory: the most it may have cannot be held"))?;
                mem.resize(min as usize * PAGE, 0);
                (mem, most)
            }
            None => (Vec::new(), 0),
        };
        let mut m = Machine {
            module: module.clone(),
            memory,
            max_pages,
            globals: Vec::new(),
            tables: Vec::new(),
            total_table_elems: 0,
            dropped_data: vec![false; module.datas.len()],
            dropped_elem: vec![false; module.elems.len()],
            stack: Vec::new(),
            limits,
            depth: 0,
            host_depth: 0,
        };
        for g in &module.globals {
            let v = m.constant(g.init);
            m.globals.push(v);
        }
        let mut total_table_elems = 0u32;
        for t in &module.tables {
            total_table_elems =
                total_table_elems.checked_add(t.min).filter(|&tot| tot <= limits.table_elems).ok_or(Error::TooBig("table"))?;
            let mut elems = Vec::new();
            elems.try_reserve_exact(t.min as usize).map_err(|_| Error::TooBig("table: elements cannot be held"))?;
            elems.resize(t.min as usize, NULL);
            m.tables.push((elems, t.max.unwrap_or(u32::MAX).min(limits.table_elems)));
        }
        m.total_table_elems = total_table_elems;
        Ok(m)
    }

    /// Put the active segments in place and run the start function, as
    /// instantiation does; a segment out of bounds traps.
    pub fn start(&mut self, host: &mut dyn Host) -> Result<(), Trap> {
        let module = self.module.clone();
        for (i, e) in module.elems.iter().enumerate() {
            match &e.mode {
                Mode::Active { index, offset } => {
                    let at = self.constant(*offset) as u32;
                    self.table_init(*index, i as u32, at, 0, e.items.len() as u32)?;
                    self.dropped_elem[i] = true;
                }
                Mode::Declarative => self.dropped_elem[i] = true,
                Mode::Passive => {}
            }
        }
        for (i, d) in module.datas.iter().enumerate() {
            if let Mode::Active { offset, .. } = &d.mode {
                let at = self.constant(*offset) as u32;
                self.memory_init(i as u32, at, 0, d.bytes.len() as u32)?;
                self.dropped_data[i] = true;
            }
        }
        if let Some(f) = module.start {
            self.invoke(host, f, &[])?;
        }
        Ok(())
    }

    fn constant(&self, c: Const) -> u64 {
        match c {
            Const::Value(v) => v,
            Const::Global(g) => self.globals.get(g as usize).copied().unwrap_or(0),
            Const::Func(f) => f as u64,
        }
    }

    /// Call function `f` with `args`; its results.
    pub fn invoke(&mut self, host: &mut dyn Host, f: u32, args: &[u64]) -> Result<Vec<u64>, Trap> {
        let module = self.module.clone();
        let ty = module.func_type(f);
        if args.len() != ty.params.len() {
            return Err(Trap::Host(0));
        }
        let n = ty.results.len();
        let at = self.stack.len();
        self.stack.extend_from_slice(args);
        let r = self.execute(host, &module, f);
        if let Err(t) = r {
            self.stack.truncate(at);
            return Err(t);
        }
        Ok(self.stack.split_off(self.stack.len() - n))
    }

    /// Bytes `at..at+len` of memory.
    pub fn bytes(&self, at: u32, len: u32) -> Result<&[u8], Trap> {
        let end = (at as usize).checked_add(len as usize).ok_or(Trap::MemoryOutOfBounds)?;
        self.memory.get(at as usize..end).ok_or(Trap::MemoryOutOfBounds)
    }
    pub fn bytes_mut(&mut self, at: u32, len: u32) -> Result<&mut [u8], Trap> {
        let end = (at as usize).checked_add(len as usize).ok_or(Trap::MemoryOutOfBounds)?;
        self.memory.get_mut(at as usize..end).ok_or(Trap::MemoryOutOfBounds)
    }
    pub fn read_u32(&self, at: u32) -> Result<u32, Trap> {
        Ok(u32::from_le_bytes(self.bytes(at, 4)?.try_into().unwrap_or([0; 4])))
    }
    pub fn write_u32(&mut self, at: u32, v: u32) -> Result<(), Trap> {
        self.bytes_mut(at, 4)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn write_u64(&mut self, at: u32, v: u64) -> Result<(), Trap> {
        self.bytes_mut(at, 8)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn grow(&mut self, by: u32) -> u32 {
        let pages = (self.memory.len() / PAGE) as u32;
        let Some(new) = pages.checked_add(by).filter(|&n| n <= self.max_pages) else { return u32::MAX };
        // Held already (Machine::new).
        if new as usize * PAGE > self.memory.capacity() {
            return u32::MAX;
        }
        self.memory.resize(new as usize * PAGE, 0);
        pages
    }

    fn table_init(&mut self, t: u32, e: u32, dst: u32, src: u32, n: u32) -> Result<(), Trap> {
        let items: &[Const] = if self.dropped_elem[e as usize] { &[] } else { &self.module.elems[e as usize].items };
        let src_end = (src as usize).checked_add(n as usize).filter(|&x| x <= items.len()).ok_or(Trap::TableOutOfBounds)?;
        let dst_end = (dst as usize).checked_add(n as usize).ok_or(Trap::TableOutOfBounds)?;
        let table = &mut self.tables.get_mut(t as usize).ok_or(Trap::TableOutOfBounds)?.0;
        let out = table.get_mut(dst as usize..dst_end).ok_or(Trap::TableOutOfBounds)?;
        let globals = &self.globals;
        for (slot, &c) in out.iter_mut().zip(&items[src as usize..src_end]) {
            *slot = match c {
                Const::Value(v) => v,
                Const::Global(g) => globals.get(g as usize).copied().unwrap_or(0),
                Const::Func(f) => f as u64,
            };
        }
        Ok(())
    }

    fn memory_init(&mut self, d: u32, dst: u32, src: u32, n: u32) -> Result<(), Trap> {
        let module = self.module.clone();
        let bytes: &[u8] = if self.dropped_data[d as usize] { &[] } else { &module.datas[d as usize].bytes };
        let src_end = (src as usize).checked_add(n as usize).ok_or(Trap::MemoryOutOfBounds)?;
        let s = bytes.get(src as usize..src_end).ok_or(Trap::MemoryOutOfBounds)?;
        self.bytes_mut(dst, n)?.copy_from_slice(s);
        Ok(())
    }

    #[inline(always)]
    fn pop(&mut self) -> u64 {
        self.stack.pop().unwrap_or(0)
    }

    /// The effective address of an access of `size` bytes.
    #[inline(always)]
    fn addr(&mut self, offset: u32, size: usize) -> Result<usize, Trap> {
        let a = self.pop() as u32 as usize + offset as usize;
        if a + size > self.memory.len() {
            return Err(Trap::MemoryOutOfBounds);
        }
        Ok(a)
    }

    /// Enter function `f` (defined, its arguments on the stack): its frame
    /// pointer and the stack height its operands start at.
    #[inline(always)]
    fn enter(&mut self, module: &Module, f: u32, frames: usize) -> Result<(usize, usize), Trap> {
        let body = &module.bodies[f as usize - module.imports.len()];
        let params = module.func_type(f).params.len();
        let fp = self.stack.len() - params;
        let base = fp + params + body.locals as usize;
        if self.depth + frames >= self.limits.frames || base + body.max_height as usize > self.limits.values {
            return Err(Trap::StackExhausted);
        }
        self.stack.resize(base, 0);
        self.stack.reserve(body.max_height as usize);
        Ok((fp, base))
    }

    fn call_host(&mut self, host: &mut dyn Host, module: &Module, f: u32) -> Result<(), Trap> {
        if self.host_depth >= MAX_HOST_DEPTH || self.depth >= self.limits.frames {
            return Err(Trap::StackExhausted);
        }
        let ty = module.func_type(f);
        let args = self.stack.split_off(self.stack.len() - ty.params.len());
        let mut results = vec![0u64; ty.results.len()];
        self.depth += 1;
        self.host_depth += 1;
        let r = host.call(self, f, &args, &mut results);
        self.host_depth -= 1;
        self.depth -= 1;
        r?;
        self.stack.extend_from_slice(&results);
        Ok(())
    }

    fn execute(&mut self, host: &mut dyn Host, module: &Module, func: u32) -> Result<(), Trap> {
        let imported = module.imports.len() as u32;
        if func < imported {
            return self.call_host(host, module, func);
        }
        let mut frames: Vec<Frame> = Vec::new();
        let mut f = func;
        let (mut fp, mut base) = self.enter(module, f, 0)?;
        let mut body = &module.bodies[(f - imported) as usize];
        let mut pc = 0usize;
        // Fuzzing only: a module that loops for ever ends (a production
        // build has no budget: its holder ends it).
        #[cfg(fuzzing)]
        let mut steps = 0u32;
        loop {
            #[cfg(fuzzing)]
            {
                steps += 1;
                if steps > 200_000 {
                    return Err(Trap::Host(u32::MAX));
                }
            }
            let Some(&op) = body.code.get(pc) else { return Err(Trap::Unreachable) };
            pc += 1;
            match op {
                Op::Unreachable => return Err(Trap::Unreachable),
                Op::Br { to, keep, height } => {
                    self.branch(base, keep, height);
                    pc = to as usize;
                }
                Op::BrIf { to, keep, height } => {
                    if self.pop() as u32 != 0 {
                        self.branch(base, keep, height);
                        pc = to as usize;
                    }
                }
                Op::BrUnless { to } => {
                    if self.pop() as u32 == 0 {
                        pc = to as usize;
                    }
                }
                Op::Jump { to } => pc = to as usize,
                Op::BrTable { at, len } => {
                    let i = (self.pop() as u32).min(len);
                    let Some(t) = body.targets.get((at + i) as usize) else { return Err(Trap::Unreachable) };
                    self.branch(base, t.keep, t.height);
                    pc = t.to as usize;
                }
                Op::Return => {
                    let n = module.func_type(f).results.len();
                    let top = self.stack.len();
                    self.stack.copy_within(top - n..top, fp);
                    self.stack.truncate(fp + n);
                    let Some(fr) = frames.pop() else { return Ok(()) };
                    f = fr.f;
                    pc = fr.pc as usize;
                    fp = fr.fp as usize;
                    body = &module.bodies[(f - imported) as usize];
                    base = fp + module.func_type(f).params.len() + body.locals as usize;
                }
                Op::Call(c) => {
                    if c < imported {
                        self.call_host(host, module, c)?;
                    } else {
                        frames.push(Frame { f, pc: pc as u32, fp: fp as u32 });
                        (fp, base) = self.enter(module, c, frames.len())?;
                        f = c;
                        body = &module.bodies[(f - imported) as usize];
                        pc = 0;
                    }
                }
                Op::CallIndirect { ty, table } => {
                    let i = self.pop() as u32;
                    let t = &self.tables[table as usize].0;
                    let r = *t.get(i as usize).ok_or(Trap::TableOutOfBounds)?;
                    if r == NULL {
                        return Err(Trap::UninitializedElement);
                    }
                    let c = r as u32;
                    if module.types[ty as usize] != *module.func_type(c) {
                        return Err(Trap::IndirectCallType);
                    }
                    if c < imported {
                        self.call_host(host, module, c)?;
                    } else {
                        frames.push(Frame { f, pc: pc as u32, fp: fp as u32 });
                        (fp, base) = self.enter(module, c, frames.len())?;
                        f = c;
                        body = &module.bodies[(f - imported) as usize];
                        pc = 0;
                    }
                }
                Op::Drop => {
                    self.pop();
                }
                Op::Select => {
                    let c = self.pop() as u32;
                    let b = self.pop();
                    if c == 0 {
                        self.pop();
                        self.stack.push(b);
                    }
                }
                Op::LocalGet(i) => {
                    let v = self.stack[fp + i as usize];
                    self.stack.push(v);
                }
                Op::LocalSet(i) => {
                    let v = self.pop();
                    self.stack[fp + i as usize] = v;
                }
                Op::LocalTee(i) => {
                    let v = *self.stack.last().unwrap_or(&0);
                    self.stack[fp + i as usize] = v;
                }
                Op::GlobalGet(i) => {
                    let v = self.globals[i as usize];
                    self.stack.push(v);
                }
                Op::GlobalSet(i) => {
                    let v = self.pop();
                    self.globals[i as usize] = v;
                }
                Op::TableGet(t) => {
                    let i = self.pop() as u32;
                    let v = *self.tables[t as usize].0.get(i as usize).ok_or(Trap::TableOutOfBounds)?;
                    self.stack.push(v);
                }
                Op::TableSet(t) => {
                    let v = self.pop();
                    let i = self.pop() as u32;
                    *self.tables[t as usize].0.get_mut(i as usize).ok_or(Trap::TableOutOfBounds)? = v;
                }
                Op::TableSize(t) => {
                    let n = self.tables[t as usize].0.len() as u64;
                    self.stack.push(n);
                }
                Op::TableGrow(t) => {
                    let n = self.pop() as u32;
                    let v = self.pop();
                    let limit = self.limits.table_elems;
                    let total_ok = self.total_table_elems.checked_add(n).filter(|&tot| tot <= limit);
                    let (table, max) = &mut self.tables[t as usize];
                    let old = table.len() as u32;
                    let r = match (total_ok, old.checked_add(n).filter(|x| x <= max)) {
                        (Some(new_total), Some(new)) if table.try_reserve_exact(n as usize).is_ok() => {
                            table.resize(new as usize, v);
                            self.total_table_elems = new_total;
                            old
                        }
                        _ => u32::MAX,
                    };
                    self.stack.push(r as u64);
                }
                Op::TableFill(t) => {
                    let n = self.pop() as u32 as usize;
                    let v = self.pop();
                    let i = self.pop() as u32 as usize;
                    let end = i.checked_add(n).ok_or(Trap::TableOutOfBounds)?;
                    let table = &mut self.tables[t as usize].0;
                    table.get_mut(i..end).ok_or(Trap::TableOutOfBounds)?.fill(v);
                }
                Op::TableCopy { dst, src } => {
                    let n = self.pop() as u32 as usize;
                    let s = self.pop() as u32 as usize;
                    let d = self.pop() as u32 as usize;
                    let s_end = s.checked_add(n).ok_or(Trap::TableOutOfBounds)?;
                    let d_end = d.checked_add(n).ok_or(Trap::TableOutOfBounds)?;
                    if s_end > self.tables[src as usize].0.len() || d_end > self.tables[dst as usize].0.len() {
                        return Err(Trap::TableOutOfBounds);
                    }
                    if src == dst {
                        self.tables[dst as usize].0.copy_within(s..s_end, d);
                    } else if src < dst {
                        let (left, right) = self.tables.split_at_mut(dst as usize);
                        right[0].0[d..d_end].copy_from_slice(&left[src as usize].0[s..s_end]);
                    } else {
                        let (left, right) = self.tables.split_at_mut(src as usize);
                        left[dst as usize].0[d..d_end].copy_from_slice(&right[0].0[s..s_end]);
                    }
                }
                Op::TableInit { table, elem } => {
                    let n = self.pop() as u32;
                    let s = self.pop() as u32;
                    let d = self.pop() as u32;
                    self.table_init(table, elem, d, s, n)?;
                }
                Op::ElemDrop(e) => self.dropped_elem[e as usize] = true,
                Op::Load { op, offset } => {
                    let v = match op {
                        0x28 | 0x2a => {
                            let a = self.addr(offset, 4)?;
                            u32::from_le_bytes([self.memory[a], self.memory[a + 1], self.memory[a + 2], self.memory[a + 3]]) as u64
                        }
                        0x29 | 0x2b => {
                            let a = self.addr(offset, 8)?;
                            let mut b = [0u8; 8];
                            b.copy_from_slice(&self.memory[a..a + 8]);
                            u64::from_le_bytes(b)
                        }
                        0x2c => {
                            let a = self.addr(offset, 1)?;
                            self.memory[a] as i8 as i32 as u32 as u64
                        }
                        0x2d | 0x31 => {
                            let a = self.addr(offset, 1)?;
                            self.memory[a] as u64
                        }
                        0x2e => {
                            let a = self.addr(offset, 2)?;
                            i16::from_le_bytes([self.memory[a], self.memory[a + 1]]) as i32 as u32 as u64
                        }
                        0x2f | 0x33 => {
                            let a = self.addr(offset, 2)?;
                            u16::from_le_bytes([self.memory[a], self.memory[a + 1]]) as u64
                        }
                        0x30 => {
                            let a = self.addr(offset, 1)?;
                            self.memory[a] as i8 as i64 as u64
                        }
                        0x32 => {
                            let a = self.addr(offset, 2)?;
                            i16::from_le_bytes([self.memory[a], self.memory[a + 1]]) as i64 as u64
                        }
                        0x34 => {
                            let a = self.addr(offset, 4)?;
                            i32::from_le_bytes([self.memory[a], self.memory[a + 1], self.memory[a + 2], self.memory[a + 3]]) as i64 as u64
                        }
                        _ => {
                            let a = self.addr(offset, 4)?;
                            u32::from_le_bytes([self.memory[a], self.memory[a + 1], self.memory[a + 2], self.memory[a + 3]]) as u64
                        }
                    };
                    self.stack.push(v);
                }
                Op::Store { op, offset } => {
                    let v = self.pop();
                    let size = match op {
                        0x36 | 0x38 | 0x3e => 4,
                        0x37 | 0x39 => 8,
                        0x3a | 0x3c => 1,
                        _ => 2,
                    };
                    let a = self.addr(offset, size)?;
                    self.memory[a..a + size].copy_from_slice(&v.to_le_bytes()[..size]);
                }
                Op::MemorySize => {
                    let n = (self.memory.len() / PAGE) as u64;
                    self.stack.push(n);
                }
                Op::MemoryGrow => {
                    let by = self.pop() as u32;
                    let r = self.grow(by);
                    self.stack.push(r as u64);
                }
                Op::MemoryInit(d) => {
                    let n = self.pop() as u32;
                    let s = self.pop() as u32;
                    let dst = self.pop() as u32;
                    self.memory_init(d, dst, s, n)?;
                }
                Op::DataDrop(d) => self.dropped_data[d as usize] = true,
                Op::MemoryCopy => {
                    let n = self.pop() as u32 as usize;
                    let s = self.pop() as u32 as usize;
                    let d = self.pop() as u32 as usize;
                    let s_end = s.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                    let d_end = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                    if s_end > self.memory.len() || d_end > self.memory.len() {
                        return Err(Trap::MemoryOutOfBounds);
                    }
                    self.memory.copy_within(s..s_end, d);
                }
                Op::MemoryFill => {
                    let n = self.pop() as u32 as usize;
                    let v = self.pop() as u8;
                    let d = self.pop() as u32 as usize;
                    let end = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                    self.memory.get_mut(d..end).ok_or(Trap::MemoryOutOfBounds)?.fill(v);
                }
                Op::Const(c) => self.stack.push(c),
                Op::RefIsNull => {
                    let r = self.pop();
                    self.stack.push((r == NULL) as u64);
                }
                Op::RefFunc(i) => self.stack.push(i as u64),
                Op::Num(op) => num::run(op, &mut self.stack)?,
            }
        }
    }

    /// Keep the top `keep` values at `height` above `base`.
    #[inline(always)]
    fn branch(&mut self, base: usize, keep: u32, height: u32) {
        let to = base + height as usize;
        let top = self.stack.len();
        let keep = keep as usize;
        if top - keep != to {
            self.stack.copy_within(top - keep..top, to);
            self.stack.truncate(to + keep);
        }
    }
}
