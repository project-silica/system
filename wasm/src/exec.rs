//! Running a module: its instance (memories, tables, globals) and the
//! interpreter.

use crate::code::Op;
use crate::module::{Const, Mode, Module};
use crate::{Error, FuncType, NULL, Trap, num};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub const PAGE: usize = 65_536;
/// Maximum nested host-call depth (bounds native Rust stack recursion when
/// a host function re-enters the module, e.g. `cabi_realloc`).
const MAX_HOST_DEPTH: usize = 16;
/// High bit on a table slot marking a cross-instance external function handle
/// (used by component `call_indirect` tables populated across core instances).
pub(crate) const EXTERN_FUNC_BIT: u64 = 1 << 31;

/// How much a module may make its embedder hold: what the embedder pays
/// for (its memory), so it says how much.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Total linear memory across all memories, in 64 KiB pages.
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

    /// Call an external table entry (`EXTERN_FUNC_BIT` set) from `call_indirect`.
    fn call_extern(&mut self, _m: &mut Machine, _extern_id: u32, _ty: &FuncType, _args: &[u64], _results: &mut [u64]) -> Result<(), Trap> {
        Err(Trap::IndirectCallType)
    }
}

struct Frame {
    f: u32,
    pc: u32,
    fp: u32,
    base: u32,
}

/// A module's instance.
pub struct Machine {
    pub module: Arc<Module>,
    /// Its linear memories (memory 0 is the default memory).
    pub memories: Vec<Vec<u8>>,
    max_pages: Vec<u32>,
    total_memory_pages: u32,
    pub globals: Vec<u64>,
    pub(crate) tables: Vec<(Vec<u64>, u32)>,
    total_table_elems: u32,
    pub(crate) dropped_data: Vec<bool>,
    pub(crate) dropped_elem: Vec<bool>,
    stack: Vec<u64>,
    frames: Vec<Frame>,
    pub(crate) limits: Limits,
    /// Nested host calls in progress.
    host_depth: usize,
}

impl Machine {
    /// Instantiate `module` within `limits`: its memories, tables and
    /// globals, its active segments in place. The start function is not
    /// run ([`Machine::start`]).
    pub fn new(module: Arc<Module>, limits: Limits) -> Result<Machine, Error> {
        if module.has_non_func_imports() {
            return Err(Error::Unsupported("importing a table, memory or global"));
        }
        Self::build(module, limits, false)
    }

    /// Instantiate a core module inside a component, leaving imported tables,
    /// memories and globals as empty placeholders for the component linker.
    pub(crate) fn new_for_component(module: Arc<Module>, limits: Limits) -> Result<Machine, Error> {
        Self::build(module, limits, true)
    }

    fn build(module: Arc<Module>, limits: Limits, skip_imported: bool) -> Result<Machine, Error> {
        let imported_mems = if skip_imported { module.memory_imports.len() } else { 0 };
        let imported_tables = if skip_imported { module.table_imports.len() } else { 0 };

        let mut total_memory_pages = 0u32;
        let mut memories = Vec::with_capacity(module.memories.len());
        let mut max_pages = Vec::with_capacity(module.memories.len());
        let single_owned = module.memories.len() == 1 && imported_mems == 0;

        for (i, &(min, max)) in module.memories.iter().enumerate() {
            let most = max.unwrap_or(u32::MAX).min(limits.memory_pages);
            if i < imported_mems {
                memories.push(Vec::new());
                max_pages.push(most);
                continue;
            }
            if min > most {
                return Err(Error::TooBig("memory"));
            }
            total_memory_pages =
                total_memory_pages.checked_add(min).filter(|&tot| tot <= limits.memory_pages).ok_or(Error::TooBig("memory"))?;
            let reserve_pages = if single_owned { most } else { min };
            let mut mem = Vec::new();
            mem.try_reserve_exact(reserve_pages as usize * PAGE)
                .map_err(|_| Error::TooBig("memory: the most it may have cannot be held"))?;
            mem.resize(min as usize * PAGE, 0);
            memories.push(mem);
            max_pages.push(most);
        }

        let mut m = Machine {
            module: module.clone(),
            memories,
            max_pages,
            total_memory_pages,
            globals: Vec::with_capacity(module.globals.len()),
            tables: Vec::with_capacity(module.tables.len()),
            total_table_elems: 0,
            dropped_data: vec![false; module.datas.len()],
            dropped_elem: vec![false; module.elems.len()],
            stack: Vec::new(),
            frames: Vec::new(),
            limits,
            host_depth: 0,
        };
        for g in &module.globals {
            let v = m.constant(g.init);
            m.globals.push(v);
        }
        let mut total_table_elems = 0u32;
        for (i, t) in module.tables.iter().enumerate() {
            let most = t.max.unwrap_or(u32::MAX).min(limits.table_elems);
            if i < imported_tables {
                m.tables.push((Vec::new(), most));
                continue;
            }
            total_table_elems =
                total_table_elems.checked_add(t.min).filter(|&tot| tot <= limits.table_elems).ok_or(Error::TooBig("table"))?;
            let mut elems = Vec::new();
            elems.try_reserve_exact(t.min as usize).map_err(|_| Error::TooBig("table: elements cannot be held"))?;
            elems.resize(t.min as usize, NULL);
            m.tables.push((elems, most));
        }
        m.total_table_elems = total_table_elems;
        Ok(m)
    }

    /// Total linear memory pages currently allocated across all memories.
    pub fn total_memory_pages(&self) -> u32 {
        self.total_memory_pages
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
            if let Mode::Active { index, offset } = &d.mode {
                let at = self.constant(*offset) as u32;
                self.memory_init(*index, i as u32, at, 0, d.bytes.len() as u32)?;
                self.dropped_data[i] = true;
            }
        }
        if let Some(f) = module.start {
            self.invoke(host, f, &[])?;
        }
        Ok(())
    }

    pub(crate) fn constant(&self, c: Const) -> u64 {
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
        let frame_base = self.frames.len();
        self.stack.extend_from_slice(args);
        let r = self.execute(host, &module, f, frame_base);
        if let Err(t) = r {
            self.stack.truncate(at);
            self.frames.truncate(frame_base);
            return Err(t);
        }
        Ok(self.stack.split_off(self.stack.len() - n))
    }

    /// Bytes `at..at+len` of memory `mem`.
    pub fn bytes_in(&self, mem: u32, at: u32, len: u32) -> Result<&[u8], Trap> {
        let m = self.memories.get(mem as usize).ok_or(Trap::MemoryOutOfBounds)?;
        let end = (at as usize).checked_add(len as usize).ok_or(Trap::MemoryOutOfBounds)?;
        m.get(at as usize..end).ok_or(Trap::MemoryOutOfBounds)
    }

    /// Mutable bytes `at..at+len` of memory `mem`.
    pub fn bytes_mut_in(&mut self, mem: u32, at: u32, len: u32) -> Result<&mut [u8], Trap> {
        let m = self.memories.get_mut(mem as usize).ok_or(Trap::MemoryOutOfBounds)?;
        let end = (at as usize).checked_add(len as usize).ok_or(Trap::MemoryOutOfBounds)?;
        m.get_mut(at as usize..end).ok_or(Trap::MemoryOutOfBounds)
    }

    /// Bytes `at..at+len` of memory 0.
    pub fn bytes(&self, at: u32, len: u32) -> Result<&[u8], Trap> {
        self.bytes_in(0, at, len)
    }
    pub fn bytes_mut(&mut self, at: u32, len: u32) -> Result<&mut [u8], Trap> {
        self.bytes_mut_in(0, at, len)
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

    fn grow(&mut self, mem: u32, by: u32) -> u32 {
        let i = mem as usize;
        let pages = (self.memories[i].len() / PAGE) as u32;
        let Some(new_pages) = pages.checked_add(by).filter(|&n| n <= self.max_pages[i]) else { return u32::MAX };
        let Some(new_total) = self.total_memory_pages.checked_add(by).filter(|&tot| tot <= self.limits.memory_pages) else {
            return u32::MAX;
        };
        let add_bytes = (by as usize).saturating_mul(PAGE);
        if self.memories[i].try_reserve(add_bytes).is_err() {
            return u32::MAX;
        }
        self.memories[i].resize(new_pages as usize * PAGE, 0);
        self.total_memory_pages = new_total;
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

    fn memory_init(&mut self, mem: u32, d: u32, dst: u32, src: u32, n: u32) -> Result<(), Trap> {
        let Self { module, memories, dropped_data, .. } = self;
        let bytes: &[u8] = if dropped_data[d as usize] { &[] } else { &module.datas[d as usize].bytes };
        let src_end = (src as usize).checked_add(n as usize).ok_or(Trap::MemoryOutOfBounds)?;
        let s = bytes.get(src as usize..src_end).ok_or(Trap::MemoryOutOfBounds)?;
        let m = memories.get_mut(mem as usize).ok_or(Trap::MemoryOutOfBounds)?;
        let dst_end = (dst as usize).checked_add(n as usize).ok_or(Trap::MemoryOutOfBounds)?;
        m.get_mut(dst as usize..dst_end).ok_or(Trap::MemoryOutOfBounds)?.copy_from_slice(s);
        Ok(())
    }

    #[inline(always)]
    fn pop(&mut self) -> u64 {
        self.stack.pop().unwrap_or(0)
    }

    /// The effective address of an access of `size` bytes in memory `mem`.
    #[inline(always)]
    fn addr(&mut self, mem: u32, offset: u32, size: usize) -> Result<usize, Trap> {
        let a = self.pop() as u32 as usize + offset as usize;
        if a + size > self.memories[mem as usize].len() {
            return Err(Trap::MemoryOutOfBounds);
        }
        Ok(a)
    }

    /// Enter function `f` (defined, its arguments on the stack): its frame
    /// pointer and the stack height its operands start at.
    #[inline(always)]
    fn enter(&mut self, module: &Module, f: u32) -> Result<(usize, usize), Trap> {
        let body = &module.bodies[f as usize - module.imports.len()];
        let params = body.params as usize;
        let fp = self.stack.len() - params;
        let base = fp + params + body.locals as usize;
        if self.frames.len() + self.host_depth >= self.limits.frames || base + body.max_height as usize > self.limits.values {
            return Err(Trap::StackExhausted);
        }
        self.stack.resize(base, 0);
        self.stack.reserve(body.max_height as usize);
        Ok((fp, base))
    }

    fn call_host(&mut self, host: &mut dyn Host, module: &Module, f: u32) -> Result<(), Trap> {
        if self.host_depth >= MAX_HOST_DEPTH || self.frames.len() + self.host_depth >= self.limits.frames {
            return Err(Trap::StackExhausted);
        }
        let ty = module.func_type(f);
        let n_params = ty.params.len();
        let n_results = ty.results.len();
        let args_start = self.stack.len() - n_params;
        self.host_depth += 1;
        let r = if n_params <= 16 && n_results <= 4 {
            let mut args = [0u64; 16];
            let mut results = [0u64; 4];
            args[..n_params].copy_from_slice(&self.stack[args_start..]);
            self.stack.truncate(args_start);
            let r = host.call(self, f, &args[..n_params], &mut results[..n_results]);
            if r.is_ok() {
                self.stack.extend_from_slice(&results[..n_results]);
            }
            r
        } else {
            let args = self.stack.split_off(args_start);
            let mut results = vec![0u64; n_results];
            let r = host.call(self, f, &args, &mut results);
            if r.is_ok() {
                self.stack.extend_from_slice(&results);
            }
            r
        };
        self.host_depth -= 1;
        r
    }

    fn call_extern(&mut self, host: &mut dyn Host, extern_id: u32, ty: &FuncType) -> Result<(), Trap> {
        if self.host_depth >= MAX_HOST_DEPTH || self.frames.len() + self.host_depth >= self.limits.frames {
            return Err(Trap::StackExhausted);
        }
        let n_params = ty.params.len();
        let n_results = ty.results.len();
        let args_start = self.stack.len() - n_params;
        self.host_depth += 1;
        let r = if n_params <= 16 && n_results <= 4 {
            let mut args = [0u64; 16];
            let mut results = [0u64; 4];
            args[..n_params].copy_from_slice(&self.stack[args_start..]);
            self.stack.truncate(args_start);
            let r = host.call_extern(self, extern_id, ty, &args[..n_params], &mut results[..n_results]);
            if r.is_ok() {
                self.stack.extend_from_slice(&results[..n_results]);
            }
            r
        } else {
            let args = self.stack.split_off(args_start);
            let mut results = vec![0u64; n_results];
            let r = host.call_extern(self, extern_id, ty, &args, &mut results);
            if r.is_ok() {
                self.stack.extend_from_slice(&results);
            }
            r
        };
        self.host_depth -= 1;
        r
    }

    fn execute(&mut self, host: &mut dyn Host, module: &Module, func: u32, frame_base: usize) -> Result<(), Trap> {
        let imported = module.imports.len() as u32;
        if func < imported {
            return self.call_host(host, module, func);
        }
        let mut f = func;
        let (mut fp, mut base) = self.enter(module, f)?;
        let mut body = &module.bodies[(f - imported) as usize];
        let mut code = body.code.as_slice();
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
            let Some(&op) = code.get(pc) else { return Err(Trap::Unreachable) };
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
                    let n = body.results as usize;
                    let top = self.stack.len();
                    self.stack.copy_within(top - n..top, fp);
                    self.stack.truncate(fp + n);
                    if self.frames.len() == frame_base {
                        return Ok(());
                    }
                    let Some(fr) = self.frames.pop() else { return Ok(()) };
                    f = fr.f;
                    pc = fr.pc as usize;
                    fp = fr.fp as usize;
                    base = fr.base as usize;
                    body = &module.bodies[(f - imported) as usize];
                    code = body.code.as_slice();
                }
                Op::Call(c) => {
                    if c < imported {
                        self.call_host(host, module, c)?;
                    } else {
                        self.frames.push(Frame { f, pc: pc as u32, fp: fp as u32, base: base as u32 });
                        (fp, base) = self.enter(module, c)?;
                        f = c;
                        body = &module.bodies[(f - imported) as usize];
                        code = body.code.as_slice();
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
                    if r & EXTERN_FUNC_BIT != 0 {
                        let extern_id = (r & !EXTERN_FUNC_BIT) as u32;
                        self.call_extern(host, extern_id, &module.types[ty as usize])?;
                        continue;
                    }
                    let c = r as u32;
                    if module.types[ty as usize] != *module.func_type(c) {
                        return Err(Trap::IndirectCallType);
                    }
                    if c < imported {
                        self.call_host(host, module, c)?;
                    } else {
                        self.frames.push(Frame { f, pc: pc as u32, fp: fp as u32, base: base as u32 });
                        (fp, base) = self.enter(module, c)?;
                        f = c;
                        body = &module.bodies[(f - imported) as usize];
                        code = body.code.as_slice();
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
                Op::Load { op, mem, offset } => {
                    let v = match op {
                        0x28 | 0x2a => {
                            let a = self.addr(mem, offset, 4)?;
                            let m = &self.memories[mem as usize];
                            u32::from_le_bytes([m[a], m[a + 1], m[a + 2], m[a + 3]]) as u64
                        }
                        0x29 | 0x2b => {
                            let a = self.addr(mem, offset, 8)?;
                            let m = &self.memories[mem as usize];
                            let mut b = [0u8; 8];
                            b.copy_from_slice(&m[a..a + 8]);
                            u64::from_le_bytes(b)
                        }
                        0x2c => {
                            let a = self.addr(mem, offset, 1)?;
                            self.memories[mem as usize][a] as i8 as i32 as u32 as u64
                        }
                        0x2d | 0x31 => {
                            let a = self.addr(mem, offset, 1)?;
                            self.memories[mem as usize][a] as u64
                        }
                        0x2e => {
                            let a = self.addr(mem, offset, 2)?;
                            let m = &self.memories[mem as usize];
                            i16::from_le_bytes([m[a], m[a + 1]]) as i32 as u32 as u64
                        }
                        0x2f | 0x33 => {
                            let a = self.addr(mem, offset, 2)?;
                            let m = &self.memories[mem as usize];
                            u16::from_le_bytes([m[a], m[a + 1]]) as u64
                        }
                        0x30 => {
                            let a = self.addr(mem, offset, 1)?;
                            self.memories[mem as usize][a] as i8 as i64 as u64
                        }
                        0x32 => {
                            let a = self.addr(mem, offset, 2)?;
                            let m = &self.memories[mem as usize];
                            i16::from_le_bytes([m[a], m[a + 1]]) as i64 as u64
                        }
                        0x34 => {
                            let a = self.addr(mem, offset, 4)?;
                            let m = &self.memories[mem as usize];
                            i32::from_le_bytes([m[a], m[a + 1], m[a + 2], m[a + 3]]) as i64 as u64
                        }
                        _ => {
                            let a = self.addr(mem, offset, 4)?;
                            let m = &self.memories[mem as usize];
                            u32::from_le_bytes([m[a], m[a + 1], m[a + 2], m[a + 3]]) as u64
                        }
                    };
                    self.stack.push(v);
                }
                Op::Store { op, mem, offset } => {
                    let v = self.pop();
                    let size = match op {
                        0x36 | 0x38 | 0x3e => 4,
                        0x37 | 0x39 => 8,
                        0x3a | 0x3c => 1,
                        _ => 2,
                    };
                    let a = self.addr(mem, offset, size)?;
                    self.memories[mem as usize][a..a + size].copy_from_slice(&v.to_le_bytes()[..size]);
                }
                Op::MemorySize(mem) => {
                    let n = (self.memories[mem as usize].len() / PAGE) as u64;
                    self.stack.push(n);
                }
                Op::MemoryGrow(mem) => {
                    let by = self.pop() as u32;
                    let r = self.grow(mem, by);
                    self.stack.push(r as u64);
                }
                Op::MemoryInit { data, mem } => {
                    let n = self.pop() as u32;
                    let s = self.pop() as u32;
                    let dst = self.pop() as u32;
                    self.memory_init(mem, data, dst, s, n)?;
                }
                Op::DataDrop(d) => self.dropped_data[d as usize] = true,
                Op::MemoryCopy { dst, src } => {
                    let n = self.pop() as u32 as usize;
                    let s = self.pop() as u32 as usize;
                    let d = self.pop() as u32 as usize;
                    let s_end = s.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                    let d_end = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                    if s_end > self.memories[src as usize].len() || d_end > self.memories[dst as usize].len() {
                        return Err(Trap::MemoryOutOfBounds);
                    }
                    if dst == src {
                        self.memories[dst as usize].copy_within(s..s_end, d);
                    } else if src < dst {
                        let (left, right) = self.memories.split_at_mut(dst as usize);
                        right[0][d..d_end].copy_from_slice(&left[src as usize][s..s_end]);
                    } else {
                        let (left, right) = self.memories.split_at_mut(src as usize);
                        left[dst as usize][d..d_end].copy_from_slice(&right[0][s..s_end]);
                    }
                }
                Op::MemoryFill(mem) => {
                    let n = self.pop() as u32 as usize;
                    let v = self.pop() as u8;
                    let d = self.pop() as u32 as usize;
                    let end = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                    self.memories[mem as usize].get_mut(d..end).ok_or(Trap::MemoryOutOfBounds)?.fill(v);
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
