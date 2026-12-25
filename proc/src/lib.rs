#![no_std]
#![deny(unsafe_code)]

use libsys::{self as sys, Cap, Error, ObjectType, Rights, sched_bits};
use silica_formats::elf::{EM_NATIVE, Elf, ElfError, PF_W, PF_X, Segment};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{free_slot, release_slot};
use silica_rt::mem::{self, Object};
use silica_rt::{PROCESS_MAGIC, ProcessInfo, slots};

pub mod root;

pub const INFO_VADDR: usize = 0x7F00_0000_0000;
pub const IPC_VADDR: usize = 0x7F00_0001_0000;
pub const STACK_VADDR: usize = 0x7F00_0010_0000;
const LARGE_STACK_VADDR: usize = 0x7F00_0020_0000;
const STACK_BITS: u8 = 18;
const SPACE_BITS: u8 = 10;
const ASPACE_BITS: u8 = 16;
const CHUNK_BITS: u8 = 20;
pub const FAULT_BADGE: u64 = 1 << 62;
pub const MAX_GRANTS: usize = 2048;
const FIRST_IMAGE_SLOT: u64 = 64;
pub const ZERO_PAGES: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct Parent {
    pub space: Cap,
    pub scratch: usize,
    pub exit: Cap,
    pub fault: Cap,
    pub debug: Cap,
    pub cpus: u64,
    pub clock: [u64; 3],
    pub time: Cap,
    pub sched: Cap,
    pub cpu_features: [u64; 4],
}

#[derive(Clone, Copy, Debug)]
pub struct Grant {
    pub cap: Cap,
    pub rights: Rights,
    pub badge: u64,
    pub give: bool,
}

impl Grant {
    pub const fn lend(cap: Cap, rights: Rights) -> Grant {
        Grant { cap, rights, badge: 0, give: false }
    }
    pub const fn badged(cap: Cap, rights: Rights, badge: u64) -> Grant {
        Grant { cap, rights, badge, give: false }
    }
    pub const fn give(cap: Cap) -> Grant {
        Grant { cap, rights: Rights::ALL, badge: 0, give: true }
    }
    pub const fn none() -> Grant {
        Grant { cap: Cap::NONE, rights: Rights::NONE, badge: 0, give: false }
    }
}

#[derive(Debug)]
pub struct Child {
    objects: Cap,
    objects_bits: u8,
    pieces: Vec<(Cap, u8)>,
    mem_bits: u8,
    thread: Cap,
    space: Cap,
    aspace: Cap,
    zero_pages: Vec<Object>,
}

const _: fn() = || {
    trait MovesOnce<Marker> {
        fn check() {}
    }
    impl<T: ?Sized> MovesOnce<()> for T {}
    struct Duplicable;
    impl<T: Clone> MovesOnce<Duplicable> for T {}
    let _ = <Child as MovesOnce<_>>::check;
};

impl Parent {
    pub fn of(info: &ProcessInfo, exit: Cap, scratch: usize) -> Parent {
        Parent {
            space: slots::SPACE,
            scratch,
            exit,
            fault: Cap::NONE,
            debug: slots::DEBUG,
            cpus: info.cpus,
            clock: info.clock,
            time: if matches!(sys::inspect_slot(slots::SPACE, slots::TIME.0), Ok(Some(_))) { slots::TIME } else { Cap::NONE },
            sched: slots::SCHED,
            cpu_features: info.cpu_features,
        }
    }
}

impl Child {
    pub fn untyped(&self) -> Cap {
        self.objects
    }

    pub fn mem_bits(&self) -> u8 {
        self.mem_bits
    }

    pub fn thread(&self) -> Cap {
        self.thread
    }

    pub fn space(&self) -> Cap {
        self.space
    }

    pub fn aspace(&self) -> Cap {
        self.aspace
    }

    pub fn answer_peer_fault(&mut self, m: &sys::Message) -> bool {
        self.answer_peer_fault_parked(m, None)
    }

    pub fn answer_peer_fault_parked(&mut self, m: &sys::Message, parked: Option<silica_rt::ipc::Parked>) -> bool {
        let at = m.words[1];
        if m.info.label() != sys::FAULT_LABEL + sys::Fault::Page as u64 || !(mem::PEER_BASE..mem::PEER_END).contains(&at) {
            return false;
        }
        if self.zero_pages.len() >= ZERO_PAGES {
            let oldest = self.zero_pages.remove(0);
            #[allow(unsafe_code)]
            unsafe {
                oldest.destroy()
            };
        }
        let Ok(page) = Object::new(ObjectType::Frame, 12) else { return false };
        let rights = Rights(Rights::READ.0 | Rights::WRITE.0);
        let mapped = match parked {
            Some(token) => token.fault_map(self.aspace, page.cap(), at as usize, rights),
            None => sys::fault_map(self.aspace, page.cap(), at as usize, rights),
        };
        if mapped.is_ok() {
            self.zero_pages.push(page);
            return true;
        }
        #[allow(unsafe_code)]
        unsafe {
            page.destroy()
        };
        false
    }

    pub fn capture_regs(&self) -> Result<[u64; sys::THREAD_REGS_WORDS], Error> {
        capture_thread_regs(self.thread)
    }

    pub fn take_back(&self, index: u64, to: u64) -> Result<(), Error> {
        sys::cap_move_from(slots::SPACE, to, self.space, index)
    }

    pub fn destroy(self) -> Result<(), Error> {
        #[allow(unsafe_code)]
        unsafe {
            sys::cap_revoke(self.objects)?;
            for (piece, _) in &self.pieces {
                sys::cap_revoke(*piece)?;
            }
            give_back_budget(self.objects, self.objects_bits, &self.pieces);
        }
        for cap in [self.thread, self.space, self.aspace] {
            release_slot(cap.0);
        }
        for page in self.zero_pages {
            #[allow(unsafe_code)]
            unsafe {
                page.destroy()
            };
        }
        Ok(())
    }
}

pub fn capture_thread_regs(thread: Cap) -> Result<[u64; sys::THREAD_REGS_WORDS], Error> {
    let page = Object::new(ObjectType::Frame, 12)?;
    let r = sys::thread_regs_read(thread, page.cap(), 0, false);
    if let Err(e) = r {
        #[allow(unsafe_code)]
        unsafe {
            page.destroy()
        };
        return Err(e);
    }
    let mut regs = [0u64; sys::THREAD_REGS_WORDS];
    if let Ok(mapped) = mem::Lent::map(page.cap(), 12, Rights::READ) {
        let mut raw = [0u8; sys::THREAD_REGS_WORDS * 8];
        mapped.region().read_bytes(0, &mut raw);
        for (i, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
            regs[i] = u64::from_le_bytes(*chunk);
        }
    }
    #[allow(unsafe_code)]
    unsafe {
        page.destroy()
    };
    Ok(regs)
}

pub fn format_minidump(app_id: &str, ip: u64, addr: u64, code: u64, sp: u64, thread_regs: &[[u64; sys::THREAD_REGS_WORDS]]) -> Vec<u8> {
    let id_bytes = app_id.as_bytes();
    let id_len = id_bytes.len().min(64);
    let total = 8 + 4 + id_len + 32 + 4 + thread_regs.len() * sys::THREAD_REGS_WORDS * 8;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"SLMD\x01\x00\x00\x00");
    out.extend_from_slice(&(id_len as u32).to_le_bytes());
    out.extend_from_slice(&id_bytes[..id_len]);
    out.extend_from_slice(&ip.to_le_bytes());
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&sp.to_le_bytes());
    out.extend_from_slice(&(thread_regs.len() as u32).to_le_bytes());
    for regs in thread_regs {
        for &w in regs {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }
    out
}

pub fn seed(boot: &[u8; 32], name: &str, start: u64) -> [u8; 32] {
    silica_crypto::blake2s::Blake2s::keyed(boot).update(b"silica child seed").update(name.as_bytes()).update(&start.to_le_bytes()).finish()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    Image(ElfError),
    Segment,
    TooMany,
    NoSlot,
    Kernel(Error),
}

impl From<Error> for SpawnError {
    fn from(e: Error) -> SpawnError {
        SpawnError::Kernel(e)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Program<'a> {
    pub image: &'a [u8],
    pub mem_bits: u8,
    pub mem_more: u64,
    pub id: u64,
    pub grants: &'a [Grant],
    pub args: [u64; 8],
    pub space_bits: u8,
    pub aspace_bits: u8,
    pub log: Option<(Cap, Cap)>,
    pub events: Option<Cap>,
    pub keep: Option<Cap>,
    pub time: Option<(Cap, bool)>,
    pub options: &'a [u8],
    pub sched: Option<Cap>,
    pub sched_extra: &'a [Cap],
    pub sched_grant: bool,
    pub mint_sched: bool,
    pub isolated: bool,
    pub says_serving: Option<(Cap, u64)>,
    pub stack_bits: u8,
    pub more: bool,
    pub contiguous: bool,
}

impl<'a> Program<'a> {
    pub fn new(image: &'a [u8], id: u64) -> Self {
        Program {
            image,
            mem_bits: 22,
            mem_more: 0,
            id,
            grants: &[],
            args: [0; 8],
            space_bits: SPACE_BITS,
            aspace_bits: ASPACE_BITS,
            log: None,
            events: None,
            keep: None,
            time: None,
            options: &[],
            sched: None,
            sched_extra: &[],
            sched_grant: false,
            mint_sched: false,
            isolated: false,
            says_serving: None,
            stack_bits: STACK_BITS,
            more: false,
            contiguous: false,
        }
    }

    pub fn memory(self, bytes: u64) -> Option<Self> {
        let bits = bytes.checked_ilog2()?;
        let least = 1 << bits.saturating_sub(3).max(PIECE_MIN_BITS.into());
        Some(Program { mem_bits: bits as u8, mem_more: (bytes - (1 << bits)) / least * least, ..self })
    }
}

pub const MAX_SEGMENTS: usize = 16;

struct CheckedImage<'a> {
    elf: Elf<'a>,
    segments: Vec<(Segment<'a>, (u64, u64))>,
    span: (u64, u64),
}

fn check_image_elf<'a>(image: &'a [u8]) -> Result<CheckedImage<'a>, SpawnError> {
    let elf = Elf::parse(image, EM_NATIVE).map_err(SpawnError::Image)?;
    let mut segments: Vec<(Segment, (u64, u64))> = Vec::new();
    let mut span = (u64::MAX, 0);
    for seg in elf.segments() {
        if seg.flags & PF_W != 0 && seg.flags & PF_X != 0 {
            return Err(SpawnError::Segment);
        }
        let start = seg.vaddr & !0xFFF;
        let end = seg.vaddr.checked_add(seg.memsz).and_then(|e| e.checked_add(0xFFF)).ok_or(SpawnError::Segment)? & !0xFFF;
        if end > INFO_VADDR as u64 || segments.len() == MAX_SEGMENTS {
            return Err(SpawnError::Segment);
        }
        if segments.iter().any(|&(_, (s, e))| start < e && s < end) {
            return Err(SpawnError::Segment);
        }
        span = (start.min(span.0), end.max(span.1));
        segments.push((seg, (start, end)));
    }
    if span.0 >= span.1 {
        return Err(SpawnError::Segment);
    }
    Ok(CheckedImage { elf, segments, span })
}

pub fn check_image(image: &[u8]) -> Result<Vec<(u64, u64)>, SpawnError> {
    Ok(check_image_elf(image)?.segments.into_iter().map(|(_, pages)| pages).collect())
}

fn frames(start: u64, end: u64, large: bool) -> impl Iterator<Item = (u64, u8)> {
    const LARGE: u64 = 1 << sys::LARGE_BITS;
    let boundary = start.next_multiple_of(LARGE);
    let first = if large && end.saturating_sub(boundary) >= LARGE { boundary } else { end };
    let mut at = start;
    core::iter::from_fn(move || {
        let (upto, most) = if at < first { (first, CHUNK_BITS) } else { (end, sys::LARGE_BITS) };
        let bits = upto.checked_sub(at)?.checked_ilog2()?.min(most.into()) as u8;
        let frame = (at, bits);
        at += 1 << bits;
        Some(frame)
    })
}

fn page_tables(frames: impl Iterator<Item = (u64, u8)>) -> u64 {
    let mut last = u64::MAX;
    let mut tables = 0;
    for (at, bits) in frames.filter(|&(_, bits)| bits < sys::LARGE_BITS) {
        let (from, to) = (at >> sys::LARGE_BITS, (at + (1 << bits) - 1) >> sys::LARGE_BITS);
        tables += to - from + u64::from(from != last);
        last = to;
    }
    tables
}

fn aspace_bits(from: &impl Image, prog: &Program) -> Result<u8, SpawnError> {
    let image = |tables: u64, (low, high): (u64, u64)| tables + (high.saturating_sub(low) >> 30) + 3;
    let whole = |bytes: &[u8]| -> Result<u64, SpawnError> {
        let CheckedImage { segments, span, .. } = check_image_elf(bytes)?;
        let frames = segments.iter().flat_map(|&(_, (start, end))| frames(start, end, false));
        Ok(image(page_tables(frames), span))
    };
    let mut pages = 5 + match from.prepared() {
        Some(prep) => image(prep.tables, prep.span),
        None => whole(prog.image)?,
    };
    if let Some(interp) = from.interp() {
        pages += whole(interp)?;
    }
    Ok(prog.aspace_bits.max((pages << 12).next_power_of_two().trailing_zeros() as u8))
}

pub struct Prepared {
    entry: u64,
    pie: bool,
    span: (u64, u64),
    phdr_vaddr: u64,
    phent: u64,
    phnum: u64,
    has_interp: bool,
    shared: Vec<SharedFrame>,
    writable: Vec<WritableChunk>,
    tables: u64,
}

struct SharedFrame {
    frame: Object,
    vaddr: usize,
    bits: u8,
    rights: Rights,
}

struct WritableChunk {
    vaddr: usize,
    bits: u8,
    rights: Rights,
    data: Vec<u8>,
    offset: usize,
}

impl Prepared {
    pub fn new(p: &Parent, image: &[u8]) -> Result<Prepared, SpawnError> {
        let CheckedImage { elf, segments, span } = check_image_elf(image)?;
        let has_interp = elf.interp().map_err(SpawnError::Image)?.is_some();
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let scratch_large = p.scratch & ((1usize << sys::LARGE_BITS) - 1) == 0;
        let mut prep = Prepared {
            entry: elf.entry,
            pie: elf.pie,
            span,
            phdr_vaddr: elf.phdr_vaddr().unwrap_or(0),
            phent: elf.phent() as u64,
            phnum: elf.phnum() as u64,
            has_interp,
            shared: Vec::new(),
            writable: Vec::new(),
            tables: 0,
        };
        for (seg, (start, end)) in segments {
            let writable = seg.flags & PF_W != 0;
            let rights = Rights(
                Rights::READ.0 | if writable { Rights::WRITE.0 } else { 0 } | if seg.flags & PF_X != 0 { Rights::EXEC.0 } else { 0 },
            );
            let mut todo: Vec<(u64, u8)> = frames(start, end, !writable && scratch_large).collect();
            todo.reverse();
            while let Some((at, bits)) = todo.pop() {
                let size = 1u64 << bits;
                let from = at.max(seg.vaddr);
                let off = (from - seg.vaddr) as usize;
                let (data, offset) = if off < seg.data.len() {
                    let n = (seg.data.len() - off).min((at + size - from) as usize);
                    (&seg.data[off..off + n], (from - at) as usize)
                } else {
                    (&[][..], 0)
                };
                if writable {
                    prep.writable.push(WritableChunk { vaddr: at as usize, bits, rights, data: data.to_vec(), offset });
                } else {
                    let frame = match Object::new(ObjectType::Frame, bits) {
                        Err(Error::NoMemory) if bits > PIECE_MIN_BITS => {
                            todo.extend([(at + size / 2, bits - 1), (at, bits - 1)]);
                            continue;
                        }
                        frame => frame?,
                    };
                    if !data.is_empty() {
                        if let Err(e) = mem::map_growing(frame.cap(), p.scratch, rw) {
                            #[allow(unsafe_code)]
                            unsafe {
                                frame.destroy()
                            };
                            return Err(e.into());
                        }
                        copy(data, p.scratch + offset);
                        #[allow(unsafe_code)]
                        let unmap = unsafe { sys::unmap(frame.cap()) };
                        if let Err(e) = unmap {
                            #[allow(unsafe_code)]
                            unsafe {
                                frame.destroy()
                            };
                            return Err(e.into());
                        }
                    }
                    prep.shared.push(SharedFrame { frame, vaddr: at as usize, bits, rights });
                }
            }
        }
        let shared = prep.shared.iter().map(|f| (f.vaddr as u64, f.bits));
        prep.tables = page_tables(shared.chain(prep.writable.iter().map(|w| (w.vaddr as u64, w.bits))));
        prep.writable.sort_by_key(|w| core::cmp::Reverse(w.bits));
        Ok(prep)
    }

    pub fn writable_bytes(&self) -> u64 {
        self.writable.iter().map(|w| 1u64 << w.bits).sum()
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        for sf in self.shared.drain(..) {
            #[allow(unsafe_code)]
            unsafe {
                sf.frame.destroy()
            };
        }
    }
}

impl core::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Prepared")
            .field("entry", &self.entry)
            .field("shared", &self.shared.len())
            .field("writable", &self.writable.len())
            .finish()
    }
}

trait Image {
    fn prepared(&self) -> Option<&Prepared> {
        None
    }
    fn interp(&self) -> Option<&[u8]> {
        None
    }
}

struct Bytes;
struct Ready<'a>(&'a Prepared);
struct Linked<'a>(Option<&'a Prepared>, Option<&'a [u8]>);

impl Image for Bytes {}

impl Image for Ready<'_> {
    fn prepared(&self) -> Option<&Prepared> {
        Some(self.0)
    }
}

impl Image for Linked<'_> {
    fn prepared(&self) -> Option<&Prepared> {
        self.0
    }
    fn interp(&self) -> Option<&[u8]> {
        self.1
    }
}

pub fn spawn(p: &Parent, prog: &Program) -> Result<Child, SpawnError> {
    start(p, &Bytes, prog)
}

pub fn spawn_prepared(p: &Parent, image: &Prepared, prog: &Program) -> Result<Child, SpawnError> {
    start(p, &Ready(image), prog)
}

pub fn spawn_linked(p: &Parent, image: Option<&Prepared>, interp: Option<&[u8]>, prog: &Program) -> Result<Child, SpawnError> {
    start(p, &Linked(image, interp), prog)
}

fn start(p: &Parent, from: &impl Image, prog: &Program) -> Result<Child, SpawnError> {
    let mem_bits = prog.mem_bits;
    if !(8..=20).contains(&prog.space_bits)
        || !(12..=23).contains(&prog.stack_bits)
        || !(13..=56).contains(&mem_bits)
        || (prog.more && mem_bits < 14)
        || prog.mem_more.checked_shr(mem_bits.into()) != Some(0)
        || !prog.mem_more.is_multiple_of(1 << PIECE_MIN_BITS)
        || prog.options.len() > silica_rt::OPTIONS_MAX
    {
        return Err(SpawnError::Kernel(Error::BadArg));
    }
    let prog = &Program { aspace_bits: aspace_bits(from, prog)?, ..*prog };
    let mut got = [0u64; 6];
    for i in 0..got.len() {
        let Some(s) = free_slot() else {
            got[..i].iter().for_each(|s| release_slot(*s));
            return Err(SpawnError::NoSlot);
        };
        got[i] = s;
    }
    let give_back = |slots: &[u64]| slots.iter().for_each(|s| release_slot(*s));
    let blocks = objects_bits(p, from, prog).and_then(|ob| {
        if prog.contiguous && prog.mem_more == 0 {
            match mem::alloc(mem_bits) {
                Ok(root) => return Ok((mem_bits, (root, Vec::new()))),
                Err(Error::NoMemory) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok((ob, budget(mem_bits, prog.mem_more, ob)?))
    });
    let (objects_bits, (objects, pieces)) = match blocks {
        Ok(blocks) => blocks,
        Err(e) => {
            give_back(&got);
            return Err(e);
        }
    };
    let child = Child {
        objects,
        objects_bits,
        pieces,
        mem_bits,
        thread: Cap(got[0]),
        space: Cap(got[1]),
        aspace: Cap(got[2]),
        zero_pages: Vec::new(),
    };
    let result = match build(p, &child, [Cap(got[3]), Cap(got[4]), Cap(got[5])], from, prog) {
        Ok(()) => Ok(child),
        Err(e) => {
            #[allow(unsafe_code)]
            unsafe {
                give_back_budget(child.objects, child.objects_bits, &child.pieces)
            };
            give_back(&got[..3]);
            Err(e)
        }
    };
    give_back(&got[3..]);
    result
}

const MAX_PIECES: usize = 16;
const PIECE_MIN_BITS: u8 = 16;

fn objects_bits(p: &Parent, from: &impl Image, prog: &Program) -> Result<u8, SpawnError> {
    let size = |ty: ObjectType, bits: u8| ty.storage_bits(bits.into()).map(|b| 1u64 << b).map_err(SpawnError::Kernel);
    let mut image: u64 = match from.prepared() {
        Some(prep) => prep.writable.iter().map(|w| 1u64 << w.bits).sum(),
        None => {
            let checked = check_image_elf(prog.image)?;
            checked.segments.iter().map(|(_, (start, end))| end - start).sum()
        }
    };
    if let Some(interp) = from.interp() {
        let checked = check_image_elf(interp)?;
        image += checked.segments.iter().map(|(_, (start, end))| end - start).sum::<u64>();
    }
    let need = size(ObjectType::AddressSpace, prog.aspace_bits)?
        + size(ObjectType::CapSpace, prog.space_bits)?
        + size(ObjectType::Thread, 0)?
        + if prog.mint_sched { size(ObjectType::SchedContext, sched_bits(p.cpus as usize))? } else { 0 }
        + (1 << prog.stack_bits)
        + (1 << 12)
        + (1 << sys::IPC_BUFFER_BITS)
        + image
        + if prog.more { 1 << prog.mem_bits.saturating_sub(2) } else { 0 };
    Ok(objects_block((2 * need).next_power_of_two().trailing_zeros() as u8, prog.mem_bits))
}

fn objects_block(need: u8, mem_bits: u8) -> u8 {
    let least = mem_bits.saturating_sub(MAX_PIECES as u8 / 2);
    need.max(least).clamp(12, mem_bits.saturating_sub(1).max(12))
}

fn sizes(bits: u8, more: u64, objects: u8) -> impl Iterator<Item = u8> {
    (0..bits).rev().flat_map(move |k| [k >= objects, more & 1 << k != 0].into_iter().filter(|given| *given).map(move |_| k))
}

fn budget(bits: u8, more: u64, objects: u8) -> Result<(Cap, Vec<(Cap, u8)>), Error> {
    fn gather(k: u8, pieces: &mut Vec<(Cap, u8)>) -> bool {
        if pieces.len() == MAX_PIECES {
            return false;
        }
        match mem::alloc(k) {
            Ok(block) => {
                pieces.push((block, k));
                true
            }
            Err(Error::NoMemory) if k > PIECE_MIN_BITS => gather(k - 1, pieces) && gather(k - 1, pieces),
            Err(_) => false,
        }
    }
    let block = mem::alloc(objects)?;
    let mut pieces = Vec::with_capacity(MAX_PIECES);
    if sizes(bits, more, objects).all(|k| gather(k, &mut pieces)) {
        return Ok((block, pieces));
    }
    #[allow(unsafe_code)]
    unsafe {
        give_back_budget(block, objects, &pieces)
    };
    Err(Error::NoMemory)
}

fn carve(mark: u64, bits: u8) -> u64 {
    let size = 1u64 << bits;
    mark.next_multiple_of(size) + size
}

fn leftover(mark: u64, bits: u8) -> Vec<u8> {
    let end = 1u64 << bits;
    let mut at = mark.next_multiple_of(1 << 12);
    let mut rest = Vec::new();
    while at < end {
        let k = (at.trailing_zeros() as u8).min(63 - (end - at).leading_zeros() as u8).min(bits - 1);
        rest.push(k);
        at += 1 << k;
    }
    rest
}

#[allow(unsafe_code)]
unsafe fn give_back_budget(objects: Cap, objects_bits: u8, pieces: &[(Cap, u8)]) {
    unsafe {
        mem::free(objects, objects_bits);
        for &(piece, bits) in pieces {
            mem::free(piece, bits);
        }
    }
}

fn largest_first<'a>(segments: &'a [(Segment<'a>, (u64, u64))]) -> impl Iterator<Item = (u8, u64, &'a Segment<'a>)> {
    (12..=CHUNK_BITS).rev().flat_map(move |size| {
        let of =
            move |(seg, (start, end)): &'a (Segment<'a>, (u64, u64))| frames(*start, *end, false).map(move |(at, bits)| (bits, at, seg));
        segments.iter().flat_map(of).filter(move |&(bits, _, _)| bits == size)
    })
}

fn build(p: &Parent, c: &Child, [tmp, own, own2]: [Cap; 3], from: &impl Image, prog: &Program) -> Result<(), SpawnError> {
    let Program { mem_bits, id, grants, args, space_bits, aspace_bits, isolated, stack_bits, .. } = *prog;
    let granted = grants.len() as u64 + prog.more as u64;
    let first_image_slot = (slots::FIRST_GRANT + granted).max(FIRST_IMAGE_SLOT);
    if grants.len() > MAX_GRANTS || first_image_slot >= 1 << space_bits {
        return Err(SpawnError::TooMany);
    }
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let mark = core::cell::Cell::new(0u64);
    let carved = |bits: u8| mark.set(carve(mark.get(), bits));
    let storage = |ty: ObjectType, bits: u8| ty.storage_bits(bits.into()).map_err(SpawnError::Kernel);
    if c.pieces.is_empty() {
        sys::retype(c.objects, ObjectType::Untyped, mem_bits - 1, p.space, own.0, 1)?;
        carved(mem_bits - 1);
    }
    if prog.more {
        sys::retype(c.objects, ObjectType::Untyped, mem_bits - 2, p.space, tmp.0, 1)?;
        carved(mem_bits - 2);
    }
    let mut first =
        [(storage(ObjectType::CapSpace, space_bits)?, 0u8), (storage(ObjectType::AddressSpace, aspace_bits)?, 1), (stack_bits, 2)];
    if first[0].0 < first[1].0 {
        first.swap(0, 1);
    }
    if first[1].0 < first[2].0 {
        first.swap(1, 2);
    }
    if first[0].0 < first[1].0 {
        first.swap(0, 1);
    }
    for (bits, which) in first {
        match which {
            0 => sys::retype(c.objects, ObjectType::CapSpace, space_bits, p.space, c.space.0, 1)?,
            1 if isolated => sys::retype_isolated_space(c.objects, aspace_bits, p.space, c.aspace.0)?,
            1 => sys::retype(c.objects, ObjectType::AddressSpace, aspace_bits, p.space, c.aspace.0, 1)?,
            _ => sys::retype(c.objects, ObjectType::Frame, stack_bits, p.space, own2.0, 1)?,
        }
        carved(bits);
    }
    if c.pieces.is_empty() {
        sys::cap_move(c.space, slots::UNTYPED.0, own)?;
    }
    if prog.more {
        sys::cap_move(c.space, slots::FIRST_GRANT + grants.len() as u64, tmp)?;
    }

    let next_slot = core::cell::Cell::new(first_image_slot);
    let place =
        |bits: u8, vaddr: usize, rights: Rights, slot: Option<u64>, fill: Option<&mut dyn FnMut(usize)>| -> Result<(), SpawnError> {
            sys::retype(c.objects, ObjectType::Frame, bits, p.space, tmp.0, 1)?;
            carved(bits);
            if let Some(fill) = fill {
                mem::map_growing(tmp, p.scratch, rw)?;
                fill(p.scratch);
                #[allow(unsafe_code)]
                unsafe {
                    sys::unmap(tmp)?
                };
            }
            sys::map(c.aspace, tmp, vaddr, rights)
                .map_err(|e| if e == Error::Overlap || e == Error::BadArg { SpawnError::Segment } else { e.into() })?;
            let to = slot.unwrap_or_else(|| next_slot.replace(next_slot.get() + 1));
            if to >= 1 << space_bits {
                return Err(SpawnError::TooMany);
            }
            sys::cap_move(c.space, to, tmp)?;
            Ok(())
        };

    let load = |segments: &[(Segment, (u64, u64))], bias: u64| -> Result<(), SpawnError> {
        for (bits, at, seg) in largest_first(segments) {
            let rights = Rights(
                Rights::READ.0
                    | if seg.flags & PF_W != 0 { Rights::WRITE.0 } else { 0 }
                    | if seg.flags & PF_X != 0 { Rights::EXEC.0 } else { 0 },
            );
            let vaddr = at.checked_add(bias).ok_or(SpawnError::Segment)? as usize;
            let size = 1u64 << bits;
            let from = at.max(seg.vaddr);
            let off = (from - seg.vaddr) as usize;
            if off < seg.data.len() {
                let n = (seg.data.len() - off).min((at + size - from) as usize);
                place(
                    bits,
                    vaddr,
                    rights,
                    None,
                    Some(&mut |mapped| {
                        copy(&seg.data[off..off + n], mapped + (from - at) as usize);
                    }),
                )?;
            } else {
                place(bits, vaddr, rights, None, None)?;
            }
        }
        Ok(())
    };

    fn pick_aslr_bias(span_lo: u64, span_hi: u64, region_lo: u64, region_hi: u64) -> Result<u64, SpawnError> {
        let span = span_hi.checked_sub(span_lo).ok_or(SpawnError::Segment)?;
        let avail = region_hi.checked_sub(region_lo).and_then(|a| a.checked_sub(span)).ok_or(SpawnError::Segment)?;
        let align = if avail >= (1u64 << 21) { 1u64 << 21 } else { 1u64 << 12 };
        let slots = (avail / align) + 1;
        let mut r = [0u8; 8];
        silica_rt::random::fill(&mut r);
        let idx = u64::from_le_bytes(r) % slots;
        let base = region_lo + idx * align;
        base.checked_sub(span_lo).ok_or(SpawnError::Segment)
    }

    const PIE_REGION_LO: u64 = 0x0000_5500_0000_0000;
    const PIE_REGION_HI: u64 = 0x0000_5600_0000_0000;
    const INTERP_REGION_LO: u64 = 0x0000_7E00_0000_0000;
    const INTERP_REGION_HI: u64 = 0x0000_7EE0_0000_0000;

    let (main_entry, main_phdr, main_phent, main_phnum, has_interp) = if let Some(prep) = from.prepared() {
        let bias = if prep.pie { pick_aslr_bias(prep.span.0, prep.span.1, PIE_REGION_LO, PIE_REGION_HI)? } else { 0 };
        for sf in &prep.shared {
            let to = next_slot.replace(next_slot.get() + 1);
            if to >= 1 << space_bits {
                return Err(SpawnError::TooMany);
            }
            let vaddr = (sf.vaddr as u64).checked_add(bias).ok_or(SpawnError::Segment)? as usize;
            sys::cap_derive(p.space, tmp.0, sf.frame.cap(), sf.rights, 0)?;
            if let Err(e) = sys::map(c.aspace, tmp, vaddr, sf.rights) {
                #[allow(unsafe_code)]
                unsafe {
                    let _ = sys::cap_delete(tmp);
                }
                return Err(if e == Error::Overlap || e == Error::BadArg { SpawnError::Segment } else { e.into() });
            }
            if let Err(e) = sys::cap_move(c.space, to, tmp) {
                #[allow(unsafe_code)]
                unsafe {
                    let _ = sys::cap_delete(tmp);
                }
                return Err(e.into());
            }
        }
        for wc in &prep.writable {
            let vaddr = (wc.vaddr as u64).checked_add(bias).ok_or(SpawnError::Segment)? as usize;
            if !wc.data.is_empty() {
                place(
                    wc.bits,
                    vaddr,
                    wc.rights,
                    None,
                    Some(&mut |mapped| {
                        copy(&wc.data, mapped + wc.offset);
                    }),
                )?;
            } else {
                place(wc.bits, vaddr, wc.rights, None, None)?;
            }
        }
        let phdr = if prep.phdr_vaddr != 0 { prep.phdr_vaddr.checked_add(bias).ok_or(SpawnError::Segment)? } else { 0 };
        let ent = prep.entry.checked_add(bias).ok_or(SpawnError::Segment)?;
        (ent, phdr, prep.phent, prep.phnum, prep.has_interp)
    } else {
        let CheckedImage { elf, segments, span } = check_image_elf(prog.image)?;
        let bias = if elf.pie { pick_aslr_bias(span.0, span.1, PIE_REGION_LO, PIE_REGION_HI)? } else { 0 };
        let has_interp = elf.interp().map_err(SpawnError::Image)?.is_some();
        load(&segments, bias)?;
        let phdr = elf.phdr_vaddr().map_or(0, |v| v.wrapping_add(bias));
        let ent = elf.entry.checked_add(bias).ok_or(SpawnError::Segment)?;
        (ent, phdr, elf.phent() as u64, elf.phnum() as u64, has_interp)
    };

    let (entry, interp_base) = if has_interp {
        let Some(interp_bytes) = from.interp() else {
            return Err(SpawnError::Image(ElfError::BadSegment));
        };
        let CheckedImage { elf: interp_elf, segments, span: interp_span } = check_image_elf(interp_bytes)?;
        if !interp_elf.pie || interp_elf.interp().map_err(SpawnError::Image)?.is_some() {
            return Err(SpawnError::Image(ElfError::BadSegment));
        }
        let ibias = pick_aslr_bias(interp_span.0, interp_span.1, INTERP_REGION_LO, INTERP_REGION_HI)?;
        load(&segments, ibias)?;
        let ientry = interp_elf.entry.checked_add(ibias).ok_or(SpawnError::Segment)? as usize;
        (ientry, ibias)
    } else {
        (main_entry as usize, 0)
    };
    let stack_vaddr = if stack_bits >= sys::LARGE_BITS { LARGE_STACK_VADDR } else { STACK_VADDR };
    sys::map(c.aspace, own2, stack_vaddr, rw)?;
    let stack_slot = next_slot.replace(next_slot.get() + 1);
    if stack_slot >= 1 << space_bits {
        return Err(SpawnError::TooMany);
    }
    sys::cap_move(c.space, stack_slot, own2)?;
    let first_free = next_slot.get();
    let sources = 2 * c.pieces.len() as u64;
    let thread_bits = storage(ObjectType::Thread, 0)?;
    let mut after_objs = carve(carve(carve(mark.get(), 12), thread_bits), sys::IPC_BUFFER_BITS);
    if prog.mint_sched {
        after_objs = carve(after_objs, storage(ObjectType::SchedContext, sched_bits(p.cpus as usize))?);
    }
    let mut rest = leftover(after_objs, c.objects_bits);
    let more = sources.max(1) - 1;
    rest.truncate(silica_rt::UNTYPED_EXTRA_MAX.saturating_sub(more) as usize);
    let extra = rest.len() as u64;
    let rest_at = first_free + 1 + more;
    let sched_extra_count = prog.sched_extra.len().min(silica_rt::SCHED_EXTRA_MAX as usize) as u64;
    let sched_at = rest_at + extra;
    let total_used_slots = sched_at + sched_extra_count;
    if total_used_slots >= 1 << space_bits {
        return Err(SpawnError::TooMany);
    }
    let own_bits = c.pieces.first().map_or(mem_bits - 1, |&(_, bits)| bits - 1);
    let info = ProcessInfo {
        magic: PROCESS_MAGIC,
        ipc_buffer: IPC_VADDR as u64,
        capspace_slots: 1 << space_bits,
        first_free_slot: total_used_slots,
        untyped_bits: own_bits as u64,
        grants: granted,
        cpus: p.cpus,
        clock: p.clock,
        args,
        says_serving: prog.says_serving.is_some() as u64,
        untyped_more: if more + extra > 0 { first_free + 1 } else { 0 },
        untyped_extra: more + extra,
        phdr: main_phdr,
        phent: main_phent,
        phnum: main_phnum,
        interp_base,
        entry: main_entry,
        pid: id.max(1),
        stack_base: stack_vaddr as u64,
        stack_size: 1u64 << stack_bits,
        sched_more: if sched_extra_count > 0 { sched_at } else { 0 },
        sched_extra: sched_extra_count,
        cpu_features: p.cpu_features,
    };
    let mut seed = [0u8; 32];
    silica_rt::random::fill(&mut seed);
    place(
        12,
        INFO_VADDR,
        rw,
        None,
        Some(&mut |mapped| {
            write_info(&info, mapped);
            write_seed(&seed, mapped + silica_rt::random::SEED_OFFSET);
            write_options(prog.options, mapped + silica_rt::OPTIONS_OFFSET);
        }),
    )?;
    seed.fill(0);
    for (i, &(piece, bits)) in c.pieces.iter().enumerate() {
        for (j, half) in [own, own2].into_iter().enumerate() {
            sys::retype(piece, ObjectType::Untyped, bits - 1, p.space, half.0, 1)?;
            let to = match 2 * i + j {
                0 => slots::UNTYPED.0,
                n => first_free + n as u64,
            };
            sys::cap_move(c.space, to, half)?;
        }
    }

    sys::retype(c.objects, ObjectType::Thread, 0, p.space, c.thread.0, 1)?;
    sys::retype(c.objects, ObjectType::Frame, sys::IPC_BUFFER_BITS, p.space, tmp.0, 1)?;
    sys::map(c.aspace, tmp, IPC_VADDR, rw)?;
    let fault_cap = if p.fault != Cap::NONE {
        sys::cap_derive(p.space, own.0, p.fault, Rights::WRITE, id | FAULT_BADGE)?;
        own
    } else {
        Cap::NONE
    };
    let configured = sys::thread_configure(c.thread, c.space, c.aspace, fault_cap, tmp);
    if fault_cap != Cap::NONE {
        #[allow(unsafe_code)]
        let deleted = unsafe { sys::cap_delete(own) };
        configured?;
        deleted?;
    } else {
        configured?;
    }
    sys::cap_move(c.space, slots::IPC_BUFFER.0, tmp)?;
    let parent_sched = prog.sched.unwrap_or(p.sched);
    let sched_rights = if prog.sched_grant { Rights(Rights::READ.0 | Rights::GRANT.0) } else { Rights::READ };
    let mut minted_child_sched = false;
    if prog.mint_sched && sys::retype(c.objects, ObjectType::SchedContext, sched_bits(p.cpus as usize), p.space, own.0, 1).is_ok() {
        if sys::sched_fair_mask(own, libsys::SCHED_DEFAULT_WEIGHT, 0, parent_sched).is_ok() {
            sys::cap_duplicate(c.space, slots::SCHED.0, own, sched_rights, 0)?;
            sys::thread_bind(c.thread, own)?;
            minted_child_sched = true;
        }
        #[allow(unsafe_code)]
        let _ = unsafe { sys::cap_delete(own) };
    }
    for (i, &bits) in rest.iter().enumerate() {
        match sys::retype(c.objects, ObjectType::Untyped, bits, p.space, tmp.0, 1) {
            Ok(()) => sys::cap_move(c.space, rest_at + i as u64, tmp)?,
            Err(Error::NoMemory) => {}
            Err(e) => return Err(e.into()),
        }
    }

    sys::cap_duplicate(c.space, slots::THREAD.0, c.thread, Rights::ALL, 0)?;
    sys::cap_duplicate(c.space, slots::SPACE.0, c.space, Rights::ALL, 0)?;
    sys::cap_duplicate(c.space, slots::ASPACE.0, c.aspace, Rights::ALL, 0)?;
    sys::cap_derive(c.space, slots::PARENT.0, p.exit, Rights::WRITE, id)?;
    if p.debug != Cap::NONE {
        sys::cap_derive(c.space, slots::DEBUG.0, p.debug, Rights::ALL, 0)?;
    }
    if let Some((ring, wake)) = prog.log {
        sys::cap_derive(c.space, slots::LOG.0, ring, Rights(Rights::READ.0 | Rights::WRITE.0), 0)?;
        sys::cap_derive(c.space, slots::LOG_WAKE.0, wake, Rights::WRITE, 0)?;
    }
    let time = prog.time.or_else(|| (p.time != Cap::NONE).then_some((p.time, false)));
    if let Some((page, writable)) = time {
        let rights = if writable { Rights(Rights::READ.0 | Rights::WRITE.0) } else { Rights::READ };
        sys::cap_derive(c.space, slots::TIME.0, page, rights, 0)?;
    }
    if let Some(page) = prog.keep {
        sys::cap_derive(c.space, slots::KEEP.0, page, Rights(Rights::READ.0 | Rights::WRITE.0), 0)?;
    }
    if let Some(events) = prog.events {
        sys::cap_derive(c.space, slots::EVENTS.0, events, Rights::ALL, 0)?;
    }
    if let Some((note, badge)) = prog.says_serving {
        sys::cap_derive(c.space, slots::SERVING.0, note, Rights::WRITE, badge)?;
    }
    if !minted_child_sched {
        sys::cap_derive(c.space, slots::SCHED.0, parent_sched, sched_rights, 0)?;
        for (i, &extra_sched) in prog.sched_extra.iter().take(sched_extra_count as usize).enumerate() {
            if extra_sched != Cap::NONE {
                sys::cap_derive(c.space, sched_at + i as u64, extra_sched, Rights::READ, 0)?;
            }
        }
        sys::thread_bind(c.thread, parent_sched)?;
    }
    let mut installed = 0;
    let result = (|| {
        for (i, g) in grants.iter().enumerate() {
            let to = slots::FIRST_GRANT + i as u64;
            if g.cap != Cap::NONE {
                if g.give {
                    sys::cap_move(c.space, to, g.cap)?;
                } else {
                    sys::cap_derive(c.space, to, g.cap, g.rights, g.badge)?;
                }
            }
            installed = i + 1;
        }
        #[allow(unsafe_code)]
        unsafe {
            sys::thread_start(c.thread, entry, stack_vaddr + (1 << stack_bits), INFO_VADDR as u64, true)
        }
    })();
    if result.is_err() {
        let mut rollback = Ok(());
        for (i, g) in grants[..installed].iter().enumerate().rev() {
            if g.give
                && g.cap != Cap::NONE
                && let Err(e) = sys::cap_move_from(p.space, g.cap.0, c.space, slots::FIRST_GRANT + i as u64)
            {
                rollback = Err(e);
            }
        }
        rollback?;
    }
    result.map_err(Into::into)
}

fn copy(data: &[u8], to: usize) {
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), to as *mut u8, data.len())
    }
}

fn write_seed(seed: &[u8; 32], to: usize) {
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(seed.as_ptr(), to as *mut u8, 32)
    }
}

fn write_options(options: &[u8], to: usize) {
    let len = (options.len() as u16).to_le_bytes();
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(len.as_ptr(), to as *mut u8, 2);
        core::ptr::copy_nonoverlapping(options.as_ptr(), (to + 2) as *mut u8, options.len());
    }
}

fn write_info(info: &ProcessInfo, to: usize) {
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(core::ptr::from_ref(info), to as *mut ProcessInfo, 1)
    }
}

pub fn report(out: &mut dyn core::fmt::Write, name: &str, space: Cap) -> Result<(u64, u64), Error> {
    let size = sys::inspect_slot(slots::SPACE, space.0)?.filter(|i| i.ty == ObjectType::CapSpace).ok_or(Error::WrongType)?;
    let slots = 1u64 << size.bits;
    let (mut caps, mut threads) = (0u64, 0u64);
    for i in 1..slots {
        if sys::inspect_slot(space, i)?.is_some() {
            caps += 1;
        }
    }
    let mut seen = [0u64; 64];
    for i in 1..slots {
        let Some(info) = sys::inspect_slot(space, i)? else { continue };
        if info.ty == ObjectType::Thread && !seen[..threads.min(64) as usize].contains(&info.object) {
            if (threads as usize) < seen.len() {
                seen[threads as usize] = info.object;
            }
            threads += 1;
        }
    }
    let _ = writeln!(out, "process {name}: {caps} capabilities, {threads} threads");
    let mut listed = [0u64; 64];
    let mut n = 0usize;
    for i in 1..slots {
        let Some(info) = sys::inspect_slot(space, i)? else { continue };
        let r = info.rights.0;
        let rights = [(1, 'r'), (2, 'w'), (4, 'x'), (8, 'g')].map(|(b, c)| if r & b != 0 { c } else { '-' });
        let _ = writeln!(
            out,
            "  slot {i}: {:?} rights {}{}{}{} bits {} object {:#x} badge {:#x} depth {}{}",
            info.ty,
            rights[0],
            rights[1],
            rights[2],
            rights[3],
            info.bits,
            info.object,
            info.badge,
            info.depth,
            if info.isolated { " isolated against speculation" } else { "" }
        );
        if info.ty == ObjectType::Thread && !listed[..n].contains(&info.object) {
            if n < listed.len() {
                listed[n] = info.object;
                n += 1;
            }
            let t = sys::inspect_thread_in(space, i)?;
            let state =
                ["inactive", "runnable", "sending", "receiving", "waiting for a reply"].get(t.state as usize).copied().unwrap_or("unknown");
            let _ =
                writeln!(out, "  thread {:#x}: {state} on processor {}, at {:#x}, waiting on {:#x}", info.object, t.cpu, t.ip, t.waits_on);
        }
    }
    Ok((caps, threads))
}

#[cfg(test)]
mod tests {
    use super::*;
    use silica_formats::elf::ElfError;
    use silica_rt::alloc;
    const PF_R: u32 = 4;

    #[test]
    fn any_budget_leaves_pieces_for_fragments() {
        for mem_bits in 20..=47u8 {
            for need in 12..mem_bits {
                let objects = objects_block(need, mem_bits);
                assert!(objects >= need && usize::from(mem_bits - objects) <= MAX_PIECES / 2, "{need} of {mem_bits}: {objects}");
            }
        }
        assert_eq!(objects_block(20, 24), 20);
    }

    fn image(segments: &[(u64, u64, u32)]) -> Vec<u8> {
        let mut f = alloc::vec![0u8; 64 + 56 * segments.len()];
        f[..6].copy_from_slice(b"\x7fELF\x02\x01");
        f[16..18].copy_from_slice(&2u16.to_le_bytes());
        f[18..20].copy_from_slice(&EM_NATIVE.to_le_bytes());
        f[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes());
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        let data = f.len() as u64;
        for (i, &(vaddr, memsz, flags)) in segments.iter().enumerate() {
            let p = 64 + 56 * i;
            f[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
            f[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            f[p + 8..p + 16].copy_from_slice(&data.to_le_bytes());
            f[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            f[p + 32..p + 40].copy_from_slice(&16u64.min(memsz).to_le_bytes());
            f[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        f.extend_from_slice(&[0x90; 16]);
        f
    }

    #[test]
    fn a_program_is_checked_by_its_segments() {
        let (rx, rw) = (PF_R | PF_X, PF_R | PF_W);
        assert_eq!(
            check_image(&image(&[(0x40_0000, 0x1800, rx), (0x40_2000, 0x10, rw)])),
            Ok(alloc::vec![(0x40_0000, 0x40_2000), (0x40_2000, 0x40_3000)])
        );
        assert_eq!(check_image(&image(&[(0x40_0000, 0x1000, rx | PF_W)])), Err(SpawnError::Segment));
        assert_eq!(check_image(&image(&[(0x40_0000, 0x100, rx), (0x40_0800, 0x10, rw)])), Err(SpawnError::Segment));
        assert_eq!(check_image(&image(&[(INFO_VADDR as u64 - 0x800, 0x1000, rw)])), Err(SpawnError::Segment));
        assert_eq!(check_image(&image(&[(u64::MAX - 0x20, 0x10, rw)])), Err(SpawnError::Segment));
        assert_eq!(check_image(&image(&[])), Err(SpawnError::Segment));
        let many: Vec<_> = (0..MAX_SEGMENTS as u64 + 1).map(|i| (0x40_0000 + i * 0x1000, 0x10, rw)).collect();
        assert_eq!(check_image(&image(&many)), Err(SpawnError::Segment));
        assert!(check_image(&image(&many[..MAX_SEGMENTS])).is_ok());
        assert_eq!(check_image(b"not a program\n"), Err(SpawnError::Image(ElfError::NotElf)));
    }

    #[test]
    fn a_large_program_gets_large_pages_and_the_tables_for_the_rest() {
        const LARGE: u64 = 1 << 21;
        for (start, end) in [
            (0, 0x1000),
            (0x1d1_4000, 0x67b_8000),
            (0x40_0000, 0x40_0000 + LARGE),
            (0x40_1000, 0x7f_f000),
            (LARGE - 0x1000, 9 * LARGE + 0x1000),
        ] {
            for large in [false, true] {
                let all: Vec<_> = frames(start, end, large).collect();
                let mut at = start;
                for &(a, bits) in &all {
                    assert_eq!(a, at);
                    assert!(bits <= CHUNK_BITS || (large && bits == 21 && a % LARGE == 0), "{bits} at {a:#x}");
                    at += 1 << bits;
                }
                assert_eq!(at, end);
                let whole = (end / LARGE).saturating_sub(start.div_ceil(LARGE));
                assert_eq!(all.iter().filter(|f| f.1 == 21).count() as u64, if large { whole } else { 0 });
                let parts = (end - 1) / LARGE - start / LARGE + 1;
                assert_eq!(page_tables(all.into_iter()), if large { parts - whole } else { parts }, "{start:#x}..{end:#x} {large}");
            }
        }
        let rx = PF_R | PF_X;
        let bits = |size: u64, asked: u8| {
            aspace_bits(&Bytes, &Program { aspace_bits: asked, ..Program::new(&image(&[(0x41_4000, size, rx)]), 1) })
        };
        assert_eq!(bits(8 << 20, 16), Ok(16), "a small program has what it asked for");
        assert_eq!(bits(40 << 20, 16), Ok(17));
        assert_eq!(bits(40 << 20, 20), Ok(20));
        assert_eq!(bits(3 << 30, 16), Ok(23));
    }

    #[test]
    fn the_leftover_of_an_objects_block_is_covered_whole() {
        for bits in [13u8, 20, 24, 28] {
            for mark in [1u64, 4096, 4097, 100 << 20, (1 << (bits - 1)) + 12345, (1 << bits) - 4096, 1 << bits] {
                let mark = mark.min(1 << bits);
                let mut at = mark.next_multiple_of(4096);
                let mut covered = 0u64;
                for k in leftover(mark, bits) {
                    assert!(k < bits, "a piece as large as its block");
                    assert_eq!(at.next_multiple_of(1 << k), at, "piece 2^{k} at {at:#x} is not aligned");
                    at = carve(at, k);
                    covered += 1 << k;
                }
                assert_eq!(at.max(mark.next_multiple_of(4096)), 1 << bits, "block 2^{bits} from {mark:#x}: not covered to its end");
                assert_eq!(covered, (1u64 << bits).saturating_sub(mark.next_multiple_of(4096)));
                assert!(leftover(mark, bits).len() <= 2 * (bits as usize - 12), "too many pieces");
            }
        }
        let rest: u64 = leftover(100 << 20, 28).iter().map(|&k| 1u64 << k).sum();
        assert_eq!(rest, (256 << 20) - (100 << 20));
    }

    #[test]
    fn frames_are_placed_from_the_largest_to_the_smallest_and_as_the_image_lists_them() {
        let seg = |vaddr| Segment { vaddr, memsz: 0, flags: 0, data: &[] };
        let segments = [(0x41_4000, 0x40_9000), (0xc0_0000, 0x3000), (0x100_0000, 0x20_1000)].map(|(at, len)| (seg(at), (at, at + len)));
        let all = segments.iter().flat_map(|(s, (start, end))| frames(*start, *end, false).map(|(at, bits)| (bits, at, s.vaddr)));
        let mut sorted: Vec<_> = all.collect();
        sorted.sort_by_key(|&(bits, _, _)| core::cmp::Reverse(bits));
        assert!(sorted.len() > 8);
        assert_eq!(largest_first(&segments).map(|(bits, at, s)| (bits, at, s.vaddr)).collect::<Vec<_>>(), sorted);
    }

    #[test]
    fn a_program_is_given_the_memory_asked_for_to_an_eighth() {
        for (bytes, given) in [(3 << 30, 3 << 30), ((3 << 30) - 1, 11 << 28), (1 << 22, 1 << 22), ((1 << 17) - 1, 1 << 16)] {
            let prog = Program::new(&[], 1).memory(bytes).unwrap();
            assert_eq!((1 << prog.mem_bits) + prog.mem_more, given);
            let objects = objects_block(12, prog.mem_bits);
            let pieces: Vec<u8> = sizes(prog.mem_bits, prog.mem_more, objects).collect();
            assert!(pieces.is_sorted_by(|a, b| a >= b) && pieces.len() < MAX_PIECES, "{pieces:?}");
            assert_eq!(pieces.iter().map(|k| 1u64 << k).sum::<u64>() + (1 << objects), given);
        }
        assert!(Program::new(&[], 1).memory(0).is_none());
    }

    #[test]
    fn carve_places_an_object_at_the_mark_rounded_to_its_size() {
        assert_eq!(carve(0, 12), 4096);
        assert_eq!(carve(4096, 13), 16384);
        assert_eq!(carve(5000, 12), 12288);
    }

    #[test]
    fn spawn_rejects_out_of_range_mem_bits() {
        let parent = Parent {
            space: Cap::NONE,
            scratch: 0,
            exit: Cap::NONE,
            fault: Cap::NONE,
            debug: Cap::NONE,
            cpus: 1,
            clock: [0; 3],
            time: Cap::NONE,
            sched: Cap::NONE,
            cpu_features: [0; 4],
        };
        for bits in [0u8, 12, 57, 64, 255] {
            let mut prog = Program::new(&[], 1);
            prog.mem_bits = bits;
            assert_eq!(spawn(&parent, &prog).unwrap_err(), SpawnError::Kernel(Error::BadArg), "mem_bits={bits}");
        }
        for more in [1 << 12, 1 << 22, 1 << 63] {
            let prog = Program { mem_more: more, ..Program::new(&[], 1) };
            assert_eq!(spawn(&parent, &prog).unwrap_err(), SpawnError::Kernel(Error::BadArg), "mem_more={more}");
        }
        let mut prog = Program::new(&[], 1);
        prog.mem_bits = 13;
        prog.more = true;
        assert_eq!(spawn(&parent, &prog).unwrap_err(), SpawnError::Kernel(Error::BadArg), "more=true requires mem_bits >= 14");
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restarts {
    pub streak: u32,
    pub total: u32,
    started: u64,
    pub due: u64,
}

impl Restarts {
    pub const SECOND: u64 = 100_000_000;
    pub const LONGEST: u64 = 60_000_000_000;
    pub const STEADY: u64 = 60_000_000_000;

    pub fn started(&mut self, now: u64) {
        self.started = now;
        self.due = 0;
    }

    pub fn failed(&mut self, now: u64) -> u64 {
        self.total = self.total.saturating_add(1);
        if now.saturating_sub(self.started) >= Self::STEADY {
            self.streak = 0;
        }
        self.streak = self.streak.saturating_add(1);
        let wait = match self.streak {
            1 => 0,
            n => Self::SECOND.saturating_mul(1 << (n - 2).min(20)).min(Self::LONGEST),
        };
        self.started = now + wait;
        self.due = (now + wait).max(1);
        self.due
    }

    pub fn cancel(&mut self) {
        self.due = 0;
    }
}

#[cfg(test)]
mod restarts {
    use super::{Restarts, Vec};
    const S: u64 = 1_000_000_000;

    #[test]
    fn the_first_failure_restarts_at_once_and_a_loop_backs_off_to_a_minute() {
        let mut r = Restarts::default();
        r.started(10 * S);
        assert_eq!(r.failed(11 * S), 11 * S);
        r.started(11 * S);
        let mut now = 11 * S;
        let mut waits = Vec::new();
        for _ in 0..12 {
            let due = r.failed(now);
            waits.push(due - now);
            now = due;
            r.started(now);
        }
        assert_eq!(&waits[..4], &[Restarts::SECOND, 2 * Restarts::SECOND, 4 * Restarts::SECOND, 8 * Restarts::SECOND]);
        assert!(waits.iter().all(|w| *w <= Restarts::LONGEST));
        assert_eq!(*waits.last().unwrap(), Restarts::LONGEST, "an endless loop settles at a try a minute, never stops");
        assert_eq!(r.total, 13);
    }

    #[test]
    fn failures_far_apart_are_each_a_first() {
        let mut r = Restarts::default();
        let mut now = 0;
        for _ in 0..100 {
            r.started(now);
            now += Restarts::STEADY + S;
            assert_eq!(r.failed(now), now, "a failure after a steady run waits for nothing");
        }
        assert_eq!((r.streak, r.total), (1, 100));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Fixed(u32),
    Any,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Processors<'a> {
    pub count: usize,
    pub cache: &'a [u16],
    pub sibling: &'a [u16],
    pub node: &'a [u8],
    pub kind: &'a [u8],
}

impl Processors<'_> {
    fn domain(&self, cpu: usize) -> (u16, u8) {
        (self.cache.get(cpu).copied().unwrap_or(0), self.node.get(cpu).copied().unwrap_or(0))
    }

    fn rank(&self, cpu: usize) -> u8 {
        match self.sibling.get(cpu).map(|&s| s as usize) {
            Some(0) => 3,
            Some(s) if s < cpu => 2,
            _ => u8::from(self.kind.get(cpu) == Some(&libsys::root::CPU_KIND_EFFICIENCY)),
        }
    }
}

pub fn place(wanted: &[Placement], processors: &Processors<'_>) -> Vec<(usize, bool)> {
    let cpus = processors.count.max(1);
    let mut order: Vec<usize> = (cpus.min(2) - 1..cpus).collect();
    let round = |cpu: usize| {
        let same = |&o: &usize| processors.rank(o) == processors.rank(cpu) && processors.domain(o) == processors.domain(cpu);
        (1..cpu).filter(same).count()
    };
    order.sort_by_cached_key(|&c| (processors.rank(c), round(c), c));

    let mut services = silica_rt::alloc::vec![0usize; cpus];
    let named = |w: &Placement| match *w {
        Placement::Fixed(n) if (n as usize) < cpus => Some((n as usize, false)),
        Placement::Fixed(_) => Some((0, true)),
        Placement::Any => None,
    };
    wanted.iter().filter_map(named).for_each(|(c, _)| services[c] += 1);
    let mut give = || {
        let cpu = order.iter().min_by_key(|&&c| services[c]).copied().unwrap_or(0);
        services[cpu] += 1;
        cpu
    };
    wanted.iter().map(|w| named(w).unwrap_or_else(|| (give(), false))).collect()
}

#[cfg(test)]
mod placement {
    use super::{Placement as P, Processors, place};
    use libsys::root::{CPU_KIND_EFFICIENCY as E, CPU_KIND_STANDARD as S, SMT_NONE};

    fn cpus(wanted: &[P], processors: &Processors<'_>) -> crate::Vec<usize> {
        place(wanted, processors).into_iter().map(|(c, _)| c).collect()
    }

    #[test]
    fn named_processors_are_kept_missing_ones_fall_back_and_any_is_spread_past_the_first() {
        let of = |count| Processors { count, ..Processors::default() };
        let wanted = [P::Fixed(0), P::Any, P::Fixed(3), P::Any, P::Any, P::Fixed(9)];
        assert_eq!(place(&wanted, &of(4)), [(0, false), (1, false), (3, false), (2, false), (1, false), (0, true)]);
        assert_eq!(cpus(&[P::Any, P::Any, P::Any], &of(3)), [1, 2, 1]);
        assert_eq!(place(&[P::Any, P::Fixed(1)], &of(1)), [(0, false), (0, true)]);
    }

    #[test]
    fn any_spreads_across_distinct_caches_first() {
        let cache = [0, 0, 0, 0, 1, 1, 1, 1];
        assert_eq!(cpus(&[P::Any; 4], &Processors { count: 8, cache: &cache, ..Processors::default() }), [1, 4, 2, 5]);
    }

    #[test]
    fn any_spreads_across_memory_nodes_first() {
        let node = [0, 0, 0, 0, 1, 1, 1, 1];
        assert_eq!(cpus(&[P::Any; 4], &Processors { count: 8, node: &node, ..Processors::default() }), [1, 4, 2, 5]);
    }

    #[test]
    fn a_core_is_not_shared_while_another_is_idle() {
        let sibling = [1, 0, 3, 2, 5, 4, SMT_NONE, SMT_NONE];
        let kind = [S, S, S, S, S, S, E, E];
        let machine = Processors { count: 8, sibling: &sibling, kind: &kind, ..Processors::default() };
        assert_eq!(cpus(&[P::Any; 9], &machine), [2, 4, 6, 7, 3, 5, 1, 2, 4]);
        let mixed = [P::Any, P::Any, P::Any, P::Any, P::Fixed(3), P::Any, P::Any];
        assert_eq!(cpus(&mixed, &machine), [2, 4, 6, 7, 3, 5, 1]);
    }

    #[test]
    fn minidump_encodes_header_fault_and_multi_thread_regs() {
        use crate::sys;
        let mut r0 = [0u64; sys::THREAD_REGS_WORDS];
        let mut r1 = [0u64; sys::THREAD_REGS_WORDS];
        r0[0] = 0x1122_3344_5566_7788;
        r1[1] = 0xCAFE_BABE_DEAD_BEEF;
        let dump = crate::format_minidump("browser-tab", 0x401000, 0x0, 14, 0x7fff00, &[r0, r1]);
        assert_eq!(&dump[..8], b"SLMD\x01\x00\x00\x00");
        let id_len = u32::from_le_bytes(dump[8..12].try_into().unwrap()) as usize;
        assert_eq!(&dump[12..12 + id_len], b"browser-tab");
        let off = 12 + id_len;
        assert_eq!(u64::from_le_bytes(dump[off..off + 8].try_into().unwrap()), 0x401000);
        assert_eq!(u32::from_le_bytes(dump[off + 32..off + 36].try_into().unwrap()), 2);
        assert_eq!(dump.len(), off + 36 + 2 * sys::THREAD_REGS_WORDS * 8);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndOutcome {
    InOrder,
    Failed,
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndStep {
    Continue,
    InOrder,
    Failed,
}

pub fn wait_for_end<M, E>(
    deadline: u64,
    mut now: impl FnMut() -> u64,
    mut recv: impl FnMut(u64) -> Result<M, E>,
    mut handle: impl FnMut(M) -> EndStep,
) -> EndOutcome {
    while now() < deadline {
        let Ok(m) = recv(deadline) else { break };
        match handle(m) {
            EndStep::Continue => {}
            EndStep::InOrder => return EndOutcome::InOrder,
            EndStep::Failed => return EndOutcome::Failed,
        }
    }
    EndOutcome::TimedOut
}

#[cfg(test)]
mod end_wait_tests {
    use super::{EndOutcome, EndStep, wait_for_end};
    use core::cell::Cell;

    #[test]
    fn end_wait_stops_at_deadline_even_when_queued_faults_keep_arriving() {
        const DEADLINE: u64 = 10;
        const SAFETY_CAP: u64 = 100;
        let clock = Cell::new(0u64);
        let mut answered = 0u64;

        let outcome = wait_for_end(
            DEADLINE,
            || clock.get(),
            |_deadline| {
                if clock.get() >= SAFETY_CAP {
                    Err(())
                } else {
                    clock.set(clock.get() + 1);
                    Ok(())
                }
            },
            |()| {
                answered += 1;
                EndStep::Continue
            },
        );

        assert_eq!(outcome, EndOutcome::TimedOut);
        assert!(answered <= DEADLINE, "shutdown wait answered {answered} queued faults past deadline {DEADLINE} (clock={})", clock.get());
    }

    #[test]
    fn end_wait_returns_in_order_when_exit_arrives_before_deadline() {
        let clock = Cell::new(0u64);
        let mut step = 0u64;
        let outcome = wait_for_end(
            10,
            || clock.get(),
            |_| {
                clock.set(clock.get() + 1);
                step += 1;
                Ok::<u64, ()>(step)
            },
            |n| if n < 3 { EndStep::Continue } else { EndStep::InOrder },
        );
        assert_eq!(outcome, EndOutcome::InOrder);
    }

    #[test]
    fn end_wait_never_takes_a_message_at_an_expired_deadline() {
        for now in [10, 11] {
            let outcome = wait_for_end(
                10,
                || now,
                |_| -> Result<(), ()> { panic!("took another service's message after the deadline") },
                |()| EndStep::InOrder,
            );
            assert_eq!(outcome, EndOutcome::TimedOut);
        }
    }

    #[test]
    fn end_wait_keeps_the_original_deadline_and_reports_a_failed_exit() {
        let mut attempts = 0;
        let outcome = wait_for_end(
            10,
            || 1,
            |deadline| {
                assert_eq!(deadline, 10);
                attempts += 1;
                Ok::<_, ()>(attempts)
            },
            |n| if n == 1 { EndStep::Continue } else { EndStep::Failed },
        );
        assert_eq!(outcome, EndOutcome::Failed);
        assert_eq!(attempts, 2);
    }
}
