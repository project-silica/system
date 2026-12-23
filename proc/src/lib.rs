//! Starting programs.
//!
//! [`spawn`] turns an ELF image and a memory budget into a running program:
//! one thread in its own address space with its own CapSpace, laid out as
//! `silica_rt` documents, holding the capabilities its parent listed and
//! nothing else. Everything the child is made of comes from one Untyped
//! the parent sets aside for it, so the parent ends the child, and gets all
//! of its memory back, by revoking that one capability ([`Child::destroy`]).
//!
//! There is no `fork` and nothing is inherited: a child's world is what its
//! parent wrote down in the call.
#![no_std]
#![deny(unsafe_code)]

use libsys::{self as sys, Cap, Error, ObjectType, Rights};
use silica_formats::elf::{EM_NATIVE, Elf, ElfError, PF_W, PF_X};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{free_slot, release_slot};
use silica_rt::mem::{self, Object};
use silica_rt::{PROCESS_MAGIC, ProcessInfo, slots};

pub mod root;

/// Where a child finds its start-up record.
pub const INFO_VADDR: usize = 0x7F00_0000_0000;
/// Where a child's first IPC buffer is mapped.
pub const IPC_VADDR: usize = 0x7F00_0001_0000;
/// The lowest address of a child's first stack (<= 1 MiB shares the 2 MiB PT
/// of `INFO_VADDR`/`IPC_VADDR`; >= 2 MiB uses 2 MiB-aligned `LARGE_STACK_VADDR`).
pub const STACK_VADDR: usize = 0x7F00_0010_0000;
const LARGE_STACK_VADDR: usize = 0x7F00_0020_0000;
const STACK_BITS: u8 = 18;
/// Slots in a child's CapSpace, in bits, unless the program says otherwise.
const SPACE_BITS: u8 = 10;
/// Size of a child's address-space object in bits unless the program says
/// otherwise (room for 14 page tables: about 20 MiB of mappings).
const ASPACE_BITS: u8 = 16;
/// Largest frame the image is loaded in, in bits. Below the large-page
/// size, so a frame can be mapped at any page-aligned address.
const CHUNK_BITS: u8 = 20;
/// Added to a child's `id` in the badge of its fault reports ([`Parent::fault`]).
pub const FAULT_BADGE: u64 = 1 << 62;
/// Most capabilities one spawn can grant.
pub const MAX_GRANTS: usize = 2048;
/// The lowest slot of a child's CapSpace used for its image, stack and record.
const FIRST_IMAGE_SLOT: u64 = 64;
/// Most pages of zeros a child holds at once in place of lent memory taken
/// back ([`Child::answer_peer_fault`]): past them the oldest is moved to
/// where the child touched now, so the parent's memory for them stays
/// bounded and the child is never stopped for touching lent memory, however
/// many lenders take theirs back over its life.
pub const ZERO_PAGES: usize = 64;

/// What the parent spawns with: its own capabilities and working space.
#[derive(Clone, Copy, Debug)]
pub struct Parent {
    /// The parent's CapSpace.
    pub space: Cap,
    /// A page-aligned address in the parent's address space with 2 MiB of
    /// nothing mapped after it (2 MiB-aligned to enable large-page `Prepared`
    /// loading): where the child's memory is filled in.
    pub scratch: usize,
    /// An endpoint children report their exit on (each child gets a
    /// send-only capability badged with its `id`).
    pub exit: Cap,
    /// An endpoint the kernel reports a child's fault on, as a call badged
    /// with the child's `id` plus [`FAULT_BADGE`] ([`Cap::NONE`]: a faulting
    /// child stops and the kernel logs it). The child holds no capability
    /// with that badge, so it cannot send what looks like its own fault. The message is the kernel's fault message
    /// (`libsys::FAULT_LABEL`); whoever receives it decides what becomes of
    /// the child, usually by destroying it.
    pub fault: Cap,
    /// The debug console to pass on, or [`Cap::NONE`].
    pub debug: Cap,
    /// Number of processors and clock calibration, passed on unchanged.
    pub cpus: u64,
    /// See `cpus`.
    pub clock: [u64; 3],
    /// The time page children are given read-only when their `Program`
    /// names none ([`Cap::NONE`]: none).
    pub time: Cap,
    /// The parent's own scheduling context (`slots::SCHED`; the root
    /// task's `libsys::root::SLOT_CONTEXT`): what a child runs on when its
    /// `Program` names none.
    pub sched: Cap,
    /// Sanitized CPU ISA feature block propagated to every spawned child's
    /// `ProcessInfo::cpu_features`.
    pub cpu_features: [u64; 4],
}

/// One capability to give the child.
#[derive(Clone, Copy, Debug)]
pub struct Grant {
    /// The parent's capability ([`Cap::NONE`]: nothing; the child's slot
    /// stays empty). Unless `give` is set the child's is derived from it:
    /// revoking this one takes the child's away.
    pub cap: Cap,
    /// The rights the child gets (at most the parent's).
    pub rights: Rights,
    /// A badge for an endpoint or notification capability, or the range of
    /// a hardware capability (start in the low half, end in the high half);
    /// 0: none.
    pub badge: u64,
    /// The child gets the capability itself and the parent no longer has
    /// it (`rights` and `badge` are not used): the only way to pass on an
    /// Untyped, which has one capability. It comes back with everything
    /// else the child held only if it was made from the child's memory;
    /// otherwise it is gone when the child is destroyed, unless the parent
    /// takes it back first ([`Child::take_back`]).
    pub give: bool,
}

impl Grant {
    /// Lend `cap` with `rights`: the child's capability is derived from it.
    pub const fn lend(cap: Cap, rights: Rights) -> Grant {
        Grant { cap, rights, badge: 0, give: false }
    }
    /// The same with a badge (or a hardware capability's narrower range).
    pub const fn badged(cap: Cap, rights: Rights, badge: u64) -> Grant {
        Grant { cap, rights, badge, give: false }
    }
    /// Give `cap` away: the child holds the capability itself.
    pub const fn give(cap: Cap) -> Grant {
        Grant { cap, rights: Rights::ALL, badge: 0, give: true }
    }
    /// An empty slot, keeping the numbering of the grants after it.
    pub const fn none() -> Grant {
        Grant { cap: Cap::NONE, rights: Rights::NONE, badge: 0, give: false }
    }
}

/// A running child owned by its parent. Destroying it consumes this handle
/// and returns its memory and capability slots to the parent's allocators.
///
/// ```compile_fail,E0382
/// fn end_twice(child: silica_proc::Child) {
///     child.destroy().unwrap();
///     child.destroy().unwrap();
/// }
/// ```
#[derive(Debug)]
pub struct Child {
    /// The block holding the child's tables, stack and image. If the
    /// budget is contiguous it also backs all the child's own Untypeds.
    objects: Cap,
    objects_bits: u8,
    /// The blocks of the rest of its budget, each given to it as two
    /// Untypeds: its own memory ([`budget`]).
    pieces: Vec<(Cap, u8)>,
    mem_bits: u8,
    thread: Cap,
    space: Cap,
    aspace: Cap,
    /// Pages of zeros mapped where lent memory was taken back, from the
    /// parent's memory: a child cannot be made to pay for its peers.
    zero_pages: Vec<Object>,
}

impl Parent {
    /// The parent an ordinary program is: it spawns from its own Untyped,
    /// into its own CapSpace, and its children report their exit on `exit`
    /// (an endpoint of the program's) and print where it prints. `scratch`
    /// is as in [`Parent::scratch`].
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
    /// The Untyped holding the child's objects (its memory is in others).
    pub fn untyped(&self) -> Cap {
        self.objects
    }

    /// Size in bits of the child's memory budget.
    pub fn mem_bits(&self) -> u8 {
        self.mem_bits
    }

    /// The child's first thread.
    pub fn thread(&self) -> Cap {
        self.thread
    }

    /// The child's CapSpace.
    pub fn space(&self) -> Cap {
        self.space
    }

    /// The child's address space.
    pub fn aspace(&self) -> Cap {
        self.aspace
    }

    /// Answer the kernel's report of the child's fault `m` (on
    /// [`Parent::fault`]) if it is the child touching memory a peer lent it
    /// and took back (an address from [`mem::PEER_BASE`] to
    /// [`mem::PEER_END`]): a page of zeros is mapped there and the child
    /// carries on, as `silica_rt::mem` promises every program. Returns
    /// whether it was answered; any other fault is the child's own. The
    /// child holds at most [`ZERO_PAGES`] of them: past that, the one it
    /// was given longest ago goes (touched again, that place is answered
    /// again), and its memory makes the new one.
    pub fn answer_peer_fault(&mut self, m: &sys::Message) -> bool {
        self.answer_peer_fault_parked(m, None)
    }

    /// As [`Self::answer_peer_fault`], preserving the reply token returned
    /// by [`silica_rt::ipc::Listener::recv_listening_parked`].
    pub fn answer_peer_fault_parked(&mut self, m: &sys::Message, parked: Option<silica_rt::ipc::Parked>) -> bool {
        let at = m.words[1];
        if m.info.label() != sys::FAULT_LABEL + sys::Fault::Page as u64 || !(mem::PEER_BASE..mem::PEER_END).contains(&at) {
            return false;
        }
        if self.zero_pages.len() >= ZERO_PAGES {
            let oldest = self.zero_pages.remove(0);
            // SAFETY: the parent maps it nowhere; destroying it unmaps it
            // from the child, which faults again if it touches that place
            // once more. Its memory comes back for the fresh page below.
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
        // SAFETY: mapped nowhere.
        #[allow(unsafe_code)]
        unsafe {
            page.destroy()
        };
        false
    }

    /// Capture the full architectural register snapshot of `self.thread` via
    /// `Syscall::ThreadRegs` (for Crashpad/Breakpad-compatible minidumps).
    pub fn capture_regs(&self) -> Result<[u64; sys::THREAD_REGS_WORDS], Error> {
        capture_thread_regs(self.thread)
    }

    /// Take back what slot `index` of the child's CapSpace holds (grant
    /// `n` is at `slots::FIRST_GRANT + n`) into the parent's empty slot
    /// `to`, keeping its place in the derivation tree: what a parent does
    /// before destroying a child it gave something outright.
    pub fn take_back(&self, index: u64, to: u64) -> Result<(), Error> {
        sys::cap_move_from(slots::SPACE, to, self.space, index)
    }

    /// End the child and take back all of its memory.
    pub fn destroy(self) -> Result<(), Error> {
        // SAFETY: everything derived from this Untyped is the child's; the
        // parent uses none of it.
        #[allow(unsafe_code)]
        unsafe {
            // Checked here so that a failure is reported; returning the
            // block revokes again, which is then nothing to do.
            sys::cap_revoke(self.objects)?;
            for (piece, _) in &self.pieces {
                sys::cap_revoke(*piece)?;
            }
            give_back_budget(self.objects, self.objects_bits, &self.pieces);
        }
        // The revocation emptied the other three slots.
        for cap in [self.thread, self.space, self.aspace] {
            release_slot(cap.0);
        }
        for page in self.zero_pages {
            // SAFETY: mapped only in the child, which is gone.
            #[allow(unsafe_code)]
            unsafe {
                page.destroy()
            };
        }
        Ok(())
    }
}

/// Capture a thread's full architectural register file via `Syscall::ThreadRegs`
/// (`sys::thread_regs_read`) into a caller-owned temporary `Frame` (destroyed
/// immediately after readback).
pub fn capture_thread_regs(thread: Cap) -> Result<[u64; sys::THREAD_REGS_WORDS], Error> {
    let page = Object::new(ObjectType::Frame, 12)?;
    let r = sys::thread_regs_read(thread, page.cap(), 0, false);
    if let Err(e) = r {
        // SAFETY: `page` is not mapped anywhere.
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
    // SAFETY: `mapped` has been dropped; `page` is unmapped.
    #[allow(unsafe_code)]
    unsafe {
        page.destroy()
    };
    Ok(regs)
}

/// Format a structured Silica Crash Minidump (`SLMD` v1) carrying fault metadata
/// and full GPR register snapshots for one or more threads.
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

/// The seed a parent gives a child for its `start`th start: a keyed
/// BLAKE2s of the parent's secret `boot` over the child's `name` and the
/// start, so no two starts of any child share one, and knowing one says
/// nothing about `boot` or about another's (the service manager's `seed`
/// declaration; the entropy service is seeded so).
pub fn seed(boot: &[u8; 32], name: &str, start: u64) -> [u8; 32] {
    silica_crypto::blake2s::Blake2s::keyed(boot).update(b"silica child seed").update(name.as_bytes()).update(&start.to_le_bytes()).finish()
}

/// Why a program could not be started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// The image is not a loadable ELF file for this machine.
    Image(ElfError),
    /// A segment is writable and executable, overlaps another, or lies
    /// outside the addresses programs may use.
    Segment,
    /// More than [`MAX_GRANTS`] capabilities, or an image in too many pieces.
    TooMany,
    /// The parent's CapSpace has no free slot left.
    NoSlot,
    /// A kernel operation failed: most often `NoMemory` (the budget is too
    /// small for the image) or `BadCap` (a grant names no capability).
    Kernel(Error),
}

impl From<Error> for SpawnError {
    fn from(e: Error) -> SpawnError {
        SpawnError::Kernel(e)
    }
}

/// A program to start: what [`spawn`] needs to know about the child.
#[derive(Clone, Copy, Debug)]
pub struct Program<'a> {
    /// The ELF image.
    pub image: &'a [u8],
    /// The child is made from `2^mem_bits` bytes in all, half of which it
    /// can allocate from (at least 2^20: the child's tables, image and stack
    /// come out of the other half).
    pub mem_bits: u8,
    /// Badges the child's capability to the parent's exit endpoint, so the
    /// parent knows whose exit report it receives.
    pub id: u64,
    /// The capabilities the child gets, in order from `slots::FIRST_GRANT`.
    pub grants: &'a [Grant],
    /// Words the child reads from `ProcessInfo::args`.
    pub args: [u64; 8],
    /// Slots in its CapSpace, in bits (at least 8; room is needed for the
    /// grants, one slot per megabyte of image, and what it makes itself).
    pub space_bits: u8,
    /// Size in bits of its address-space object, at least: a header page,
    /// the root table and one page table per further page. It is larger if
    /// the image needs it, so this is for what the program maps itself.
    pub aspace_bits: u8,
    /// Its log: a ring frame of `silica_rt::log::BITS` and what wakes the
    /// log service (derived into `slots::LOG` and `slots::LOG_WAKE`); without
    /// one it prints to the debug console.
    pub log: Option<(Cap, Cap)>,
    /// Its own notification (derived, with every right, into
    /// `slots::EVENTS`): what its parent tells it of its providers.
    pub events: Option<Cap>,
    /// A page that outlives it (derived, readable and writable, into
    /// `slots::KEEP`).
    pub keep: Option<Cap>,
    /// The time page and whether it may set the time (derived into
    /// `slots::TIME`). Without one, a program started by a program that
    /// has a time page gets that page, read-only.
    pub time: Option<(Cap, bool)>,
    /// Its options (`silica_rt::options`), at most
    /// `silica_rt::OPTIONS_MAX` bytes: longer is refused.
    pub options: &'a [u8],
    /// The scheduling context it runs on (`libsys::sched_fair`: one share
    /// of one processor): its first thread is bound to it and runs on its
    /// processor, and the child holds it readable (`slots::SCHED`), which
    /// is all it can bind the threads it makes to, so its threads together
    /// take that one share however many it makes. `None`: the parent's own
    /// (`Parent::sched`), which the child then shares with its parent.
    pub sched: Option<Cap>,
    /// Additional per-CPU `SchedContext` capabilities (derived read-only into
    /// consecutive child CapSpace slots starting at `ProcessInfo::sched_more`)
    /// so multi-threaded processes and nested spawners scale across cores.
    pub sched_extra: &'a [Cap],
    /// Grant `Rights::GRANT` on `slots::SCHED` so a trusted launcher (e.g.
    /// `sessiond`) can mint attenuated child fair `SchedContext`s without
    /// holding global `Hw(FLAG_SCHED)`.
    pub sched_grant: bool,
    /// Carve a fresh isolated fair `SchedContext` for this child out of the
    /// child's own `objects` Untyped (Move #3: the child pays for its own
    /// `SchedContext`, avoiding parent buddy fragmentation), configured from
    /// `sched.unwrap_or(parent.sched)` via attenuated `sched_fair_mask`.
    /// Falls back cleanly to sharing `sched.unwrap_or(parent.sched)` if the
    /// parent's capability lacks `Rights::GRANT`.
    pub mint_sched: bool,
    /// Its address space isolated against speculative execution
    /// (`libsys::ASPACE_ISOLATED`): for a program that holds secrets. Every
    /// switch into or out of it flushes the processor's predictors.
    pub isolated: bool,
    /// The parent hears when it first waits for requests: a notification
    /// and the badge the child signals it with, from `slots::SERVING`
    /// (`silica_rt::serving`). What the service manager asks of a program
    /// an update installed.
    pub says_serving: Option<(Cap, u64)>,
    /// Size of the child's initial stack in bits (default 18 = 256 KiB;
    /// small helper programs may pass as low as 12 = 4 KiB).
    pub stack_bits: u8,
    /// Optional pre-loaded read-only image (`Prepared::new`) to share immutable
    /// `.text`/`.rodata` frames across spawns without copying them.
    pub prepared: Option<&'a Prepared>,
    /// Optional dynamic interpreter (`ld-silica.so`) ELF image, required when the
    /// executable carries a `PT_INTERP` header.
    pub interp: Option<&'a [u8]>,
    /// A quarter of its memory more to allocate from, as an Untyped in the
    /// slot after its grants (counted among them), which the child adds
    /// itself (`silica_rt::mem::add_source`, `2^(mem_bits - 2)` bytes). For
    /// a child whose tables, stack and what it writes of its image fit in
    /// the last quarter: one of a shared image.
    pub more: bool,
    /// Prefer one contiguous `2^mem_bits` revocation root so the child's
    /// largest Untyped is `2^(mem_bits - 1)` (half its budget) rather than
    /// `2^(mem_bits - 2)`. Use when the child must allocate a contiguous
    /// half-budget object (such as a TCP buffer pool) while keeping large
    /// contiguous blocks in the parent unfragmented for other services.
    /// Falls back to smaller pieces when no contiguous block is free.
    pub contiguous: bool,
}

impl<'a> Program<'a> {
    /// `image` with 4 MiB, no grants, no arguments, on its parent's
    /// scheduling context.
    pub fn new(image: &'a [u8], id: u64) -> Self {
        Program {
            image,
            mem_bits: 22,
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
            prepared: None,
            interp: None,
            more: false,
            contiguous: false,
        }
    }
}

/// The most loadable segments an image may have.
pub const MAX_SEGMENTS: usize = 16;

/// Check that `image` is a program [`spawn`] can load, without making
/// anything: an ELF image for this machine whose loadable segments (at
/// least one, at most [`MAX_SEGMENTS`]) are each writable or executable
/// but not both, lie below the start-up record ([`INFO_VADDR`]) once
/// rounded out to pages, and share no page. Returns each segment's page
/// range, in file order. What the service manager checks a program sent
/// to it with before it ends the program it replaces (`update`), and what
/// `spawn` loads by; fuzzed (`system/proc/fuzz`, target `image`).
struct CheckedImage<'a> {
    elf: Elf<'a>,
    pages: [(u64, u64); MAX_SEGMENTS],
    count: usize,
}

/// Stack-allocated segment page ranges returned by [`check_image_elf`].
fn check_image_elf<'a>(image: &'a [u8]) -> Result<CheckedImage<'a>, SpawnError> {
    let elf = Elf::parse(image, EM_NATIVE).map_err(SpawnError::Image)?;
    let mut pages = [(0u64, 0u64); MAX_SEGMENTS];
    let mut count = 0usize;
    for seg in elf.segments() {
        if seg.flags & PF_W != 0 && seg.flags & PF_X != 0 {
            return Err(SpawnError::Segment);
        }
        let start = seg.vaddr & !0xFFF;
        let end = seg.vaddr.checked_add(seg.memsz).and_then(|e| e.checked_add(0xFFF)).ok_or(SpawnError::Segment)? & !0xFFF;
        if end > INFO_VADDR as u64 || count == MAX_SEGMENTS {
            return Err(SpawnError::Segment);
        }
        if pages[..count].iter().any(|&(s, e)| start < e && s < end) {
            return Err(SpawnError::Segment);
        }
        pages[count] = (start, end);
        count += 1;
    }
    if count == 0 {
        return Err(SpawnError::Segment);
    }
    Ok(CheckedImage { elf, pages, count })
}

pub fn check_image(image: &[u8]) -> Result<Vec<(u64, u64)>, SpawnError> {
    let checked = check_image_elf(image)?;
    Ok(checked.pages[..checked.count].to_vec())
}

/// The frames that cover the pages of `[start, end)`, as `(address, bits)`:
/// each the largest that fits, up to 1 MiB. With `large`, and room for one,
/// the first few lead up to a 2 MiB boundary and large pages follow: a
/// linker starts a program's code wherever its data ends, and a compiler's
/// 75 MB of it then took 38 page tables and as many times the TLB.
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

/// The page tables that hold `frames`, which are in the order of their
/// addresses but for the segments, or a few more.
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

/// Size in bits of the address-space object `prog` starts with: what it asks
/// for, or what its image needs if that is more. Its own mappings can add
/// page tables later; before it runs nobody can.
fn aspace_bits(prog: &Program) -> Result<u8, SpawnError> {
    // Above the page tables of an image: the tables of its gigabytes, one
    // more if it lies across two, and the one above them.
    let image = |tables: u64, (low, high): (u64, u64)| tables + (high.saturating_sub(low) >> 30) + 3;
    let whole = |bytes: &[u8]| -> Result<u64, SpawnError> {
        let CheckedImage { elf, pages, count } = check_image_elf(bytes)?;
        let frames = pages[..count].iter().flat_map(|&(start, end)| frames(start, end, false));
        Ok(image(page_tables(frames), elf.span().ok_or(SpawnError::Segment)?))
    };
    // The header, the root, and three for the start-up record, IPC buffer
    // and stack, which are next to each other.
    let mut pages = 5 + match prog.prepared {
        Some(prep) => image(prep.tables, prep.span),
        None => whole(prog.image)?,
    };
    if let Some(interp) = prog.interp {
        pages += whole(interp)?;
    }
    Ok(prog.aspace_bits.max((pages << 12).next_power_of_two().trailing_zeros() as u8))
}

/// Pre-validated ELF image with immutable read-only segments (`.text`,
/// `.rodata`) loaded once into owned frames (2 MiB `LARGE_BITS` chunks where
/// alignment allows) shared read-only across spawns, and owned writable `.data`
/// initializers so callers can drop the raw ELF bytes immediately. Keep
/// `Prepared` alive while children spawned from it run.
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
    /// The page tables both take ([`page_tables`]).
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
    /// Validate `image` and load its read-only segments once into frames owned
    /// by this `Prepared`. Writable initializers are copied out so the caller
    /// may drop `image` immediately after `Prepared::new` returns.
    pub fn new(p: &Parent, image: &[u8]) -> Result<Prepared, SpawnError> {
        let CheckedImage { elf, pages, count: page_count } = check_image_elf(image)?;
        let span = elf.span().ok_or(SpawnError::Segment)?;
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
        for (seg, &(start, end)) in elf.segments().zip(&pages[..page_count]) {
            let writable = seg.flags & PF_W != 0;
            let rights = Rights(
                Rights::READ.0 | if writable { Rights::WRITE.0 } else { 0 } | if seg.flags & PF_X != 0 { Rights::EXEC.0 } else { 0 },
            );
            // The next last.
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
                        // The memory is there, but not in one piece.
                        Err(Error::NoMemory) if bits > PIECE_MIN_BITS => {
                            todo.extend([(at + size / 2, bits - 1), (at, bits - 1)]);
                            continue;
                        }
                        frame => frame?,
                    };
                    if !data.is_empty() {
                        if let Err(e) = mem::map_growing(frame.cap(), p.scratch, rw) {
                            // SAFETY: `frame` was not mapped.
                            #[allow(unsafe_code)]
                            unsafe {
                                frame.destroy()
                            };
                            return Err(e.into());
                        }
                        copy(data, p.scratch + offset);
                        // SAFETY: nothing else used the scratch mapping.
                        #[allow(unsafe_code)]
                        let unmap = unsafe { sys::unmap(frame.cap()) };
                        if let Err(e) = unmap {
                            // SAFETY: cleanup on unmap error.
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

    /// Total writable + zero-init bytes required per child instance.
    pub fn writable_bytes(&self) -> u64 {
        self.writable.iter().map(|w| 1u64 << w.bits).sum()
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        for sf in self.shared.drain(..) {
            // SAFETY: unmapped from the parent when created; destroying it
            // revokes any derived read-only mappings in children.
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

/// Start `prog`: its first thread runs from its first instruction, on
/// the processor of the scheduling context it is given. A given grant
/// leaves the parent only on success. Keep its source slot reserved for
/// the duration of this call.
pub fn spawn(p: &Parent, prog: &Program) -> Result<Child, SpawnError> {
    let Program { image, mem_bits, .. } = *prog;
    if !(8..=20).contains(&prog.space_bits)
        || !(12..=23).contains(&prog.stack_bits)
        || !(13..=56).contains(&mem_bits)
        || (prog.more && mem_bits < 14)
        || prog.options.len() > silica_rt::OPTIONS_MAX
    {
        return Err(SpawnError::Kernel(Error::BadArg));
    }
    let prog = &Program { aspace_bits: aspace_bits(prog)?, ..*prog };
    // Three slots for the child's objects and three to work with.
    let mut got = [0u64; 6];
    for i in 0..got.len() {
        let Some(s) = free_slot() else {
            got[..i].iter().for_each(|s| release_slot(*s));
            return Err(SpawnError::NoSlot);
        };
        got[i] = s;
    }
    let give_back = |slots: &[u64]| slots.iter().for_each(|s| release_slot(*s));
    // When `prog.contiguous` is set, prefer one revocation root for the whole
    // budget so the child receives a `2^(mem_bits - 1)` Untyped (e.g. an 8 MiB
    // TCP pool inside a 16 MiB budget). Other services keep `budget()` so they
    // consume smaller pieces first and preserve large contiguous blocks in the
    // parent; fragmented parents still fall back to `budget()` transparently.
    let blocks = objects_bits(prog).and_then(|ob| {
        if prog.contiguous {
            match mem::alloc(mem_bits) {
                Ok(root) => return Ok((mem_bits, (root, Vec::new()))),
                Err(Error::NoMemory) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok((ob, budget(mem_bits, ob)?))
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
    let result = match build(p, &child, [Cap(got[3]), Cap(got[4]), Cap(got[5])], image, prog) {
        Ok(()) => Ok(child),
        Err(e) => {
            // Nothing half-made stays behind: returning the blocks revokes
            // them, which empties every slot used on the way.
            // SAFETY: everything made from the blocks was the child's.
            #[allow(unsafe_code)]
            unsafe {
                give_back_budget(child.objects, child.objects_bits, &child.pieces)
            };
            give_back(&got[..3]);
            Err(e)
        }
    };
    // On success both working slots are empty: their capabilities moved to the child.
    give_back(&got[3..]);
    result
}

/// Most blocks the rest of a child's budget may come in ([`budget`]).
const MAX_PIECES: usize = 16;
/// The smallest block the rest of a budget is made of: a parent whose free
/// memory is in smaller pieces than this does not have it.
const PIECE_MIN_BITS: u8 = 16;

/// What the child's objects take of its budget, in bits: its address space,
/// CapSpace, thread, stack, start-up record, IPC buffer and image (and a
/// shared-image child's quarter more), each made where the kernel carves
/// it, aligned to its size, so at most twice their sum. The rest of the
/// budget is the child's own memory. Before, the objects had half of every
/// budget, which a 32 MiB program's tables and stack left almost all unused,
/// and that half had to be one free block.
fn objects_bits(prog: &Program) -> Result<u8, SpawnError> {
    let size = |ty: ObjectType, bits: u8| ty.storage_bits(bits.into()).map(|b| 1u64 << b).map_err(SpawnError::Kernel);
    let mut image: u64 = match prog.prepared {
        Some(prep) => prep.writable.iter().map(|w| 1u64 << w.bits).sum(),
        None => {
            let checked = check_image_elf(prog.image)?;
            checked.pages[..checked.count].iter().map(|(start, end)| end - start).sum()
        }
    };
    if let Some(interp) = prog.interp {
        let checked = check_image_elf(interp)?;
        image += checked.pages[..checked.count].iter().map(|(start, end)| end - start).sum::<u64>();
    }
    let need = size(ObjectType::AddressSpace, prog.aspace_bits)?
        + size(ObjectType::CapSpace, prog.space_bits)?
        + size(ObjectType::Thread, 0)?
        + if prog.mint_sched { size(ObjectType::SchedContext, 0)? } else { 0 }
        + (1 << prog.stack_bits)
        + (1 << 12)
        + (1 << sys::IPC_BUFFER_BITS)
        + image
        + if prog.more { 1 << prog.mem_bits.saturating_sub(2) } else { 0 };
    Ok(objects_block((2 * need).next_power_of_two().trailing_zeros() as u8, prog.mem_bits))
}

/// The block for objects that need `2^need` bytes, in a budget of
/// `2^mem_bits`. The rest is a block of each size from this one's up, so in a
/// budget far above what the objects need theirs is larger, and half of
/// [`MAX_PIECES`] is always left for sizes that come in halves. Nothing is
/// lost by it: the child has what the objects leave ([`leftover`]).
fn objects_block(need: u8, mem_bits: u8) -> u8 {
    let least = mem_bits.saturating_sub(MAX_PIECES as u8 / 2);
    need.max(least).clamp(12, mem_bits.saturating_sub(1).max(12))
}

/// A child's budget of `2^bits` bytes: a block of `2^objects` for its
/// objects, and the rest (one block of each size from `objects` to
/// `bits - 1`) for its own memory; a size the parent has no free block of
/// comes as two of half, and so on down. The child pays the same either
/// way; what is asked of the parent is only that it have the memory, not
/// that the memory be in one piece: a service manager with 56 MB free and
/// no 16 MiB block could not start a 32 MiB program (the wasi check, once
/// the volume's key holder took 4 MiB more).
fn budget(bits: u8, objects: u8) -> Result<(Cap, Vec<(Cap, u8)>), Error> {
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
    if (objects..bits).rev().all(|k| gather(k, &mut pieces)) {
        return Ok((block, pieces));
    }
    // SAFETY: nothing was made from any of them.
    #[allow(unsafe_code)]
    unsafe {
        give_back_budget(block, objects, &pieces)
    };
    Err(Error::NoMemory)
}

/// Where the next object of `2^bits` bytes ends, carved after `mark` in an
/// Untyped: the kernel places it at `mark` rounded up to its size.
fn carve(mark: u64, bits: u8) -> u64 {
    let size = 1u64 << bits;
    mark.next_multiple_of(size) + size
}

/// The Untypeds, largest alignment first from `mark`, that cover what is
/// left of a block of `2^bits` bytes whose objects end at `mark`: each the
/// largest that is aligned where it starts and fits, so none is lost to
/// alignment but what lies below the first page boundary.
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

/// Return a budget [`budget`] gave (revoking what was made from it).
///
/// # Safety
/// Nothing the parent still uses was made from the blocks.
#[allow(unsafe_code)]
unsafe fn give_back_budget(objects: Cap, objects_bits: u8, pieces: &[(Cap, u8)]) {
    // SAFETY: the caller's.
    unsafe {
        mem::free(objects, objects_bits);
        for &(piece, bits) in pieces {
            mem::free(piece, bits);
        }
    }
}

fn build(p: &Parent, c: &Child, [tmp, own, own2]: [Cap; 3], image: &[u8], prog: &Program) -> Result<(), SpawnError> {
    let Program { mem_bits, id, grants, args, space_bits, aspace_bits, isolated, stack_bits, prepared, .. } = *prog;
    // The image's slots follow the grants, from slot 64 at the lowest: the
    // slots from FIRST_GRANT to 64 a parent did not fill stay empty, for
    // capabilities given to the program later (as a supervisor does).
    let granted = grants.len() as u64 + prog.more as u64;
    let first_image_slot = (slots::FIRST_GRANT + granted).max(FIRST_IMAGE_SLOT);
    if grants.len() > MAX_GRANTS || first_image_slot >= 1 << space_bits {
        return Err(SpawnError::TooMany);
    }
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    // Where the kernel carves next in the objects block (`carved`), so that
    // what the objects leave of it is the child's too (`leftover`). The
    // kernel places each object at the mark rounded up to its size, and
    // memory below the mark is not carved again: so the objects are made
    // largest first, which leaves no gap between them (made smallest first,
    // a 1 MiB stack after 130 KiB of tables lost the 870 KiB below it).
    let mark = core::cell::Cell::new(0u64);
    let carved = |bits: u8| mark.set(carve(mark.get(), bits));
    let storage = |ty: ObjectType, bits: u8| ty.storage_bits(bits.into()).map_err(SpawnError::Kernel);
    // A contiguous budget gives its first half directly to the child.
    // Keep the other half for the objects and return any surplus below.
    if c.pieces.is_empty() {
        sys::retype(c.objects, ObjectType::Untyped, mem_bits - 1, p.space, own.0, 1)?;
        carved(mem_bits - 1);
    }
    // If requested, carve a further quarter before the smaller objects.
    if prog.more {
        sys::retype(c.objects, ObjectType::Untyped, mem_bits - 2, p.space, tmp.0, 1)?;
        carved(mem_bits - 2);
    }
    // Then its CapSpace, address space and stack, largest first. The stack
    // waits in a working slot for the address space it is mapped in.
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

    // A frame of `bits`, optionally filled via the parent's scratch mapping,
    // mapped at `vaddr` in the child, its capability left in the child's
    // CapSpace at `slot`. Zero-only frames (stack, pure BSS) skip parent map/unmap.
    let next_slot = core::cell::Cell::new(first_image_slot);
    let place =
        |bits: u8, vaddr: usize, rights: Rights, slot: Option<u64>, fill: Option<&mut dyn FnMut(usize)>| -> Result<(), SpawnError> {
            sys::retype(c.objects, ObjectType::Frame, bits, p.space, tmp.0, 1)?;
            carved(bits);
            if let Some(fill) = fill {
                mem::map_growing(tmp, p.scratch, rw)?;
                fill(p.scratch);
                // SAFETY: nothing but `fill`, which has returned, used the mapping.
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

    /// Pick a randomized ASLR load bias so `[span_lo + bias, span_hi + bias)`
    /// lies inside `[region_lo, region_hi)`. Aligns to 2 MiB when room permits,
    /// otherwise 4 KiB.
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

    let (main_entry, main_phdr, main_phent, main_phnum, has_interp) = if let Some(prep) = prepared {
        let bias = if prep.pie { pick_aslr_bias(prep.span.0, prep.span.1, PIE_REGION_LO, PIE_REGION_HI)? } else { 0 };
        for sf in &prep.shared {
            let to = next_slot.replace(next_slot.get() + 1);
            if to >= 1 << space_bits {
                return Err(SpawnError::TooMany);
            }
            let vaddr = (sf.vaddr as u64).checked_add(bias).ok_or(SpawnError::Segment)? as usize;
            sys::cap_derive(p.space, tmp.0, sf.frame.cap(), sf.rights, 0)?;
            if let Err(e) = sys::map(c.aspace, tmp, vaddr, sf.rights) {
                // SAFETY: `tmp` holds the derived capability above.
                #[allow(unsafe_code)]
                unsafe {
                    let _ = sys::cap_delete(tmp);
                }
                return Err(if e == Error::Overlap || e == Error::BadArg { SpawnError::Segment } else { e.into() });
            }
            if let Err(e) = sys::cap_move(c.space, to, tmp) {
                // SAFETY: `tmp` still holds the derived capability.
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
        let CheckedImage { elf, pages, count: page_count } = check_image_elf(image)?;
        let span = elf.span().ok_or(SpawnError::Segment)?;
        let bias = if elf.pie { pick_aslr_bias(span.0, span.1, PIE_REGION_LO, PIE_REGION_HI)? } else { 0 };
        let has_interp = elf.interp().map_err(SpawnError::Image)?.is_some();
        // Cover each segment's [start, end) with frames: the largest power
        // of two that fits what is left, up to 1 MiB each; made largest
        // first (see `mark`), each where it is mapped whatever the order.
        let segments: Vec<_> = elf.segments().zip(&pages[..page_count]).collect();
        let mut frames: Vec<_> = segments
            .iter()
            .enumerate()
            .flat_map(|(i, &(_, &(start, end)))| frames(start, end, false).map(move |(at, bits)| (bits, at, i)))
            .collect();
        frames.sort_by_key(|&(bits, _, _)| core::cmp::Reverse(bits));
        for (bits, at, i) in frames {
            let seg = &segments[i].0;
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
        let phdr = elf.phdr_vaddr().map_or(0, |v| v.wrapping_add(bias));
        let ent = elf.entry.checked_add(bias).ok_or(SpawnError::Segment)?;
        (ent, phdr, elf.phent() as u64, elf.phnum() as u64, has_interp)
    };

    let (entry, interp_base) = if has_interp {
        let Some(interp_bytes) = prog.interp else {
            return Err(SpawnError::Image(ElfError::BadSegment));
        };
        let CheckedImage { elf: interp_elf, pages: interp_pages, count: interp_count } = check_image_elf(interp_bytes)?;
        if !interp_elf.pie || interp_elf.interp().map_err(SpawnError::Image)?.is_some() {
            return Err(SpawnError::Image(ElfError::BadSegment));
        }
        let interp_span = interp_elf.span().ok_or(SpawnError::Segment)?;
        let ibias = pick_aslr_bias(interp_span.0, interp_span.1, INTERP_REGION_LO, INTERP_REGION_HI)?;
        let segments: Vec<_> = interp_elf.segments().zip(&interp_pages[..interp_count]).collect();
        let mut frames: Vec<_> = segments
            .iter()
            .enumerate()
            .flat_map(|(i, &(_, &(start, end)))| frames(start, end, false).map(move |(at, bits)| (bits, at, i)))
            .collect();
        frames.sort_by_key(|&(bits, _, _)| core::cmp::Reverse(bits));
        for (bits, at, i) in frames {
            let seg = &segments[i].0;
            let rights = Rights(
                Rights::READ.0
                    | if seg.flags & PF_W != 0 { Rights::WRITE.0 } else { 0 }
                    | if seg.flags & PF_X != 0 { Rights::EXEC.0 } else { 0 },
            );
            let vaddr = at.checked_add(ibias).ok_or(SpawnError::Segment)? as usize;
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
        let ientry = interp_elf.entry.checked_add(ibias).ok_or(SpawnError::Segment)? as usize;
        (ientry, ibias)
    } else {
        (main_entry as usize, 0)
    };
    // The stack, made first, mapped now that the address space has its image.
    let stack_vaddr = if stack_bits >= sys::LARGE_BITS { LARGE_STACK_VADDR } else { STACK_VADDR };
    sys::map(c.aspace, own2, stack_vaddr, rw)?;
    let stack_slot = next_slot.replace(next_slot.get() + 1);
    if stack_slot >= 1 << space_bits {
        return Err(SpawnError::TooMany);
    }
    sys::cap_move(c.space, stack_slot, own2)?;
    // The record itself takes the next slot.
    let first_free = next_slot.get();
    // Its own memory: each block of the rest of its budget as two
    // Untypeds (one is strictly smaller than what it is made from), the
    // first in `slots::UNTYPED` and the others in the slots after the
    // record, largest first.
    let sources = 2 * c.pieces.len() as u64;
    // And what the objects leave of their block, after the start-up record,
    // thread and IPC buffer still to come, in the slots after those: the same
    // Untypeds the child adds as its own memory, as many as it reads.
    let thread_bits = storage(ObjectType::Thread, 0)?;
    let mut after_objs = carve(carve(carve(mark.get(), 12), thread_bits), sys::IPC_BUFFER_BITS);
    if prog.mint_sched {
        after_objs = carve(after_objs, storage(ObjectType::SchedContext, 0)?);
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
    // The program's own page, read-write: the runtime takes the seed of its
    // random number generator from it and overwrites it (`silica_rt::random`).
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

    // The thread, the smallest object, last but for its IPC buffer.
    sys::retype(c.objects, ObjectType::Thread, 0, p.space, c.thread.0, 1)?;
    // The IPC buffer and (optional) badged fault endpoint: configure the
    // thread in one call while both capabilities are in the parent's slots.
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
        // SAFETY: a capability made above, used by nothing else; deleting
        // it before returning `configured?` ensures the parent's working slot
        // is empty even when `thread_configure` fails.
        #[allow(unsafe_code)]
        let deleted = unsafe { sys::cap_delete(own) };
        configured?;
        deleted?;
    } else {
        configured?;
    }
    sys::cap_move(c.space, slots::IPC_BUFFER.0, tmp)?;
    // If requested, carve a fresh isolated fair `SchedContext` for this child
    // out of `c.objects` BEFORE carving leftover Untypeds (`rest`).
    let parent_sched = prog.sched.unwrap_or(p.sched);
    let sched_rights = if prog.sched_grant { Rights(Rights::READ.0 | Rights::GRANT.0) } else { Rights::READ };
    let mut minted_child_sched = false;
    if prog.mint_sched && sys::retype(c.objects, ObjectType::SchedContext, 0, p.space, own.0, 1).is_ok() {
        if sys::sched_fair_mask(own, libsys::SCHED_DEFAULT_WEIGHT, 0, parent_sched).is_ok() {
            // Duplicate (sibling under `c.objects`, not child of `own`) so
            // deleting our working slot `own` below does not revoke the child's
            // capability; `child.destroy()` revoking `c.objects` still reclaims it.
            sys::cap_duplicate(c.space, slots::SCHED.0, own, sched_rights, 0)?;
            sys::thread_bind(c.thread, own)?;
            minted_child_sched = true;
        }
        // SAFETY: `own` is a working slot carved above; the child holds its
        // sibling capability under `c.objects` (or minting failed and we drop it).
        #[allow(unsafe_code)]
        let _ = unsafe { sys::cap_delete(own) };
    }
    // The objects are all made: the rest of their block is the child's. Each
    // piece is carved where `leftover` says, aligned to its size; were the
    // kernel's mark past where `carve` reckons, a piece that no longer fits
    // is left out, and its slot empty (which the child skips).
    for (i, &bits) in rest.iter().enumerate() {
        match sys::retype(c.objects, ObjectType::Untyped, bits, p.space, tmp.0, 1) {
            Ok(()) => sys::cap_move(c.space, rest_at + i as u64, tmp)?,
            Err(Error::NoMemory) => {}
            Err(e) => return Err(e.into()),
        }
    }

    // What every program starts with, then what this one was granted.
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
    // The wall clock: the page given, or this program's own, read-only.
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
    // Processor time: the context named, or the parent's own. The child
    // holds it readable, to bind what it makes and to pass on; its first
    // thread has no time until it is bound, and runs on the context's
    // processor.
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
        // SAFETY: the entry point of an image just loaded into the thread's
        // address space, on the stack just mapped there.
        #[allow(unsafe_code)]
        unsafe {
            sys::thread_start(c.thread, entry, stack_vaddr + (1 << stack_bits), INFO_VADDR as u64, true)
        }
    })();
    if result.is_err() {
        // The child never ran. Each successful move left its reserved
        // parent slot empty. Derived grants go away with the child.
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

/// Copy `data` to the address `to` in the parent's scratch mapping.
fn copy(data: &[u8], to: usize) {
    // SAFETY: `to` lies in a frame the caller has just mapped read-write at
    // the scratch address, at least `data.len()` bytes before its end.
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), to as *mut u8, data.len())
    }
}

/// Write the start-up record to the page mapped at `to`.
fn write_seed(seed: &[u8; 32], to: usize) {
    // SAFETY: `to` lies inside the same fresh page, mapped read-write, past
    // the ProcessInfo (SEED_OFFSET + 32 <= 4096).
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(seed.as_ptr(), to as *mut u8, 32)
    }
}

/// Write the options, their length first, to the page at `to`.
fn write_options(options: &[u8], to: usize) {
    let len = (options.len() as u16).to_le_bytes();
    // SAFETY: `to` lies inside the same fresh page, mapped read-write, at
    // OPTIONS_OFFSET, and the options were checked to fit before it
    // (`spawn`: at most OPTIONS_MAX bytes after the two of length).
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(len.as_ptr(), to as *mut u8, 2);
        core::ptr::copy_nonoverlapping(options.as_ptr(), (to + 2) as *mut u8, options.len());
    }
}

fn write_info(info: &ProcessInfo, to: usize) {
    // SAFETY: `to` is a fresh page mapped read-write, large enough for and
    // aligned as a ProcessInfo.
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::copy_nonoverlapping(core::ptr::from_ref(info), to as *mut ProcessInfo, 1)
    }
}

/// What a program holds, for its owner: every capability in the CapSpace
/// `space` (a capability in the caller's own CapSpace), and once per
/// thread among them, what that thread is doing. One line each on `out`:
///
/// ```text
/// process <name>: <n> capabilities, <m> threads
///   slot <i>: <type> rights <r> bits <b> object <id> badge <b> depth <d>
///   thread <id>: <state> on processor <c>, at <ip>, waiting on <id>
/// ```
///
/// An object's id (`SlotInfo::object`) is the same in every line about it,
/// so a thread waiting on an endpoint names the id its capabilities show.
/// Returns the numbers of capabilities and threads.
pub fn report(out: &mut dyn core::fmt::Write, name: &str, space: Cap) -> Result<(u64, u64), Error> {
    let size = sys::inspect_slot(slots::SPACE, space.0)?.filter(|i| i.ty == ObjectType::CapSpace).ok_or(Error::WrongType)?;
    let slots = 1u64 << size.bits;
    let (mut caps, mut threads) = (0u64, 0u64);
    for i in 1..slots {
        if sys::inspect_slot(space, i)?.is_some() {
            caps += 1;
        }
    }
    // Threads are listed once each, however many capabilities name them.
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

    /// A small program can be given as much memory as there is: with a block
    /// of each size and no more than eight, one of 1 MiB could not be given
    /// 8 GiB, however much was free.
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

    /// An ELF image for this machine with one loadable segment per
    /// `(vaddr, memsz, flags)`, each with 16 bytes in the file.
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
        // Writable and executable at once.
        assert_eq!(check_image(&image(&[(0x40_0000, 0x1000, rx | PF_W)])), Err(SpawnError::Segment));
        // Two segments in one page.
        assert_eq!(check_image(&image(&[(0x40_0000, 0x100, rx), (0x40_0800, 0x10, rw)])), Err(SpawnError::Segment));
        // Past the start-up record, or rounding past the top of the addresses.
        assert_eq!(check_image(&image(&[(INFO_VADDR as u64 - 0x800, 0x1000, rw)])), Err(SpawnError::Segment));
        assert_eq!(check_image(&image(&[(u64::MAX - 0x20, 0x10, rw)])), Err(SpawnError::Segment));
        // No segment at all, and too many.
        assert_eq!(check_image(&image(&[])), Err(SpawnError::Segment));
        let many: Vec<_> = (0..MAX_SEGMENTS as u64 + 1).map(|i| (0x40_0000 + i * 0x1000, 0x10, rw)).collect();
        assert_eq!(check_image(&image(&many)), Err(SpawnError::Segment));
        assert!(check_image(&image(&many[..MAX_SEGMENTS])).is_ok());
        // Not ELF at all.
        assert_eq!(check_image(b"not a program\n"), Err(SpawnError::Image(ElfError::NotElf)));
    }

    /// Frames cover a range whole and in order, small ones only as far as
    /// the first large page and after the last, and their tables fit in the
    /// address space a program starts with.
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
                // A table for each 2 MiB that is not one large page.
                let parts = (end - 1) / LARGE - start / LARGE + 1;
                assert_eq!(page_tables(all.into_iter()), if large { parts - whole } else { parts }, "{start:#x}..{end:#x} {large}");
            }
        }
        let rx = PF_R | PF_X;
        let bits = |size: u64, asked: u8| aspace_bits(&Program { aspace_bits: asked, ..Program::new(&image(&[(0x41_4000, size, rx)]), 1) });
        assert_eq!(bits(8 << 20, 16), Ok(16), "a small program has what it asked for");
        assert_eq!(bits(40 << 20, 16), Ok(17));
        assert_eq!(bits(40 << 20, 20), Ok(20));
        assert_eq!(bits(3 << 30, 16), Ok(23));
    }

    /// What objects leave of their block is covered whole by aligned
    /// Untypeds, each placed where the kernel would carve it.
    #[test]
    fn the_leftover_of_an_objects_block_is_covered_whole() {
        for bits in [13u8, 20, 24, 28] {
            for mark in [1u64, 4096, 4097, 100 << 20, (1 << (bits - 1)) + 12345, (1 << bits) - 4096, 1 << bits] {
                let mark = mark.min(1 << bits);
                let mut at = mark.next_multiple_of(4096);
                let mut covered = 0u64;
                for k in leftover(mark, bits) {
                    assert!(k < bits, "a piece as large as its block");
                    // Placed where the kernel carves it: at the mark, rounded up to its size.
                    assert_eq!(at.next_multiple_of(1 << k), at, "piece 2^{k} at {at:#x} is not aligned");
                    at = carve(at, k);
                    covered += 1 << k;
                }
                assert_eq!(at.max(mark.next_multiple_of(4096)), 1 << bits, "block 2^{bits} from {mark:#x}: not covered to its end");
                assert_eq!(covered, (1u64 << bits).saturating_sub(mark.next_multiple_of(4096)));
                assert!(leftover(mark, bits).len() <= 2 * (bits as usize - 12), "too many pieces");
            }
        }
        // Servo's case: a 256 MiB block whose objects end past 100 MB.
        let rest: u64 = leftover(100 << 20, 28).iter().map(|&k| 1u64 << k).sum();
        assert_eq!(rest, (256 << 20) - (100 << 20));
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
        let mut prog = Program::new(&[], 1);
        prog.mem_bits = 13;
        prog.more = true;
        assert_eq!(spawn(&parent, &prog).unwrap_err(), SpawnError::Kernel(Error::BadArg), "more=true requires mem_bits >= 14");
    }
}

/// When a program that fails is started again: the service manager's
/// services, the device manager's drivers. The first failure is restarted
/// at once, so a program that fails once costs its clients only the start;
/// each further failure soon after its start waits twice as long as the one
/// before, from [`Restarts::SECOND`] up to [`Restarts::LONGEST`], so a
/// program that fails as it starts does not take a processor with it. One
/// that ran [`Restarts::STEADY`] before failing begins the count again: on
/// a machine that runs for months, failures far apart are each the first.
/// Nothing is given up on for good: a program that always fails is tried
/// once a [`Restarts::LONGEST`], and shown as failed meanwhile. (Before, a
/// service's fourth failure in the machine's life stopped it until reboot,
/// restarts were immediate, and a start that failed was never tried again.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restarts {
    /// Failures in a row, each soon after its start.
    pub streak: u32,
    /// Failures since the machine started.
    pub total: u32,
    /// When it last started.
    started: u64,
    /// When to start it again (0: it is not waiting to be).
    pub due: u64,
}

impl Restarts {
    /// The wait before the second restart in a row.
    pub const SECOND: u64 = 100_000_000;
    /// The longest wait.
    pub const LONGEST: u64 = 60_000_000_000;
    /// How long a program must run for its next failure to count as a
    /// first.
    pub const STEADY: u64 = 60_000_000_000;

    /// It started at `now`.
    pub fn started(&mut self, now: u64) {
        self.started = now;
        self.due = 0;
    }

    /// It failed (or could not be started) at `now`: returns when to start
    /// it again.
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
        // The start that follows is measured from when it is due.
        self.started = now + wait;
        self.due = (now + wait).max(1);
        self.due
    }

    /// Not to be started again by itself (its owner stopped it).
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

/// Where a service asks to run (its declaration's `cpu=`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// On this processor.
    Fixed(u32),
    /// Wherever its parent chooses.
    Any,
}

/// What the kernel says of the machine's processors, each slice by
/// processor (`RootInfo`); one missing from a slice shares nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Processors<'a> {
    /// How many there are.
    pub count: usize,
    /// Which last-level cache each is on (`RootInfo::cpu_llc`).
    pub cache: &'a [u16],
    /// The other hardware thread of its core (`RootInfo::cpu_smt_sibling`).
    pub sibling: &'a [u16],
    /// Which memory it is near (`RootInfo::cpu_numa`).
    pub node: &'a [u8],
    /// How fast its core is (`RootInfo::cpu_kind`).
    pub kind: &'a [u8],
}

impl Processors<'_> {
    fn domain(&self, cpu: usize) -> (u16, u8) {
        (self.cache.get(cpu).copied().unwrap_or(0), self.node.get(cpu).copied().unwrap_or(0))
    }

    /// How much of a core `cpu` gives a service, best first: a fast core of
    /// its own, a slow one, what is left of a core another thread uses, and
    /// what is left of processor 0's, which everything else runs on.
    fn rank(&self, cpu: usize) -> u8 {
        match self.sibling.get(cpu).map(|&s| s as usize) {
            Some(0) => 3,
            Some(s) if s < cpu => 2,
            _ => u8::from(self.kind.get(cpu) == Some(&libsys::root::CPU_KIND_EFFICIENCY)),
        }
    }
}

/// The processor each of `wanted` runs on: the one it names, or processor 0
/// when the machine has no such processor (`true` beside it: the caller says
/// so). Processor 0 is for what names it, on any machine with another.
///
/// The others go to the processor with the fewest services, those that named
/// theirs counted first, so none is given a second while one has none. Among
/// equals the better one is taken, and of the same
/// rank one on another cache or memory than the last.
pub fn place(wanted: &[Placement], processors: &Processors<'_>) -> Vec<(usize, bool)> {
    let cpus = processors.count.max(1);
    let mut order: Vec<usize> = (cpus.min(2) - 1..cpus).collect();
    // The n-th of its rank and domain comes in round n of its rank.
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
        // The first of the least used: `order` is best first.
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
        // `any` wraps past the last processor, never onto the first.
        assert_eq!(cpus(&[P::Any, P::Any, P::Any], &of(3)), [1, 2, 1]);
        // One processor: everything on it, a named other one said to be missing.
        assert_eq!(place(&[P::Any, P::Fixed(1)], &of(1)), [(0, false), (0, true)]);
    }

    #[test]
    fn any_spreads_across_distinct_caches_first() {
        let cache = [0, 0, 0, 0, 1, 1, 1, 1];
        assert_eq!(cpus(&[P::Any; 4], &Processors { count: 8, cache: &cache, ..Processors::default() }), [1, 4, 2, 5]);
    }

    #[test]
    fn a_core_is_not_shared_while_another_is_idle() {
        // Three fast cores of two threads and two slow ones of one.
        let sibling = [1, 0, 3, 2, 5, 4, SMT_NONE, SMT_NONE];
        let kind = [S, S, S, S, S, S, E, E];
        let machine = Processors { count: 8, sibling: &sibling, kind: &kind, ..Processors::default() };
        // The free fast cores, the slow ones, the second threads, and only
        // then the thread that takes from processor 0.
        assert_eq!(cpus(&[P::Any; 9], &machine), [2, 4, 6, 7, 3, 5, 1, 2, 4]);
        // Nor the one another service named.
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

/// Outcome of waiting for a service to end cleanly before a deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndOutcome {
    /// Exited cleanly (exit status 0).
    InOrder,
    /// Exited with non-zero status or an unanswered fault.
    Failed,
    /// Did not exit before the deadline.
    TimedOut,
}

/// Action taken on each received message while waiting for a service to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndStep {
    /// Keep waiting (another service ended, a peer fault was answered, or an
    /// unrelated message arrived).
    Continue,
    /// The target service exited cleanly.
    InOrder,
    /// The target service exited with non-zero status or an unanswered fault.
    Failed,
}

/// Wait for a service to end until `deadline`, calling `recv(deadline)` for
/// each message and `handle(msg)` to process it.
///
/// The kernel bounds blocking, but delivers an already queued message even
/// at an expired deadline. Check before *each* receive. Once a message has
/// been taken it must be handled, including a fault from a different child.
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

    /// The kernel delivers an already-queued message on `recv(..., Wait::Until(deadline))`
    /// even after `deadline` has passed. A hostile service that keeps faulting on peer
    /// memory must not hold the shutdown wait past `deadline`.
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
                // Models `kernel-core`'s `recv`: a queued fault is delivered
                // immediately without checking `deadline`. Cap iterations so
                // the regression fails promptly instead of looping forever.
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
