//! The program's heap: what `alloc` (boxes, vectors, maps) allocates from.
//!
//! Memory comes in *chunks*, frames of 64 KiB to 2 MiB (the first small, a
//! program that needs more getting larger ones: every frame costs two
//! capability slots), cut into 64 KiB *units* and handed out by a buddy
//! allocator: a block of 2^k units, aligned to its size, split from a
//! larger free one and merged with its free buddy when it is given back.
//! - Requests of up to 32 KiB come from size classes, powers of two from
//!   16 bytes and, above 8 KiB, a third, fifth and sixth of a unit: a unit
//!   is cut into pieces of one class, and goes back to the buddy allocator
//!   when its last piece is freed (a class keeps one empty unit for its
//!   next request, so a piece taken and freed in turn costs no more than a
//!   list push and pop).
//! - Requests of up to 128 KiB are buddy blocks, less the units at the end
//!   they have no use for, which stay free.
//! - Larger ones are frames of their own, given back to the program's
//!   memory when freed, so that what a program lets go of serves its other
//!   needs (a process it starts, a frame it draws into): as buddy blocks
//!   they stayed in their chunk until every other block of it was freed
//!   too, and Servo held 50 MiB free in blocks of 256 KiB to 1 MiB when it
//!   ran out. One frame for each of the four highest bits of the size,
//!   next to each other, so that a request holds at most an eighth more
//!   than it asked for (one frame rounded up to a power of two held up to
//!   twice as much). Where the program's memory has no block of such a size
//!   left, smaller ones take its place. So are those that no chunk can be
//!   made for. One that is grown (`Core::grow`) gets address space for
//!   several times its size, and frames for what is added next to those it
//!   has: a vector that doubles is copied once, not every time.
//!
//! A frame costs a new one's zeroing and every processor's forgetting of the
//! old, so the last large requests freed stay mapped for the next, up to an
//! eighth of what the heap holds (`Core::keep`). They are not in anybody's
//! way: all of them go back before any request of the program's, to the heap
//! or for a kernel object, is refused for want of memory (`Core::trim`).
//!
//! So memory freed at one size serves any other: what the heap holds is
//! its peak of small and medium memory taken together, not the sum of each
//! size's peak (the 2026-11-24 audit: freed pieces stayed on their class's
//! list for good, and a long-running service ran out with most of its heap
//! free). A chunk whose every unit is free again goes back to the program's
//! memory, which serves any size with it (`mem`'s buddy tree), but for one
//! spare kept so that taking and giving back in turn costs no system calls.
//!
//! The bookkeeping is out of the memory handed out: the heap takes one
//! window of address space (64 GiB of it; address space costs nothing
//! unmapped) and puts every chunk and large frame inside it, and a record
//! of 64 bytes per 64 KiB unit at the window's start, mapped a 64 KiB page
//! (1,024 records) at a time as units come into use. Free pieces and free
//! blocks hold nothing but list links in their first word. The same logic
//! runs on the host against a fake source of frames (the tests below).
//!
//! Running out is reported the way Rust's allocator interface reports it:
//! a null pointer, which `alloc`'s fallible calls (`try_reserve`) turn into
//! an error and its infallible ones into a panic that names the request.
#![allow(unsafe_code)]

mod cache;

pub use cache::Cache;

use crate::lock::Lock;
use cache::{CACHED, Stock};
use core::alloc::{GlobalAlloc, Layout};
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

const UNIT_BITS: u32 = 16;
const UNIT: usize = 1 << UNIT_BITS;
const MIN_SHIFT: u32 = 4;
/// The size classes of a power of two: 16 bytes to 32 KiB.
const POWERS: usize = 12;
/// The sizes between those above 8 KiB: as many as fit a unit, whole, and
/// aligned as any request is that asks for nothing more. A class holds a
/// unit for itself, so smaller programs have no more than these.
const BETWEEN: [usize; 3] = [(UNIT / 6) & !15, (UNIT / 5) & !15, (UNIT / 3) & !15];
const CLASSES: usize = POWERS + BETWEEN.len();
const CHUNK_MIN_BITS: u8 = 16;
const CHUNK_MAX_BITS: u8 = 21;
/// Buddy orders: a block of 2^order units, 64 KiB to 2 MiB.
const ORDERS: usize = (CHUNK_MAX_BITS - CHUNK_MIN_BITS) as usize + 1;
/// The largest frame a request may have.
const MAX_BITS: u8 = 30;
/// The window the heap's chunks, frames and records are in (64 GiB).
const WINDOW_BITS: u8 = 36;
/// Bytes of a unit's record, and records a record page holds.
const RECORD: usize = 64;
/// Its last byte is no part of the [`Record`]: 1 and the class of a unit in
/// pieces, 0 of any other. It stays while one of them is in use, so whoever
/// has one can read it without the heap's lock ([`class_of`]).
const TAG_AT: usize = RECORD - 1;
const PER_PAGE: usize = UNIT / RECORD;
/// Units of freed large requests kept for the next, whatever the heap holds.
const KEEP: u32 = (2 << 20) >> UNIT_BITS;
/// How many of them at most: they are looked through one by one.
const KEEP_COUNT: u32 = 16;
/// Address space for a large request that is grown, in bits above its size.
const ROOM: u8 = 3;
/// Record pages a window can need (one bit each).
const PAGE_WORDS: usize = (1 << (WINDOW_BITS as u32 - UNIT_BITS)) / PER_PAGE / 64;

/// What a unit is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Kind {
    /// Not in use by the heap: not mapped, or inside a block whose first
    /// unit says what it is.
    None = 0,
    /// The first unit of a free buddy block (`order`).
    Free,
    /// The first unit of a buddy block handed out (`order`). A request of
    /// several, next to each other, has its size in `units` of the first.
    Block,
    /// A unit cut into pieces of class `class`.
    Pieces,
    /// The start of a request in frames of its own: `units` of them, the
    /// first unit of each frame holding its `frame`, in a range of the window
    /// of `2^order` bytes.
    Large,
    /// A `Large` request that was freed, its frames kept for the next.
    Kept,
    /// The start of a range of the window, free to map frames in again
    /// (`order` holds its size in bits).
    Range,
}

/// What the heap keeps about one unit of its window.
#[repr(C)]
struct Record<F> {
    kind: Kind,
    class: u8,
    order: u8,
    /// Bits of the chunk the unit is in, or of the `Large` request's frame
    /// that starts at it (0: none).
    chunk_bits: u8,
    /// `Pieces`: how many are free.
    free: u16,
    /// A request of units, `Block` or `Large`: how many.
    units: u32,
    /// List links, as unit indices (0: none; index 0 is the records' own).
    next: u32,
    prev: u32,
    /// `Pieces`: the first free piece.
    head: usize,
    /// The first unit of a chunk, or of one of a `Large` request's frames:
    /// that frame.
    frame: MaybeUninit<F>,
}

/// Where the heap's frames come from: the program's memory, or a fake on
/// the host.
pub(crate) trait Source {
    /// A frame, owned: given back with [`Source::unmap`].
    type Frame;
    /// `2^bits` bytes of address space aligned to 2 MiB, nothing mapped.
    fn window(&mut self, bits: u8) -> Option<usize>;
    /// Bytes it can still give, in blocks of any size.
    fn available(&self) -> u64;
    /// The heap now keeps `bytes` of what it freed, which are as good as
    /// available to the rest of the program.
    fn kept(&mut self, bytes: u64);
    /// A new frame of `2^bits` bytes, zeroed, mapped readable and writable
    /// at `at`.
    fn map(&mut self, at: usize, bits: u8) -> Option<Self::Frame>;
    /// Unmap `frame` and give its memory back.
    ///
    /// # Safety
    /// Nothing may refer to the frame's memory any more.
    unsafe fn unmap(&mut self, frame: Self::Frame);
}

/// The heap's bookkeeping over a source of frames.
pub(crate) struct Core<S: Source> {
    src: S,
    bits: u8,
    /// The window (0: not taken yet), where its chunks and frames start,
    /// and the next address of it never used.
    base: usize,
    next: usize,
    end: usize,
    /// Which record pages are mapped.
    pages: [u64; PAGE_WORDS],
    /// Units with free pieces, by class.
    partial: [u32; CLASSES],
    /// Free buddy blocks, by order.
    free: [u32; ORDERS],
    /// Ranges of the window free to map a frame in, by size in bits.
    ranges: [u32; 64],
    /// A chunk wholly free, kept for the next request rather than given
    /// back (its first unit; 0: none): a hot allocate-and-free pair costs
    /// no system calls.
    spare: u32,
    /// Chunks made (each larger as more are).
    chunks: u32,
    /// Large requests that were freed and are kept, the last one first, and
    /// how many units they are.
    kept: u32,
    kept_units: u32,
    /// Units in chunks and large requests, those kept included.
    held: u32,
}

impl<S: Source> Core<S> {
    pub(crate) const fn new(src: S, bits: u8) -> Core<S> {
        Core {
            src,
            bits,
            base: 0,
            next: 0,
            end: 0,
            pages: [0; PAGE_WORDS],
            partial: [0; CLASSES],
            free: [0; ORDERS],
            ranges: [0; 64],
            chunks: 0,
            spare: 0,
            kept: 0,
            kept_units: 0,
            held: 0,
        }
    }

    /// Take the window, once.
    fn ready(&mut self) -> bool {
        if self.base != 0 {
            return true;
        }
        const { assert!(core::mem::size_of::<Record<S::Frame>>() <= TAG_AT) };
        let Some(base) = self.src.window(self.bits) else { return false };
        let units = 1usize << (self.bits as u32 - UNIT_BITS);
        if units / PER_PAGE > PAGE_WORDS * 64 {
            return false;
        }
        let records = (units * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS);
        self.base = base;
        self.next = base + records;
        self.end = base + (1 << self.bits);
        true
    }

    fn index(&self, at: usize) -> u32 {
        ((at - self.base) >> UNIT_BITS) as u32
    }

    fn at(&self, i: u32) -> usize {
        self.base + ((i as usize) << UNIT_BITS)
    }

    /// Unit `i`'s record, its page mapped.
    fn record(&mut self, i: u32) -> Option<&mut Record<S::Frame>> {
        let page = i as usize / PER_PAGE;
        if self.pages[page / 64] & 1 << (page % 64) == 0 {
            self.map_records(page)?;
        }
        // SAFETY: the page holding record `i` is mapped (above, or when its
        // bit was set), readable and writable, belongs to this heap alone,
        // was zeroed when mapped (a zero record is `Kind::None`, all links
        // 0), and records are only reached through `&mut self`.
        Some(unsafe { &mut *((self.base + i as usize * RECORD) as *mut Record<S::Frame>) })
    }

    /// A page of records, never given back: forgotten, mapped.
    #[cold]
    #[inline(never)]
    fn map_records(&mut self, page: usize) -> Option<()> {
        let frame = self.src.map(self.base + page * UNIT, UNIT_BITS as u8)?;
        core::mem::forget(frame);
        self.pages[page / 64] |= 1 << (page % 64);
        Some(())
    }

    /// The record of a unit already in use (its page is mapped).
    fn rec(&mut self, i: u32) -> &mut Record<S::Frame> {
        debug_assert!(self.pages[i as usize / PER_PAGE / 64] & 1 << (i as usize / PER_PAGE % 64) != 0);
        // SAFETY: as in `record`, the page mapped because the unit is in
        // use (its record was reached through `record` when it was).
        unsafe { &mut *((self.base + i as usize * RECORD) as *mut Record<S::Frame>) }
    }

    /// Say what class unit `i`, in use, is in pieces of; `None`: it no longer is.
    fn tag(&mut self, i: u32, class: Option<usize>) {
        tag_of(self.base, i).store(class.map_or(0, |c| c as u8 + 1), Ordering::Relaxed);
    }

    fn head(&mut self, list: List) -> &mut u32 {
        match list {
            List::Free(o) => &mut self.free[o],
            List::Partial(c) => &mut self.partial[c],
            List::Kept => &mut self.kept,
        }
    }

    // Doubly linked lists through the records.
    fn push(&mut self, list: List, i: u32) {
        let h = *self.head(list);
        let r = self.rec(i);
        r.prev = 0;
        r.next = h;
        if h != 0 {
            self.rec(h).prev = i;
        }
        *self.head(list) = i;
    }

    fn unlink(&mut self, list: List, i: u32) {
        let (p, n) = {
            let r = self.rec(i);
            (r.prev, r.next)
        };
        if p != 0 {
            self.rec(p).next = n;
        } else {
            *self.head(list) = n;
        }
        if n != 0 {
            self.rec(n).prev = p;
        }
        let r = self.rec(i);
        r.next = 0;
        r.prev = 0;
    }

    /// `2^bits` bytes of the window aligned to their size, for a frame: one
    /// given back at that size, the lower part of a larger one given back
    /// (its other parts listed free), or never used.
    fn range(&mut self, bits: u8) -> Option<usize> {
        if let Some(from) = (bits as usize..self.ranges.len()).find(|b| self.ranges[*b] != 0) {
            let i = self.ranges[from];
            self.unlist_range(i, from as u8);
            self.rec(i).kind = Kind::None;
            let at = self.at(i);
            for half in (bits..from as u8).rev() {
                // Its buddy is the part taken: it is listed, not merged.
                self.give_range(at + (1 << half), half);
            }
            return Some(at);
        }
        let at = self.next.next_multiple_of(1 << bits);
        if at.checked_add(1 << bits)? > self.end {
            return None;
        }
        self.next = at + (1 << bits);
        Some(at)
    }

    /// Address space given back: with its buddy, when that is free too, a
    /// range twice the size, and so on up. Kept by size alone, ranges given
    /// back at one size were never used for another, and the window took
    /// new address space for it, and a page of records for each new 64 MiB
    /// that stayed (the heap churn check: a program's heap grew by two such
    /// pages from one round of the same requests to the next).
    fn give_range(&mut self, mut at: usize, mut bits: u8) {
        while (bits as usize) < self.ranges.len() - 1 {
            let buddy = at ^ (1 << bits);
            if !self.free_range(buddy, bits) {
                break;
            }
            let b = self.index(buddy);
            self.unlist_range(b, bits);
            self.rec(b).kind = Kind::None;
            at = at.min(buddy);
            bits += 1;
        }
        let i = self.index(at);
        // The first record of a range split off a larger one may be on a
        // page never mapped; without memory for it, the range is address
        // space only, and stays unused.
        if self.record(i).is_none() {
            return;
        }
        let head = self.ranges[bits as usize];
        if head != 0 {
            self.rec(head).prev = i;
        }
        let r = self.rec(i);
        r.kind = Kind::Range;
        r.order = bits;
        r.next = head;
        r.prev = 0;
        self.ranges[bits as usize] = i;
    }

    /// Whether `2^bits` bytes at `at` are a range given back whole.
    fn free_range(&self, at: usize, bits: u8) -> bool {
        let units = 1usize << (self.bits as u32 - UNIT_BITS);
        let start = self.base + (units * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS);
        if at < start || at + (1 << bits) > self.next {
            return false;
        }
        let i = self.index(at);
        let page = i as usize / PER_PAGE;
        if self.pages[page / 64] & (1 << (page % 64)) == 0 {
            return false;
        }
        // SAFETY: as in `rec`: the record's page is mapped (just checked),
        // and records are only written through `&mut self`.
        let r = unsafe { &*((self.base + i as usize * RECORD) as *const Record<S::Frame>) };
        r.kind == Kind::Range && r.order == bits
    }

    /// Take range `i` of `2^bits` bytes off its list.
    fn unlist_range(&mut self, i: u32, bits: u8) {
        let (prev, next) = (self.rec(i).prev, self.rec(i).next);
        if prev == 0 {
            self.ranges[bits as usize] = next;
        } else {
            self.rec(prev).next = next;
        }
        if next != 0 {
            self.rec(next).prev = prev;
        }
        let r = self.rec(i);
        (r.next, r.prev) = (0, 0);
    }

    /// A new chunk with a free block of at least `order`: as large as the
    /// chunks the program holds call for, or smaller, down to `order`, when
    /// its memory has no room for that.
    fn chunk(&mut self, order: usize) -> bool {
        let grown = CHUNK_MIN_BITS + (self.chunks / 4).min((CHUNK_MAX_BITS - CHUNK_MIN_BITS) as u32) as u8;
        let least = CHUNK_MIN_BITS + order as u8;
        let sizes = least..=grown.max(least);
        sizes.clone().rev().any(|bits| self.chunk_of(bits)) || (self.drop_kept() && sizes.rev().any(|bits| self.chunk_of(bits)))
    }

    /// A new chunk of `2^bits` bytes, its whole a free block.
    fn chunk_of(&mut self, bits: u8) -> bool {
        let Some(at) = self.range(bits) else { return false };
        let first = self.index(at);
        let units = 1u32 << (bits as u32 - UNIT_BITS);
        // Every unit's record first: a chunk that cannot have them is not
        // made (and its range, whose first record may not exist, is not
        // kept: it is address space only).
        for i in first..first + units {
            if self.record(i).is_none() {
                return false;
            }
        }
        let Some(frame) = self.src.map(at, bits) else {
            self.give_range(at, bits);
            return false;
        };
        for i in first..first + units {
            let r = self.rec(i);
            r.kind = Kind::None;
            r.chunk_bits = bits;
        }
        self.rec(first).frame = MaybeUninit::new(frame);
        self.chunks += 1;
        self.held += units;
        self.give_block(first, (bits - CHUNK_MIN_BITS) as usize);
        true
    }

    fn give_block(&mut self, i: u32, order: usize) {
        let r = self.rec(i);
        r.kind = Kind::Free;
        r.order = order as u8;
        self.push(List::Free(order), i);
    }

    /// `units` units, at a multiple of the power of two that holds them: the
    /// blocks they are made of, largest first, from a block of that size
    /// whose other units stay free.
    fn blocks(&mut self, units: u32) -> Option<u32> {
        let order = units.next_power_of_two().trailing_zeros() as usize;
        let first = self.block(order)?;
        self.rec(first).units = units;
        let (mut i, mut left) = (first, units);
        for half in (0..order).rev() {
            if left == 2 << half {
                break; // the rest is whole
            }
            let upper = i + (1 << half);
            if left <= 1 << half {
                self.give_block(upper, half);
            } else {
                self.rec(i).order = half as u8;
                left -= 1 << half;
                i = upper;
            }
            let r = self.rec(i);
            r.kind = Kind::Block;
            r.order = half as u8;
        }
        Some(first)
    }

    /// Give back the units of a request `blocks` served, at unit `i`.
    fn unblocks(&mut self, i: u32) {
        let end = i + core::mem::take(&mut self.rec(i).units);
        let mut i = i;
        while i < end {
            let r = self.rec(i);
            debug_assert!(r.kind == Kind::Block);
            let order = r.order;
            self.unblock(i, order as usize);
            i += 1 << order;
        }
    }

    /// A block of 2^order units, split from the smallest free one that holds
    /// it, from a new chunk if none does.
    fn block(&mut self, order: usize) -> Option<u32> {
        let k = match (order..ORDERS).find(|k| self.free[*k] != 0) {
            Some(k) => k,
            None => {
                if !self.chunk(order) {
                    return None;
                }
                (order..ORDERS).find(|k| self.free[*k] != 0)?
            }
        };
        let i = self.free[k];
        self.unlink(List::Free(k), i);
        if i == self.spare {
            self.spare = 0;
        }
        for o in (order..k).rev() {
            self.give_block(i + (1 << o), o);
        }
        let r = self.rec(i);
        r.kind = Kind::Block;
        r.order = order as u8;
        Some(i)
    }

    /// Give back the block at unit `i` of 2^order units, merged with its
    /// buddy for as long as that is free, within its chunk.
    fn unblock(&mut self, mut i: u32, mut order: usize) {
        let chunk_order = (self.rec(i).chunk_bits - CHUNK_MIN_BITS) as usize;
        while order < chunk_order {
            let b = i ^ (1 << order);
            let r = self.rec(b);
            if r.kind != Kind::Free || r.order as usize != order {
                break;
            }
            self.unlink(List::Free(order), b);
            self.rec(b).kind = Kind::None;
            if b < i {
                self.rec(i).kind = Kind::None;
            }
            i = i.min(b);
            order += 1;
        }
        if order == chunk_order && self.spare != 0 {
            return self.give_chunk(i, order);
        }
        if order == chunk_order {
            self.spare = i;
        }
        self.give_block(i, order);
    }

    /// Whether giving back unit `i` would leave its chunk wholly free: each
    /// buddy on the way up is free at its order.
    fn frees_chunk(&mut self, i: u32) -> bool {
        let chunk_order = (self.rec(i).chunk_bits - CHUNK_MIN_BITS) as usize;
        let (mut i, mut order) = (i, 0);
        while order < chunk_order {
            let b = i ^ (1 << order);
            let r = self.rec(b);
            if r.kind != Kind::Free || r.order as usize != order {
                return false;
            }
            i = i.min(b);
            order += 1;
        }
        true
    }

    /// Give back what is kept for the next request, the spare chunk and the
    /// large requests freed last (none is kept after this until another is
    /// free): what a program short of memory does (`mem::trim`). Returns the
    /// bytes given back.
    pub(crate) fn trim(&mut self) -> u64 {
        let large = (self.kept_units as u64) << UNIT_BITS;
        self.drop_kept();
        large + self.drop_spare()
    }

    fn drop_spare(&mut self) -> u64 {
        let i = self.spare;
        if i == 0 {
            return 0;
        }
        let order = (self.rec(i).chunk_bits - CHUNK_MIN_BITS) as usize;
        self.unlink(List::Free(order), i);
        self.rec(i).kind = Kind::None;
        self.spare = 0;
        self.give_chunk(i, order);
        1 << (order as u32 + CHUNK_MIN_BITS as u32)
    }

    /// The chunk at unit `i`, of 2^order units, is wholly free, and a spare
    /// is kept already: its frame goes back to the program's memory, which
    /// serves any size with it (`mem`), and its range of the window to the
    /// next chunk or frame of its size.
    fn give_chunk(&mut self, i: u32, order: usize) {
        // Chunks held, not made: a program that needs less is given smaller ones.
        self.chunks = self.chunks.saturating_sub(1);
        let units = 1u32 << order;
        self.held -= units;
        // SAFETY: a chunk's first unit holds its frame from when it was made
        // (`chunk`) until now, and nothing else reads it after this.
        let frame = unsafe { self.rec(i).frame.assume_init_read() };
        for u in i..i + units {
            let r = self.rec(u);
            r.kind = Kind::None;
            r.chunk_bits = 0;
        }
        // SAFETY: every unit of the chunk is free: nothing refers to it.
        unsafe { self.src.unmap(frame) };
        let at = self.at(i);
        self.give_range(at, order as u8 + CHUNK_MIN_BITS);
    }

    /// A unit with a free piece of `class`, from a block if none has one.
    fn piece_unit(&mut self, class: usize) -> Option<u32> {
        if self.partial[class] != 0 {
            return Some(self.partial[class]);
        }
        let size = class_size(class);
        let u = self.block(0)?;
        let base = self.at(u);
        // The unit's pieces, threaded in address order.
        let mut head = 0;
        for at in (0..UNIT / size).rev().map(|k| k * size) {
            let p = (base + at) as *mut usize;
            // SAFETY: a piece of a unit this heap owns and hands out
            // nothing of, mapped, aligned to 16 bytes at least.
            unsafe { p.write(head) };
            head = p as usize;
        }
        let r = self.rec(u);
        r.kind = Kind::Pieces;
        r.class = class as u8;
        r.free = (UNIT / size) as u16;
        r.head = head;
        self.tag(u, Some(class));
        self.push(List::Partial(class), u);
        Some(u)
    }

    /// Take a free piece of unit `i`, which has one, and is of `class`.
    fn piece_of(&mut self, i: u32, class: usize) -> usize {
        let r = self.rec(i);
        let p = r.head;
        // SAFETY: a free piece of this unit holds the address of the next.
        r.head = unsafe { (p as *const usize).read() };
        r.free -= 1;
        if r.free == 0 {
            self.unlink(List::Partial(class), i);
        }
        p
    }

    fn piece(&mut self, class: usize) -> *mut u8 {
        self.piece_unit(class).map_or(null_mut(), |i| self.piece_of(i, class) as *mut u8)
    }

    /// Up to `count` pieces of `class` for `to`: fewer, or none, where the
    /// memory has no more.
    fn pieces(&mut self, class: usize, count: u16, to: &mut Stock) {
        for _ in 0..count {
            let Some(i) = self.piece_unit(class) else { return };
            to.push(self.piece_of(i, class));
        }
    }

    /// # Safety
    /// `p` is a piece of class `class` this heap handed out and nothing
    /// uses any more.
    unsafe fn unpiece(&mut self, p: *mut u8, class: usize) {
        let size = class_size(class);
        let i = self.index(p as usize);
        let (free, head) = {
            let r = self.rec(i);
            debug_assert!(r.kind == Kind::Pieces && r.class as usize == class);
            (r.free, r.head)
        };
        // SAFETY: the piece is the heap's again (the caller's promise),
        // large enough and aligned for an address.
        unsafe { (p as *mut usize).write(head) };
        let r = self.rec(i);
        r.head = p as usize;
        r.free = free + 1;
        if free == 0 {
            self.push(List::Partial(class), i);
        } else if (free + 1) as usize == UNIT / size {
            // All free: the unit goes back, unless it is the class's only
            // unit with room (kept for the class's next request) and its
            // chunk holds something else. Kept in a chunk otherwise free,
            // it held the whole chunk: which chunks a program kept came to
            // depend on the order of its requests (the heap churn check: a
            // chunk more after the second round of the same requests). Given
            // back, the chunk is the spare the next request is served from.
            let only = self.partial[class] == i && self.rec(i).next == 0;
            if !only || self.frees_chunk(i) {
                self.unlink(List::Partial(class), i);
                self.rec(i).kind = Kind::Block;
                self.tag(i, None);
                self.unblock(i, 0);
            }
        }
    }

    /// `units` units in frames of their own, in a range of `2^bits` bytes:
    /// those of a request freed lately that had `most` at most, or new ones,
    /// all zero.
    fn large(&mut self, units: u32, bits: u8, most: u32) -> (*mut u8, bool) {
        if let Some(i) = self.kept_for(units, bits, most) {
            return (self.at(i) as *mut u8, false);
        }
        let mut p = self.new_large(units, bits);
        if p.is_null() && self.drop_kept() {
            p = self.new_large(units, bits);
        }
        (p, true)
    }

    fn new_large(&mut self, units: u32, bits: u8) -> *mut u8 {
        if (units as u64) << UNIT_BITS > self.src.available() {
            return null_mut();
        }
        let Some(at) = self.range(bits) else { return null_mut() };
        let i = self.index(at);
        if self.record(i).is_none() {
            return null_mut(); // its range is address space only
        }
        if !self.map_frames(i, 0, units) {
            self.give_range(at, bits);
            return null_mut();
        }
        let r = self.rec(i);
        r.kind = Kind::Large;
        r.order = bits;
        r.units = units;
        at as *mut u8
    }

    /// Map frames for the units from `from` to `to` of the large request, or
    /// of the range for one, at unit `i`: the largest that fit, or smaller
    /// ones where the memory has none. Whether it has them all: none, if not.
    fn map_frames(&mut self, i: u32, from: u32, to: u32) -> bool {
        let (mut done, mut most) = (from, MAX_BITS);
        while done < to {
            let fit = (to - done).ilog2().min(done.trailing_zeros()) as u8 + UNIT_BITS as u8;
            let bits = fit.min(most);
            let at = self.at(i + done);
            let frame = match self.record(i + done) {
                Some(_) => self.src.map(at, bits),
                None => None,
            };
            if let Some(frame) = frame {
                let r = self.rec(i + done);
                r.frame = MaybeUninit::new(frame);
                r.chunk_bits = bits;
                done += 1 << (bits as u32 - UNIT_BITS);
            } else if bits as u32 > UNIT_BITS {
                most = bits - 1;
            } else {
                // SAFETY: the frames mapped just now, handed to nobody.
                unsafe { self.unmap_frames(i, from, done) };
                return false;
            }
        }
        self.held += to - from;
        true
    }

    /// Make the large request at `p` one of `units` units where it is: `false`
    /// if its address space or the memory has no room for them.
    fn grow(&mut self, p: usize, units: u32) -> bool {
        let i = self.index(p);
        let r = self.rec(i);
        if r.kind != Kind::Large || units > 1 << (r.order as u32 - UNIT_BITS) {
            return false;
        }
        let has = r.units;
        if units > has {
            let more = ((units - has) as u64) << UNIT_BITS;
            if more > self.src.available() && !(self.drop_kept() && more <= self.src.available()) {
                return false;
            }
            if !self.map_frames(i, has, units) {
                return false;
            }
            self.rec(i).units = units;
        }
        true
    }

    /// A request of `units` units to `most` that was freed and kept, whose range
    /// is one of `2^bits` bytes at least.
    fn kept_for(&mut self, units: u32, bits: u8, most: u32) -> Option<u32> {
        let mut i = self.kept;
        while i != 0 {
            let r = self.rec(i);
            if (units..=most).contains(&r.units) && r.order >= bits {
                r.kind = Kind::Large;
                self.kept_units -= self.rec(i).units;
                self.unlink(List::Kept, i);
                self.tell_kept();
                return Some(i);
            }
            i = r.next;
        }
        None
    }

    /// Keep the large request at unit `i`, freed, and give back what was kept
    /// longest beyond what may be: an eighth of what the heap holds, or
    /// [`KEEP`].
    fn keep(&mut self, i: u32) {
        let r = self.rec(i);
        r.kind = Kind::Kept;
        self.kept_units += r.units;
        self.push(List::Kept, i);
        let most = KEEP.max(self.held / 8);
        let (mut at, mut units, mut count) = (self.kept, 0, 0);
        while at != 0 {
            let r = self.rec(at);
            let next = r.next;
            units += r.units;
            count += 1;
            if units > most || count > KEEP_COUNT {
                units -= self.drop_large(at);
                count -= 1;
            }
            at = next;
        }
        self.tell_kept();
    }

    fn tell_kept(&mut self) {
        self.src.kept((self.kept_units as u64) << UNIT_BITS);
    }

    /// Give back a request that is kept: its units.
    fn drop_large(&mut self, i: u32) -> u32 {
        self.unlink(List::Kept, i);
        let r = self.rec(i);
        r.kind = Kind::None;
        let (units, bits) = (r.units, r.order);
        self.kept_units -= units;
        self.held -= units;
        // SAFETY: a `Kept` record says which frames `large` mapped, and it no
        // longer does; nothing has used their memory since it was freed.
        unsafe { self.unmap_frames(i, 0, units) };
        self.give_range(self.at(i), bits);
        units
    }

    /// Give back every request that is kept: whether there were any.
    fn drop_kept(&mut self) -> bool {
        let any = self.kept != 0;
        while self.kept != 0 {
            self.drop_large(self.kept);
        }
        if any {
            self.tell_kept();
        }
        any
    }

    /// Give back the frames of the units from `from` to `to` after unit `i`.
    ///
    /// # Safety
    /// `map_frames` mapped them, each held by the record of its first unit, and
    /// nothing uses their memory.
    unsafe fn unmap_frames(&mut self, i: u32, from: u32, to: u32) {
        let mut done = from;
        while done < to {
            let r = self.rec(i + done);
            let bits = core::mem::take(&mut r.chunk_bits);
            // SAFETY: the caller's promise: the record holds the frame,
            // read out once, and nothing uses its memory.
            unsafe {
                let frame = r.frame.assume_init_read();
                self.src.unmap(frame);
            }
            done += 1 << (bits as u32 - UNIT_BITS);
        }
    }

    pub(crate) fn alloc(&mut self, layout: Layout) -> *mut u8 {
        self.request(layout, 0).0
    }

    /// Memory for `layout`, and whether it is known to be all zero; a large
    /// request with `2^room` times its address space, where there is so much.
    fn request(&mut self, layout: Layout, room: u8) -> (*mut u8, bool) {
        if !self.ready() {
            return (null_mut(), false);
        }
        match size(layout) {
            Size::Class(c) => (self.piece(c), false),
            Size::Units(n) => match self.blocks(n) {
                Some(i) => (self.at(i) as *mut u8, false),
                None => self.large(n, (n.next_power_of_two().trailing_zeros() + UNIT_BITS) as u8, n),
            },
            // What is grown again soon has a use for more than it asks for.
            // The window is never left with less than half of itself for the
            // requests that are not grown.
            Size::Large { units, bits } if room > 0 && self.next + (1 << (bits + room)) < self.end - (1 << (self.bits - 1)) => {
                match self.large(units, bits + room, units << room) {
                    (p, _) if p.is_null() => self.large(units, bits, units),
                    given => given,
                }
            }
            // One little larger does as well.
            Size::Large { units, bits } => self.large(units, bits, units + units / 4),
            Size::TooLarge => (null_mut(), false),
        }
    }

    /// The usable size in bytes of an allocation previously returned by [`Core::alloc`],
    /// or `0` if `p` is null or outside this heap's data area.
    pub(crate) fn usable_size(&mut self, p: *const u8) -> usize {
        if p.is_null() || self.base == 0 {
            return 0;
        }
        let units = 1usize << (self.bits as u32 - UNIT_BITS);
        let records = (units * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS);
        let addr = p as usize;
        if addr < self.base + records || addr >= self.end {
            return 0;
        }
        let i = self.index(addr);
        let page = i as usize / PER_PAGE;
        if self.pages[page / 64] & (1 << (page % 64)) == 0 {
            return 0;
        }
        let r = self.rec(i);
        match r.kind {
            Kind::Pieces => class_size(r.class as usize),
            Kind::Block | Kind::Large => (r.units as usize) << UNIT_BITS,
            Kind::None | Kind::Free | Kind::Kept | Kind::Range => 0,
        }
    }

    /// Free an allocation previously returned by [`Core::alloc`] without needing
    /// its original [`Layout`] (for C `free(ptr)` / `realloc`).
    ///
    /// # Safety
    /// `p` is null or came from [`Core::alloc`] and nothing uses it any more.
    pub(crate) unsafe fn dealloc_unsized(&mut self, p: *mut u8) {
        if p.is_null() || self.base == 0 {
            return;
        }
        let units = 1usize << (self.bits as u32 - UNIT_BITS);
        let records = (units * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS);
        let addr = p as usize;
        if addr < self.base + records || addr >= self.end {
            return;
        }
        let i = self.index(addr);
        let page = i as usize / PER_PAGE;
        if self.pages[page / 64] & (1 << (page % 64)) == 0 {
            return;
        }
        let (kind, class) = {
            let r = self.rec(i);
            (r.kind, r.class)
        };
        match kind {
            // SAFETY: caller's promise (`p` came from `piece(class)`).
            Kind::Pieces => unsafe { self.unpiece(p, class as usize) },
            Kind::Block => self.unblocks(i),
            Kind::Large => self.keep(i),
            Kind::None | Kind::Free | Kind::Kept | Kind::Range => {}
        }
    }

    /// # Safety
    /// `p` came from `alloc` with `layout` and nothing uses it any more.
    pub(crate) unsafe fn dealloc(&mut self, p: *mut u8, layout: Layout) {
        match size(layout) {
            // SAFETY: the caller's promise, passed on.
            Size::Class(c) => unsafe { self.unpiece(p, c) },
            // SAFETY: as above; the record says whether it is blocks or large.
            _ => unsafe { self.dealloc_unsized(p) },
        }
    }
}

/// Unit `i`'s tag ([`TAG_AT`]), in the window at `base`. Its page is mapped:
/// the unit is, or was, in use.
fn tag_of<'a>(base: usize, i: u32) -> &'a AtomicU8 {
    // SAFETY: the page is mapped for as long as the program runs, was zeroed,
    // and this byte of it is only ever used as this atomic.
    unsafe { &*((base + i as usize * RECORD + TAG_AT) as *const AtomicU8) }
}

/// The class of the piece at `p`, in use, of the heap whose window of
/// `2^bits` bytes is at `base` (0: it has none); `None` for what is no piece.
fn class_of(base: usize, bits: u8, p: usize) -> Option<usize> {
    let data = ((1usize << (bits as u32 - UNIT_BITS)) * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS);
    let at = p.wrapping_sub(base);
    if base == 0 || at < data || at >= 1 << bits {
        return None;
    }
    (tag_of(base, (at >> UNIT_BITS) as u32).load(Ordering::Relaxed) as usize).checked_sub(1)
}

/// A list the records are linked in: free blocks of an order, units with
/// free pieces of a class, large requests freed lately.
#[derive(Clone, Copy)]
enum List {
    Free(usize),
    Partial(usize),
    Kept,
}

enum Size {
    Class(usize),
    /// This many units, of a chunk.
    Units(u32),
    /// This many units, in an address range of this many bits.
    Large {
        units: u32,
        bits: u8,
    },
    TooLarge,
}

/// The largest request that is a buddy block of a chunk (128 KiB).
const BLOCKS_MAX_BITS: u8 = UNIT_BITS as u8 + 1;

/// Frames a large request is made of, at most, in memory not yet in pieces.
const FRAMES: u32 = 4;

/// The size of a class's pieces.
fn class_size(class: usize) -> usize {
    if class < POWERS { 1 << (class as u32 + MIN_SHIFT) } else { BETWEEN[class - POWERS] }
}

/// Where a request is served from: the class whose pieces hold it, aligned
/// as it asks (those of a power of two are aligned to their size); the units
/// that hold it, up to [`BLOCKS_MAX_BITS`]; or above, units to its size's
/// [`FRAMES`] highest bits.
fn size(layout: Layout) -> Size {
    let size = layout.size().max(layout.align()).max(1 << MIN_SHIFT);
    let Some(rounded) = size.checked_next_power_of_two() else { return Size::TooLarge };
    let bits = rounded.trailing_zeros();
    if bits < UNIT_BITS {
        let power = (bits - MIN_SHIFT) as usize;
        let between = BETWEEN.iter().position(|b| size <= *b && *b < rounded && size > rounded / 2);
        match between {
            Some(b) if layout.align() <= 1 << MIN_SHIFT => Size::Class(POWERS + b),
            _ => Size::Class(power),
        }
    } else if bits <= BLOCKS_MAX_BITS as u32 {
        Size::Units(size.div_ceil(UNIT) as u32)
    } else if bits <= MAX_BITS as u32 {
        let units = size.div_ceil(UNIT);
        let step = 1 << (units.ilog2() + 1).saturating_sub(FRAMES);
        Size::Large { units: units.next_multiple_of(step) as u32, bits: bits as u8 }
    } else {
        Size::TooLarge
    }
}

/// The thread mapping a frame for the heap, by its thread pointer: it holds the
/// heap's lock (0: none does).
static MAPPING: AtomicUsize = AtomicUsize::new(0);

/// The program is short of memory: give back what the heap keeps for its next
/// requests. Whether that was anything, so that what was refused is asked for
/// again. A heap short of memory itself does it on its own ([`Core::large`]).
#[cfg(target_os = "silica")]
fn give_way() -> bool {
    MAPPING.load(Ordering::Relaxed) != crate::sys::block::thread_pointer() && crate::HEAP.trim() > 0
}

/// The program's memory, as the heap's source.
pub(crate) struct System;

impl Source for System {
    type Frame = crate::mem::Object;

    fn window(&mut self, bits: u8) -> Option<usize> {
        #[cfg(target_os = "silica")]
        crate::mem::SPARE.with(|spare| *spare = Some(give_way));
        crate::mem::reserve(1 << bits, 1 << CHUNK_MAX_BITS)
    }

    fn available(&self) -> u64 {
        crate::mem::unused()
    }

    fn kept(&mut self, bytes: u64) {
        crate::mem::kept(bytes);
    }

    fn map(&mut self, at: usize, bits: u8) -> Option<crate::mem::Object> {
        use crate::sys;
        struct Done;
        impl Drop for Done {
            fn drop(&mut self) {
                MAPPING.store(0, Ordering::Relaxed);
            }
        }
        MAPPING.store(sys::block::thread_pointer(), Ordering::Relaxed);
        let _done = Done;
        let frame = crate::mem::Object::new(sys::ObjectType::Frame, bits).ok()?;
        if crate::mem::map_growing(frame.cap(), at, sys::Rights(sys::Rights::READ.0 | sys::Rights::WRITE.0)).is_err() {
            // SAFETY: never mapped; nothing uses it.
            unsafe { frame.destroy() };
            return None;
        }
        Some(frame)
    }

    unsafe fn unmap(&mut self, frame: crate::mem::Object) {
        // SAFETY: the caller's promise; destroying the frame unmaps it.
        unsafe { frame.destroy() }
    }
}

/// The heap. `silica_rt` installs one as the program's global allocator.
#[allow(private_interfaces, private_bounds)] // the other source is the tests'
pub struct Heap<S: Source = System> {
    core: Lock<Core<S>>,
    /// The window's start, once there is one: what [`class_of`] goes by.
    base: AtomicUsize,
    bits: u8,
}

impl Heap {
    /// An empty heap.
    pub const fn new() -> Heap {
        Heap::over(System, WINDOW_BITS)
    }

    /// Its lock, to make what waiters sleep on (`lock::prepare`).
    #[cfg(target_os = "silica")]
    pub(crate) fn lock(&self) -> &Lock<Core<System>> {
        &self.core
    }
}

#[cfg_attr(not(target_os = "silica"), allow(dead_code))]
#[allow(private_bounds)]
impl<S: Source> Heap<S> {
    const fn over(source: S, bits: u8) -> Heap<S> {
        Heap { core: Lock::new(Core::new(source, bits)), base: AtomicUsize::new(0), bits }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Core<S>) -> R) -> R {
        self.core.with(f)
    }

    /// Give back the spare chunk ([`Core::trim`]); the bytes given back.
    pub(crate) fn trim(&self) -> u64 {
        self.with(|c| c.trim())
    }

    fn class_of(&self, p: *const u8) -> Option<usize> {
        class_of(self.base.load(Ordering::Relaxed), self.bits, p as usize)
    }

    /// Usable size in bytes of a pointer allocated from this heap, or `0`.
    pub(crate) fn usable_size(&self, p: *const u8) -> usize {
        match self.class_of(p) {
            Some(class) => class_size(class),
            None => self.with(|c| c.usable_size(p)),
        }
    }

    /// As [`GlobalAlloc::alloc`], for the thread `cache` is of.
    #[inline]
    pub(crate) fn alloc_from(&self, cache: &mut Cache, layout: Layout) -> *mut u8 {
        if let Size::Class(class @ 0..CACHED) = size(layout) {
            return match cache.take(class) {
                Some(p) => p as *mut u8,
                None => self.refill(cache, class),
            };
        }
        let p = self.with(|c| c.alloc(layout));
        if p.is_null() { self.short(cache, layout) } else { p }
    }

    /// As [`GlobalAlloc::alloc_zeroed`], for the thread `cache` is of.
    pub(crate) fn alloc_zeroed_from(&self, cache: &mut Cache, layout: Layout) -> *mut u8 {
        let (p, zero) = match size(layout) {
            Size::Large { .. } => self.with(|c| c.request(layout, 0)),
            _ => (self.alloc_from(cache, layout), false),
        };
        if !p.is_null() && !zero {
            // SAFETY: just handed out, for `layout.size()` bytes.
            unsafe { p.write_bytes(0, layout.size()) };
        }
        p
    }

    #[cold]
    #[inline(never)]
    fn refill(&self, cache: &mut Cache, class: usize) -> *mut u8 {
        let (p, base) = self.with(|c| (if c.ready() { cache.refill(c, class) } else { None }, c.base));
        self.base.store(base, Ordering::Relaxed);
        match p {
            Some(p) => p as *mut u8,
            None => Layout::from_size_align(class_size(class), 1).map_or(null_mut(), |layout| self.short(cache, layout)),
        }
    }

    /// There was no memory for `layout`: there may be, once what `cache`
    /// keeps is the heap's again.
    #[cold]
    #[inline(never)]
    fn short(&self, cache: &mut Cache, layout: Layout) -> *mut u8 {
        self.with(|c| {
            cache.flush(c);
            c.trim();
            c.alloc(layout)
        })
    }

    /// Free a pointer allocated from this heap without needing its [`Layout`],
    /// for the thread `cache` is of.
    ///
    /// # Safety
    /// `p` is null or came from this heap and nothing uses it any more.
    #[inline]
    pub(crate) unsafe fn free_to(&self, cache: &mut Cache, p: *mut u8) {
        match self.class_of(p) {
            Some(class @ 0..CACHED) => {
                // SAFETY: the caller's promise; the class is the piece's.
                if unsafe { cache.keep(p as usize, class) } {
                    self.spill(cache, class);
                }
            }
            // SAFETY: the caller's promise, passed on.
            _ => unsafe { self.dealloc_unsized(p) },
        }
    }

    /// Whether `p`, of this heap, is made large enough for `layout` where it is.
    fn grow(&self, p: *mut u8, layout: Layout) -> bool {
        matches!(size(layout), Size::Large { units, .. } if self.with(|c| c.grow(p as usize, units)))
    }

    /// Memory for what was in less of it and is likely to need more again.
    fn alloc_growing(&self, layout: Layout) -> *mut u8 {
        self.with(|c| c.request(layout, ROOM)).0
    }

    /// What is at `p`, in at least `layout`'s size, there or elsewhere, as C's
    /// `realloc`: null, and `p` is as it was, when there is no memory.
    ///
    /// # Safety
    /// `p` came from this heap. If the answer is another address, nothing uses
    /// `p` any more.
    pub(crate) unsafe fn realloc_from(&self, cache: &mut Cache, p: *mut u8, layout: Layout) -> *mut u8 {
        let has = self.usable_size(p);
        if has == 0 {
            return null_mut();
        }
        // A little smaller is not worth a copy.
        if layout.size() <= has && (has <= 64 || layout.size() > has / 2) {
            return p;
        }
        let grows = layout.size() > has && matches!(size(layout), Size::Large { .. });
        if grows && self.grow(p, layout) {
            return p;
        }
        let new = if grows { self.alloc_growing(layout) } else { self.alloc_from(cache, layout) };
        if !new.is_null() {
            // SAFETY: two requests, each of that many bytes at least; the
            // caller's promise for `p`.
            unsafe {
                new.copy_from_nonoverlapping(p, has.min(layout.size()));
                self.free_to(cache, p);
            }
        }
        new
    }

    #[cold]
    #[inline(never)]
    fn spill(&self, cache: &mut Cache, class: usize) {
        self.with(|c| cache.spill(c, class));
    }

    /// Give back all that `cache` keeps: its thread ends.
    pub(crate) fn flush(&self, cache: &mut Cache) {
        self.with(|c| cache.flush(c));
    }

    /// Free a pointer allocated from this heap without needing its [`Layout`].
    ///
    /// # Safety
    /// `p` is null or came from this heap and nothing uses it any more.
    pub(crate) unsafe fn dealloc_unsized(&self, p: *mut u8) {
        // SAFETY: caller's promise, passed on.
        self.with(|c| unsafe { c.dealloc_unsized(p) })
    }
}

impl Default for Heap {
    fn default() -> Heap {
        Heap::new()
    }
}

// SAFETY: every block handed out is exclusively the caller's until it is
// freed, is at least as large as asked and aligned to its (power-of-two)
// size, which is at least the alignment asked (`size`). One grown where it is
// has the address, and so the alignment, it had.
#[allow(private_bounds)]
unsafe impl<S: Source> GlobalAlloc for Heap<S> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with(|c| c.alloc(layout))
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: the caller's promise (GlobalAlloc's contract), passed on.
        self.with(|c| unsafe { c.dealloc(p, layout) })
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let (p, zero) = self.with(|c| c.request(layout, 0));
        if !p.is_null() && !zero {
            // SAFETY: `p` is valid for `layout.size()` bytes.
            unsafe { p.write_bytes(0, layout.size()) };
        }
        p
    }
}

#[cfg(test)]
mod tests;
