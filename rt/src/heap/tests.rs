//! The heap's bookkeeping on the host, over a fake source of frames: an
//! arena of address space, frames "mapped" in it zeroed and "unmapped"
//! poisoned, overlapping maps refused, and a limit on the bytes held.

extern crate std;

use super::*;
use std::collections::BTreeMap;
use std::vec::Vec;

const BITS: u8 = 30;

struct Fake {
    arena: usize,
    live: BTreeMap<usize, u8>,
    /// Most bytes of frames (record pages included) held at once.
    limit: usize,
    /// Frames made and given back, ever.
    made: usize,
    unmapped: usize,
    /// The largest frame it has memory for, in bits.
    largest: u8,
    /// Bytes it says it has and has not (another thread takes them first).
    claims: usize,
    /// What the heap last said it keeps.
    kept: u64,
}

impl Fake {
    fn new(limit: usize) -> Fake {
        let layout = std::alloc::Layout::from_size_align(1 << BITS, 1 << CHUNK_MAX_BITS).unwrap();
        // Address space, not memory: `map` zeroes each frame it hands out,
        // so nothing is written here (zeroing 1 GiB for each test, the
        // tests at once, took more memory than the harness allows a run
        // on a busy host, which ended the whole run).
        // SAFETY: a non-zero layout; the arena is leaked (tests are short).
        let arena = unsafe { std::alloc::alloc(layout) } as usize;
        assert_ne!(arena, 0);
        Fake { arena, live: BTreeMap::new(), limit, made: 0, unmapped: 0, largest: BITS, claims: 0, kept: 0 }
    }

    fn held(&self) -> usize {
        self.live.values().map(|b| 1usize << b).sum()
    }
}

impl Source for Fake {
    type Frame = (usize, u8);

    fn window(&mut self, bits: u8) -> Option<usize> {
        assert_eq!(bits, BITS);
        Some(self.arena)
    }

    fn available(&self) -> u64 {
        (self.limit - self.held() + self.claims) as u64
    }

    fn kept(&mut self, bytes: u64) {
        self.kept = bytes;
    }

    fn map(&mut self, at: usize, bits: u8) -> Option<(usize, u8)> {
        let size = 1usize << bits;
        assert!(at >= self.arena && at + size <= self.arena + (1 << BITS), "a frame outside the window");
        assert_eq!(at % size, 0, "a frame not aligned to its size");
        if let Some((&a, &b)) = self.live.range(..at + size).next_back() {
            assert!(a + (1 << b) <= at, "a frame mapped over another");
        }
        if self.held() + size > self.limit || bits > self.largest {
            return None;
        }
        // SAFETY: inside the arena, mapped to nothing else (checked).
        unsafe { (at as *mut u8).write_bytes(0, size) };
        self.live.insert(at, bits);
        self.made += 1;
        Some((at, bits))
    }

    unsafe fn unmap(&mut self, (at, bits): (usize, u8)) {
        assert_eq!(self.live.remove(&at), Some(bits), "a frame given back that was not mapped");
        // Poisoned: a read of it after this shows up as nonsense.
        // SAFETY: inside the arena, no longer the heap's.
        unsafe { (at as *mut u8).write_bytes(0xA5, 1 << bits) };
        self.unmapped += 1;
    }
}

fn heap(limit: usize) -> Core<Fake> {
    Core::new(Fake::new(limit), BITS)
}

fn layout(size: usize) -> Layout {
    Layout::from_size_align(size, 1).unwrap()
}

/// The heap's frames other than its record pages.
fn held(h: &Core<Fake>) -> usize {
    let records = h.next_records();
    h.src.live.iter().filter(|(a, _)| **a >= records).map(|(_, b)| 1usize << b).sum()
}

impl Core<Fake> {
    /// As `dealloc`, with nothing kept for the next request.
    unsafe fn give(&mut self, p: *mut u8, layout: Layout) {
        // SAFETY: the caller's promise, passed on.
        unsafe { self.dealloc(p, layout) };
        self.drop_kept();
    }

    fn next_records(&self) -> usize {
        self.base + ((1usize << (BITS as u32 - UNIT_BITS)) * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS)
    }
}

/// `n` bytes of the heap as `size`-byte requests, each written, then all
/// checked and given back.
fn phase(h: &mut Core<Fake>, size: usize, n: usize) {
    let mut got = Vec::new();
    for k in 0..n / size {
        let p = h.alloc(layout(size));
        assert!(!p.is_null(), "{size}-byte request {k} refused with {} bytes held", held(h));
        // SAFETY: `size` bytes the heap handed out.
        unsafe { p.write_bytes(k as u8, size) };
        got.push(p);
    }
    for (k, p) in got.into_iter().enumerate() {
        // SAFETY: as above; still the test's.
        unsafe {
            assert_eq!((*p, *p.add(size - 1)), (k as u8, k as u8), "a {size}-byte block was written by someone else");
            h.give(p, layout(size));
        }
    }
}

/// Memory freed at one size serves the next: 8 MiB of 2 KiB pieces, then
/// of 32 KiB blocks, then of 256 KiB blocks, three times over, hold about
/// 8 MiB, not 24, and the third round no more than the first. (The heap
/// before kept every freed piece on its size's list: each round's three
/// phases held their own 8 MiB, and the fake's 16 MiB limit refused the
/// third phase.)
#[test]
fn memory_freed_at_one_size_serves_another() {
    let mut h = heap(16 << 20);
    let mut after = Vec::new();
    for _ in 0..3 {
        phase(&mut h, 2048, 8 << 20);
        phase(&mut h, 32 << 10, 8 << 20);
        phase(&mut h, 256 << 10, 8 << 20);
        // Record pages too: a heap that takes new address space each round
        // maps pages of records for it that it keeps.
        after.push(h.src.held());
    }
    assert!(after[0] <= 10 << 20, "the heap holds {} bytes for 8 MiB at a time", after[0]);
    assert_eq!(after[0], after[2], "the heap grew from round to round: {after:?}");
}

/// A frame over 2 MiB goes back when freed (its slots and memory with it),
/// and its addresses serve the next frame of its size.
#[test]
fn large_frames_go_back() {
    let mut h = heap(64 << 20);
    let before = held(&h);
    let first: Vec<*mut u8> = (0..4).map(|_| h.alloc(layout(4 << 20))).collect();
    assert!(first.iter().all(|p| !p.is_null()));
    assert_eq!(held(&h), before + (16 << 20));
    for p in &first {
        // SAFETY: handed out above, unused.
        unsafe { h.give(*p, layout(4 << 20)) };
    }
    assert_eq!(held(&h), before, "freed frames were kept");
    assert_eq!(h.src.unmapped, 4);
    let again: Vec<*mut u8> = (0..4).map(|_| h.alloc(layout(4 << 20))).collect();
    let (mut a, mut b) = (first.clone(), again.clone());
    a.sort();
    b.sort();
    assert_eq!(a, b, "a frame of a size freed before took fresh address space");
}

/// Between the powers of two, too, a request holds little more than it asks
/// for, all of it usable, and its neighbours and it leave each other alone.
/// (65 KiB held 128, and a browser of 560 MiB held 80 of such room.)
#[test]
fn requests_between_the_powers_of_two_hold_little_more() {
    let mut h = heap(64 << 20);
    for (size, most) in
        [(8193, 10912), (12 << 10, 13104), (17 << 10, 21840), (80 << 10, 2 * UNIT), (5 * UNIT, 5 * UNIT), (21 * UNIT - 5, 22 * UNIT)]
    {
        let got: Vec<*mut u8> = (0..12).map(|_| h.alloc(layout(size))).collect();
        for (k, p) in got.iter().enumerate() {
            assert!(!p.is_null());
            let usable = h.usable_size(*p);
            assert!((size..=most).contains(&usable), "{size} bytes hold {usable}");
            // SAFETY: handed out above, `usable` bytes of it.
            unsafe { p.write_bytes(k as u8, usable) };
        }
        for (k, p) in got.into_iter().enumerate() {
            // SAFETY: as above; still the test's.
            unsafe {
                assert!(core::slice::from_raw_parts(p, size).iter().all(|b| *b == k as u8), "{size}-byte requests share memory");
                if k % 2 == 0 { h.give(p, layout(size)) } else { h.dealloc_unsized(p) }
            }
        }
    }
    h.trim();
    // A unit is kept for each of the three classes.
    assert!(held(&h) <= 3 * UNIT + (2 << 20), "{} bytes kept", held(&h));
    // What asks for its alignment has it.
    for (size, align) in [(9000, 4096), (17 << 10, 32), (80 << 10, 64 << 10), (5 * UNIT, 8 * UNIT)] {
        let p = h.alloc(Layout::from_size_align(size, align).unwrap());
        assert!(!p.is_null() && (p as usize).is_multiple_of(align), "{size} bytes not aligned to {align}");
    }
}

/// A request over 128 KiB is frames of its own, which go back to the
/// program's memory when it is freed, whatever else the heap holds. (As
/// buddy blocks of a chunk they stayed until the chunk's every other block
/// was freed too: Servo held 50 MiB in such blocks when it ran out.)
#[test]
fn medium_requests_give_their_memory_back() {
    let mut h = heap(64 << 20);
    // A small request keeps a chunk in use throughout.
    let small = h.alloc(layout(UNIT));
    assert!(!small.is_null());
    let before = held(&h);
    let sizes = [(128 << 10) + 1, 256 << 10, 300 << 10, 1 << 20, (2 << 20) - 1];
    let got: Vec<*mut u8> = sizes.iter().map(|s| h.alloc(layout(*s))).collect();
    assert!(got.iter().all(|p| !p.is_null()));
    assert_eq!(held(&h) - before, sizes.iter().map(|s| s.div_ceil(UNIT) * UNIT).sum::<usize>(), "held more than asked");
    for (p, s) in got.into_iter().zip(sizes) {
        // SAFETY: handed out above, unused.
        unsafe { h.give(p, layout(s)) };
    }
    assert_eq!(held(&h), before, "freed requests stayed the heap's");
    // SAFETY: as above.
    unsafe { h.give(small, layout(UNIT)) };
    h.trim();
    assert_eq!(held(&h), 0);
}

/// A request over 2 MiB holds at most an eighth more than it asked for, in
/// at most four frames, all of it usable and all of it given back. (One
/// frame rounded up to a power of two held 16 MiB for a full-HD picture of
/// 8.3: a browser showing a few ran out of memory half used.)
#[test]
fn large_requests_hold_what_they_ask_for() {
    let mut h = heap(64 << 20);
    let before = held(&h);
    for size in [(2 << 20) + 1, 3 << 20, 1920 * 1080 * 4, (8 << 20) + 1, (16 << 20) - 1, 17 << 20, 33 << 20] {
        let made = h.src.made;
        let p = h.alloc(layout(size));
        assert!(!p.is_null(), "{size} bytes refused");
        let got = held(&h) - before;
        assert!(got >= size && got <= (size + size / 8).next_multiple_of(UNIT), "{size} bytes hold {got}");
        assert_eq!(h.usable_size(p), got);
        // (Pages of records are made once, with the first of these.)
        assert!(h.src.made - made <= 4 + 2, "{} frames for {size} bytes", h.src.made - made);
        // SAFETY: handed out above, `got` bytes of it.
        unsafe {
            p.write_bytes(0x5A, got);
            assert_eq!((*p, *p.add(got - 1)), (0x5A, 0x5A));
            if size % 2 == 0 {
                h.give(p, layout(size));
            } else {
                h.dealloc_unsized(p);
            }
        }
        assert_eq!(held(&h), before, "{size} bytes were not all given back");
        assert_eq!(h.usable_size(p), 0);
    }
}

/// Memory that is free, but in pieces, serves a large request: in frames as
/// small as it takes.
#[test]
fn free_memory_in_pieces_serves_a_large_request() {
    let mut h = heap(64 << 20);
    h.src.largest = 18;
    let before = held(&h);
    let p = h.alloc(layout(5 << 20));
    assert!(!p.is_null(), "5 MiB refused for want of an unbroken block");
    assert_eq!((held(&h) - before, h.usable_size(p)), (5 << 20, 5 << 20));
    // SAFETY: handed out above, unused.
    unsafe { h.give(p, layout(5 << 20)) };
    assert_eq!(held(&h), before);
    let p = h.alloc(layout(1 << 20));
    assert!(!p.is_null(), "1 MiB refused for want of an unbroken block");
    // SAFETY: as above.
    unsafe { h.give(p, layout(1 << 20)) };
    assert_eq!(held(&h), before);
    h.src.largest = 15;
    assert!(h.alloc(layout(5 << 20)).is_null());
    assert_eq!(held(&h), before);
}

/// A large request there is no room for makes no frame, and one whose later
/// frames cannot be had gives back those it made; both keep their addresses.
#[test]
fn a_large_request_refused_leaves_nothing() {
    let mut h = heap(12 << 20);
    let before = held(&h);
    assert!(h.alloc(layout(13 << 20)).is_null());
    assert_eq!((held(&h), h.src.unmapped), (before, 0), "frames were made for a request that cannot be served");
    h.src.claims = 4 << 20;
    assert!(h.alloc(layout(12 << 20)).is_null());
    assert_eq!(held(&h), before, "a refused request kept frames");
    assert!(h.src.unmapped > 0, "no frame was made");
    let next = h.next;
    assert!(h.alloc(layout(12 << 20)).is_null());
    assert_eq!(h.next, next, "a refused request took new addresses");
    let p = h.alloc(layout(9 << 20));
    assert!(!p.is_null(), "a smaller request of the same range is refused");
    // SAFETY: handed out above, unused.
    unsafe { h.give(p, layout(9 << 20)) };
    assert_eq!(held(&h), before);
}

/// A unit whose pieces are all free goes back to the blocks, unless it is
/// its class's only one with room and its chunk holds something else; in a
/// chunk otherwise free it goes back too, and the chunk is the spare. So a
/// piece taken and given back in turn makes and gives back no frames, and
/// a class's kept unit never holds a chunk on its own.
#[test]
fn an_empty_unit_goes_back_but_one_stays() {
    let mut h = heap(16 << 20);
    let pieces: Vec<*mut u8> = (0..(2 * UNIT / 16)).map(|_| h.alloc(layout(16))).collect();
    for p in &pieces {
        // SAFETY: handed out above, unused.
        unsafe { h.give(*p, layout(16)) };
    }
    // Nothing in use: no more than the spare chunk is held.
    assert!(held(&h) <= 1 << CHUNK_MAX_BITS, "{} bytes held with nothing in use", held(&h));
    // A freed unit serves a 64 KiB block without a new chunk.
    let made = h.src.made;
    let block = h.alloc(layout(64 << 10));
    assert!(!block.is_null());
    assert_eq!(h.src.made, made, "a freed unit did not serve the block");
    // A piece taken and given back over and over makes frames once at most.
    let p = h.alloc(layout(16));
    // SAFETY: handed out above, unused.
    unsafe { h.give(p, layout(16)) };
    let made = h.src.made;
    let held_one = held(&h);
    for _ in 0..1000 {
        let p = h.alloc(layout(16));
        // SAFETY: handed out above, unused.
        unsafe { h.give(p, layout(16)) };
    }
    assert_eq!(h.src.made, made, "a hot take-and-give pair made frames");
    assert_eq!(held(&h), held_one);
    // SAFETY: as above.
    unsafe { h.give(block, layout(64 << 10)) };
}

/// Running out is a null pointer, never a panic, and memory freed after
/// serves again.
#[test]
fn running_out_is_null_and_recovers() {
    let mut h = heap(4 << 20);
    let mut got = Vec::new();
    loop {
        let p = h.alloc(layout(48 << 10));
        if p.is_null() {
            break;
        }
        got.push(p);
        assert!(got.len() < 1000, "a 4 MiB limit gave out more than 48 MiB");
    }
    assert!(h.alloc(layout(8 << 20)).is_null());
    assert!(!got.is_empty());
    for p in got.drain(..) {
        // SAFETY: handed out above, unused.
        unsafe { h.give(p, layout(48 << 10)) };
    }
    for _ in 0..8 {
        assert!(!h.alloc(layout(128 << 10)).is_null(), "freed memory did not serve again");
    }
}

/// Random requests of every size and alignment against a model: no two
/// live blocks overlap, each is aligned as asked, holds what was written
/// into it until it is freed, and everything frees.
#[test]
fn random_requests_never_overlap_or_corrupt() {
    let mut h = heap(256 << 20);
    let mut live: BTreeMap<usize, (usize, Layout, u8)> = BTreeMap::new();
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut rand = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let rounds = if cfg!(miri) { 300 } else { 30_000 };
    for n in 0..rounds {
        let free_one = !live.is_empty() && (live.len() > 400 || rand() % 2 == 0);
        if free_one {
            let k = *live.keys().nth(rand() as usize % live.len()).unwrap();
            let (size, l, tag) = live.remove(&k).unwrap();
            let p = k as *mut u8;
            // SAFETY: a live block of `size` bytes.
            unsafe {
                assert_eq!((*p, *p.add(size - 1)), (tag, tag), "a block changed under its owner");
                h.dealloc(p, l);
            }
            continue;
        }
        let size = match rand() % 100 {
            0..60 => 1 + rand() as usize % 512,
            60..85 => 1 + rand() as usize % (40 << 10),
            85..97 => 1 + rand() as usize % (2 << 20),
            _ => 1 + rand() as usize % (6 << 20),
        };
        let align = 1usize << (rand() % 13);
        let l = Layout::from_size_align(size, align).unwrap();
        let p = h.alloc(l);
        assert!(!p.is_null(), "request {n} of {size} bytes refused");
        let at = p as usize;
        assert_eq!(at % align, 0, "a block not aligned as asked");
        if let Some((&a, &(s, _, _))) = live.range(..at + size).next_back() {
            assert!(a + s <= at, "two live blocks overlap");
        }
        let tag = n as u8;
        // SAFETY: `size` bytes handed out.
        unsafe {
            *p = tag;
            *p.add(size - 1) = tag;
        }
        live.insert(at, (size, l, tag));
    }
    for (k, (_, l, _)) in live {
        // SAFETY: live blocks, unused.
        unsafe { h.dealloc(k as *mut u8, l) };
    }
    // Every large frame goes back; what is held is chunks.
    h.drop_kept();
    assert_eq!(((h.held as usize) << UNIT_BITS, h.kept_units), (held(&h), 0));
    assert!(h.src.live.values().all(|b| *b <= CHUNK_MAX_BITS));
}

/// What is kept for the next large request counts as the program's to use, as
/// it is: when it is freed, taken again and given back.
#[test]
fn what_is_kept_counts_as_available() {
    let mut h = heap(16 << 20);
    let large = Layout::from_size_align(1 << 20, 16).unwrap();
    let (a, b) = (h.alloc(large), h.alloc(large));
    let free = |h: &Core<Fake>| (h.src.available() + h.src.kept) as usize;
    let used = free(&h);
    assert_eq!(h.src.kept, 0);
    // SAFETY: just allocated, with this layout.
    unsafe { h.dealloc(a, large) };
    assert_eq!((h.src.kept, free(&h)), (1 << 20, used + (1 << 20)));
    let a = h.alloc(large);
    assert_eq!((h.src.kept, free(&h)), (0, used));
    // SAFETY: as above.
    unsafe {
        h.dealloc(a, large);
        h.dealloc(b, large);
    }
    let all = free(&h);
    h.drop_kept();
    assert_eq!((h.src.kept, free(&h)), (0, all));
}

/// Chunks whose every unit is free again go back to the program's memory
/// (which, with its buddy tree, serves any size with them), but for one
/// spare: after 8 MiB of 128 KiB blocks is given back, the heap holds one
/// chunk at most, and the next request is served from it without a new
/// frame. Before, chunks were kept once made: the 8 MiB stayed the heap's.
#[test]
fn free_chunks_go_back_but_one_stays() {
    let mut h = heap(16 << 20);
    phase(&mut h, 128 << 10, 8 << 20);
    assert!(held(&h) <= 1 << CHUNK_MAX_BITS, "the heap kept {} bytes with nothing in use", held(&h));
    assert!(h.src.unmapped > 0, "no chunk went back");
    let made = h.src.made;
    let p = h.alloc(layout(64 << 10));
    assert!(!p.is_null());
    assert_eq!(h.src.made, made, "the spare chunk did not serve the next request");
    // SAFETY: handed out above, unused.
    unsafe { h.give(p, layout(64 << 10)) };
    // A request at a time, taken and given back over and over, makes no frames.
    for _ in 0..1000 {
        let p = h.alloc(layout(128 << 10));
        assert!(!p.is_null());
        // SAFETY: as above.
        unsafe { h.give(p, layout(128 << 10)) };
    }
    assert_eq!(h.src.made, made, "a hot take-and-give pair made and gave back frames");
    // Short of memory, the program gives the spare back too: nothing is held.
    let unmapped = h.src.unmapped;
    assert!(h.trim() > 0, "a spare chunk was kept, and trim gave nothing back");
    assert_eq!(h.src.unmapped, unmapped + 1);
    assert_eq!(held(&h), 0, "the heap kept {} bytes after trim", held(&h));
    assert_eq!(h.trim(), 0, "a second trim found another spare");
    // And it serves again afterwards.
    let p = h.alloc(layout(64 << 10));
    assert!(!p.is_null());
    // SAFETY: as above.
    unsafe { h.give(p, layout(64 << 10)) };
}

#[test]
fn unsized_free_and_usable_size_cover_every_tier() {
    let mut h = heap(32 << 20);
    assert_eq!(h.usable_size(core::ptr::null()), 0);
    // SAFETY: null is a no-op.
    unsafe { h.dealloc_unsized(core::ptr::null_mut()) };

    let sizes = [1usize, 16, 24, 48, 64, 512, 4096, 32 << 10, 64 << 10, 128 << 10, 1 << 20, 2 << 20, 4 << 20];
    let mut ptrs = Vec::new();
    for &sz in &sizes {
        let p = h.alloc(Layout::from_size_align(sz, 16).unwrap());
        assert!(!p.is_null(), "alloc({sz}) failed");
        let expected = sz.max(16).next_power_of_two();
        assert_eq!(h.usable_size(p), expected, "usable_size mismatch for {sz}");
        assert_eq!((p as usize) % expected, 0, "natural alignment for {sz}");
        ptrs.push(p);
    }
    for p in ptrs {
        // SAFETY: came from `h.alloc` above.
        unsafe { h.dealloc_unsized(p) };
    }
    h.trim();
    // Each of the 6 touched small size classes keeps at most one empty 64 KiB unit;
    // every Block (64 KiB..2 MiB) and Large (4 MiB) frame has been unmapped.
    assert!(held(&h) <= 6 * UNIT, "unexpected bytes retained after unsized free + trim: {}", held(&h));
    assert!(h.src.live.values().all(|b| *b <= CHUNK_MAX_BITS), "large frames must all be unmapped");
}

/// Address space given back at one size serves another: the ranges of
/// sixteen freed 256 KiB requests (4 MiB, so a whole aligned 2 MiB of it)
/// make the 2 MiB range of a request, without the window taking new address space (and pages
/// of records with it). Before, ranges were kept by size alone.
#[test]
fn address_space_freed_at_one_size_serves_another() {
    let mut h = heap(64 << 20);
    let small = h.alloc(layout(64));
    assert!(!small.is_null());
    let quarter: Vec<*mut u8> = (0..16).map(|_| h.alloc(layout(256 << 10))).collect();
    assert!(quarter.iter().all(|p| !p.is_null()));
    for p in quarter {
        // SAFETY: handed out above, unused.
        unsafe { h.give(p, layout(256 << 10)) };
    }
    let next = h.next;
    let whole = h.alloc(layout(2 << 20));
    assert!(!whole.is_null());
    assert_eq!(h.next, next, "a 2 MiB request took new address space with 2 MiB of it free");
    let blocks: Vec<*mut u8> = (0..40).map(|_| h.alloc(layout(UNIT))).collect();
    assert!(blocks.iter().all(|p| !p.is_null()));
    // SAFETY: as above.
    unsafe {
        h.give(whole, layout(2 << 20));
        blocks.into_iter().for_each(|p| h.give(p, layout(UNIT)));
        h.give(small, layout(64));
    }
}

/// Threads with caches of their own, each freeing what another allocated:
/// what they hand out is theirs alone, and once their caches are given back
/// the heap holds what one that never had any does.
#[test]
fn threads_with_caches_share_a_heap() {
    use std::sync::mpsc::channel;
    const THREADS: usize = 4;
    let heap = &Heap::over(Fake::new(256 << 20), BITS);
    let rounds = if cfg!(miri) { 400 } else { 60_000 };
    let (to, from): (Vec<_>, Vec<_>) = (0..THREADS).map(|_| channel::<(usize, usize, u8)>()).unzip();
    let sent = std::thread::scope(|s| {
        let threads = from.into_iter().enumerate().map(|(me, from)| {
            let to = to[(me + 1) % THREADS].clone();
            s.spawn(move || {
                let mut cache = Cache::new();
                let mut x = 0x2545_F491_4F6C_DD1Du64 * (me as u64 + 1);
                let mut live = Vec::new();
                let free = |cache: &mut Cache, (p, size, tag): (usize, usize, u8)| {
                    let p = p as *mut u8;
                    // SAFETY: a live block of `size` bytes, this thread's now.
                    unsafe {
                        assert_eq!((*p, *p.add(size - 1)), (tag, tag), "a block changed under its owner");
                        assert!(heap.usable_size(p) >= size);
                        heap.free_to(cache, p);
                    }
                };
                for n in 0..rounds {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let size = 1 + if x.is_multiple_of(50) { x as usize % 70_000 } else { x as usize % 600 };
                    let p = heap.alloc_from(&mut cache, layout(size));
                    assert!(!p.is_null() && (p as usize).is_multiple_of(16));
                    let tag = (n + me) as u8;
                    // SAFETY: `size` bytes handed out.
                    unsafe {
                        *p = tag;
                        *p.add(size - 1) = tag;
                    }
                    let block = (p as usize, size, tag);
                    match x >> 60 {
                        0..5 => to.send(block).unwrap(),
                        5..11 => free(&mut cache, block),
                        _ => live.push(block),
                    }
                    if live.len() > 300 {
                        free(&mut cache, live.swap_remove((x >> 32) as usize % 300));
                    }
                    from.try_iter().for_each(|b| free(&mut cache, b));
                }
                drop(to);
                live.into_iter().for_each(|b| free(&mut cache, b));
                heap.flush(&mut cache);
                assert!(cache.is_empty());
                from
            })
        });
        let threads: Vec<_> = threads.collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect::<Vec<_>>()
    });
    for (p, _, _) in sent.iter().flat_map(|from| from.try_iter()) {
        // SAFETY: sent to be freed, after its receiver had ended.
        unsafe { heap.dealloc_unsized(p as *mut u8) };
    }
    heap.trim();
    let held = heap.with(|c| held(c));
    assert!(held <= 16 << 20, "{held} bytes held for nothing");
}

/// What is freed is what is handed out next, without the heap; a class that
/// is used much is kept more of, never over the most; and none of it is lost.
#[test]
fn a_cache_keeps_what_its_thread_uses() {
    let heap = Heap::over(Fake::new(64 << 20), BITS);
    let mut cache = Cache::new();
    let p = heap.alloc_from(&mut cache, layout(100));
    // SAFETY: just handed out.
    unsafe { heap.free_to(&mut cache, p) };
    assert_eq!(heap.alloc_from(&mut cache, layout(120)), p);
    assert!(cache.bytes() <= 4 * 128, "{} bytes kept for one request", cache.bytes());
    // SAFETY: as above.
    unsafe { heap.free_to(&mut cache, p) };

    let blocks: Vec<_> = (0..20_000).map(|_| heap.alloc_from(&mut cache, layout(100))).collect();
    let before = heap.with(|c| c.src.made);
    for p in blocks {
        // SAFETY: as above.
        unsafe { heap.free_to(&mut cache, p) };
        assert!(cache.bytes() <= 65 << 10);
    }
    assert!(cache.bytes() >= 16 << 10);
    // One whole unit of pieces is served from what is kept.
    for _ in 0..200 {
        let p = heap.alloc_from(&mut cache, layout(100));
        // SAFETY: as above.
        unsafe { heap.free_to(&mut cache, p) };
    }
    assert_eq!(heap.with(|c| c.src.made), before);
    heap.flush(&mut cache);
    heap.trim();
    let held = heap.with(|c| held(c));
    assert!(held <= 2 * UNIT, "{held} bytes held for nothing");
}

/// What a cache keeps is given back before a request is refused.
#[test]
fn a_cache_gives_way_when_memory_is_short() {
    let heap = Heap::over(Fake::new(4 << 20), BITS);
    let mut cache = Cache::new();
    let mut blocks = Vec::new();
    loop {
        let p = heap.alloc_from(&mut cache, layout(4000));
        if p.is_null() {
            break;
        }
        blocks.push(p);
    }
    assert!(cache.is_empty());
    for p in blocks {
        // SAFETY: handed out above, used by nothing.
        unsafe { heap.free_to(&mut cache, p) };
    }
    assert!(cache.bytes() > 0);
    // All of the memory but the records' page, in units: what the cache kept
    // one of included.
    let units = core::iter::repeat_with(|| heap.alloc_from(&mut cache, layout(UNIT))).take_while(|p| !p.is_null()).count();
    assert_eq!(units, (4 << 20) / UNIT - 1);
    assert!(cache.is_empty());
}

/// Pointers that are not the heap's are nobody's pieces.
#[test]
fn only_the_heaps_pieces_have_a_class() {
    let heap = Heap::over(Fake::new(4 << 20), BITS);
    assert_eq!(heap.class_of(core::ptr::null()), None);
    let mut cache = Cache::new();
    let (small, large) = (heap.alloc_from(&mut cache, layout(20)), heap.alloc_from(&mut cache, layout(100_000)));
    let base = heap.base.load(Ordering::Relaxed);
    assert_eq!((heap.class_of(small), heap.class_of(large)), (Some(1), None));
    for p in [0, base - 1, base, base + (1 << BITS), usize::MAX] {
        assert_eq!(heap.class_of(p as *const u8), None);
        assert_eq!(heap.usable_size(p as *const u8), 0);
    }
    // SAFETY: handed out above, used by nothing.
    unsafe { heap.free_to(&mut cache, large) };
    assert_eq!(heap.usable_size(large), 0);
}

/// A large block that is grown again and again stays where it is, with what
/// is in it, and holds what it asks for; the units added are the heap's.
#[test]
fn a_block_grows_where_it_is() {
    let heap = Heap::over(Fake::new(64 << 20), BITS);
    let mut size = 200 << 10;
    let mut cache = Cache::new();
    let mut p = heap.alloc_from(&mut cache, layout(size));
    let mut moved = 0;
    while size < 24 << 20 {
        // SAFETY: `size` bytes handed out; grown below to more.
        unsafe {
            *p = 1;
            *p.add(size - 1) = 2;
            let new = size * 2 - 5000;
            let q = heap.realloc_from(&mut cache, p, layout(new));
            assert!(!q.is_null());
            assert_eq!((*q, *q.add(size - 1), *q.add(size), *q.add(new - 1)), (1, 2, 0, 0));
            moved += usize::from(q != p);
            (p, size) = (q, new);
        }
        let (now, usable) = heap.with(|c| {
            c.drop_kept();
            (held(c), c.usable_size(p))
        });
        assert!(
            usable >= size && usable <= size + size / 8 + UNIT && now >= usable && now <= usable + (2 << 20),
            "{size}: {usable} of {now}"
        );
    }
    assert!(moved <= 3, "copied {moved} times in 7");
    // SAFETY: handed out above, used by nothing after.
    unsafe { heap.dealloc(p, layout(size)) };
    heap.trim();
    assert_eq!(heap.with(|c| (held(c), c.held)), (0, 0));
}

/// Where there is no memory for more of a block, it is as it was.
#[test]
fn a_block_that_cannot_grow_is_left_alone() {
    let heap = Heap::over(Fake::new(8 << 20), BITS);
    // SAFETY: layouts of some size; each block is as large as its last layout.
    unsafe {
        let mut cache = Cache::new();
        let p = heap.realloc_from(&mut cache, heap.alloc(layout(200_000)), layout(3 << 20));
        let before = heap.with(|c| (held(c), c.kept_units));
        *p.add((3 << 20) - 1) = 7;
        assert!(heap.realloc_from(&mut cache, p, layout(12 << 20)).is_null());
        heap.with(|c| c.src.claims = 8 << 20);
        assert!(heap.realloc_from(&mut cache, p, layout(12 << 20)).is_null());
        assert_eq!((*p.add((3 << 20) - 1), heap.usable_size(p)), (7, 3 << 20));
        assert!(heap.with(|c| held(c)) <= before.0);
        heap.dealloc(p, layout(3 << 20));
    }
}

/// Large memory taken and given back in turn is the same frames, mapped once;
/// what is asked for zeroed is zero all the same; and no more of it is kept
/// than may be.
#[test]
fn large_memory_is_kept_for_the_next_request() {
    let heap = Heap::over(Fake::new(256 << 20), BITS);
    let big = layout(1 << 20);
    // SAFETY: blocks handed out here, each freed once.
    unsafe {
        let p = heap.alloc_zeroed(big);
        p.write_bytes(9, 1 << 20);
        heap.dealloc(p, big);
        let made = heap.with(|c| c.src.made);
        for size in [1 << 20, 900 << 10, (1 << 20) - 1] {
            let p = heap.alloc_zeroed(layout(size));
            assert!((0..size).step_by(511).all(|i| *p.add(i) == 0));
            p.write_bytes(9, size);
            heap.dealloc(p, layout(size));
        }
        assert_eq!(heap.with(|c| c.src.made), made);

        let blocks: Vec<_> = (0..100).map(|_| heap.alloc(big)).collect();
        for p in blocks {
            heap.dealloc(p, big);
            heap.with(|c| {
                assert!(c.kept_units <= KEEP.max((c.held + 16) / 8), "{} units of {} kept", c.kept_units, c.held);
                assert_eq!((c.held as usize) << UNIT_BITS, held(c));
            });
        }
    }
    assert_eq!(heap.with(|c| c.kept_units), KEEP);
    assert_eq!(heap.trim(), 2 << 20);
    assert_eq!(heap.with(|c| held(c)), 0);
}

/// What is kept is in nobody's way: a request there is room for once it is
/// given back is served.
#[test]
fn what_is_kept_gives_way() {
    let mut h = heap(6 << 20);
    let l = layout(1 << 20);
    let two = [h.alloc(l), h.alloc(l)];
    for p in two {
        // SAFETY: handed out above, used by nothing.
        unsafe { h.dealloc(p, l) };
    }
    assert_eq!(h.kept_units, 32);
    let p = h.alloc(layout(5 << 20));
    assert!(!p.is_null() && h.kept_units == 0);
    // SAFETY: as above.
    unsafe { h.dealloc(p, layout(5 << 20)) };
    let p = h.alloc(l);
    // SAFETY: as above.
    unsafe { h.dealloc(p, l) };
    // Pieces as well.
    let small = core::iter::repeat_with(|| h.alloc(layout(8 << 10))).take_while(|p| !p.is_null()).count();
    assert!(small >= (5 << 20) / (8 << 10), "{small}");
}
