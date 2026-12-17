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
        Fake { arena, live: BTreeMap::new(), limit, made: 0, unmapped: 0, largest: BITS, claims: 0 }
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
            h.dealloc(p, layout(size));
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
        unsafe { h.dealloc(*p, layout(4 << 20)) };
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
                if k % 2 == 0 { h.dealloc(p, layout(size)) } else { h.dealloc_unsized(p) }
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
        unsafe { h.dealloc(p, layout(s)) };
    }
    assert_eq!(held(&h), before, "freed requests stayed the heap's");
    // SAFETY: as above.
    unsafe { h.dealloc(small, layout(UNIT)) };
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
                h.dealloc(p, layout(size));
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
    unsafe { h.dealloc(p, layout(5 << 20)) };
    assert_eq!(held(&h), before);
    let p = h.alloc(layout(1 << 20));
    assert!(!p.is_null(), "1 MiB refused for want of an unbroken block");
    // SAFETY: as above.
    unsafe { h.dealloc(p, layout(1 << 20)) };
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
    unsafe { h.dealloc(p, layout(9 << 20)) };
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
        unsafe { h.dealloc(*p, layout(16)) };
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
    unsafe { h.dealloc(p, layout(16)) };
    let made = h.src.made;
    let held_one = held(&h);
    for _ in 0..1000 {
        let p = h.alloc(layout(16));
        // SAFETY: handed out above, unused.
        unsafe { h.dealloc(p, layout(16)) };
    }
    assert_eq!(h.src.made, made, "a hot take-and-give pair made frames");
    assert_eq!(held(&h), held_one);
    // SAFETY: as above.
    unsafe { h.dealloc(block, layout(64 << 10)) };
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
        unsafe { h.dealloc(p, layout(48 << 10)) };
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
    // Every large frame went back; what is held is chunks.
    assert!(h.src.live.values().all(|b| *b <= CHUNK_MAX_BITS));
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
    unsafe { h.dealloc(p, layout(64 << 10)) };
    // A request at a time, taken and given back over and over, makes no frames.
    for _ in 0..1000 {
        let p = h.alloc(layout(128 << 10));
        assert!(!p.is_null());
        // SAFETY: as above.
        unsafe { h.dealloc(p, layout(128 << 10)) };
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
    unsafe { h.dealloc(p, layout(64 << 10)) };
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
        unsafe { h.dealloc(p, layout(256 << 10)) };
    }
    let next = h.next;
    let whole = h.alloc(layout(2 << 20));
    assert!(!whole.is_null());
    assert_eq!(h.next, next, "a 2 MiB request took new address space with 2 MiB of it free");
    let blocks: Vec<*mut u8> = (0..40).map(|_| h.alloc(layout(UNIT))).collect();
    assert!(blocks.iter().all(|p| !p.is_null()));
    // SAFETY: as above.
    unsafe {
        h.dealloc(whole, layout(2 << 20));
        blocks.into_iter().for_each(|p| h.dealloc(p, layout(UNIT)));
        h.dealloc(small, layout(64));
    }
}
