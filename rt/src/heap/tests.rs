extern crate std;

use super::*;
use std::collections::BTreeMap;
use std::vec::Vec;

const BITS: u8 = 30;

struct Fake {
    arena: usize,
    live: BTreeMap<usize, u8>,
    limit: usize,
    made: usize,
    unmapped: usize,
    largest: u8,
    claims: usize,
    kept: u64,
    lends: usize,
}

impl Fake {
    fn new(limit: usize) -> Fake {
        let layout = std::alloc::Layout::from_size_align(1 << BITS, 1 << CHUNK_MAX_BITS).unwrap();
        let arena = unsafe { std::alloc::alloc(layout) } as usize;
        assert_ne!(arena, 0);
        Fake { arena, live: BTreeMap::new(), limit, made: 0, unmapped: 0, largest: BITS, claims: 0, kept: 0, lends: 0 }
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

    fn borrowed(&self, (at, _): &(usize, u8)) -> bool {
        self.live.range(..at).map(|(_, b)| 1usize << b).sum::<usize>() >= self.limit - self.lends
    }

    fn map(&mut self, at: usize, bits: u8) -> Option<(usize, u8)> {
        let records = (RECORD << (BITS as u32 - UNIT_BITS)).next_multiple_of(1 << CHUNK_MAX_BITS);
        assert!(at >= self.arena + records, "the heap's records in memory it may have to return");
        self.map_own(at, bits)
    }

    fn map_own(&mut self, at: usize, bits: u8) -> Option<(usize, u8)> {
        let size = 1usize << bits;
        assert!(at >= self.arena && at + size <= self.arena + (1 << BITS), "a frame outside the window");
        assert_eq!(at % size, 0, "a frame not aligned to its size");
        if let Some((&a, &b)) = self.live.range(..at + size).next_back() {
            assert!(a + (1 << b) <= at, "a frame mapped over another");
        }
        if self.held() + size > self.limit || bits > self.largest {
            return None;
        }
        unsafe { (at as *mut u8).write_bytes(0, size) };
        self.live.insert(at, bits);
        self.made += 1;
        Some((at, bits))
    }

    unsafe fn unmap(&mut self, (at, bits): (usize, u8)) {
        assert_eq!(self.live.remove(&at), Some(bits), "a frame given back that was not mapped");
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

fn held(h: &Core<Fake>) -> usize {
    let records = h.next_records();
    h.src.live.iter().filter(|(a, _)| **a >= records).map(|(_, b)| 1usize << b).sum()
}

impl Core<Fake> {
    unsafe fn give(&mut self, p: *mut u8, layout: Layout) {
        unsafe { self.dealloc(p, layout) };
        self.drop_kept();
    }

    fn next_records(&self) -> usize {
        self.base + ((1usize << (BITS as u32 - UNIT_BITS)) * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS)
    }
}

fn phase(h: &mut Core<Fake>, size: usize, n: usize) {
    let mut got = Vec::new();
    for k in 0..n / size {
        let p = h.alloc(layout(size));
        assert!(!p.is_null(), "{size}-byte request {k} refused with {} bytes held", held(h));
        unsafe { p.write_bytes(k as u8, size) };
        got.push(p);
    }
    for (k, p) in got.into_iter().enumerate() {
        unsafe {
            assert_eq!((*p, *p.add(size - 1)), (k as u8, k as u8), "a {size}-byte block was written by someone else");
            h.give(p, layout(size));
        }
    }
}

#[test]
fn memory_freed_at_one_size_serves_another() {
    let mut h = heap(16 << 20);
    let mut after = Vec::new();
    for _ in 0..3 {
        phase(&mut h, 2048, 8 << 20);
        phase(&mut h, 32 << 10, 8 << 20);
        phase(&mut h, 256 << 10, 8 << 20);
        after.push(h.src.held());
    }
    assert!(after[0] <= 10 << 20, "the heap holds {} bytes for 8 MiB at a time", after[0]);
    assert_eq!(after[0], after[2], "the heap grew from round to round: {after:?}");
}

#[test]
fn large_frames_go_back() {
    let mut h = heap(64 << 20);
    let before = held(&h);
    let first: Vec<*mut u8> = (0..4).map(|_| h.alloc(layout(4 << 20))).collect();
    assert!(first.iter().all(|p| !p.is_null()));
    assert_eq!(held(&h), before + (16 << 20));
    for p in &first {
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
            unsafe { p.write_bytes(k as u8, usable) };
        }
        for (k, p) in got.into_iter().enumerate() {
            unsafe {
                assert!(core::slice::from_raw_parts(p, size).iter().all(|b| *b == k as u8), "{size}-byte requests share memory");
                if k % 2 == 0 { h.give(p, layout(size)) } else { h.dealloc_unsized(p) }
            }
        }
    }
    h.trim();
    assert!(held(&h) <= 3 * UNIT + (2 << 20), "{} bytes kept", held(&h));
    for (size, align) in [(9000, 4096), (17 << 10, 32), (80 << 10, 64 << 10), (5 * UNIT, 8 * UNIT)] {
        let p = h.alloc(Layout::from_size_align(size, align).unwrap());
        assert!(!p.is_null() && (p as usize).is_multiple_of(align), "{size} bytes not aligned to {align}");
    }
}

#[test]
fn medium_requests_give_their_memory_back() {
    let mut h = heap(64 << 20);
    let small = h.alloc(layout(UNIT));
    assert!(!small.is_null());
    let before = held(&h);
    let sizes = [(128 << 10) + 1, 256 << 10, 300 << 10, 1 << 20, (2 << 20) - 1];
    let got: Vec<*mut u8> = sizes.iter().map(|s| h.alloc(layout(*s))).collect();
    assert!(got.iter().all(|p| !p.is_null()));
    assert_eq!(held(&h) - before, sizes.iter().map(|s| s.div_ceil(UNIT) * UNIT).sum::<usize>(), "held more than asked");
    for (p, s) in got.into_iter().zip(sizes) {
        unsafe { h.give(p, layout(s)) };
    }
    assert_eq!(held(&h), before, "freed requests stayed the heap's");
    unsafe { h.give(small, layout(UNIT)) };
    h.trim();
    assert_eq!(held(&h), 0);
}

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
        assert!(h.src.made - made <= 4 + 2, "{} frames for {size} bytes", h.src.made - made);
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

#[test]
fn free_memory_in_pieces_serves_a_large_request() {
    let mut h = heap(64 << 20);
    h.src.largest = 18;
    let before = held(&h);
    let p = h.alloc(layout(5 << 20));
    assert!(!p.is_null(), "5 MiB refused for want of an unbroken block");
    assert_eq!((held(&h) - before, h.usable_size(p)), (5 << 20, 5 << 20));
    unsafe { h.give(p, layout(5 << 20)) };
    assert_eq!(held(&h), before);
    let p = h.alloc(layout(1 << 20));
    assert!(!p.is_null(), "1 MiB refused for want of an unbroken block");
    unsafe { h.give(p, layout(1 << 20)) };
    assert_eq!(held(&h), before);
    h.src.largest = 15;
    assert!(h.alloc(layout(5 << 20)).is_null());
    assert_eq!(held(&h), before);
}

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
    unsafe { h.give(p, layout(9 << 20)) };
    assert_eq!(held(&h), before);
}

#[test]
fn an_empty_unit_goes_back_but_one_stays() {
    let mut h = heap(16 << 20);
    let pieces: Vec<*mut u8> = (0..(2 * UNIT / 16)).map(|_| h.alloc(layout(16))).collect();
    for p in &pieces {
        unsafe { h.give(*p, layout(16)) };
    }
    assert!(held(&h) <= 1 << CHUNK_MAX_BITS, "{} bytes held with nothing in use", held(&h));
    let made = h.src.made;
    let block = h.alloc(layout(64 << 10));
    assert!(!block.is_null());
    assert_eq!(h.src.made, made, "a freed unit did not serve the block");
    let p = h.alloc(layout(16));
    unsafe { h.give(p, layout(16)) };
    let made = h.src.made;
    let held_one = held(&h);
    for _ in 0..1000 {
        let p = h.alloc(layout(16));
        unsafe { h.give(p, layout(16)) };
    }
    assert_eq!(h.src.made, made, "a hot take-and-give pair made frames");
    assert_eq!(held(&h), held_one);
    unsafe { h.give(block, layout(64 << 10)) };
}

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
        unsafe { h.give(p, layout(48 << 10)) };
    }
    for _ in 0..8 {
        assert!(!h.alloc(layout(128 << 10)).is_null(), "freed memory did not serve again");
    }
}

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
        unsafe {
            *p = tag;
            *p.add(size - 1) = tag;
        }
        live.insert(at, (size, l, tag));
    }
    for (k, (_, l, _)) in live {
        unsafe { h.dealloc(k as *mut u8, l) };
    }
    h.drop_kept();
    assert_eq!(((h.held as usize) << UNIT_BITS, h.kept_units), (held(&h), 0));
    assert!(h.src.live.values().all(|b| *b <= CHUNK_MAX_BITS));
}

#[test]
fn what_is_kept_counts_as_available() {
    let mut h = heap(16 << 20);
    let large = Layout::from_size_align(1 << 20, 16).unwrap();
    let (a, b) = (h.alloc(large), h.alloc(large));
    let free = |h: &Core<Fake>| (h.src.available() + h.src.kept) as usize;
    let used = free(&h);
    assert_eq!(h.src.kept, 0);
    unsafe { h.dealloc(a, large) };
    assert_eq!((h.src.kept, free(&h)), (1 << 20, used + (1 << 20)));
    let a = h.alloc(large);
    assert_eq!((h.src.kept, free(&h)), (0, used));
    unsafe {
        h.dealloc(a, large);
        h.dealloc(b, large);
    }
    let all = free(&h);
    h.drop_kept();
    assert_eq!((h.src.kept, free(&h)), (0, all));
}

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
    unsafe { h.give(p, layout(64 << 10)) };
    for _ in 0..1000 {
        let p = h.alloc(layout(128 << 10));
        assert!(!p.is_null());
        unsafe { h.give(p, layout(128 << 10)) };
    }
    assert_eq!(h.src.made, made, "a hot take-and-give pair made and gave back frames");
    let unmapped = h.src.unmapped;
    assert!(h.trim() > 0, "a spare chunk was kept, and trim gave nothing back");
    assert_eq!(h.src.unmapped, unmapped + 1);
    assert_eq!(held(&h), 0, "the heap kept {} bytes after trim", held(&h));
    assert_eq!(h.trim(), 0, "a second trim found another spare");
    let p = h.alloc(layout(64 << 10));
    assert!(!p.is_null());
    unsafe { h.give(p, layout(64 << 10)) };
}

#[test]
fn unsized_free_and_usable_size_cover_every_tier() {
    let mut h = heap(32 << 20);
    assert_eq!(h.usable_size(core::ptr::null()), 0);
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
        unsafe { h.dealloc_unsized(p) };
    }
    h.trim();
    assert!(held(&h) <= 6 * UNIT, "unexpected bytes retained after unsized free + trim: {}", held(&h));
    assert!(h.src.live.values().all(|b| *b <= CHUNK_MAX_BITS), "large frames must all be unmapped");
}

#[test]
fn address_space_freed_at_one_size_serves_another() {
    let mut h = heap(64 << 20);
    let small = h.alloc(layout(64));
    assert!(!small.is_null());
    let quarter: Vec<*mut u8> = (0..16).map(|_| h.alloc(layout(256 << 10))).collect();
    assert!(quarter.iter().all(|p| !p.is_null()));
    for p in quarter {
        unsafe { h.give(p, layout(256 << 10)) };
    }
    let next = h.next;
    let whole = h.alloc(layout(2 << 20));
    assert!(!whole.is_null());
    assert_eq!(h.next, next, "a 2 MiB request took new address space with 2 MiB of it free");
    let blocks: Vec<*mut u8> = (0..40).map(|_| h.alloc(layout(UNIT))).collect();
    assert!(blocks.iter().all(|p| !p.is_null()));
    unsafe {
        h.give(whole, layout(2 << 20));
        blocks.into_iter().for_each(|p| h.give(p, layout(UNIT)));
        h.give(small, layout(64));
    }
}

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
        unsafe { heap.dealloc_unsized(p as *mut u8) };
    }
    heap.trim();
    let held = heap.with(|c| held(c));
    assert!(held <= 16 << 20, "{held} bytes held for nothing");
}

#[test]
fn a_cache_keeps_what_its_thread_uses() {
    let heap = Heap::over(Fake::new(64 << 20), BITS);
    let mut cache = Cache::new();
    let p = heap.alloc_from(&mut cache, layout(100));
    unsafe { heap.free_to(&mut cache, p) };
    assert_eq!(heap.alloc_from(&mut cache, layout(120)), p);
    assert!(cache.bytes() <= 4 * 128, "{} bytes kept for one request", cache.bytes());
    unsafe { heap.free_to(&mut cache, p) };

    let blocks: Vec<_> = (0..20_000).map(|_| heap.alloc_from(&mut cache, layout(100))).collect();
    let before = heap.with(|c| c.src.made);
    for p in blocks {
        unsafe { heap.free_to(&mut cache, p) };
        assert!(cache.bytes() <= 65 << 10);
    }
    assert!(cache.bytes() >= 16 << 10);
    for _ in 0..200 {
        let p = heap.alloc_from(&mut cache, layout(100));
        unsafe { heap.free_to(&mut cache, p) };
    }
    assert_eq!(heap.with(|c| c.src.made), before);
    heap.flush(&mut cache);
    heap.trim();
    let held = heap.with(|c| held(c));
    assert!(held <= 2 * UNIT, "{held} bytes held for nothing");
}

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
        unsafe { heap.free_to(&mut cache, p) };
    }
    assert!(cache.bytes() > 0);
    let units = core::iter::repeat_with(|| heap.alloc_from(&mut cache, layout(UNIT))).take_while(|p| !p.is_null()).count();
    assert_eq!(units, (4 << 20) / UNIT - 1);
    assert!(cache.is_empty());
}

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
    unsafe { heap.free_to(&mut cache, large) };
    assert_eq!(heap.usable_size(large), 0);
}

#[test]
fn a_block_grows_where_it_is() {
    let heap = Heap::over(Fake::new(64 << 20), BITS);
    let mut size = 200 << 10;
    let mut cache = Cache::new();
    let mut p = heap.alloc_from(&mut cache, layout(size));
    let mut moved = 0;
    while size < 24 << 20 {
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
    unsafe { heap.dealloc(p, layout(size)) };
    heap.trim();
    assert_eq!(heap.with(|c| (held(c), c.held)), (0, 0));
}

#[test]
fn a_block_that_cannot_grow_is_left_alone() {
    let heap = Heap::over(Fake::new(8 << 20), BITS);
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

#[test]
fn large_memory_is_kept_for_the_next_request() {
    let heap = Heap::over(Fake::new(256 << 20), BITS);
    let big = layout(1 << 20);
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

#[test]
fn what_is_kept_gives_way() {
    let mut h = heap(6 << 20);
    let l = layout(1 << 20);
    let two = [h.alloc(l), h.alloc(l)];
    for p in two {
        unsafe { h.dealloc(p, l) };
    }
    assert_eq!(h.kept_units, 32);
    let p = h.alloc(layout(5 << 20));
    assert!(!p.is_null() && h.kept_units == 0);
    unsafe { h.dealloc(p, layout(5 << 20)) };
    let p = h.alloc(l);
    unsafe { h.dealloc(p, l) };
    let small = core::iter::repeat_with(|| h.alloc(layout(8 << 10))).take_while(|p| !p.is_null()).count();
    assert!(small >= (5 << 20) / (8 << 10), "{small}");
}

#[test]
fn borrowed_memory_goes_back_as_soon_as_it_is_free() {
    let mut h = heap(8 << 20);
    h.src.lends = 8 << 20;
    let sizes = [100, 60 << 10, 200 << 10, 3 << 20, 1 << 20];
    unsafe {
        let all: Vec<_> = sizes.iter().map(|s| (h.alloc(layout(*s)), layout(*s))).collect();
        assert!(all.iter().all(|(p, _)| !p.is_null()));
        for (p, l) in all {
            h.dealloc(p, l);
        }
    }
    assert_eq!((h.spare, h.kept_units, h.held, held(&h)), (0, 0, 0, 0), "an idle program owes nothing");
    assert_eq!(h.trim(), 0);
}
