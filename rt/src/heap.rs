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
const POWERS: usize = 12;
const BETWEEN: [usize; 3] = [(UNIT / 6) & !15, (UNIT / 5) & !15, (UNIT / 3) & !15];
const CLASSES: usize = POWERS + BETWEEN.len();
const CHUNK_MIN_BITS: u8 = 16;
const CHUNK_MAX_BITS: u8 = 21;
const ORDERS: usize = (CHUNK_MAX_BITS - CHUNK_MIN_BITS) as usize + 1;
const MAX_BITS: u8 = 30;
const WINDOW_BITS: u8 = 36;
const RECORD: usize = 64;
const TAG_AT: usize = RECORD - 1;
const PER_PAGE: usize = UNIT / RECORD;
const KEEP: u32 = (2 << 20) >> UNIT_BITS;
const KEEP_COUNT: u32 = 16;
const ROOM: u8 = 3;
const PAGE_WORDS: usize = (1 << (WINDOW_BITS as u32 - UNIT_BITS)) / PER_PAGE / 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Kind {
    None = 0,
    Free,
    Block,
    Pieces,
    Large,
    Kept,
    Range,
}

#[repr(C)]
struct Record<F> {
    kind: Kind,
    class: u8,
    order: u8,
    chunk_bits: u8,
    free: u16,
    units: u32,
    next: u32,
    prev: u32,
    head: usize,
    frame: MaybeUninit<F>,
}

pub(crate) trait Source {
    type Frame;
    fn window(&mut self, bits: u8) -> Option<usize>;
    fn available(&self) -> u64;
    fn kept(&mut self, bytes: u64);
    fn map(&mut self, at: usize, bits: u8) -> Option<Self::Frame>;
    fn map_own(&mut self, at: usize, bits: u8) -> Option<Self::Frame>;
    fn borrowed(&self, _frame: &Self::Frame) -> bool {
        false
    }
    unsafe fn unmap(&mut self, frame: Self::Frame);
}

pub(crate) struct Core<S: Source> {
    src: S,
    bits: u8,
    base: usize,
    next: usize,
    end: usize,
    pages: [u64; PAGE_WORDS],
    partial: [u32; CLASSES],
    free: [u32; ORDERS],
    ranges: [u32; 64],
    spare: u32,
    chunks: u32,
    kept: u32,
    kept_units: u32,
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

    fn record(&mut self, i: u32) -> Option<&mut Record<S::Frame>> {
        let page = i as usize / PER_PAGE;
        if self.pages[page / 64] & 1 << (page % 64) == 0 {
            self.map_records(page)?;
        }
        Some(unsafe { &mut *((self.base + i as usize * RECORD) as *mut Record<S::Frame>) })
    }

    #[cold]
    #[inline(never)]
    fn map_records(&mut self, page: usize) -> Option<()> {
        let frame = self.src.map_own(self.base + page * UNIT, UNIT_BITS as u8)?;
        core::mem::forget(frame);
        self.pages[page / 64] |= 1 << (page % 64);
        Some(())
    }

    fn rec(&mut self, i: u32) -> &mut Record<S::Frame> {
        debug_assert!(self.pages[i as usize / PER_PAGE / 64] & 1 << (i as usize / PER_PAGE % 64) != 0);
        unsafe { &mut *((self.base + i as usize * RECORD) as *mut Record<S::Frame>) }
    }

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

    fn range(&mut self, bits: u8) -> Option<usize> {
        if let Some(from) = (bits as usize..self.ranges.len()).find(|b| self.ranges[*b] != 0) {
            let i = self.ranges[from];
            self.unlist_range(i, from as u8);
            self.rec(i).kind = Kind::None;
            let at = self.at(i);
            for half in (bits..from as u8).rev() {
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
        let r = unsafe { &*((self.base + i as usize * RECORD) as *const Record<S::Frame>) };
        r.kind == Kind::Range && r.order == bits
    }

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

    fn chunk(&mut self, order: usize) -> bool {
        let grown = CHUNK_MIN_BITS + (self.chunks / 4).min((CHUNK_MAX_BITS - CHUNK_MIN_BITS) as u32) as u8;
        let least = CHUNK_MIN_BITS + order as u8;
        let sizes = least..=grown.max(least);
        sizes.clone().rev().any(|bits| self.chunk_of(bits)) || (self.drop_kept() && sizes.rev().any(|bits| self.chunk_of(bits)))
    }

    fn chunk_of(&mut self, bits: u8) -> bool {
        let Some(at) = self.range(bits) else { return false };
        let first = self.index(at);
        let units = 1u32 << (bits as u32 - UNIT_BITS);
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

    fn blocks(&mut self, units: u32) -> Option<u32> {
        let order = units.next_power_of_two().trailing_zeros() as usize;
        let first = self.block(order)?;
        self.rec(first).units = units;
        let (mut i, mut left) = (first, units);
        for half in (0..order).rev() {
            if left == 2 << half {
                break;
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
        if order == chunk_order && (self.spare != 0 || self.borrowed(i, 1)) {
            return self.give_chunk(i, order);
        }
        if order == chunk_order {
            self.spare = i;
        }
        self.give_block(i, order);
    }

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

    fn give_chunk(&mut self, i: u32, order: usize) {
        self.chunks = self.chunks.saturating_sub(1);
        let units = 1u32 << order;
        self.held -= units;
        let frame = unsafe { self.rec(i).frame.assume_init_read() };
        for u in i..i + units {
            let r = self.rec(u);
            r.kind = Kind::None;
            r.chunk_bits = 0;
        }
        unsafe { self.src.unmap(frame) };
        let at = self.at(i);
        self.give_range(at, order as u8 + CHUNK_MIN_BITS);
    }

    fn piece_unit(&mut self, class: usize) -> Option<u32> {
        if self.partial[class] != 0 {
            return Some(self.partial[class]);
        }
        let size = class_size(class);
        let u = self.block(0)?;
        let base = self.at(u);
        let mut head = 0;
        for at in (0..UNIT / size).rev().map(|k| k * size) {
            let p = (base + at) as *mut usize;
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

    fn piece_of(&mut self, i: u32, class: usize) -> usize {
        let r = self.rec(i);
        let p = r.head;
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

    fn pieces(&mut self, class: usize, count: u16, to: &mut Stock) {
        for _ in 0..count {
            let Some(i) = self.piece_unit(class) else { return };
            to.push(self.piece_of(i, class));
        }
    }

    unsafe fn unpiece(&mut self, p: *mut u8, class: usize) {
        let size = class_size(class);
        let i = self.index(p as usize);
        let (free, head) = {
            let r = self.rec(i);
            debug_assert!(r.kind == Kind::Pieces && r.class as usize == class);
            (r.free, r.head)
        };
        unsafe { (p as *mut usize).write(head) };
        let r = self.rec(i);
        r.head = p as usize;
        r.free = free + 1;
        if free == 0 {
            self.push(List::Partial(class), i);
        } else if (free + 1) as usize == UNIT / size {
            let only = self.partial[class] == i && self.rec(i).next == 0;
            if !only || self.frees_chunk(i) {
                self.unlink(List::Partial(class), i);
                self.rec(i).kind = Kind::Block;
                self.tag(i, None);
                self.unblock(i, 0);
            }
        }
    }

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
            return null_mut();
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
                unsafe { self.unmap_frames(i, from, done) };
                return false;
            }
        }
        self.held += to - from;
        true
    }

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

    fn borrowed(&mut self, i: u32, units: u32) -> bool {
        let mut done = 0;
        while done < units {
            let r = self.rec(i + done);
            let (bits, frame) = (r.chunk_bits, core::ptr::from_ref(&r.frame));
            if self.src.borrowed(unsafe { (*frame).assume_init_ref() }) {
                return true;
            }
            done += 1 << (bits as u32 - UNIT_BITS);
        }
        false
    }

    fn keep(&mut self, i: u32) {
        let r = self.rec(i);
        let units = r.units;
        r.kind = Kind::Kept;
        self.kept_units += units;
        self.push(List::Kept, i);
        if self.borrowed(i, units) {
            self.drop_large(i);
            return;
        }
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

    fn drop_large(&mut self, i: u32) -> u32 {
        self.unlink(List::Kept, i);
        let r = self.rec(i);
        r.kind = Kind::None;
        let (units, bits) = (r.units, r.order);
        self.kept_units -= units;
        self.held -= units;
        unsafe { self.unmap_frames(i, 0, units) };
        self.give_range(self.at(i), bits);
        units
    }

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

    unsafe fn unmap_frames(&mut self, i: u32, from: u32, to: u32) {
        let mut done = from;
        while done < to {
            let r = self.rec(i + done);
            let bits = core::mem::take(&mut r.chunk_bits);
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
            Size::Large { units, bits } if room > 0 && self.next + (1 << (bits + room)) < self.end - (1 << (self.bits - 1)) => {
                match self.large(units, bits + room, units << room) {
                    (p, _) if p.is_null() => self.large(units, bits, units),
                    given => given,
                }
            }
            Size::Large { units, bits } => self.large(units, bits, units + units / 4),
            Size::TooLarge => (null_mut(), false),
        }
    }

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
            Kind::Pieces => unsafe { self.unpiece(p, class as usize) },
            Kind::Block => self.unblocks(i),
            Kind::Large => self.keep(i),
            Kind::None | Kind::Free | Kind::Kept | Kind::Range => {}
        }
    }

    pub(crate) unsafe fn dealloc(&mut self, p: *mut u8, layout: Layout) {
        match size(layout) {
            Size::Class(c) => unsafe { self.unpiece(p, c) },
            _ => unsafe { self.dealloc_unsized(p) },
        }
    }
}

fn tag_of<'a>(base: usize, i: u32) -> &'a AtomicU8 {
    unsafe { &*((base + i as usize * RECORD + TAG_AT) as *const AtomicU8) }
}

fn class_of(base: usize, bits: u8, p: usize) -> Option<usize> {
    let data = ((1usize << (bits as u32 - UNIT_BITS)) * RECORD).next_multiple_of(1 << CHUNK_MAX_BITS);
    let at = p.wrapping_sub(base);
    if base == 0 || at < data || at >= 1 << bits {
        return None;
    }
    (tag_of(base, (at >> UNIT_BITS) as u32).load(Ordering::Relaxed) as usize).checked_sub(1)
}

#[derive(Clone, Copy)]
enum List {
    Free(usize),
    Partial(usize),
    Kept,
}

enum Size {
    Class(usize),
    Units(u32),
    Large { units: u32, bits: u8 },
    TooLarge,
}

const BLOCKS_MAX_BITS: u8 = UNIT_BITS as u8 + 1;

const FRAMES: u32 = 4;

fn class_size(class: usize) -> usize {
    if class < POWERS { 1 << (class as u32 + MIN_SHIFT) } else { BETWEEN[class - POWERS] }
}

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

static MAPPING: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "silica")]
fn give_way() -> bool {
    MAPPING.load(Ordering::Relaxed) != crate::sys::block::thread_pointer() && crate::HEAP.trim() > 0
}

pub(crate) struct System;

fn place(at: usize, frame: impl FnOnce() -> Result<crate::mem::Object, crate::sys::Error>) -> Option<crate::mem::Object> {
    use crate::sys;
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            MAPPING.store(0, Ordering::Relaxed);
        }
    }
    MAPPING.store(sys::block::thread_pointer(), Ordering::Relaxed);
    let _done = Done;
    let frame = frame().ok()?;
    if crate::mem::map_growing(frame.cap(), at, sys::Rights(sys::Rights::READ.0 | sys::Rights::WRITE.0)).is_err() {
        unsafe { frame.destroy() };
        return None;
    }
    Some(frame)
}

impl Source for System {
    type Frame = crate::mem::Object;

    fn window(&mut self, bits: u8) -> Option<usize> {
        #[cfg(target_os = "silica")]
        crate::mem::SPARE.with(|spare| *spare = Some(give_way));
        crate::mem::reserve(1 << bits, 1 << CHUNK_MAX_BITS)
    }

    fn available(&self) -> u64 {
        crate::mem::unused_or_lent()
    }

    fn kept(&mut self, bytes: u64) {
        crate::mem::kept(bytes);
    }

    fn map(&mut self, at: usize, bits: u8) -> Option<crate::mem::Object> {
        place(at, || crate::mem::Object::frame(bits))
    }

    fn map_own(&mut self, at: usize, bits: u8) -> Option<crate::mem::Object> {
        place(at, || crate::mem::Object::new(crate::sys::ObjectType::Frame, bits))
    }

    fn borrowed(&self, frame: &crate::mem::Object) -> bool {
        frame.borrowed()
    }

    unsafe fn unmap(&mut self, frame: crate::mem::Object) {
        unsafe { frame.destroy() }
    }
}

#[allow(private_interfaces, private_bounds)]
pub struct Heap<S: Source = System> {
    core: Lock<Core<S>>,
    base: AtomicUsize,
    bits: u8,
}

impl Heap {
    pub const fn new() -> Heap {
        Heap::over(System, WINDOW_BITS)
    }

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

    pub(crate) fn trim(&self) -> u64 {
        self.with(|c| c.trim())
    }

    fn class_of(&self, p: *const u8) -> Option<usize> {
        class_of(self.base.load(Ordering::Relaxed), self.bits, p as usize)
    }

    pub(crate) fn usable_size(&self, p: *const u8) -> usize {
        match self.class_of(p) {
            Some(class) => class_size(class),
            None => self.with(|c| c.usable_size(p)),
        }
    }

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

    pub(crate) fn alloc_zeroed_from(&self, cache: &mut Cache, layout: Layout) -> *mut u8 {
        let (p, zero) = match size(layout) {
            Size::Large { .. } => self.with(|c| c.request(layout, 0)),
            _ => (self.alloc_from(cache, layout), false),
        };
        if !p.is_null() && !zero {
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

    #[cold]
    #[inline(never)]
    fn short(&self, cache: &mut Cache, layout: Layout) -> *mut u8 {
        self.with(|c| {
            cache.flush(c);
            c.trim();
            c.alloc(layout)
        })
    }

    #[inline]
    pub(crate) unsafe fn free_to(&self, cache: &mut Cache, p: *mut u8) {
        match self.class_of(p) {
            Some(class @ 0..CACHED) => {
                if unsafe { cache.keep(p as usize, class) } {
                    self.spill(cache, class);
                }
            }
            _ => unsafe { self.dealloc_unsized(p) },
        }
    }

    fn grow(&self, p: *mut u8, layout: Layout) -> bool {
        matches!(size(layout), Size::Large { units, .. } if self.with(|c| c.grow(p as usize, units)))
    }

    fn alloc_growing(&self, layout: Layout) -> *mut u8 {
        self.with(|c| c.request(layout, ROOM)).0
    }

    pub(crate) unsafe fn realloc_from(&self, cache: &mut Cache, p: *mut u8, layout: Layout) -> *mut u8 {
        let has = self.usable_size(p);
        if has == 0 {
            return null_mut();
        }
        if layout.size() <= has && (has <= 64 || layout.size() > has / 2) {
            return p;
        }
        let grows = layout.size() > has && matches!(size(layout), Size::Large { .. });
        if grows && self.grow(p, layout) {
            return p;
        }
        let new = if grows { self.alloc_growing(layout) } else { self.alloc_from(cache, layout) };
        if !new.is_null() {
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

    pub(crate) fn flush(&self, cache: &mut Cache) {
        self.with(|c| cache.flush(c));
    }

    pub(crate) unsafe fn dealloc_unsized(&self, p: *mut u8) {
        self.with(|c| unsafe { c.dealloc_unsized(p) })
    }
}

impl Default for Heap {
    fn default() -> Heap {
        Heap::new()
    }
}

#[allow(private_bounds)]
unsafe impl<S: Source> GlobalAlloc for Heap<S> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with(|c| c.alloc(layout))
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        self.with(|c| unsafe { c.dealloc(p, layout) })
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let (p, zero) = self.with(|c| c.request(layout, 0));
        if !p.is_null() && !zero {
            unsafe { p.write_bytes(0, layout.size()) };
        }
        p
    }
}

#[cfg(test)]
mod tests;
