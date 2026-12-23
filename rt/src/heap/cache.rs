//! A thread's own free pieces.
//!
//! The heap has one lock, which every request of a program with one thread
//! takes in a few instructions. Threads that allocate at once took turns on
//! it: four of them together did a fifth of the work of one alone. So a
//! runtime whose programs have threads gives each a [`Cache`]: pieces of the
//! small classes, taken from the heap and given back to it many at a time.
//! What a thread frees, whoever allocated it, is kept for that thread's own
//! next request, still in its processor's cache.
//!
//! A cache starts with room for a few pieces of a class, doubled whenever it
//! goes to the heap for that class, up to [`MOST`] bytes: a thread that asks
//! for little keeps little. Everything in it goes back when the thread ends
//! ([`Cache::flush`]) or the program runs out of memory.

use super::{Core, Source, class_size};

/// Classes a cache keeps: 16 bytes to 8 KiB. Larger pieces are few to a unit
/// and cost more to use than to ask for.
pub(super) const CACHED: usize = 10;
/// Bytes of one class a cache keeps at most.
const MOST: usize = 64 << 10;
/// Pieces of one class it keeps at first.
const LEAST: u16 = 4;

/// Free pieces of one class, each holding the address of the next.
#[derive(Clone, Copy, Debug)]
pub(super) struct Stock {
    pub(super) first: usize,
    pub(super) count: u16,
    /// Pieces kept at most, now.
    room: u16,
}

impl Stock {
    pub(super) fn push(&mut self, p: usize) {
        // SAFETY: a free piece of the heap's, this list's alone, large enough
        // and aligned for an address.
        unsafe { (p as *mut usize).write(self.first) };
        self.first = p;
        self.count += 1;
    }

    pub(super) fn pop(&mut self) -> Option<usize> {
        let p = self.first;
        if p == 0 {
            return None;
        }
        // SAFETY: a piece on this list holds the address of the next.
        self.first = unsafe { (p as *const usize).read() };
        self.count -= 1;
        Some(p)
    }

    /// Room for twice as many, up to the most for pieces of `size` bytes.
    fn widen(&mut self, size: usize) {
        self.room = (self.room * 2).min((MOST / size) as u16);
    }
}

/// See the module's description.
#[derive(Debug)]
pub struct Cache([Stock; CACHED]);

impl Cache {
    /// An empty one.
    pub const fn new() -> Cache {
        Cache([Stock { first: 0, count: 0, room: LEAST }; CACHED])
    }

    /// A piece of `class`, if one is here.
    #[inline]
    pub(super) fn take(&mut self, class: usize) -> Option<usize> {
        self.0[class].pop()
    }

    /// Keep a piece of `class`. `true`: there are now more than there is room
    /// for, and [`Cache::spill`] is to be called.
    ///
    /// # Safety
    /// `p` is a piece of that class the heap handed out, which nothing uses.
    #[inline]
    pub(super) unsafe fn keep(&mut self, p: usize, class: usize) -> bool {
        let stock = &mut self.0[class];
        stock.push(p);
        stock.count > stock.room
    }

    /// Pieces of `class` from the heap: one to hand out, and more to keep.
    pub(super) fn refill<S: Source>(&mut self, heap: &mut Core<S>, class: usize) -> Option<usize> {
        let stock = &mut self.0[class];
        stock.widen(class_size(class));
        heap.pieces(class, stock.room / 2, stock);
        stock.pop()
    }

    /// Give half of the pieces of `class` back to the heap.
    pub(super) fn spill<S: Source>(&mut self, heap: &mut Core<S>, class: usize) {
        let stock = &mut self.0[class];
        for _ in 0..stock.count / 2 {
            if let Some(p) = stock.pop() {
                // SAFETY: the heap's piece of that class (`keep`), used by nothing.
                unsafe { heap.unpiece(p as *mut u8, class) };
            }
        }
        stock.widen(class_size(class));
    }

    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        self.0.iter().enumerate().map(|(class, stock)| usize::from(stock.count) * class_size(class)).sum()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.0.iter().all(|stock| stock.first == 0 && stock.count == 0)
    }

    /// Give everything back to the heap.
    pub(super) fn flush<S: Source>(&mut self, heap: &mut Core<S>) {
        for (class, stock) in self.0.iter_mut().enumerate() {
            while let Some(p) = stock.pop() {
                // SAFETY: as in `spill`.
                unsafe { heap.unpiece(p as *mut u8, class) };
            }
            stock.room = LEAST;
        }
    }
}

impl Default for Cache {
    fn default() -> Cache {
        Cache::new()
    }
}
