use super::{Core, Source, class_size};

pub(super) const CACHED: usize = 10;
const MOST: usize = 64 << 10;
const LEAST: u16 = 4;

#[derive(Clone, Copy, Debug)]
pub(super) struct Stock {
    pub(super) first: usize,
    pub(super) count: u16,
    room: u16,
}

impl Stock {
    pub(super) fn push(&mut self, p: usize) {
        unsafe { (p as *mut usize).write(self.first) };
        self.first = p;
        self.count += 1;
    }

    pub(super) fn pop(&mut self) -> Option<usize> {
        let p = self.first;
        if p == 0 {
            return None;
        }
        self.first = unsafe { (p as *const usize).read() };
        self.count -= 1;
        Some(p)
    }

    fn widen(&mut self, size: usize) {
        self.room = (self.room * 2).min((MOST / size) as u16);
    }
}

#[derive(Debug)]
pub struct Cache([Stock; CACHED]);

impl Cache {
    pub const fn new() -> Cache {
        Cache([Stock { first: 0, count: 0, room: LEAST }; CACHED])
    }

    #[inline]
    pub(super) fn take(&mut self, class: usize) -> Option<usize> {
        self.0[class].pop()
    }

    #[inline]
    pub(super) unsafe fn keep(&mut self, p: usize, class: usize) -> bool {
        let stock = &mut self.0[class];
        stock.push(p);
        stock.count > stock.room
    }

    pub(super) fn refill<S: Source>(&mut self, heap: &mut Core<S>, class: usize) -> Option<usize> {
        let stock = &mut self.0[class];
        stock.widen(class_size(class));
        heap.pieces(class, stock.room / 2, stock);
        stock.pop()
    }

    pub(super) fn spill<S: Source>(&mut self, heap: &mut Core<S>, class: usize) {
        let stock = &mut self.0[class];
        for _ in 0..stock.count / 2 {
            if let Some(p) = stock.pop() {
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

    pub(super) fn flush<S: Source>(&mut self, heap: &mut Core<S>) {
        for (class, stock) in self.0.iter_mut().enumerate() {
            while let Some(p) = stock.pop() {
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
