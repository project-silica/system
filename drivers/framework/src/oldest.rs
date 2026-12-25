use core::cell::RefCell;
use silica_rt::alloc::collections::VecDeque;

#[derive(Debug, Default)]
pub struct Oldest {
    order: RefCell<VecDeque<(u32, u64)>>,
}

impl Oldest {
    pub fn for_slots(slots: usize) -> Result<Oldest, silica_rt::sys::Error> {
        let mut order = VecDeque::new();
        order.try_reserve_exact(4 * slots.max(1) + 1).map_err(|_| silica_rt::sys::Error::NoMemory)?;
        Ok(Oldest { order: RefCell::new(order) })
    }

    pub fn started(&self, slot: u32, at: u64, slots: usize, live: impl Fn(u32, u64) -> bool) {
        let mut order = self.order.borrow_mut();
        if order.len() >= order.capacity() {
            order.retain(|&(s, t)| live(s, t));
        }
        if order.len() >= order.capacity() {
            debug_assert!(false, "more requests in flight than slots");
            return;
        }
        order.push_back((slot, at));
        if order.len() > 4 * slots.max(1) {
            order.retain(|&(s, t)| live(s, t));
        }
    }

    pub fn oldest(&self, live: impl Fn(u32, u64) -> bool) -> Option<u64> {
        let mut order = self.order.borrow_mut();
        while let Some(&(s, t)) = order.front() {
            if live(s, t) {
                return Some(t);
            }
            order.pop_front();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    #[test]
    fn the_oldest_in_flight_is_the_walk_s() {
        let slots = 64usize;
        let table: RefCell<Vec<Option<u64>>> = RefCell::new(std::vec![None; slots]);
        let o = Oldest::for_slots(slots).unwrap();
        let room = o.order.borrow().capacity();
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut now = 0u64;
        for step in 0..100_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            now += 1;
            let s = (x % slots as u64) as usize;
            let live = |s: u32, t: u64| table.borrow()[s as usize] == Some(t);
            if table.borrow()[s].is_none() {
                table.borrow_mut()[s] = Some(now);
                o.started(s as u32, now, slots, live);
            } else if s != 0 || step > 90_000 {
                table.borrow_mut()[s] = None;
            }
            let walk = table.borrow().iter().flatten().min().copied();
            assert_eq!(o.oldest(live), walk);
            assert!(o.order.borrow().len() <= 4 * slots + 1);
            assert_eq!(o.order.borrow().capacity(), room, "the room grew on a request");
        }
    }
}
