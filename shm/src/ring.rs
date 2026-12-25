use crate::mmio::Mmio;
use core::sync::atomic::{AtomicU32, Ordering};

pub const HEADER: usize = 64;
const TAIL: usize = 0;
const SLEEPING: usize = 4;
const HEAD: usize = 32;

pub const fn size(capacity: u32, n: usize) -> usize {
    HEADER + capacity as usize * n
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

#[derive(Debug)]
struct Shared {
    region: Mmio,
    base: usize,
    mask: u32,
}

impl Shared {
    fn new<const N: usize>(region: Mmio, capacity: u32) -> Option<Shared> {
        let fits = capacity.is_power_of_two()
            && N != 0
            && N.is_multiple_of(8)
            && region.addr().is_multiple_of(8)
            && region.len() >= size(capacity, N);
        fits.then(|| Shared { region, base: region.addr(), mask: capacity - 1 })
    }

    fn word(&self, offset: usize) -> &AtomicU32 {
        debug_assert!(offset.is_multiple_of(4) && offset < HEADER);
        #[allow(unsafe_code)]
        unsafe {
            AtomicU32::from_ptr((self.base + offset) as *mut u32)
        }
    }

    fn slot<const N: usize>(&self, index: u32) -> usize {
        HEADER + (index & self.mask) as usize * N
    }
}

#[derive(Debug)]
pub struct Producer<const N: usize> {
    ring: Shared,
    tail: u32,
}

impl<const N: usize> Producer<N> {
    pub fn new(region: Mmio, capacity: u32) -> Option<Producer<N>> {
        let ring = Shared::new::<N>(region, capacity)?;
        let tail = ring.word(TAIL).load(Ordering::Relaxed);
        Some(Producer { ring, tail })
    }

    pub fn room(&self) -> u32 {
        let used = self.tail.wrapping_sub(self.ring.word(HEAD).load(Ordering::Acquire));
        (self.ring.mask + 1).saturating_sub(used.min(self.ring.mask + 1))
    }

    pub fn push(&mut self, record: &[u8; N]) -> Result<(), Full> {
        if self.room() == 0 {
            return Err(Full);
        }
        let at = self.ring.slot::<N>(self.tail);
        for (i, word) in record.as_chunks::<8>().0.iter().enumerate() {
            self.ring.region.write64(at + i * 8, u64::from_le_bytes(*word));
        }
        self.tail = self.tail.wrapping_add(1);
        self.ring.word(TAIL).store(self.tail, Ordering::Release);
        Ok(())
    }

    pub fn wake_needed(&self) -> bool {
        self.ring.word(SLEEPING).swap(0, Ordering::SeqCst) != 0
    }
}

#[derive(Debug)]
pub struct Consumer<const N: usize> {
    ring: Shared,
    head: u32,
}

impl<const N: usize> Consumer<N> {
    pub fn new(region: Mmio, capacity: u32) -> Option<Consumer<N>> {
        let ring = Shared::new::<N>(region, capacity)?;
        let head = ring.word(HEAD).load(Ordering::Relaxed);
        Some(Consumer { ring, head })
    }

    fn waiting(&self) -> Result<u32, Broken> {
        let n = self.ring.word(TAIL).load(Ordering::Acquire).wrapping_sub(self.head);
        if n > self.ring.mask + 1 { Err(Broken) } else { Ok(n) }
    }

    pub fn waiting_now(&self) -> u32 {
        self.waiting().unwrap_or(self.ring.mask + 1)
    }

    pub fn pop(&mut self) -> Result<Option<[u8; N]>, Broken> {
        if self.waiting()? == 0 {
            return Ok(None);
        }
        let at = self.ring.slot::<N>(self.head);
        let mut record = [0u8; N];
        for (i, word) in record.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *word = self.ring.region.read64(at + i * 8).to_le_bytes();
        }
        self.head = self.head.wrapping_add(1);
        self.ring.word(HEAD).store(self.head, Ordering::Release);
        Ok(Some(record))
    }

    pub fn skip(&mut self) {
        self.head = self.ring.word(TAIL).load(Ordering::Acquire);
        self.ring.word(HEAD).store(self.head, Ordering::Release);
    }

    pub fn arm_wakeup(&mut self) -> Result<u32, Broken> {
        self.ring.word(SLEEPING).store(1, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        self.waiting()
    }

    pub fn sleep(&mut self) -> bool {
        if self.arm_wakeup() != Ok(0) {
            self.ring.word(SLEEPING).store(0, Ordering::SeqCst);
            return false;
        }
        true
    }
}

pub const STREAM_HEADER: usize = 64;
const STREAM_TAIL: usize = 0;
const STREAM_SLEEPING: usize = 4;
const STREAM_CLOSED: usize = 8;
const STREAM_REASON: usize = 12;
const STREAM_HEAD: usize = 32;
const STREAM_WANTS_ROOM: usize = 36;

#[derive(Debug)]
struct StreamShared {
    header: Shared,
    data: Mmio,
    capacity: u32,
}

impl StreamShared {
    fn new(header: Mmio, data: Mmio) -> Option<StreamShared> {
        let capacity = u32::try_from(data.len()).ok().filter(|c| *c >= 8 && *c <= 1 << 30)?;
        let aligned = header.addr().is_multiple_of(8) && header.len() >= STREAM_HEADER;
        aligned.then(|| StreamShared { header: Shared { region: header, base: header.addr(), mask: 0 }, data, capacity })
    }

    fn word(&self, offset: usize) -> &AtomicU32 {
        self.header.word(offset)
    }

    fn between(&self, head: u32, tail: u32) -> Result<u32, Broken> {
        let wrap = 2 * self.capacity;
        if head >= wrap || tail >= wrap {
            return Err(Broken);
        }
        let n = if tail >= head { tail - head } else { tail + wrap - head };
        if n > self.capacity { Err(Broken) } else { Ok(n) }
    }

    fn advance(&self, at: u32, n: usize) -> u32 {
        let next = at as u64 + n as u64;
        (next % (2 * self.capacity as u64)) as u32
    }

    fn copy_out(&self, at: u32, out: &mut [u8]) {
        let start = (at % self.capacity) as usize;
        let first = out.len().min(self.capacity as usize - start);
        self.data.read_bytes(start, &mut out[..first]);
        self.data.read_bytes(0, &mut out[first..]);
    }

    fn copy_in(&self, at: u32, bytes: &[u8]) {
        let start = (at % self.capacity) as usize;
        let first = bytes.len().min(self.capacity as usize - start);
        self.data.write_bytes(start, &bytes[..first]);
        self.data.write_bytes(0, &bytes[first..]);
    }
}

#[derive(Debug)]
pub struct StreamProducer {
    s: StreamShared,
    tail: u32,
}

impl StreamProducer {
    pub fn new(header: Mmio, data: Mmio) -> Option<StreamProducer> {
        let s = StreamShared::new(header, data)?;
        let tail = s.word(STREAM_TAIL).load(Ordering::Relaxed);
        let tail = if tail < 2 * s.capacity { tail } else { 0 };
        Some(StreamProducer { s, tail })
    }

    pub fn room(&self) -> usize {
        let head = self.s.word(STREAM_HEAD).load(Ordering::Acquire);
        self.s.between(head, self.tail).map_or(0, |used| (self.s.capacity - used) as usize)
    }

    pub fn unread(&self) -> usize {
        self.s.capacity as usize - self.room()
    }

    pub fn write(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(self.room());
        if n == 0 {
            return 0;
        }
        self.s.copy_in(self.tail, &bytes[..n]);
        self.tail = self.s.advance(self.tail, n);
        self.s.word(STREAM_TAIL).store(self.tail, Ordering::Release);
        n
    }

    pub fn close(&mut self, reason: u32) {
        self.s.word(STREAM_REASON).store(reason, Ordering::Relaxed);
        self.s.word(STREAM_CLOSED).store(1, Ordering::Release);
    }

    pub fn wake_needed(&self) -> bool {
        self.s.word(STREAM_SLEEPING).swap(0, Ordering::SeqCst) != 0
    }

    pub fn awaited(&self) -> bool {
        self.s.word(STREAM_SLEEPING).load(Ordering::SeqCst) != 0
    }

    pub fn sleep_for_room(&mut self) -> bool {
        self.s.word(STREAM_WANTS_ROOM).store(1, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.room() != 0 {
            self.s.word(STREAM_WANTS_ROOM).store(0, Ordering::SeqCst);
            return false;
        }
        true
    }
}

#[derive(Debug)]
pub struct StreamConsumer {
    s: StreamShared,
    head: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Bytes(usize),
    Empty,
    Closed(u32),
}

impl StreamConsumer {
    pub fn new(header: Mmio, data: Mmio) -> Option<StreamConsumer> {
        let s = StreamShared::new(header, data)?;
        let head = s.word(STREAM_HEAD).load(Ordering::Relaxed);
        let head = if head < 2 * s.capacity { head } else { 0 };
        Some(StreamConsumer { s, head })
    }

    pub fn capacity(&self) -> usize {
        self.s.capacity as usize
    }

    pub fn available(&self) -> Result<usize, Broken> {
        let tail = self.s.word(STREAM_TAIL).load(Ordering::Acquire);
        self.s.between(self.head, tail).map(|n| n as usize)
    }

    pub fn read(&mut self, out: &mut [u8]) -> Result<Read, Broken> {
        let closed = self.s.word(STREAM_CLOSED).load(Ordering::Acquire) != 0;
        let n = self.available()?.min(out.len());
        if n == 0 {
            return Ok(if closed && !out.is_empty() {
                Read::Closed(self.s.word(STREAM_REASON).load(Ordering::Relaxed))
            } else {
                Read::Empty
            });
        }
        self.s.copy_out(self.head, &mut out[..n]);
        self.head = self.s.advance(self.head, n);
        self.s.word(STREAM_HEAD).store(self.head, Ordering::Release);
        Ok(Read::Bytes(n))
    }

    pub fn room_needed(&self) -> bool {
        self.s.word(STREAM_WANTS_ROOM).swap(0, Ordering::SeqCst) != 0
    }

    pub fn ended(&self) -> Option<u32> {
        (self.s.word(STREAM_CLOSED).load(Ordering::Acquire) != 0).then(|| self.s.word(STREAM_REASON).load(Ordering::Relaxed))
    }

    pub fn sleep(&mut self) -> bool {
        self.s.word(STREAM_SLEEPING).store(1, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        let closed = self.s.word(STREAM_CLOSED).load(Ordering::Acquire) != 0;
        if self.available() != Ok(0) || closed {
            self.s.word(STREAM_SLEEPING).store(0, Ordering::SeqCst);
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn region(bytes: usize) -> Mmio {
        let words: &'static mut [u64] = Vec::leak(std::vec![0u64; bytes.div_ceil(8)]);
        #[allow(unsafe_code)]
        unsafe {
            Mmio::new(words.as_mut_ptr() as usize, bytes)
        }
    }

    #[test]
    fn records_come_out_in_order_and_the_ring_fills_and_empties() {
        let r = region(size(4, 16));
        let (mut p, mut c) = (Producer::<16>::new(r, 4).unwrap(), Consumer::<16>::new(r, 4).unwrap());
        assert_eq!(c.pop(), Ok(None));
        for round in 0..10u64 {
            for i in 0..4 {
                let mut rec = [0u8; 16];
                rec[..8].copy_from_slice(&(round * 4 + i).to_le_bytes());
                rec[8..].copy_from_slice(&(!i).to_le_bytes());
                assert_eq!(p.push(&rec), Ok(()));
            }
            assert_eq!((p.room(), p.push(&[0; 16])), (0, Err(Full)));
            for i in 0..4 {
                let rec = c.pop().unwrap().unwrap();
                assert_eq!(u64::from_le_bytes(rec[..8].try_into().unwrap()), round * 4 + i);
                assert_eq!(u64::from_le_bytes(rec[8..].try_into().unwrap()), !i);
            }
            assert_eq!((c.pop(), p.room()), (Ok(None), 4));
        }
    }

    #[test]
    fn sizes_that_do_not_fit_are_refused() {
        assert!(Producer::<16>::new(region(size(4, 16) - 1), 4).is_none());
        assert!(Producer::<16>::new(region(size(4, 16)), 3).is_none());
        assert!(Consumer::<12>::new(region(4096), 4).is_none());
    }

    #[test]
    fn a_sleeping_consumer_is_woken_once_and_a_late_record_stops_the_sleep() {
        let r = region(size(4, 8));
        let (mut p, mut c) = (Producer::<8>::new(r, 4).unwrap(), Consumer::<8>::new(r, 4).unwrap());
        p.push(&[1; 8]).unwrap();
        assert!(!p.wake_needed(), "nobody sleeps: no signal");
        assert!(!c.sleep(), "a record is there: do not sleep");
        assert_eq!(c.pop(), Ok(Some([1; 8])));
        assert!(c.sleep());
        p.push(&[2; 8]).unwrap();
        assert!(p.wake_needed());
        assert!(!p.wake_needed(), "told once");
    }

    #[test]
    fn subscribing_with_a_backlog_keeps_the_next_wakeup_and_both_records() {
        let r = region(size(4, 8));
        let (mut p, mut c) = (Producer::<8>::new(r, 4).unwrap(), Consumer::<8>::new(r, 4).unwrap());
        p.push(&[1; 8]).unwrap();
        assert!(!p.wake_needed());
        assert_eq!(c.arm_wakeup(), Ok(1));
        p.push(&[2; 8]).unwrap();
        assert!(p.wake_needed());
        assert!(!p.wake_needed());
        assert_eq!(c.pop(), Ok(Some([1; 8])));
        assert_eq!(c.pop(), Ok(Some([2; 8])));
        assert_eq!(c.arm_wakeup(), Ok(0));
        p.push(&[3; 8]).unwrap();
        assert!(p.wake_needed());
    }

    #[test]
    fn a_peer_that_lies_about_its_index_gets_nowhere() {
        let r = region(size(4, 8));
        let (mut p, mut c) = (Producer::<8>::new(r, 4).unwrap(), Consumer::<8>::new(r, 4).unwrap());
        r.write32(TAIL, 9);
        assert_eq!(c.pop(), Err(Broken));
        assert!(!c.sleep(), "a broken ring is not slept on");
        r.write32(TAIL, 0);
        r.write32(HEAD, 100);
        assert_eq!(p.room(), 0);
        assert_eq!(p.push(&[0; 8]), Err(Full));
    }

    #[test]
    fn a_producer_and_a_consumer_on_two_threads_lose_nothing() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Condvar, Mutex};
        const COUNT: u64 = if cfg!(miri) { 2_000 } else { 1_000_000 };
        let r = region(size(64, 8));
        let (mut p, mut c) = (Producer::<8>::new(r, 64).unwrap(), Consumer::<8>::new(r, 64).unwrap());
        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let done = Arc::new(AtomicBool::new(false));
        let (s2, d2) = (signal.clone(), done.clone());
        let consumer = std::thread::spawn(move || {
            let mut next = 0u64;
            while next < COUNT {
                match c.pop().unwrap() {
                    Some(rec) => {
                        assert_eq!(u64::from_le_bytes(rec), next);
                        next += 1;
                    }
                    None if c.sleep() => {
                        let mut woken = s2.0.lock().unwrap();
                        while !*woken {
                            woken = s2.1.wait(woken).unwrap();
                        }
                        *woken = false;
                    }
                    None => {}
                }
            }
            d2.store(true, Ordering::Release);
        });
        for i in 0..COUNT {
            while p.push(&i.to_le_bytes()) == Err(Full) {
                std::thread::yield_now();
            }
            if p.wake_needed() {
                *signal.0.lock().unwrap() = true;
                signal.1.notify_one();
            }
        }
        consumer.join().unwrap();
        assert!(done.load(Ordering::Acquire));
    }

    #[test]
    fn a_stream_carries_bytes_across_its_wrap_and_says_how_it_ended() {
        let (h, d) = (region(STREAM_HEADER), region(16));
        let (mut p, mut c) = (StreamProducer::new(h, d).unwrap(), StreamConsumer::new(h, d).unwrap());
        let mut out = [0u8; 32];
        assert_eq!(c.read(&mut out), Ok(Read::Empty));
        let mut sent = 0u8;
        let mut got = 0u8;
        for round in 0..20 {
            let chunk: std::vec::Vec<u8> = (0..(round % 7 + 3)).map(|i| sent.wrapping_add(i)).collect();
            let n = p.write(&chunk);
            sent = sent.wrapping_add(n as u8);
            let Ok(Read::Bytes(k)) = c.read(&mut out[..5]) else { panic!("bytes were written") };
            for b in &out[..k] {
                assert_eq!(*b, got);
                got = got.wrapping_add(1);
            }
        }
        while let Ok(Read::Bytes(k)) = c.read(&mut out) {
            for b in &out[..k] {
                assert_eq!(*b, got);
                got = got.wrapping_add(1);
            }
        }
        assert_eq!(got, sent);
        assert_eq!(p.write(&[0; 40]), 16, "an empty stream takes its capacity");
        assert_eq!(p.write(&[0; 1]), 0, "a full one nothing");
        p.close(7);
        assert_eq!(c.read(&mut out), Ok(Read::Bytes(16)), "the bytes before the end first");
        assert_eq!(c.read(&mut out), Ok(Read::Closed(7)));
    }

    #[test]
    fn a_full_stream_wakes_its_producer_when_room_appears() {
        let (h, d) = (region(STREAM_HEADER), region(8));
        let (mut p, mut c) = (StreamProducer::new(h, d).unwrap(), StreamConsumer::new(h, d).unwrap());
        assert_eq!(p.write(&[1; 8]), 8);
        assert_eq!(p.write(&[1]), 0);
        assert!(p.sleep_for_room());
        let mut out = [0u8; 3];
        assert_eq!(c.read(&mut out), Ok(Read::Bytes(3)));
        assert!(c.room_needed());
        assert!(!c.room_needed(), "told once");
        assert!(!p.sleep_for_room(), "room is there: do not sleep");
        assert!(!c.sleep(), "bytes are there: do not sleep");
    }

    #[test]
    fn a_stream_peer_that_lies_about_its_index_gets_nowhere() {
        let (h, d) = (region(STREAM_HEADER), region(8));
        let (mut p, mut c) = (StreamProducer::new(h, d).unwrap(), StreamConsumer::new(h, d).unwrap());
        h.write32(STREAM_TAIL, 9);
        assert_eq!(c.read(&mut [0; 4]), Err(Broken));
        assert!(!c.sleep(), "a broken stream is not slept on");
        h.write32(STREAM_TAIL, 16);
        assert_eq!(c.available(), Err(Broken));
        h.write32(STREAM_TAIL, 0);
        h.write32(STREAM_HEAD, 100);
        assert_eq!((p.room(), p.write(&[0; 4])), (0, 0));
        assert!(StreamProducer::new(region(STREAM_HEADER - 8), region(8)).is_none());
        assert!(StreamConsumer::new(region(STREAM_HEADER), region(4)).is_none());
    }

    #[test]
    fn a_stream_between_two_threads_loses_nothing() {
        use std::sync::{Arc, Condvar, Mutex};
        const TOTAL: usize = if cfg!(miri) { 20_000 } else { 16 << 20 };
        let (h, d) = (region(STREAM_HEADER), region(4000));
        let (mut p, mut c) = (StreamProducer::new(h, d).unwrap(), StreamConsumer::new(h, d).unwrap());
        type Note = Arc<(Mutex<bool>, Condvar)>;
        let wait = |n: &Note| {
            let mut s = n.0.lock().unwrap();
            while !*s {
                let (g, t) = n.1.wait_timeout(s, std::time::Duration::from_secs(10)).unwrap();
                assert!(!t.timed_out(), "a side slept 10 s: its wake-up was lost (or the other side died)");
                s = g;
            }
            *s = false;
        };
        let signal = |n: &Note| {
            *n.0.lock().unwrap() = true;
            n.1.notify_one();
        };
        let (data, room): (Note, Note) = (Arc::default(), Arc::default());
        let (d2, r2) = (data.clone(), room.clone());
        let consumer = std::thread::spawn(move || {
            let mut next = 0usize;
            let mut out = std::vec![0u8; 3006];
            let mut size = 1;
            loop {
                size = size % 2999 + 7;
                match c.read(&mut out[..size]).unwrap() {
                    Read::Bytes(k) => {
                        for b in &out[..k] {
                            assert_eq!(*b, (next % 251) as u8);
                            next += 1;
                        }
                        if c.room_needed() {
                            signal(&r2);
                        }
                    }
                    Read::Closed(reason) => {
                        assert_eq!((reason, next), (0, TOTAL));
                        return;
                    }
                    Read::Empty if c.sleep() => wait(&d2),
                    Read::Empty => {}
                }
            }
        });
        let bytes: std::vec::Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        let (mut at, mut size) = (0, 1);
        while at < TOTAL {
            size = size % 4999 + 13;
            let n = p.write(&bytes[at..(at + size).min(TOTAL)]);
            at += n;
            if p.wake_needed() {
                signal(&data);
            }
            if n == 0 && p.sleep_for_room() {
                wait(&room);
            }
        }
        p.close(0);
        if p.wake_needed() {
            signal(&data);
        }
        consumer.join().unwrap();
    }

    #[test]
    fn misaligned_region_is_rejected() {
        let len = size(4, 16);
        let base = region(len + 16);
        assert!(base.part(usize::MAX, 0).is_none());
        for off in 1..8 {
            let sub = base.part(off, len).unwrap();
            assert!(Producer::<16>::new(sub, 4).is_none(), "offset {off} must be rejected");
            assert!(Consumer::<16>::new(sub, 4).is_none(), "offset {off} must be rejected");
        }
        let aligned = base.part(8, len).unwrap();
        assert!(Producer::<16>::new(aligned, 4).is_some());
        assert!(Consumer::<16>::new(aligned, 4).is_some());
    }
}
