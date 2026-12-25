use crate::errno::*;
use crate::sync::Lock;
use crate::threads;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const PIPE_CAPACITY: usize = 16 * 1024;

pub struct PipeRing {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
    read_waiters: u32,
    write_waiters: u32,
}

impl PipeRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self { buf: vec![0u8; cap].into_boxed_slice(), head: 0, len: 0, readers: 1, writers: 1, read_waiters: 0, write_waiters: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    pub fn free_space(&self) -> usize {
        self.buf.len() - self.len
    }

    pub fn has_readers(&self) -> bool {
        self.readers > 0
    }

    pub fn has_writers(&self) -> bool {
        self.writers > 0
    }

    pub fn push(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.free_space());
        if n == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let tail = (self.head + self.len) % cap;
        let first = n.min(cap - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        let second = n - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&data[first..n]);
        }
        self.len += n;
        n
    }

    pub fn pop(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        if n == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = n.min(cap - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let second = n - first;
        if second > 0 {
            out[first..n].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + n) % cap;
        self.len -= n;
        n
    }

    pub fn close_reader(&mut self) -> bool {
        self.readers = self.readers.saturating_sub(1);
        self.readers == 0 && self.write_waiters > 0
    }

    pub fn close_writer(&mut self) -> bool {
        self.writers = self.writers.saturating_sub(1);
        self.writers == 0 && self.read_waiters > 0
    }
}

pub struct Pipe {
    state: Lock<PipeRing>,
    read_seq: AtomicU32,
    write_seq: AtomicU32,
}

impl Pipe {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self { state: Lock::new(PipeRing::new(capacity)), read_seq: AtomicU32::new(0), write_seq: AtomicU32::new(0) })
    }

    pub fn read(&self, out: &mut [u8]) -> Result<usize, i32> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let seq = {
                let mut s = self.state.lock();
                if !s.is_empty() {
                    let n = s.pop(out);
                    let wake = s.write_waiters > 0;
                    if wake {
                        self.write_seq.fetch_add(1, Ordering::Release);
                    }
                    drop(s);
                    if wake {
                        threads::futex_wake(self.write_seq.as_ptr() as usize, i32::MAX);
                    }
                    return Ok(n);
                }
                if !s.has_writers() {
                    return Ok(0);
                }
                s.read_waiters += 1;
                self.read_seq.load(Ordering::Acquire)
            };
            threads::futex_wait(self.read_seq.as_ptr() as usize, seq, None);
            self.state.lock().read_waiters -= 1;
        }
    }

    pub fn write(&self, bytes: &[u8]) -> Result<usize, i32> {
        if bytes.is_empty() {
            let s = self.state.lock();
            return if s.has_readers() { Ok(0) } else { Err(EPIPE) };
        }
        let mut done = 0;
        while done < bytes.len() {
            let seq = {
                let mut s = self.state.lock();
                if !s.has_readers() {
                    return Err(EPIPE);
                }
                let n = s.push(&bytes[done..]);
                if n > 0 {
                    done += n;
                    let wake = s.read_waiters > 0;
                    if wake {
                        self.read_seq.fetch_add(1, Ordering::Release);
                    }
                    drop(s);
                    if wake {
                        threads::futex_wake(self.read_seq.as_ptr() as usize, i32::MAX);
                    }
                    continue;
                }
                s.write_waiters += 1;
                self.write_seq.load(Ordering::Acquire)
            };
            threads::futex_wait(self.write_seq.as_ptr() as usize, seq, None);
            self.state.lock().write_waiters -= 1;
        }
        Ok(done)
    }

    fn close_reader(&self) {
        let wake = {
            let mut s = self.state.lock();
            let wake = s.close_reader();
            if wake {
                self.write_seq.fetch_add(1, Ordering::Release);
            }
            wake
        };
        if wake {
            threads::futex_wake(self.write_seq.as_ptr() as usize, i32::MAX);
        }
    }

    fn close_writer(&self) {
        let wake = {
            let mut s = self.state.lock();
            let wake = s.close_writer();
            if wake {
                self.read_seq.fetch_add(1, Ordering::Release);
            }
            wake
        };
        if wake {
            threads::futex_wake(self.read_seq.as_ptr() as usize, i32::MAX);
        }
    }
}

pub struct ReadEnd(Arc<Pipe>);

impl ReadEnd {
    pub fn pipe(&self) -> Arc<Pipe> {
        Arc::clone(&self.0)
    }
}

impl Drop for ReadEnd {
    fn drop(&mut self) {
        self.0.close_reader();
    }
}

pub struct WriteEnd(Arc<Pipe>);

impl WriteEnd {
    pub fn pipe(&self) -> Arc<Pipe> {
        Arc::clone(&self.0)
    }
}

impl Drop for WriteEnd {
    fn drop(&mut self) {
        self.0.close_writer();
    }
}

pub fn pair() -> (ReadEnd, WriteEnd) {
    let pipe = Pipe::new(PIPE_CAPACITY);
    (ReadEnd(Arc::clone(&pipe)), WriteEnd(pipe))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn ring_push_pop_wraparound() {
        let mut r = PipeRing::new(8);
        assert_eq!(r.capacity(), 8);
        assert_eq!(r.push(b"abcdef"), 6);
        assert_eq!(r.len(), 6);
        assert_eq!(r.free_space(), 2);

        let mut out = [0u8; 4];
        assert_eq!(r.pop(&mut out), 4);
        assert_eq!(&out, b"abcd");
        assert_eq!(r.len(), 2);

        assert_eq!(r.push(b"12345678"), 6);
        assert_eq!(r.len(), 8);
        assert_eq!(r.free_space(), 0);

        let mut all = [0u8; 8];
        assert_eq!(r.pop(&mut all), 8);
        assert_eq!(&all, b"ef123456");
        assert!(r.is_empty());
    }

    #[test]
    fn ring_streaming_sequence() {
        let mut r = PipeRing::new(13);
        let input: Vec<u8> = (0..500u32).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let mut output = Vec::with_capacity(input.len());
        let mut in_pos = 0;
        let mut tmp = [0u8; 7];
        while output.len() < input.len() {
            if in_pos < input.len() {
                let end = (in_pos + 11).min(input.len());
                in_pos += r.push(&input[in_pos..end]);
            }
            let n = r.pop(&mut tmp);
            output.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(output, input);
        assert!(r.is_empty());
    }

    #[test]
    fn ring_close_flags_and_epipe_eof() {
        let mut r = PipeRing::new(16);
        assert!(r.has_readers());
        assert!(r.has_writers());
        assert!(!r.close_writer());
        assert!(!r.has_writers());

        let mut r2 = PipeRing::new(16);
        r2.read_waiters = 1;
        assert!(r2.close_writer());
        assert!(!r2.has_writers());

        r2.write_waiters = 1;
        assert!(r2.close_reader());
        assert!(!r2.has_readers());
    }

    #[test]
    fn uncontended_pipe_roundtrip_and_epipe() {
        let (r, w) = pair();
        assert_eq!(w.pipe().write(b"hello pipe").unwrap(), 10);
        let mut buf = [0u8; 32];
        assert_eq!(r.pipe().read(&mut buf).unwrap(), 10);
        assert_eq!(&buf[..10], b"hello pipe");

        drop(w);
        assert_eq!(r.pipe().read(&mut buf).unwrap(), 0);
        drop(r);

        let (r2, w2) = pair();
        drop(r2);
        assert_eq!(w2.pipe().write(b"nope"), Err(EPIPE));
        assert_eq!(w2.pipe().write(b""), Err(EPIPE));
    }
}
