//! Capability-scoped byte pipes: in-process futex rings and cross-process
//! shared-memory stream rings.
//!
//! - **In-process pipes ([`Pipe`]):** bounded ring buffer paired with two futex
//!   sequence words (`read_seq` and `write_seq`). Uncontended reads and writes
//!   execute entirely in userspace with zero kernel syscalls; threads block on
//!   a futex only when the ring is empty (readers) or full (writers).
//! - **Cross-process shared-memory pipes ([`ShmReadEnd`], [`ShmWriteEnd`]):**
//!   `silica_rt::ring::{StreamConsumer, StreamProducer}` over a lent `Frame`
//!   paired with `readable` / `writable` `Notification`s. Zero-copy between
//!   parent and child stdio, zero polling, and clean EOF delivery on close.

use crate::errno::*;
use crate::sync::Lock;
use crate::threads;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU32, Ordering};
use silica_rt::mem::{Lent, OwnedObject, SharedMemory};
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

/// Capacity of an in-process pipe ring buffer (16 KiB).
pub const PIPE_CAPACITY: usize = 16 * 1024;
/// Frame size in bits for a cross-process shared-memory stdio pipe (16 KiB).
pub const SHM_PIPE_BITS: u8 = 14;

/// Pure bounded byte ring and endpoint reference counts.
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

    /// Push up to `data.len()` bytes into the ring; returns how many fit.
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

    /// Pop up to `out.len()` bytes from the ring; returns how many were read.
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

    /// Close a reader end; returns `true` if blocked writers should be woken.
    pub fn close_reader(&mut self) -> bool {
        self.readers = self.readers.saturating_sub(1);
        self.readers == 0 && self.write_waiters > 0
    }

    /// Close a writer end; returns `true` if blocked readers should be woken.
    pub fn close_writer(&mut self) -> bool {
        self.writers = self.writers.saturating_sub(1);
        self.writers == 0 && self.read_waiters > 0
    }
}

/// Shared state for a pipe's read and write ends.
pub struct Pipe {
    state: Lock<PipeRing>,
    /// Bumped whenever bytes arrive or all writers close, to wake readers.
    read_seq: AtomicU32,
    /// Bumped whenever space frees or all readers close, to wake writers.
    write_seq: AtomicU32,
}

impl Pipe {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self { state: Lock::new(PipeRing::new(capacity)), read_seq: AtomicU32::new(0), write_seq: AtomicU32::new(0) })
    }

    /// Read at least one byte into `out`, or `0` at EOF (empty and all writers
    /// closed). Zero kernel syscalls when bytes are already buffered.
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

    /// Write all of `bytes` into the pipe, blocking only when the ring is full.
    /// Fails with `Err(EPIPE)` if all read ends are closed.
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

/// Read end of an in-process pipe; closing all descriptors marks readers gone.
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

/// Write end of an in-process pipe; closing all descriptors marks writers gone (EOF).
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

/// Create a connected pair of in-process pipe ends.
pub fn pair() -> (ReadEnd, WriteEnd) {
    let pipe = Pipe::new(PIPE_CAPACITY);
    (ReadEnd(Arc::clone(&pipe)), WriteEnd(pipe))
}

// ---- Cross-process shared-memory stdio pipes --------------------------------

/// Parse a launcher stdio pipe option value `<ring>:<readable>:<writable>`
/// into grant offsets (`0..64`).
pub fn parse_pipe_spec(spec: &str) -> Option<(u64, u64, u64)> {
    let (r, rest) = spec.split_once(':')?;
    let (rn, wn) = rest.split_once(':')?;
    if wn.contains(':') {
        return None;
    }
    let r = r.parse::<u64>().ok()?;
    let rn = rn.parse::<u64>().ok()?;
    let wn = wn.parse::<u64>().ok()?;
    if r < 64 && rn < 64 && wn < 64 && r != rn && r != wn && rn != wn { Some((r, rn, wn)) } else { None }
}

/// Shared ownership of a parent-allocated shared-memory pipe's frame and
/// notifications, so closing the parent's `stdin` write end delivers EOF
/// without revoking the frame before the child finishes reading it.
#[allow(dead_code)]
pub struct ShmPipeResources {
    _mem: SharedMemory,
    _readable: OwnedObject,
    _writable: OwnedObject,
}

/// Keeps the shared-memory mapping alive for the lifetime of the pipe end.
#[allow(dead_code)]
enum ShmBacking {
    /// Owned frame allocated by the parent (`silica_spawn` stdout/stderr).
    Owned(SharedMemory),
    /// Shared parent-allocated pipe resources (`silica_spawn_ex` stdin).
    Shared(Arc<ShmPipeResources>),
    /// Lent frame granted to the child (`stdin` / `stdout` / `stderr`).
    Lent(Lent),
}

enum NoteCap {
    Owned(OwnedObject),
    Borrowed(Cap),
}

impl NoteCap {
    fn cap(&self) -> Cap {
        match self {
            NoteCap::Owned(o) => o.cap(),
            NoteCap::Borrowed(c) => *c,
        }
    }
}

/// Read end of a cross-process shared-memory byte pipe.
pub struct ShmReadEnd {
    _backing: ShmBacking,
    consumer: StreamConsumer,
    readable: NoteCap,
    writable: NoteCap,
}

// SAFETY: `ShmReadEnd` is only accessed through `Lock<Obj>`, serializing all
// calls to `StreamConsumer` while keeping `_backing` alive for its lifetime.
unsafe impl Send for ShmReadEnd {}

impl ShmReadEnd {
    /// Allocate a fresh shared-memory pipe whose read end stays in this
    /// process and whose capabilities `(frame, readable, writable)` are lent to
    /// a child process via `silica.proc.Launcher::add_pipe`.
    pub fn create() -> Result<(Self, Cap, Cap, Cap), i32> {
        let mem = SharedMemory::new(SHM_PIPE_BITS).map_err(|_| ENOMEM)?;
        let readable = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?;
        let writable = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?;
        let region = mem.shared();
        let header = region.part(0, STREAM_HEADER).ok_or(EIO)?;
        let data = region.part(STREAM_HEADER, region.len().saturating_sub(STREAM_HEADER)).ok_or(EIO)?;
        let consumer = StreamConsumer::new(header, data).ok_or(EIO)?;
        let frame_cap = mem.frame();
        let r_cap = readable.cap();
        let w_cap = writable.cap();
        Ok((
            Self { _backing: ShmBacking::Owned(mem), consumer, readable: NoteCap::Owned(readable), writable: NoteCap::Owned(writable) },
            frame_cap,
            r_cap,
            w_cap,
        ))
    }

    /// Attach to a lent shared-memory pipe granted at offsets `(ring, readable, writable)`.
    pub fn attach(ring_grant: u64, readable_grant: u64, writable_grant: u64) -> Option<Self> {
        let ring_cap = Cap(slots::FIRST_GRANT + ring_grant);
        let info = sys::inspect_slot(slots::SPACE, ring_cap.0).ok()??;
        if info.ty != ObjectType::Frame || info.bits < 12 {
            return None;
        }
        let lent = Lent::map(ring_cap, info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
        let region = lent.region();
        let header = region.part(0, STREAM_HEADER)?;
        let data = region.part(STREAM_HEADER, region.len().saturating_sub(STREAM_HEADER))?;
        let consumer = StreamConsumer::new(header, data)?;
        Some(Self {
            _backing: ShmBacking::Lent(lent),
            consumer,
            readable: NoteCap::Borrowed(Cap(slots::FIRST_GRANT + readable_grant)),
            writable: NoteCap::Borrowed(Cap(slots::FIRST_GRANT + writable_grant)),
        })
    }

    /// Read bytes from the shared-memory stream into `out`, blocking on the
    /// `readable` notification with zero polling until data arrives or EOF (`0`).
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, i32> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.consumer.read(out) {
                Ok(Read::Bytes(n)) => {
                    if self.consumer.room_needed() {
                        let _ = sys::signal(self.writable.cap());
                    }
                    return Ok(n);
                }
                Ok(Read::Closed(_)) => return Ok(0),
                Err(_) => return Err(EIO),
                Ok(Read::Empty) => {
                    if self.consumer.sleep() {
                        if sys::recv(self.readable.cap(), Wait::Forever).is_err() {
                            return Ok(0);
                        }
                    }
                }
            }
        }
    }
}

impl Drop for ShmReadEnd {
    fn drop(&mut self) {
        let _ = sys::signal(self.writable.cap());
    }
}

/// Write end of a cross-process shared-memory byte pipe.
pub struct ShmWriteEnd {
    _backing: ShmBacking,
    producer: StreamProducer,
    readable: NoteCap,
    writable: NoteCap,
    closed: bool,
}

// SAFETY: `ShmWriteEnd` is only accessed through `Lock<Obj>`, serializing all
// calls to `StreamProducer` while keeping `_backing` alive for its lifetime.
unsafe impl Send for ShmWriteEnd {}

impl ShmWriteEnd {
    /// Allocate a fresh shared-memory pipe whose write end stays in this
    /// process and whose capabilities `(frame, readable, writable)` are lent
    /// to a child process via `silica.proc.Launcher::add_pipe` (`PipeKind::Stdin`).
    ///
    /// Returns the shared [`ShmPipeResources`] handle so the caller can keep
    /// the frame alive until the child is reaped even after the parent closes
    /// its write end to deliver EOF.
    pub fn create() -> Result<(Self, Arc<ShmPipeResources>, Cap, Cap, Cap), i32> {
        let mem = SharedMemory::new(SHM_PIPE_BITS).map_err(|_| ENOMEM)?;
        let readable = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?;
        let writable = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?;
        let region = mem.shared();
        let header = region.part(0, STREAM_HEADER).ok_or(EIO)?;
        let data = region.part(STREAM_HEADER, region.len().saturating_sub(STREAM_HEADER)).ok_or(EIO)?;
        let producer = StreamProducer::new(header, data).ok_or(EIO)?;
        let frame_cap = mem.frame();
        let r_cap = readable.cap();
        let w_cap = writable.cap();
        let res = Arc::new(ShmPipeResources { _mem: mem, _readable: readable, _writable: writable });
        Ok((
            Self {
                _backing: ShmBacking::Shared(Arc::clone(&res)),
                producer,
                readable: NoteCap::Borrowed(r_cap),
                writable: NoteCap::Borrowed(w_cap),
                closed: false,
            },
            res,
            frame_cap,
            r_cap,
            w_cap,
        ))
    }

    /// Attach to a lent shared-memory pipe granted at offsets `(ring, readable, writable)`.
    pub fn attach(ring_grant: u64, readable_grant: u64, writable_grant: u64) -> Option<Self> {
        let ring_cap = Cap(slots::FIRST_GRANT + ring_grant);
        let info = sys::inspect_slot(slots::SPACE, ring_cap.0).ok()??;
        if info.ty != ObjectType::Frame || info.bits < 12 {
            return None;
        }
        let lent = Lent::map(ring_cap, info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
        let region = lent.region();
        let header = region.part(0, STREAM_HEADER)?;
        let data = region.part(STREAM_HEADER, region.len().saturating_sub(STREAM_HEADER))?;
        let producer = StreamProducer::new(header, data)?;
        Some(Self {
            _backing: ShmBacking::Lent(lent),
            producer,
            readable: NoteCap::Borrowed(Cap(slots::FIRST_GRANT + readable_grant)),
            writable: NoteCap::Borrowed(Cap(slots::FIRST_GRANT + writable_grant)),
            closed: false,
        })
    }

    /// Write all of `bytes` into the shared-memory stream, blocking on the
    /// `writable` notification only when the ring is full.
    pub fn write(&mut self, bytes: &[u8]) -> Result<usize, i32> {
        if self.closed {
            return Err(EPIPE);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut done = 0;
        while done < bytes.len() {
            let n = self.producer.write(&bytes[done..]);
            if n > 0 {
                done += n;
                if self.producer.wake_needed() {
                    let _ = sys::signal(self.readable.cap());
                }
                continue;
            }
            if self.producer.sleep_for_room() && sys::recv(self.writable.cap(), Wait::Forever).is_err() {
                return if done > 0 { Ok(done) } else { Err(EPIPE) };
            }
        }
        Ok(done)
    }

    /// Mark the stream cleanly closed (EOF) and wake any sleeping reader.
    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.producer.close(0);
            let _ = sys::signal(self.readable.cap());
        }
    }
}

impl Drop for ShmWriteEnd {
    fn drop(&mut self) {
        self.close();
    }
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

        // Push 6 bytes across the wrap boundary (tail=6, cap=8 -> 2 at end + 4 at start).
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
        assert!(!r.close_writer()); // no read waiters
        assert!(!r.has_writers());

        let mut r2 = PipeRing::new(16);
        r2.read_waiters = 1;
        assert!(r2.close_writer()); // wakes blocked reader
        assert!(!r2.has_writers());

        r2.write_waiters = 1;
        assert!(r2.close_reader()); // wakes blocked writer
        assert!(!r2.has_readers());
    }

    #[test]
    fn uncontended_pipe_roundtrip_and_epipe() {
        let (r, w) = pair();
        assert_eq!(w.pipe().write(b"hello pipe").unwrap(), 10);
        let mut buf = [0u8; 32];
        assert_eq!(r.pipe().read(&mut buf).unwrap(), 10);
        assert_eq!(&buf[..10], b"hello pipe");

        // Close write end -> EOF (0).
        drop(w);
        assert_eq!(r.pipe().read(&mut buf).unwrap(), 0);
        drop(r);

        // Close read end -> EPIPE.
        let (r2, w2) = pair();
        drop(r2);
        assert_eq!(w2.pipe().write(b"nope"), Err(EPIPE));
        assert_eq!(w2.pipe().write(b""), Err(EPIPE));
    }

    #[test]
    fn parse_shm_pipe_specs() {
        assert_eq!(parse_pipe_spec("26:27:28"), Some((26, 27, 28)));
        assert_eq!(parse_pipe_spec("0:1:2"), Some((0, 1, 2)));
        assert_eq!(parse_pipe_spec("26:26:28"), None);
        assert_eq!(parse_pipe_spec("64:1:2"), None);
        assert_eq!(parse_pipe_spec("1:2"), None);
        assert_eq!(parse_pipe_spec("1:2:3:4"), None);
        assert_eq!(parse_pipe_spec("a:b:c"), None);
        assert_eq!(parse_pipe_spec(""), None);
    }
}
