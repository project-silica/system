//! TCP sockets (`std::net`'s, and C's through the same functions) over the
//! network stack's protocol (`silica.net.Tcp`, through `silica_net::tcp`).
//!
//! The program reaches the network only through the capability it was
//! given (option `tcp=<grant>`): without one every socket call is
//! `EACCES`, and with one it may do what that capability's scopes say,
//! which its owner chose: listen on the one port it carries
//! (`listen=<port>`; binding any other is `EACCES`, binding port 0 takes
//! that one), connect to the peers it allows (`connect`, `connect=<port>`).
//! IPv4 TCP only: no UDP, no IPv6, no names (`getaddrinfo` finds none;
//! addresses are written out).
//!
//! One `Tcp` serves every thread. A thread that must wait lets go of it:
//! one waiting thread at a time receives on its notification and hands
//! what it heard to the `Tcp`; the others wait on a futex that thread
//! wakes after, and every waiter then looks again.

use crate::errno::*;
use crate::files::{self, Obj};
use crate::sync::Lock;
use crate::threads;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use silica_net::tcp::{Failure, Peer, Read, Reason, Stream, Tcp};
use silica_protocols::net::tcp::Error as TcpError;
use silica_rt::sys::{self, Cap, Wait};

pub const AF_INET: i32 = 3;
pub const SOCK_STREAM: i32 = 1;
const SOCK_NONBLOCK: i32 = 0o4000;
const SOCK_CLOEXEC: i32 = 0o40000;
const SOL_SOCKET: i32 = 4095;
const SO_REUSEADDR: i32 = 0x0004;
const SO_KEEPALIVE: i32 = 0x0008;
const SO_LINGER: i32 = 0x0080;
const SO_RCVTIMEO: i32 = 0x1006;
const SO_SNDTIMEO: i32 = 0x1005;
const SO_ERROR: i32 = 0x1007;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_IP: i32 = 0;
const IP_TTL: i32 = 2;
const TCP_NODELAY: i32 = 1;
const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;
const FIONBIO: i32 = 0x8008_667e_u32 as i32;
const MSG_PEEK: i32 = 1;
/// The memory lent to the stack: 4 connections of 64 KiB.
const MEMORY_BITS: u8 = 18;

/// An IPv4 address (first byte highest) and a port.
type Addr = (u32, u16);

/// `struct sockaddr_in` of the hosted ABI.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockaddrIn {
    pub len: u8,
    pub family: u8,
    /// Network order.
    pub port: u16,
    /// Network order.
    pub addr: u32,
    pub zero: [u8; 8],
}

/// `struct timeval`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval {
    sec: i64,
    usec: i32,
}

enum State {
    /// Made, perhaps bound (`bind`): the port asked for.
    New {
        port: Option<u16>,
    },
    Listening {
        listener: u32,
        port: u16,
    },
    Connected {
        s: Stream,
        peer: Addr,
        read_shut: bool,
    },
    /// Shut both ways, or failed to connect.
    Done,
}

pub struct Socket {
    state: State,
    nonblocking: bool,
    /// Nanoseconds, 0: none.
    read_timeout: u64,
    write_timeout: u64,
    /// Bytes read with `MSG_PEEK`, given again to the next read.
    peeked: alloc::vec::Vec<u8>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let State::Connected { .. } = self.state {
            let State::Connected { s, .. } = core::mem::replace(&mut self.state, State::Done) else { return };
            if let Some(t) = TCP.lock().as_mut() {
                let _ = t.close(s);
            }
        }
        if let State::Listening { .. } = self.state {
            LISTENING.store(false, Ordering::Release);
        }
    }
}

/// The program's TCP, made at its first `listen` or `connect`.
static TCP: Lock<Option<Tcp>> = Lock::new(None);
/// The stack's listener for the port the capability carries, once there
/// is one: kept for the program's life (the stack has no call that undoes
/// a listen but the program's end), and given to the socket listening.
static LISTENER: Lock<Option<(u32, u16)>> = Lock::new(None);
static LISTENING: AtomicBool = AtomicBool::new(false);
/// Bumped each time the waiting thread heard from the stack.
static EPOCH: AtomicU32 = AtomicU32::new(0);
static POLLER: AtomicBool = AtomicBool::new(false);

fn stack() -> Result<Cap, i32> {
    let grant = silica_rt::option("tcp").and_then(|g| g.parse::<u64>().ok()).ok_or(EACCES)?;
    Ok(Cap(silica_rt::slots::FIRST_GRANT + grant))
}

fn with_tcp<R>(f: impl FnOnce(&mut Tcp) -> Result<R, i32>) -> Result<R, i32> {
    let mut t = TCP.lock();
    if t.is_none() {
        *t = Some(Tcp::new(stack()?, MEMORY_BITS).map_err(failure)?);
    }
    f(t.as_mut().ok_or(EIO)?)
}

fn failure(f: Failure) -> i32 {
    match f {
        Failure::Refused(TcpError::NotGranted) => EACCES,
        Failure::Refused(TcpError::InUse) => EADDRINUSE,
        Failure::Refused(TcpError::NoAddress) => ENETUNREACH,
        Failure::Refused(TcpError::NoRoom) | Failure::NoRoom => ENOBUFS,
        Failure::Refused(TcpError::BadArgument) => EINVAL,
        Failure::Refused(TcpError::WouldBlock) => EAGAIN,
        // A capability taken away answers as the transport says.
        Failure::Stack => EACCES,
        Failure::Refused(_) => EIO,
    }
}

fn reason(r: u32) -> i32 {
    match Reason::from_raw(r) {
        Reason::Refused => ECONNREFUSED,
        Reason::TimedOut => ETIMEDOUT,
        Reason::Broken => EIO,
        _ => ECONNRESET,
    }
}

/// Wait for the stack, having seen `epoch`, until `deadline` (0: none).
fn block(epoch: u32, deadline: u64) {
    if POLLER.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        let note = TCP.lock().as_ref().map(Tcp::note);
        let bits = match note {
            Some(n) if EPOCH.load(Ordering::Acquire) == epoch => {
                let wait = if deadline == 0 { Wait::Forever } else { Wait::Until(deadline.max(2)) };
                sys::recv(n, wait).map_or(0, |m| m.badge)
            }
            _ => 0,
        };
        if let Some(t) = TCP.lock().as_mut() {
            t.signalled(bits);
        }
        POLLER.store(false, Ordering::Release);
        EPOCH.fetch_add(1, Ordering::AcqRel);
        threads::futex_wake(EPOCH.as_ptr() as usize, i32::MAX);
    } else {
        let left = if deadline == 0 { None } else { Some(deadline.saturating_sub(threads::now()).max(1)) };
        threads::futex_wait(EPOCH.as_ptr() as usize, epoch, left);
    }
}

fn deadline(timeout: u64) -> u64 {
    if timeout == 0 { 0 } else { threads::now().saturating_add(timeout) }
}

fn socket_of(fd: i32) -> Result<files::Fd, i32> {
    let f = files::get(fd)?;
    if !matches!(&*f.lock(), Obj::Socket(_)) {
        return Err(ENOTSOCK);
    }
    Ok(f)
}

/// `f` with the socket of descriptor `f`.
fn with<R>(f: &files::Fd, g: impl FnOnce(&mut Socket) -> Result<R, i32>) -> Result<R, i32> {
    let mut o = f.lock();
    let Obj::Socket(s) = &mut *o else { return Err(ENOTSOCK) };
    g(s)
}

pub fn socket(domain: i32, ty: i32, _protocol: i32) -> Result<i32, i32> {
    if domain != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    if ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != SOCK_STREAM {
        return Err(EPROTONOSUPPORT);
    }
    // No authority, no socket: the capability is looked for now.
    stack()?;
    Ok(files::add(Obj::Socket(Socket {
        state: State::New { port: None },
        nonblocking: ty & SOCK_NONBLOCK != 0,
        read_timeout: 0,
        write_timeout: 0,
        peeked: alloc::vec::Vec::new(),
    })))
}

/// The address `a` (of `len` bytes) as an IPv4 peer.
///
/// # Safety
/// `a` points to `len` readable bytes.
unsafe fn peer(a: *const u8, len: u32) -> Result<Addr, i32> {
    if a.is_null() || (len as usize) < core::mem::size_of::<SockaddrIn>() {
        return Err(EINVAL);
    }
    // SAFETY: as the caller promised; read unaligned.
    let s = unsafe { (a as *const SockaddrIn).read_unaligned() };
    if i32::from(s.family) != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    Ok((u32::from_be_bytes(s.addr.to_ne_bytes()), u16::from_be(s.port)))
}

/// Write `p` to the caller's `(a, len)`.
///
/// # Safety
/// `a` points to `*len` writable bytes; `len` is valid.
unsafe fn put((address, port): Addr, a: *mut u8, len: *mut u32) -> Result<(), i32> {
    if a.is_null() || len.is_null() {
        return Ok(());
    }
    let s = SockaddrIn {
        len: core::mem::size_of::<SockaddrIn>() as u8,
        family: AF_INET as u8,
        port: port.to_be(),
        addr: u32::from_ne_bytes(address.to_be_bytes()),
        zero: [0; 8],
    };
    // SAFETY: as the caller promised.
    unsafe {
        let n = (*len as usize).min(core::mem::size_of::<SockaddrIn>());
        core::ptr::copy_nonoverlapping(&raw const s as *const u8, a, n);
        *len = core::mem::size_of::<SockaddrIn>() as u32;
    }
    Ok(())
}

/// # Safety
/// As [`peer`].
pub unsafe fn bind(fd: i32, a: *const u8, len: u32) -> Result<(), i32> {
    // SAFETY: passed on.
    let p = unsafe { peer(a, len)? };
    with(&socket_of(fd)?, |s| match s.state {
        State::New { .. } => {
            s.state = State::New { port: Some(p.1) };
            Ok(())
        }
        _ => Err(EINVAL),
    })
}

pub fn listen(fd: i32) -> Result<(), i32> {
    let f = socket_of(fd)?;
    with(&f, |s| {
        let State::New { port } = s.state else { return Err(EINVAL) };
        let (listener, granted) = {
            let mut l = LISTENER.lock();
            match *l {
                Some(x) => x,
                None => {
                    let x = with_tcp(|t| t.listen().map_err(failure))?;
                    *l = Some(x);
                    x
                }
            }
        };
        // The port is the owner's to give: the one the capability carries.
        if port.is_some_and(|p| p != 0 && p != granted) {
            return Err(EACCES);
        }
        if LISTENING.swap(true, Ordering::AcqRel) {
            return Err(EADDRINUSE);
        }
        s.state = State::Listening { listener, port: granted };
        Ok(())
    })
}

/// # Safety
/// As [`put`].
pub unsafe fn accept(fd: i32, a: *mut u8, len: *mut u32) -> Result<i32, i32> {
    let f = socket_of(fd)?;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let (got, nonblocking, timeout) = with(&f, |s| {
            let State::Listening { listener, .. } = s.state else { return Err(EINVAL) };
            Ok((with_tcp(|t| t.accept(listener).map_err(failure))?, s.nonblocking, s.read_timeout))
        })?;
        if let Some(stream) = got {
            let p = stream.peer.as_ref().map_or((0, 0), |e| (e.address, e.port));
            // SAFETY: passed on.
            unsafe { put(p, a, len)? };
            return Ok(files::add(Obj::Socket(Socket {
                state: State::Connected { s: stream, peer: p, read_shut: false },
                nonblocking: false,
                read_timeout: 0,
                write_timeout: 0,
                peeked: alloc::vec::Vec::new(),
            })));
        }
        if nonblocking {
            return Err(EAGAIN);
        }
        let d = deadline(timeout);
        block(epoch, d);
        if d != 0 && threads::now() >= d {
            return Err(EAGAIN);
        }
    }
}

/// # Safety
/// As [`peer`].
pub unsafe fn connect(fd: i32, a: *const u8, len: u32) -> Result<(), i32> {
    // SAFETY: passed on.
    let p = unsafe { peer(a, len)? };
    with(&socket_of(fd)?, |s| {
        if !matches!(s.state, State::New { .. }) {
            return Err(EISCONN);
        }
        let stream = with_tcp(|t| t.connect(Peer { address: p.0, port: p.1 }).map_err(failure))?;
        s.state = State::Connected { s: stream, peer: p, read_shut: false };
        Ok(())
    })
}

/// Read into `out`, waiting for bytes unless the socket does not.
pub fn recv(fd: i32, out: &mut [u8], flags: i32) -> Result<usize, i32> {
    let f = socket_of(fd)?;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let r = with(&f, |s| {
            if !s.peeked.is_empty() {
                let n = s.peeked.len().min(out.len());
                out[..n].copy_from_slice(&s.peeked[..n]);
                if flags & MSG_PEEK == 0 {
                    s.peeked.drain(..n);
                }
                return Ok(Some(n));
            }
            let (nonblocking, timeout) = (s.nonblocking, s.read_timeout);
            let State::Connected { s: stream, read_shut, .. } = &mut s.state else { return Err(ENOTCONN) };
            if *read_shut || out.is_empty() {
                return Ok(Some(0));
            }
            match stream.read(out) {
                Ok(Read::Bytes(n)) => {
                    if flags & MSG_PEEK != 0 {
                        s.peeked.extend_from_slice(&out[..n]);
                    }
                    Ok(Some(n))
                }
                Ok(Read::Closed(0)) => Ok(Some(0)),
                Ok(Read::Closed(r)) => Err(reason(r)),
                Err(_) => Err(EIO),
                Ok(Read::Empty) if nonblocking => Err(EAGAIN),
                Ok(Read::Empty) => {
                    if until.is_none() {
                        until = Some(deadline(timeout));
                    }
                    // Told before waiting, or its bytes would wake nobody.
                    Ok(if stream.sleep_read() { None } else { Some(usize::MAX) })
                }
            }
        })?;
        match r {
            Some(usize::MAX) => continue,
            Some(n) => return Ok(n),
            None => {
                let d = until.unwrap_or(0);
                block(epoch, d);
                if d != 0 && threads::now() >= d {
                    return Err(EAGAIN);
                }
            }
        }
    }
}

/// Send what fits of `bytes` (at least a byte), waiting for room unless
/// the socket does not.
pub fn send(fd: i32, bytes: &[u8]) -> Result<usize, i32> {
    let f = socket_of(fd)?;
    let mut until = None;
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let r = with(&f, |s| {
            let (nonblocking, timeout) = (s.nonblocking, s.write_timeout);
            let State::Connected { s: stream, .. } = &mut s.state else { return Err(ENOTCONN) };
            if bytes.is_empty() {
                return Ok(Some(0));
            }
            match stream.write(bytes) {
                Ok(0) if nonblocking => Err(EAGAIN),
                Ok(0) => {
                    if until.is_none() {
                        until = Some(deadline(timeout));
                    }
                    Ok(if stream.sleep_write() { None } else { Some(usize::MAX) })
                }
                Ok(n) => Ok(Some(n)),
                Err(Reason::Finished) => Err(EPIPE),
                Err(r) => Err(reason(r.raw())),
            }
        })?;
        match r {
            Some(usize::MAX) => continue,
            Some(n) => return Ok(n),
            None => {
                let d = until.unwrap_or(0);
                block(epoch, d);
                if d != 0 && threads::now() >= d {
                    return Err(EAGAIN);
                }
            }
        }
    }
}

pub fn shutdown(fd: i32, how: i32) -> Result<(), i32> {
    with(&socket_of(fd)?, |s| {
        let State::Connected { s: stream, read_shut, .. } = &mut s.state else { return Err(ENOTCONN) };
        match how {
            SHUT_RD => *read_shut = true,
            SHUT_WR => stream.finish(),
            SHUT_RDWR => {
                *read_shut = true;
                stream.finish();
            }
            _ => return Err(EINVAL),
        }
        Ok(())
    })
}

/// # Safety
/// As [`put`].
pub unsafe fn name(fd: i32, a: *mut u8, len: *mut u32, of_peer: bool) -> Result<(), i32> {
    let p = with(&socket_of(fd)?, |s| match (&s.state, of_peer) {
        (State::Connected { peer, .. }, true) => Ok(*peer),
        (_, true) => Err(ENOTCONN),
        (State::Listening { port, .. }, false) => Ok((0, *port)),
        (_, false) => Ok((0, 0)),
    })?;
    // SAFETY: passed on.
    unsafe { put(p, a, len) }
}

fn ns(t: Timeval) -> u64 {
    (t.sec.max(0) as u64).saturating_mul(1_000_000_000).saturating_add(t.usec.max(0) as u64 * 1000)
}

/// # Safety
/// `v` points to `len` readable bytes.
pub unsafe fn setsockopt(fd: i32, level: i32, name: i32, v: *const u8, len: u32) -> Result<(), i32> {
    let read_tv = || {
        if v.is_null() || (len as usize) < core::mem::size_of::<Timeval>() {
            return Err(EINVAL);
        }
        // SAFETY: as the caller promised.
        Ok(ns(unsafe { (v as *const Timeval).read_unaligned() }))
    };
    with(&socket_of(fd)?, |s| match (level, name) {
        (SOL_SOCKET, SO_RCVTIMEO) => {
            s.read_timeout = read_tv()?;
            Ok(())
        }
        (SOL_SOCKET, SO_SNDTIMEO) => {
            s.write_timeout = read_tv()?;
            Ok(())
        }
        // What the stack does anyway, or what it has no word for: taken.
        (SOL_SOCKET, SO_REUSEADDR | SO_KEEPALIVE | SO_LINGER) | (IPPROTO_TCP, TCP_NODELAY) | (IPPROTO_IP, IP_TTL) => Ok(()),
        _ => Err(ENOPROTOOPT),
    })
}

/// # Safety
/// `v` points to `*len` writable bytes; `len` is valid.
pub unsafe fn getsockopt(fd: i32, level: i32, name: i32, v: *mut u8, len: *mut u32) -> Result<(), i32> {
    if v.is_null() || len.is_null() {
        return Err(EFAULT);
    }
    enum Val {
        Int(i32),
        Time(u64),
    }
    let val = with(&socket_of(fd)?, |s| match (level, name) {
        (SOL_SOCKET, SO_RCVTIMEO) => Ok(Val::Time(s.read_timeout)),
        (SOL_SOCKET, SO_SNDTIMEO) => Ok(Val::Time(s.write_timeout)),
        (SOL_SOCKET, SO_ERROR) => Ok(Val::Int(match &s.state {
            State::Connected { s: stream, .. } => stream.failed().map_or(0, |r| reason(r.raw())),
            _ => 0,
        })),
        (IPPROTO_TCP, TCP_NODELAY) => Ok(Val::Int(1)),
        (SOL_SOCKET, SO_REUSEADDR | SO_KEEPALIVE) => Ok(Val::Int(0)),
        (IPPROTO_IP, IP_TTL) => Ok(Val::Int(64)),
        _ => Err(ENOPROTOOPT),
    })?;
    // SAFETY: as the caller promised.
    unsafe {
        match val {
            Val::Int(i) => {
                if (*len as usize) < 4 {
                    return Err(EINVAL);
                }
                (v as *mut i32).write_unaligned(i);
                *len = 4;
            }
            Val::Time(t) => {
                if (*len as usize) < core::mem::size_of::<Timeval>() {
                    return Err(EINVAL);
                }
                let tv = Timeval { sec: (t / 1_000_000_000) as i64, usec: (t % 1_000_000_000 / 1000) as i32 };
                (v as *mut Timeval).write_unaligned(tv);
                *len = core::mem::size_of::<Timeval>() as u32;
            }
        }
    }
    Ok(())
}

/// Control a socket descriptor.
///
/// Only `FIONBIO` on a TCP socket is permitted: unmodified Rust `std`'s Hermit
/// PAL (`library/std/src/sys/net/connection/socket/hermit.rs`,
/// `Socket::set_nonblocking`) sets non-blocking mode through `ioctl(fd, FIONBIO, &val)`.
/// Every other opcode and every non-socket descriptor fails with `-ENOSYS`
/// (Zero Shadow-POSIX invariant, `spec/INVARIANTS.md` §3).
///
/// # Safety
/// `arg` points to an `i32` for `FIONBIO`.
pub unsafe fn ioctl(fd: i32, cmd: i32, arg: *mut u8) -> Result<(), i32> {
    if cmd != FIONBIO {
        return Err(ENOSYS);
    }
    let Ok(f) = files::get(fd) else {
        return Err(ENOSYS);
    };
    let mut o = f.lock();
    let Obj::Socket(s) = &mut *o else {
        return Err(ENOSYS);
    };
    if arg.is_null() {
        return Err(EFAULT);
    }
    // SAFETY: as the caller promised, `arg` points to a readable `i32`.
    let on = unsafe { (arg as *const i32).read_unaligned() } != 0;
    s.nonblocking = on;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_rejects_non_fionbio_and_non_socket() {
        let mut arg: i32 = 1;
        let ptr = (&raw mut arg).cast::<u8>();
        // Non-FIONBIO opcode (e.g. TCGETS = 0x5401) must always fail -ENOSYS.
        // SAFETY: `ptr` points to a valid `i32`.
        assert_eq!(unsafe { ioctl(1, 0x5401, ptr) }, Err(ENOSYS));
        // SAFETY: null pointer with non-FIONBIO opcode still fails -ENOSYS.
        assert_eq!(unsafe { ioctl(0, 0x5401, core::ptr::null_mut()) }, Err(ENOSYS));
        // FIONBIO on a non-socket descriptor must fail -ENOSYS.
        let fd = files::add(Obj::Log);
        // SAFETY: `ptr` points to a valid `i32`.
        assert_eq!(unsafe { ioctl(fd, FIONBIO, ptr) }, Err(ENOSYS));
        let _ = files::close(fd);
    }
}
