//! Capability-scoped `wasi:sockets` backend over `silica.net.{Tcp,Udp,Dns}`.
//!
//! Default-deny: when `tcp=` or `dns=` is not explicitly granted, every
//! connect/bind/listen/resolve call returns `net_code::ACCESS_DENIED` without
//! touching any ambient authority.

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::net::dns::{self, Error as DnsError};
use silica_protocols::net::tcp::{self, Endpoint as TcpEndpoint, Error as TcpError};
use silica_protocols::net::udp::{Endpoint as UdpEndpoint, Error as UdpError};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{OwnedObject, SharedMemory};
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

/// `wasi:sockets/network` `error-code`.
#[allow(dead_code)]
pub mod net_code {
    pub const UNKNOWN: u8 = 0;
    pub const ACCESS_DENIED: u8 = 1;
    pub const NOT_SUPPORTED: u8 = 2;
    pub const INVALID_ARGUMENT: u8 = 3;
    pub const OUT_OF_MEMORY: u8 = 4;
    pub const TIMEOUT: u8 = 5;
    pub const CONCURRENCY_CONFLICT: u8 = 6;
    pub const NOT_IN_PROGRESS: u8 = 7;
    pub const WOULD_BLOCK: u8 = 8;
    pub const INVALID_STATE: u8 = 9;
    pub const NEW_SOCKET_LIMIT: u8 = 10;
    pub const ADDRESS_NOT_BINDABLE: u8 = 11;
    pub const ADDRESS_IN_USE: u8 = 12;
    pub const REMOTE_UNREACHABLE: u8 = 13;
    pub const CONNECTION_REFUSED: u8 = 14;
    pub const CONNECTION_RESET: u8 = 15;
    pub const CONNECTION_ABORTED: u8 = 16;
    pub const DATAGRAM_TOO_LARGE: u8 = 17;
    pub const NAME_UNRESOLVABLE: u8 = 18;
    pub const TEMPORARY_RESOLVER_FAILURE: u8 = 19;
    pub const PERMANENT_RESOLVER_FAILURE: u8 = 20;
}

/// 64 KiB shared TCP ring frame split into four 16 KiB connection blocks.
const TCP_MEM_BITS: u8 = 16;
const TCP_BLOCK_BITS: u8 = 14;
const TCP_BLOCKS: usize = 1 << (TCP_MEM_BITS - TCP_BLOCK_BITS);

pub fn transport_net_code(t: TransportError) -> u8 {
    match t {
        TransportError::Revoked | TransportError::PermissionDenied => net_code::ACCESS_DENIED,
        _ => net_code::UNKNOWN,
    }
}

pub fn tcp_code(e: CallError<TcpError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            TcpError::NotGranted => net_code::ACCESS_DENIED,
            TcpError::InUse => net_code::ADDRESS_IN_USE,
            TcpError::WouldBlock => net_code::WOULD_BLOCK,
            TcpError::NoSuch => net_code::INVALID_STATE,
            TcpError::NoRoom => net_code::NEW_SOCKET_LIMIT,
            TcpError::NoAddress => net_code::REMOTE_UNREACHABLE,
            TcpError::BadArgument => net_code::INVALID_ARGUMENT,
            TcpError::BadMemory => net_code::OUT_OF_MEMORY,
            _ => net_code::UNKNOWN,
        },
        CallError::Transport(t) => transport_net_code(t),
    }
}

pub fn udp_code(e: CallError<UdpError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            UdpError::WouldBlock => net_code::WOULD_BLOCK,
            UdpError::BadArgument => net_code::INVALID_ARGUMENT,
            UdpError::NoAddress => net_code::REMOTE_UNREACHABLE,
            UdpError::NotGranted => net_code::ACCESS_DENIED,
            UdpError::NoRoom => net_code::WOULD_BLOCK,
            UdpError::TooLarge => net_code::DATAGRAM_TOO_LARGE,
            UdpError::Closed => net_code::INVALID_STATE,
            _ => net_code::UNKNOWN,
        },
        CallError::Transport(t) => transport_net_code(t),
    }
}

pub fn dns_code(e: CallError<DnsError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            DnsError::InvalidName => net_code::INVALID_ARGUMENT,
            DnsError::NoServer => net_code::TEMPORARY_RESOLVER_FAILURE,
            DnsError::TimedOut => net_code::TIMEOUT,
            DnsError::NotFound => net_code::NAME_UNRESOLVABLE,
            DnsError::ServerFailure => net_code::TEMPORARY_RESOLVER_FAILURE,
            DnsError::NoRoom => net_code::OUT_OF_MEMORY,
            DnsError::Malformed => net_code::PERMANENT_RESOLVER_FAILURE,
            DnsError::WouldBlock => net_code::WOULD_BLOCK,
            DnsError::NoSuch => net_code::INVALID_STATE,
            _ => net_code::UNKNOWN,
        },
        CallError::Transport(t) => transport_net_code(t),
    }
}

/// Derive a capability into a fresh slot, optionally badged.
fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, u8> {
    let slot = free_slot().ok_or(net_code::OUT_OF_MEMORY)?;
    if sys::cap_derive(silica_rt::slots::SPACE, slot, cap, rights, badge).is_err() {
        release_slot(slot);
        return Err(net_code::ACCESS_DENIED);
    }
    Ok(Handle::new(Cap(slot)))
}

/// Shared per-Host TCP pool backing active `wasi:sockets/tcp` connections.
pub struct TcpPool {
    client: tcp::Client<Channel, Handle>,
    memory: SharedMemory,
    note: OwnedObject,
    free_mask: u8,
}

impl TcpPool {
    pub fn new(tcp_cap: Cap) -> Result<Self, u8> {
        let mut client = tcp::Client::<Channel, Handle>::from(Channel::new(tcp_cap));
        let memory = SharedMemory::new(TCP_MEM_BITS).map_err(|_| net_code::OUT_OF_MEMORY)?;
        let note = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| net_code::OUT_OF_MEMORY)?;
        let frame = lend(memory.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)?;
        client.add_memory(frame).map_err(tcp_code)?;
        Ok(Self { client, memory, note, free_mask: (1u8 << TCP_BLOCKS) - 1 })
    }

    fn alloc_block(&mut self) -> Result<usize, u8> {
        for b in 0..TCP_BLOCKS {
            if self.free_mask & (1 << b) != 0 {
                self.free_mask &= !(1 << b);
                let off = b << TCP_BLOCK_BITS;
                let region = self.memory.shared();
                // Zero both 64-byte stream headers before handing the block to the stack.
                for w in (0..128).step_by(8) {
                    region.write64(off + w, 0);
                }
                return Ok(b);
            }
        }
        Err(net_code::NEW_SOCKET_LIMIT)
    }

    fn free_block(&mut self, block: usize) {
        if block < TCP_BLOCKS {
            self.free_mask |= 1 << block;
        }
    }

    fn make_streams(&self, block: usize) -> Result<(StreamConsumer, StreamProducer), u8> {
        let off = block << TCP_BLOCK_BITS;
        let block_size = 1usize << TCP_BLOCK_BITS;
        let data_len = (block_size - 2 * STREAM_HEADER) / 2;
        let region = self.memory.shared();
        let rx_h = region.part(off, STREAM_HEADER).ok_or(net_code::OUT_OF_MEMORY)?;
        let tx_h = region.part(off + STREAM_HEADER, STREAM_HEADER).ok_or(net_code::OUT_OF_MEMORY)?;
        let rx_d = region.part(off + 2 * STREAM_HEADER, data_len).ok_or(net_code::OUT_OF_MEMORY)?;
        let tx_d = region.part(off + 2 * STREAM_HEADER + data_len, data_len).ok_or(net_code::OUT_OF_MEMORY)?;
        let rx = StreamConsumer::new(rx_h, rx_d).ok_or(net_code::OUT_OF_MEMORY)?;
        let tx = StreamProducer::new(tx_h, tx_d).ok_or(net_code::OUT_OF_MEMORY)?;
        Ok((rx, tx))
    }

    pub fn connect(pool_rc: &Rc<RefCell<Self>>, peer: TcpEndpoint) -> Result<TcpConn, u8> {
        let mut pool = pool_rc.borrow_mut();
        let block = pool.alloc_block()?;
        let wake = match lend(pool.note.cap(), Rights::WRITE, 1 << (block + 1)) {
            Ok(w) => w,
            Err(e) => {
                pool.free_block(block);
                return Err(e);
            }
        };
        let offset = (block as u64) << TCP_BLOCK_BITS;
        match pool.client.connect(peer.clone(), offset, TCP_BLOCK_BITS, wake) {
            Ok(r) => {
                let (rx, tx) = match pool.make_streams(block) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = pool.client.reset(r.connection);
                        pool.free_block(block);
                        return Err(e);
                    }
                };
                Ok(TcpConn { pool: pool_rc.clone(), id: r.connection, block, rx, tx, requests: r.requests, peer, closed: false })
            }
            Err(e) => {
                pool.free_block(block);
                Err(tcp_code(e))
            }
        }
    }

    pub fn listen(&mut self) -> Result<(u32, u16), u8> {
        let ready = lend(self.note.cap(), Rights::WRITE, 1)?;
        let r = self.client.listen_granted(ready).map_err(tcp_code)?;
        Ok((r.listener, r.port))
    }

    pub fn accept(pool_rc: &Rc<RefCell<Self>>, listener: u32) -> Result<TcpConn, u8> {
        let mut pool = pool_rc.borrow_mut();
        let block = pool.alloc_block()?;
        let wake = match lend(pool.note.cap(), Rights::WRITE, 1 << (block + 1)) {
            Ok(w) => w,
            Err(e) => {
                pool.free_block(block);
                return Err(e);
            }
        };
        let offset = (block as u64) << TCP_BLOCK_BITS;
        match pool.client.accept(listener, offset, TCP_BLOCK_BITS, wake) {
            Ok(r) => {
                let (rx, tx) = match pool.make_streams(block) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = pool.client.reset(r.connection);
                        pool.free_block(block);
                        return Err(e);
                    }
                };
                Ok(TcpConn { pool: pool_rc.clone(), id: r.connection, block, rx, tx, requests: r.requests, peer: r.peer, closed: false })
            }
            Err(e) => {
                pool.free_block(block);
                Err(tcp_code(e))
            }
        }
    }

    pub fn unlisten(&mut self, listener: u32) {
        let _ = self.client.unlisten(listener);
    }

    pub fn wait_note(&self) {
        let _ = sys::recv(self.note.cap(), Wait::Forever);
    }
}

/// An active TCP connection backed by a shared-memory block in [`TcpPool`].
pub struct TcpConn {
    pool: Rc<RefCell<TcpPool>>,
    id: u32,
    block: usize,
    rx: StreamConsumer,
    tx: StreamProducer,
    requests: Handle,
    pub peer: TcpEndpoint,
    closed: bool,
}

impl TcpConn {
    pub fn read(&mut self, max: usize, blocking: bool) -> Result<Option<Vec<u8>>, &'static str> {
        let mut buf = alloc::vec![0u8; max];
        loop {
            match self.rx.read(&mut buf) {
                Ok(Read::Bytes(n)) => {
                    if self.rx.room_needed() {
                        let _ = sys::signal(self.requests.cap());
                    }
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                Ok(Read::Closed(0)) => return Ok(None),
                Ok(Read::Closed(_)) => return Err("tcp connection closed with error"),
                Ok(Read::Empty) => {
                    if !blocking {
                        return Ok(Some(Vec::new()));
                    }
                    if self.rx.sleep() {
                        self.pool.borrow().wait_note();
                    }
                }
                Err(_) => return Err("tcp stream broken"),
            }
        }
    }

    pub fn check_write(&self) -> Result<u64, &'static str> {
        if let Some(reason) = self.rx.ended()
            && reason != 0
        {
            return Err("tcp connection closed");
        }
        Ok(self.tx.room() as u64)
    }

    pub fn write(&mut self, mut data: &[u8], blocking: bool) -> Result<(), &'static str> {
        if let Some(reason) = self.rx.ended()
            && reason != 0
        {
            return Err("tcp connection closed");
        }
        while !data.is_empty() {
            let n = self.tx.write(data);
            if n > 0 {
                if self.tx.wake_needed() {
                    let _ = sys::signal(self.requests.cap());
                }
                data = &data[n..];
            } else if blocking {
                if self.tx.sleep_for_room() {
                    self.pool.borrow().wait_note();
                }
            } else {
                return Err("tcp send buffer full");
            }
        }
        Ok(())
    }

    pub fn shutdown(&mut self, shut_send: bool) {
        if shut_send {
            self.tx.close(0);
            if self.tx.wake_needed() {
                let _ = sys::signal(self.requests.cap());
            }
        }
    }

    pub fn close_now(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.tx.close(0);
        if self.tx.wake_needed() {
            let _ = sys::signal(self.requests.cap());
        }
        let mut pool = self.pool.borrow_mut();
        if pool.client.close(self.id).is_err() {
            let _ = pool.client.reset(self.id);
        }
        pool.free_block(self.block);
    }
}

impl Drop for TcpConn {
    fn drop(&mut self) {
        self.close_now();
    }
}

/// Lifecycle state of a WASI 0.2 `tcp-socket`.
pub enum TcpSocketState {
    Unbound,
    Binding(TcpEndpoint),
    Bound(TcpEndpoint),
    Listening { pool: Rc<RefCell<TcpPool>>, listener: u32, port: u16, pending_finish: bool },
    Connecting(Rc<RefCell<TcpConn>>),
    Connected(Rc<RefCell<TcpConn>>),
}

pub struct TcpSocket {
    pub state: TcpSocketState,
    pub keep_alive: bool,
    pub keep_alive_idle: u64,
    pub keep_alive_interval: u64,
    pub keep_alive_count: u32,
    pub hop_limit: u8,
    pub recv_buf: u64,
    pub send_buf: u64,
}

impl TcpSocket {
    pub fn new() -> Self {
        Self {
            state: TcpSocketState::Unbound,
            keep_alive: false,
            keep_alive_idle: 7_200_000_000_000,
            keep_alive_interval: 75_000_000_000,
            keep_alive_count: 9,
            hop_limit: 64,
            recv_buf: 8128,
            send_buf: 8128,
        }
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        if let TcpSocketState::Listening { pool, listener, .. } = &self.state {
            pool.borrow_mut().unlisten(*listener);
        }
    }
}

/// A bound capability-scoped holder-paid UDP socket (`silica.net.Udp`).
pub struct UdpBound {
    pub socket: silica_net::udp::UdpSocket,
    pub local: UdpEndpoint,
    pub remote: Option<UdpEndpoint>,
}

impl UdpBound {
    pub fn send_to(&mut self, peer: UdpEndpoint, data: &[u8]) -> Result<usize, u8> {
        self.socket.send_to(peer, data).map_err(|e| match e {
            silica_net::udp::Failure::Refused(err) => udp_code(silica_idl_rt::CallError::Error(err)),
            _ => net_code::UNKNOWN,
        })
    }

    pub fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, UdpEndpoint), u8> {
        self.socket.recv_from(buf).map_err(|e| match e {
            silica_net::udp::Failure::Refused(err) => udp_code(silica_idl_rt::CallError::Error(err)),
            _ => net_code::UNKNOWN,
        })
    }
}

pub enum UdpSocketState {
    Unbound,
    Binding(Rc<RefCell<UdpBound>>),
    Bound(Rc<RefCell<UdpBound>>),
}

pub struct UdpSocket {
    pub state: UdpSocketState,
    pub hop_limit: u8,
    pub recv_buf: u64,
    pub send_buf: u64,
}

impl UdpSocket {
    pub fn new() -> Self {
        Self { state: UdpSocketState::Unbound, hop_limit: 64, recv_buf: 8192, send_buf: 8192 }
    }

    pub fn open_udp(tcp_cap: Cap, port: u16) -> Result<UdpBound, u8> {
        let mut socket = silica_net::udp::UdpSocket::open(tcp_cap, port).map_err(|e| match e {
            silica_net::udp::Failure::Open(err) => tcp_code(silica_idl_rt::CallError::Error(err)),
            silica_net::udp::Failure::NoRoom => net_code::OUT_OF_MEMORY,
            _ => net_code::UNKNOWN,
        })?;
        let local = socket.local_endpoint().unwrap_or(UdpEndpoint { address: 0, port: socket.local_port() });
        Ok(UdpBound { socket, local, remote: None })
    }
}

/// An in-flight or completed `wasi:sockets/ip-name-lookup` resolve stream.
pub struct ResolveStream {
    client: dns::Client<Channel, Handle>,
    query_id: Option<u32>,
    _ready: OwnedObject,
    pending: VecDeque<u32>,
    done: bool,
}

impl ResolveStream {
    pub fn start(dns_cap: Cap, name: &str) -> Result<Self, u8> {
        let mut client = dns::Client::<Channel, Handle>::from(Channel::new(dns_cap));
        let ready = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| net_code::OUT_OF_MEMORY)?;
        let ready_h = lend(ready.cap(), Rights::WRITE, 1)?;
        let r = client.query(name, ready_h).map_err(dns_code)?;
        Ok(Self { client, query_id: Some(r.query_id), _ready: ready, pending: VecDeque::new(), done: false })
    }

    pub fn next_addr(&mut self) -> Result<Option<u32>, u8> {
        if let Some(ip) = self.pending.pop_front() {
            return Ok(Some(ip));
        }
        if self.done {
            return Ok(None);
        }
        let Some(qid) = self.query_id else {
            self.done = true;
            return Ok(None);
        };
        match self.client.poll(qid) {
            Ok(resp) => {
                self.query_id = None;
                for ip in resp.addrs.iter() {
                    self.pending.push_back(ip);
                }
                self.done = true;
                Ok(self.pending.pop_front())
            }
            Err(CallError::Error(DnsError::WouldBlock)) => Err(net_code::WOULD_BLOCK),
            Err(e) => {
                self.query_id = None;
                self.done = true;
                Err(dns_code(e))
            }
        }
    }
}

impl Drop for ResolveStream {
    fn drop(&mut self) {
        if let Some(qid) = self.query_id.take() {
            let _ = self.client.cancel(qid);
        }
    }
}
