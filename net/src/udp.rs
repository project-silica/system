//! Dual-stack holder-paid UDP sockets (`silica.net.Udp`), opened via
//! `silica.net.Tcp::open_udp_v2` over a caller-lent shared ring `Frame`.

use silica_protocols::net::{tcp as tcp_proto, udp as proto};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Memory, Object};
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

pub use proto::{Endpoint, Error, SockAddr};

/// Maximum single UDP datagram payload supported by `netd` (1500 MTU - 20 IPv4 - 8 UDP).
pub const MAX_DATAGRAM: usize = 1472;
/// Fixed datagram frame header inside the caller-lent UDP ring.
pub const FRAME_HDR: usize = 24;
/// Default caller-lent ring size (`2^16 = 64 KiB`, 32 KiB RX + 32 KiB TX).
pub const DEFAULT_RING_BITS: u8 = 16;

/// Why a UDP operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The socket refused the call.
    Refused(Error),
    /// Opening the socket on `silica.net.Tcp` was refused.
    Open(tcp_proto::Error),
    /// Transport or protocol failure talking to the stack.
    Stack,
    /// Local capability slot or notification allocation failed.
    NoRoom,
}

impl From<silica_idl_rt::CallError<Error>> for Failure {
    fn from(e: silica_idl_rt::CallError<Error>) -> Failure {
        match e {
            silica_idl_rt::CallError::Error(e) => Failure::Refused(e),
            silica_idl_rt::CallError::Transport(_) => Failure::Stack,
        }
    }
}

impl From<silica_idl_rt::CallError<tcp_proto::Error>> for Failure {
    fn from(e: silica_idl_rt::CallError<tcp_proto::Error>) -> Failure {
        match e {
            silica_idl_rt::CallError::Error(e) => Failure::Open(e),
            silica_idl_rt::CallError::Transport(_) => Failure::Stack,
        }
    }
}

enum Note {
    Own(Object),
    Shared(Cap),
}

impl Note {
    fn cap(&self) -> Cap {
        match self {
            Note::Own(o) => o.cap(),
            Note::Shared(c) => *c,
        }
    }
}

/// An owned dual-stack holder-paid UDP socket backed by a caller-lent ring `Frame`.
pub struct UdpSocket {
    client: proto::Client<Channel, Handle>,
    _cap: Handle,
    _ring: Memory,
    rx: StreamConsumer,
    tx: StreamProducer,
    requests: Handle,
    note: Note,
    local: SockAddr,
    closed: bool,
}

impl UdpSocket {
    /// Open an IPv4 UDP socket on `stack` (`silica.net.Tcp`) bound to `0.0.0.0:port`
    /// (`0` for ephemeral, non-zero matching `listen=<port>`).
    pub fn open(stack: Cap, port: u16) -> Result<UdpSocket, Failure> {
        let bind = tcp_proto::SockAddr { v6: false, hi: 0, lo: 0, port };
        Self::open_v2(stack, bind, DEFAULT_RING_BITS)
    }

    /// Like [`UdpSocket::open`], signalling `bit` on `note` when datagrams arrive.
    pub fn open_on(stack: Cap, port: u16, note: Cap, bit: u64) -> Result<UdpSocket, Failure> {
        let bind = tcp_proto::SockAddr { v6: false, hi: 0, lo: 0, port };
        Self::open_v2_on(stack, bind, DEFAULT_RING_BITS, note, bit)
    }

    /// Open a dual-stack IPv4/IPv6 holder-paid UDP socket with a `2^ring_bits` ring `Frame`.
    pub fn open_v2(stack: Cap, bind: tcp_proto::SockAddr, ring_bits: u8) -> Result<UdpSocket, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        Self::make(stack, bind, ring_bits, Note::Own(note), 1)
    }

    /// Like [`UdpSocket::open_v2`], signalling `bit` on the caller's shared `note`.
    pub fn open_v2_on(stack: Cap, bind: tcp_proto::SockAddr, ring_bits: u8, note: Cap, bit: u64) -> Result<UdpSocket, Failure> {
        Self::make(stack, bind, ring_bits, Note::Shared(note), bit)
    }

    fn make(stack: Cap, bind: tcp_proto::SockAddr, ring_bits: u8, note: Note, bit: u64) -> Result<UdpSocket, Failure> {
        let ring = Memory::new(ring_bits).map_err(|_| Failure::NoRoom)?;
        let size = 1usize << ring_bits;
        let m = ring.shared();
        for at in (0..2 * STREAM_HEADER).step_by(8) {
            m.write64(at, 0);
        }
        let c = (size - 2 * STREAM_HEADER) / 2;
        let rx =
            StreamConsumer::new(m.part(0, STREAM_HEADER).ok_or(Failure::NoRoom)?, m.part(2 * STREAM_HEADER, c).ok_or(Failure::NoRoom)?)
                .ok_or(Failure::NoRoom)?;
        let tx = StreamProducer::new(
            m.part(STREAM_HEADER, STREAM_HEADER).ok_or(Failure::NoRoom)?,
            m.part(2 * STREAM_HEADER + c, c).ok_or(Failure::NoRoom)?,
        )
        .ok_or(Failure::NoRoom)?;

        let mut tcp = tcp_proto::Client::<Channel, Handle>::from(Channel::new(stack));
        let ring_cap = lend(ring.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)?;
        let ready = lend(note.cap(), Rights::WRITE, bit)?;
        let reply = tcp.open_udp_v2(bind, ring_cap, ready)?;
        let cap = reply.socket;
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap.cap()));
        let local = SockAddr { v6: reply.local.v6, hi: reply.local.hi, lo: reply.local.lo, port: reply.local.port };
        Ok(UdpSocket { client, _cap: cap, _ring: ring, rx, tx, requests: reply.requests, note, local, closed: false })
    }

    /// The bound local UDP port.
    pub fn local_port(&self) -> u16 {
        self.local.port
    }

    /// The bound local dual-stack address snapshot from `open_udp_v2`.
    pub fn bound_addr(&self) -> SockAddr {
        self.local.clone()
    }

    /// The underlying `silica.net.Udp` endpoint capability.
    pub fn cap(&self) -> Cap {
        self._cap.cap()
    }

    /// The notification signalled when a datagram arrives.
    pub fn note(&self) -> Cap {
        self.note.cap()
    }

    /// Query the socket's bound IPv4 address and port from `netd`.
    pub fn local_endpoint(&mut self) -> Result<Endpoint, Failure> {
        Ok(self.client.local_endpoint()?.endpoint)
    }

    /// Query the socket's bound dual-stack address and port from `netd`.
    pub fn local_addr(&mut self) -> Result<SockAddr, Failure> {
        Ok(self.client.local_addr()?.addr)
    }

    /// Send one IPv4 datagram synchronously (validating peer scope & size via RPC).
    pub fn send_to(&mut self, peer: Endpoint, data: &[u8]) -> Result<usize, Failure> {
        Ok(self.client.send_to(peer, data)?.sent as usize)
    }

    /// Send one dual-stack datagram synchronously (validating peer scope & size via RPC).
    pub fn send_to_v2(&mut self, peer: SockAddr, data: &[u8]) -> Result<usize, Failure> {
        Ok(self.client.send_to_v2(peer, data)?.sent as usize)
    }

    /// Enqueue one dual-stack datagram directly into the holder-paid TX ring (zero IPC).
    pub fn send_to_ring(&mut self, peer: SockAddr, data: &[u8]) -> Result<usize, Failure> {
        if data.len() > MAX_DATAGRAM {
            return Err(Failure::Refused(Error::TooLarge));
        }
        if peer.port == 0 || (peer.hi == 0 && peer.lo == 0) {
            return Err(Failure::Refused(Error::BadArgument));
        }
        let total = FRAME_HDR + data.len();
        if self.tx.room() < total {
            return Err(Failure::Refused(Error::WouldBlock));
        }
        let mut hdr = [0u8; FRAME_HDR];
        hdr[0] = u8::from(peer.v6);
        hdr[2..4].copy_from_slice(&peer.port.to_le_bytes());
        hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[8..16].copy_from_slice(&peer.hi.to_le_bytes());
        hdr[16..24].copy_from_slice(&peer.lo.to_le_bytes());
        self.tx.write(&hdr);
        self.tx.write(data);
        if self.tx.wake_needed() {
            let _ = sys::signal(self.requests.cap());
        }
        Ok(data.len())
    }

    /// Dequeue the oldest received dual-stack datagram from the holder-paid RX ring (zero IPC).
    pub fn recv_from_v2(&mut self, buf: &mut [u8]) -> Result<(usize, SockAddr), Failure> {
        let avail = self.rx.available().map_err(|_| Failure::Stack)?;
        if avail < FRAME_HDR {
            return Err(Failure::Refused(Error::WouldBlock));
        }
        let mut hdr = [0u8; FRAME_HDR];
        if !matches!(self.rx.read(&mut hdr), Ok(Read::Bytes(n)) if n == FRAME_HDR) {
            return Err(Failure::Refused(Error::WouldBlock));
        }
        let v6 = (hdr[0] & 1) != 0;
        let port = u16::from_le_bytes([hdr[2], hdr[3]]);
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let hi = u64::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15]]);
        let lo = u64::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23]]);
        let peer = SockAddr { v6, hi, lo, port };
        let keep = buf.len().min(len);
        let mut read = 0usize;
        while read < keep {
            match self.rx.read(&mut buf[read..keep]) {
                Ok(Read::Bytes(n)) if n > 0 => read += n,
                _ => break,
            }
        }
        let mut discard = len.saturating_sub(read);
        let mut sink = [0u8; 256];
        while discard > 0 {
            let chunk = discard.min(sink.len());
            match self.rx.read(&mut sink[..chunk]) {
                Ok(Read::Bytes(n)) if n > 0 => discard -= n,
                _ => break,
            }
        }
        Ok((read, peer))
    }

    /// Dequeue the oldest received IPv4 datagram from the holder-paid RX ring.
    pub fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, Endpoint), Failure> {
        let (n, peer) = self.recv_from_v2(buf)?;
        let address = if peer.v6 { 0 } else { (peer.hi >> 32) as u32 };
        Ok((n, Endpoint { address, port: peer.port }))
    }

    /// Arm RX wake notification before sleeping (`false` if a datagram is already queued).
    pub fn sleep_read(&mut self) -> bool {
        self.rx.sleep()
    }

    /// Wait for the socket's notification (or until `deadline` in monotonic ns).
    pub fn wait(&self, deadline: Option<u64>) -> u64 {
        match sys::recv(self.note.cap(), deadline.map_or(Wait::Forever, Wait::Until)) {
            Ok(m) => m.badge,
            Err(_) => 0,
        }
    }

    /// Configure per-socket UDP and IP options (`UdpOptions`).
    pub fn set_options(&mut self, options: silica_protocols::net::udp::UdpOptions) -> Result<(), Failure> {
        self.client.set_options(options)?;
        Ok(())
    }

    /// Read active per-socket UDP and IP options (`UdpOptions`).
    pub fn get_options(&mut self) -> Result<silica_protocols::net::udp::UdpOptions, Failure> {
        Ok(self.client.get_options()?.options)
    }

    /// Close the socket explicitly and release its port and ring mapping.
    pub fn close(mut self) -> Result<(), Failure> {
        self.closed = true;
        self.client.close()?;
        Ok(())
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.client.close();
        }
    }
}

fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, Failure> {
    let slot = silica_rt::ipc::free_slot().ok_or(Failure::NoRoom)?;
    sys::cap_derive(silica_rt::slots::SPACE, slot, cap, rights, badge).map_err(|_| {
        silica_rt::ipc::release_slot(slot);
        Failure::NoRoom
    })?;
    Ok(Handle::new(Cap(slot)))
}
