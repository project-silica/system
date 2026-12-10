//! Capability-scoped UDP sockets (`silica.net.Udp`), opened via
//! `silica.net.Tcp::open_udp`.

use silica_protocols::net::{tcp as tcp_proto, udp as proto};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

pub use proto::{Endpoint, Error};

/// Maximum single UDP datagram payload supported by `netd` (1500 MTU - 20 IPv4 - 8 UDP).
pub const MAX_DATAGRAM: usize = 1472;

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

/// An owned capability-scoped IPv4 UDP socket.
pub struct UdpSocket {
    client: proto::Client<Channel, Handle>,
    _cap: Option<Handle>,
    note: Note,
    local_port: u16,
    closed: bool,
}

impl UdpSocket {
    /// Open a UDP socket on `stack` (`silica.net.Tcp`) bound to `port`
    /// (`0` for an ephemeral port, non-zero matching `listen=<port>`), using
    /// a dedicated notification.
    pub fn open(stack: Cap, port: u16) -> Result<UdpSocket, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        Self::make(stack, port, Note::Own(note), 1)
    }

    /// Like [`UdpSocket::open`], signalling `bit` on the caller's notification
    /// `note` whenever a datagram arrives.
    pub fn open_on(stack: Cap, port: u16, note: Cap, bit: u64) -> Result<UdpSocket, Failure> {
        Self::make(stack, port, Note::Shared(note), bit)
    }

    fn make(stack: Cap, port: u16, note: Note, bit: u64) -> Result<UdpSocket, Failure> {
        let mut tcp = tcp_proto::Client::<Channel, Handle>::from(Channel::new(stack));
        let ready = lend(note.cap(), Rights::WRITE, bit)?;
        let reply = tcp.open_udp(port, ready)?;
        let cap = reply.socket;
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap.cap()));
        Ok(UdpSocket { client, _cap: Some(cap), note, local_port: reply.local_port, closed: false })
    }

    /// Wrap an already-minted `silica.net.Udp` capability handle and its
    /// associated `ready` notification.
    pub fn from_cap(cap: Handle, local_port: u16, note: Cap) -> UdpSocket {
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap.cap()));
        UdpSocket { client, _cap: Some(cap), note: Note::Shared(note), local_port, closed: false }
    }

    /// The bound local UDP port.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// The underlying `silica.net.Udp` endpoint capability.
    pub fn cap(&self) -> Cap {
        self._cap.as_ref().expect("socket holds capability").cap()
    }

    /// The notification signalled when a datagram arrives.
    pub fn note(&self) -> Cap {
        self.note.cap()
    }

    /// Query the socket's bound IPv4 address and port.
    pub fn local_endpoint(&mut self) -> Result<Endpoint, Failure> {
        Ok(self.client.local_endpoint()?.endpoint)
    }

    /// Send one datagram (up to [`MAX_DATAGRAM`] bytes) to `peer`.
    pub fn send_to(&mut self, peer: Endpoint, data: &[u8]) -> Result<usize, Failure> {
        Ok(self.client.send_to(peer, data)?.sent as usize)
    }

    /// Receive the oldest queued datagram into `buf`, returning `(copied_len, peer)`.
    /// Returns `Err(Failure::Refused(Error::WouldBlock))` when no datagram is waiting.
    pub fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, Endpoint), Failure> {
        let reply = self.client.recv_from()?;
        let n = buf.len().min(reply.data.len());
        buf[..n].copy_from_slice(&reply.data[..n]);
        Ok((n, reply.peer))
    }

    /// Wait for the socket's notification (or until `deadline` in monotonic ns).
    pub fn wait(&self, deadline: Option<u64>) -> u64 {
        match sys::recv(self.note.cap(), deadline.map_or(Wait::Forever, Wait::Until)) {
            Ok(m) => m.badge,
            Err(_) => 0,
        }
    }

    /// Close the socket explicitly and release its port and receive queue.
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

#[cfg(test)]
mod tests {
    use super::*;
    use silica_idl_rt::{CallError, TransportError};

    #[test]
    fn failure_conversions_preserve_refusals() {
        assert_eq!(Failure::from(CallError::Error(Error::WouldBlock)), Failure::Refused(Error::WouldBlock));
        assert_eq!(Failure::from(CallError::Error(Error::NotGranted)), Failure::Refused(Error::NotGranted));
        assert_eq!(Failure::from(CallError::Error(tcp_proto::Error::NotGranted)), Failure::Open(tcp_proto::Error::NotGranted));
        assert_eq!(Failure::from(CallError::<Error>::Transport(TransportError::PermissionDenied)), Failure::Stack);
    }
}
