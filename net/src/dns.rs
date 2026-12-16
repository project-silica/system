//! Capability-scoped async IPv4 DNS resolver (`silica.net.Dns`), opened via
//! `silica.net.Tcp::open_dns` or wrapped directly from a delegated capability.

use silica_protocols::net::{dns as proto, tcp as tcp_proto};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

pub use proto::{Error, IpAddr, QueryKind};

/// Maximum IPv4 addresses returned by a single lookup.
pub const MAX_ADDRS: usize = 8;

/// Why a DNS call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The resolver refused or failed the lookup.
    Refused(Error),
    /// Opening the resolver on `silica.net.Tcp` was refused.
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

/// Resolved dual-stack IPv4/IPv6 addresses and minimum TTL.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedIp {
    pub addrs: [IpAddr; MAX_ADDRS],
    pub count: usize,
    pub ttl_s: u32,
}

impl ResolvedIp {
    pub fn addrs(&self) -> &[IpAddr] {
        &self.addrs[..self.count]
    }
}

/// Resolved IPv4 addresses (host byte order: `10.0.2.3` is `0x0A00_0203`) and TTL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub addrs: [u32; MAX_ADDRS],
    pub count: usize,
    pub ttl_s: u32,
}

impl Resolved {
    /// Slice of resolved IPv4 addresses.
    pub fn addrs(&self) -> &[u32] {
        &self.addrs[..self.count]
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

/// Client wrapper over a `silica.net.Dns` capability.
pub struct DnsResolver {
    client: proto::Client<Channel, Handle>,
    cap: Cap,
    _owned: Option<Handle>,
    note: Note,
    bit: u64,
}

impl DnsResolver {
    /// Mint a capability-scoped DNS resolver from `stack` (`silica.net.Tcp`,
    /// requires the `dns` scope), using a dedicated notification.
    pub fn open(stack: Cap) -> Result<DnsResolver, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        Self::make(stack, Note::Own(note), 1)
    }

    /// Like [`DnsResolver::open`], signalling `bit` on `note` when a query finishes.
    pub fn open_on(stack: Cap, note: Cap, bit: u64) -> Result<DnsResolver, Failure> {
        Self::make(stack, Note::Shared(note), bit)
    }

    fn make(stack: Cap, note: Note, bit: u64) -> Result<DnsResolver, Failure> {
        let mut tcp = tcp_proto::Client::<Channel, Handle>::from(Channel::new(stack));
        let owned = tcp.open_dns()?.resolver;
        let cap = owned.cap();
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap));
        Ok(DnsResolver { client, cap, _owned: Some(owned), note, bit })
    }

    /// Wrap an already-granted `silica.net.Dns` capability using a dedicated notification.
    pub fn from_cap(cap: Cap) -> Result<DnsResolver, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap));
        Ok(DnsResolver { client, cap, _owned: None, note: Note::Own(note), bit: 1 })
    }

    /// Wrap an already-granted `silica.net.Dns` capability using a shared notification.
    pub fn from_cap_on(cap: Cap, note: Cap, bit: u64) -> DnsResolver {
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap));
        DnsResolver { client, cap, _owned: None, note: Note::Shared(note), bit }
    }

    /// The underlying `silica.net.Dns` endpoint capability.
    pub fn cap(&self) -> Cap {
        self.cap
    }

    /// The notification signalled when a query finishes.
    pub fn note(&self) -> Cap {
        self.note.cap()
    }

    /// Start an asynchronous IPv4 (`A`) lookup for `name`; returns its `query_id`.
    pub fn query(&mut self, name: &str) -> Result<u32, Failure> {
        let ready = lend(self.note.cap(), Rights::WRITE, self.bit)?;
        Ok(self.client.query(name, ready)?.query_id)
    }

    /// Poll `query_id`; returns `Ok(None)` while still in flight, or
    /// `Ok(Some(Resolved))` / `Err(...)` (freeing the query slot) once done.
    pub fn poll(&mut self, query_id: u32) -> Result<Option<Resolved>, Failure> {
        match self.client.poll(query_id) {
            Ok(reply) => {
                let mut addrs = [0u32; MAX_ADDRS];
                let mut count = 0;
                for addr in reply.addrs.iter() {
                    if count < MAX_ADDRS {
                        addrs[count] = addr;
                        count += 1;
                    }
                }
                Ok(Some(Resolved { addrs, count, ttl_s: reply.ttl_s }))
            }
            Err(silica_idl_rt::CallError::Error(Error::WouldBlock)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Start an asynchronous dual-stack (`A` / `AAAA` / `Both`) lookup for `name`.
    pub fn query_v2(&mut self, name: &str, kind: QueryKind) -> Result<u32, Failure> {
        let ready = lend(self.note.cap(), Rights::WRITE, self.bit)?;
        Ok(self.client.query_v2(name, kind, ready)?.query_id)
    }

    /// Poll a dual-stack query; returns `Ok(None)` while still in flight.
    pub fn poll_v2(&mut self, query_id: u32) -> Result<Option<ResolvedIp>, Failure> {
        match self.client.poll_v2(query_id) {
            Ok(reply) => {
                let mut addrs = core::array::from_fn(|_| IpAddr { v6: false, hi: 0, lo: 0 });
                let mut count = 0;
                for addr in reply.addrs.iter() {
                    if count < MAX_ADDRS {
                        addrs[count] = addr;
                        count += 1;
                    }
                }
                Ok(Some(ResolvedIp { addrs, count, ttl_s: reply.ttl_s }))
            }
            Err(silica_idl_rt::CallError::Error(Error::WouldBlock)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Cancel an in-flight query and immediately free its slot.
    pub fn cancel(&mut self, query_id: u32) -> Result<(), Failure> {
        self.client.cancel(query_id)?;
        Ok(())
    }

    /// Wait for the resolver's notification (or until `deadline` in monotonic ns).
    pub fn wait(&self, deadline: Option<u64>) -> u64 {
        match sys::recv(self.note.cap(), deadline.map_or(Wait::Forever, Wait::Until)) {
            Ok(m) => m.badge,
            Err(_) => 0,
        }
    }

    /// Convenience helper: issue an async lookup and wait until it completes
    /// or `deadline` (monotonic ns) expires. Cancels on local timeout.
    pub fn resolve(&mut self, name: &str, deadline: Option<u64>) -> Result<Resolved, Failure> {
        let id = self.query(name)?;
        loop {
            if let Some(resolved) = self.poll(id)? {
                return Ok(resolved);
            }
            if let Some(dl) = deadline
                && silica_rt::clock().now() >= dl
            {
                let _ = self.cancel(id);
                return Err(Failure::Refused(Error::TimedOut));
            }
            self.wait(deadline);
        }
    }

    /// Dual-stack convenience helper: issue a `query_v2` and wait until it completes
    /// or `deadline` (monotonic ns) expires.
    pub fn resolve_v2(&mut self, name: &str, kind: QueryKind, deadline: Option<u64>) -> Result<ResolvedIp, Failure> {
        let id = self.query_v2(name, kind)?;
        loop {
            if let Some(resolved) = self.poll_v2(id)? {
                return Ok(resolved);
            }
            if let Some(dl) = deadline
                && silica_rt::clock().now() >= dl
            {
                let _ = self.cancel(id);
                return Err(Failure::Refused(Error::TimedOut));
            }
            self.wait(deadline);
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
    fn resolved_slice_and_failure_conversions() {
        let mut r = Resolved { addrs: [0; MAX_ADDRS], count: 2, ttl_s: 60 };
        r.addrs[0] = 0x0A00_0203;
        r.addrs[1] = 0x0101_0101;
        assert_eq!(r.addrs(), &[0x0A00_0203, 0x0101_0101]);
        assert_eq!(Failure::from(CallError::Error(Error::InvalidName)), Failure::Refused(Error::InvalidName));
        assert_eq!(Failure::from(CallError::Error(tcp_proto::Error::NotGranted)), Failure::Open(tcp_proto::Error::NotGranted));
        assert_eq!(Failure::from(CallError::<Error>::Transport(TransportError::PermissionDenied)), Failure::Stack);
    }
}
