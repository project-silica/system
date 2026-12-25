use silica_protocols::net::{dns as proto, tcp as tcp_proto};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

pub use proto::{Error, IpAddr, QueryKind};

pub const MAX_ADDRS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Refused(Error),
    Open(tcp_proto::Error),
    Stack,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub addrs: [u32; MAX_ADDRS],
    pub count: usize,
    pub ttl_s: u32,
}

impl Resolved {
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

pub struct DnsResolver {
    client: proto::Client<Channel, Handle>,
    cap: Cap,
    _owned: Option<Handle>,
    note: Note,
    bit: u64,
}

impl DnsResolver {
    pub fn open(stack: Cap) -> Result<DnsResolver, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        Self::make(stack, Note::Own(note), 1)
    }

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

    pub fn from_cap(cap: Cap) -> Result<DnsResolver, Failure> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| Failure::NoRoom)?;
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap));
        Ok(DnsResolver { client, cap, _owned: None, note: Note::Own(note), bit: 1 })
    }

    pub fn from_cap_on(cap: Cap, note: Cap, bit: u64) -> DnsResolver {
        let client = proto::Client::<Channel, Handle>::from(Channel::new(cap));
        DnsResolver { client, cap, _owned: None, note: Note::Shared(note), bit }
    }

    pub fn cap(&self) -> Cap {
        self.cap
    }

    pub fn note(&self) -> Cap {
        self.note.cap()
    }

    pub fn query(&mut self, name: &str) -> Result<u32, Failure> {
        let ready = lend(self.note.cap(), Rights::WRITE, self.bit)?;
        Ok(self.client.query(name, ready)?.query_id)
    }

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

    pub fn query_v2(&mut self, name: &str, kind: QueryKind) -> Result<u32, Failure> {
        let ready = lend(self.note.cap(), Rights::WRITE, self.bit)?;
        Ok(self.client.query_v2(name, kind, ready)?.query_id)
    }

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

    pub fn cancel(&mut self, query_id: u32) -> Result<(), Failure> {
        self.client.cancel(query_id)?;
        Ok(())
    }

    pub fn wait(&self, deadline: Option<u64>) -> u64 {
        match sys::recv(self.note.cap(), deadline.map_or(Wait::Forever, Wait::Until)) {
            Ok(m) => m.badge,
            Err(_) => 0,
        }
    }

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
