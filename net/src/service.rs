use crate::device::{self, AddMemoryReply, ConnectReply, Error, Info, InfoReply, RemoveMemoryReply};
use crate::{HEADER, LINK, Op, Request, Status};
use silica_idl_rt::CapList;
use silica_queue::Refused;
use silica_queue::provider::{self, Mapper, Session};
use silica_rt::ipc::{Events, Handle};
use silica_rt::sys::Cap;

pub use silica_queue::provider::Ticket;

pub const CLIENT: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Busy,
    Fail(Status),
}

impl From<Refusal> for provider::Refusal {
    fn from(r: Refusal) -> provider::Refusal {
        match r {
            Refusal::Busy => provider::Refusal::Busy,
            Refusal::Fail(s) => provider::Refusal::Fail(s as u32),
        }
    }
}

pub trait Device {
    type Mapping;

    fn info(&self) -> Info;

    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Self::Mapping), Error>;

    fn unmap(&mut self, mapping: Self::Mapping);

    fn start(&mut self, request: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal>;

    fn signals(&mut self, bits: u64, done: &mut Completions<'_>, link: &mut dyn FnMut(bool));

    fn completion_signals(&self) -> u64 {
        0
    }

    fn kick(&mut self);

    fn deadline(&self) -> Option<u64> {
        None
    }

    fn timeout(&mut self, _done: &mut Completions<'_>) {}

    fn holding(&self) -> usize;

    fn forget_client(&mut self) -> !;
}

pub type Completions<'a> = dyn FnMut(Ticket, Result<u32, Status>) + 'a;

struct Map<'a, D>(&'a mut D);

impl<D: Device> Mapper for Map<'_, D> {
    type Mapping = D::Mapping;
    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, D::Mapping), Refused> {
        self.0.map(frame, bits, writable).map_err(|e| match e {
            Error::Busy => Refused::Busy,
            Error::NotConnected => Refused::NotConnected,
            Error::BadMemory => Refused::BadMemory,
            Error::InUse => Refused::InUse,
            Error::NoRoom | Error::Unknown(_) => Refused::NoRoom,
        })
    }
    fn unmap(&mut self, mapping: D::Mapping) {
        self.0.unmap(mapping)
    }
}

fn error(r: Refused) -> Error {
    match r {
        Refused::Busy => Error::Busy,
        Refused::NotConnected => Error::NotConnected,
        Refused::BadMemory => Error::BadMemory,
        Refused::NoRoom => Error::NoRoom,
        Refused::InUse => Error::InUse,
        Refused::Outside => Error::BadMemory,
    }
}

pub struct Service<D: Device> {
    pub device: D,
    session: Session<D::Mapping>,
    caller: u64,
    wake: Option<Cap>,
}

impl<D: Device> Service<D> {
    pub fn new(device: D, wake: Cap) -> Service<D> {
        Service { device, session: Session::exclusive(wake), caller: 0, wake: None }
    }

    pub fn link(&mut self, up: bool) {
        self.session.event(LINK, 0, up as u32);
    }

    fn pump(&mut self) {
        let (session, device) = (&mut self.session, &mut self.device);
        let info = device.info();
        let largest = info.mtu.saturating_add(HEADER);
        let receive = info.receive_bytes.max(largest);
        let broken = session.take(|raw, ticket, region, _client| {
            let invalid = provider::Refusal::Fail(Status::Invalid as u32);
            let r = Request::decode(raw).ok_or(invalid)?;
            let m = region.ok_or(invalid)?;
            let fits = (r.offset as u64).checked_add(r.length as u64).is_some_and(|end| end <= m.bytes);
            let ok = match r.op {
                Op::Transmit => r.length >= HEADER && r.offload.allowed(r.length, &info),
                Op::Receive => m.writable && r.length >= receive,
            };
            if !(fits && ok) {
                return Err(invalid);
            }
            device.start(&r, m.address + r.offset as u64, ticket)?;
            Ok(ticket)
        });
        if !broken.is_empty() {
            self.session.close(&broken, &mut Map(&mut self.device));
        }
        self.device.kick();
    }

    fn device_event(&mut self, bits: Option<u64>) {
        let session = &mut self.session;
        let mut changed = None;
        {
            let mut done = |ticket: Ticket, r: Result<u32, Status>| match r {
                Ok(n) => session.complete(ticket, 0, n),
                Err(s) => session.complete(ticket, s as u32, 0),
            };
            match bits {
                Some(bits) => self.device.signals(bits, &mut done, &mut |up| changed = Some(up)),
                None => self.device.timeout(&mut done),
            }
        }
        self.session.unmap_finished(&mut Map(&mut self.device));
        if let Some(up) = changed {
            self.link(up);
        }
    }
}

impl<D: Device> device::Server<Handle> for Service<D> {
    fn info(&mut self) -> InfoReply {
        InfoReply { info: self.device.info() }
    }

    fn connect(&mut self, rings: Handle, completions: Handle) -> Result<ConnectReply<Handle>, Error> {
        if !self.session.has_client() && self.device.holding() > 0 {
            self.device.forget_client();
        }
        let owner = silica_protocols::driver_badge::holder(self.caller);
        let requests = self.session.connect(self.caller, owner, rings, completions, &mut Map(&mut self.device)).map_err(error)?;
        Ok(ConnectReply { requests })
    }

    fn add_memory(&mut self, id: u32, frame: Handle, writable: bool) -> Result<AddMemoryReply, Error> {
        self.session.add_memory(self.caller, id, frame, writable, &mut Map(&mut self.device)).map_err(error)?;
        Ok(AddMemoryReply {})
    }

    fn remove_memory(&mut self, id: u32) -> Result<RemoveMemoryReply, Error> {
        self.session.remove_memory(self.caller, id, &mut Map(&mut self.device)).map_err(error)?;
        Ok(RemoveMemoryReply {})
    }
}

impl<D: Device> Events for Service<D> {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.caller = badge;
        device::dispatch(self, request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        if bits & !CLIENT != 0 {
            self.device_event(Some(bits & !CLIENT));
        }
        let ready = self.device.completion_signals();
        if ready != 0 {
            self.device_event(Some(ready));
        }
        if bits & CLIENT != 0 || self.session.has_stalled() {
            self.pump();
        }
        self.wake = self.session.flush();
    }

    fn deadline(&self) -> Option<u64> {
        self.device.deadline()
    }

    fn take_wake(&mut self) -> Option<Cap> {
        self.wake.take()
    }

    fn timer(&mut self) {
        self.device_event(None);
        self.pump();
        self.wake = self.session.flush();
    }
}
