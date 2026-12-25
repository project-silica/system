use crate::device::{
    self, AddMemoryReply, ConnectReply, Error, Info, InfoReply, NamespacesReply, NarrowReply, OpenNamespaceReply, RemoveMemoryReply,
    TraceReply,
};
use crate::{Op, Request, Status};
use silica_idl_rt::CapList;
use silica_queue::Refused;
use silica_queue::provider::{self, Mapper, Session};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Events, Handle, free_slot, release_slot};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};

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

    fn namespaces(&self) -> &[u32] {
        &[1]
    }

    fn namespace_info(&self, nsid: u32) -> Option<Info> {
        (nsid == 1).then(|| self.info())
    }

    fn start_ns(&mut self, _nsid: u32, request: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal> {
        self.start(request, address, ticket)
    }

    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Self::Mapping), Error>;

    fn unmap(&mut self, mapping: Self::Mapping);

    fn start(&mut self, request: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal>;

    fn signals(&mut self, bits: u64, done: &mut Completions<'_>);

    fn kick(&mut self);

    fn deadline(&self) -> Option<u64> {
        None
    }

    fn timeout(&mut self, _done: &mut Completions<'_>) {}

    fn shutdown(&mut self) {}
}

pub type Completions<'a> = dyn FnMut(Ticket, Result<(), Status>) + 'a;

struct Map<'a, D>(&'a mut D);

impl<D: Device> Mapper for Map<'_, D> {
    type Mapping = D::Mapping;
    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, D::Mapping), Refused> {
        self.0.map(frame, bits, writable).map_err(|e| match e {
            Error::Busy => Refused::Busy,
            Error::NotConnected => Refused::NotConnected,
            Error::BadMemory => Refused::BadMemory,
            Error::InUse => Refused::InUse,
            Error::Outside => Refused::Outside,
            Error::NoRoom | Error::NoSuchRequest | Error::NoSuchNamespace | Error::Unknown(_) => Refused::NoRoom,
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
        Refused::Outside => Error::Outside,
    }
}

fn status(s: Result<(), Status>) -> u32 {
    s.map_or_else(|s| s as u32, |()| 0)
}

const NARROWED: u64 = 1 << 63;
pub const SHARE: usize = 96;
pub const CLIENT_SHARE: usize = SHARE / 4;
pub const BLOCK_PROGRAMS: usize = silica_protocols::driver_badge::BLOCK_PROGRAMS;
const INNER_PER_FIRST: u32 = 4;
const WINDOWS_MOST: usize = 1 << 12;
const LOOKS: usize = 32;

pub const TRACED: u64 = 1 << 62;

const END_FLUSH_TAG: u64 = u64::MAX;
const END_FLUSH_NS: u64 = 5_000_000_000;
const TRACES: usize = 16;

#[derive(Clone, Copy, Debug, Default)]
struct Trace {
    client: u64,
    tag: u64,
    ticket: Option<Ticket>,
    taken: u64,
    started: u64,
    done: u64,
}

#[derive(Debug)]
struct Window {
    owner: u64,
    first: u64,
    blocks: u64,
    nsid: u32,
    under: Option<usize>,
    inner: u32,
    keep: Handle,
}

struct Windows {
    all: Vec<Option<Window>>,
    cursor: usize,
}

impl Windows {
    fn new() -> Windows {
        Windows { all: Vec::new(), cursor: 0 }
    }

    fn owner(&self, badge: u64) -> u64 {
        if badge < NARROWED {
            return silica_protocols::driver_badge::holder(badge);
        }
        let at = usize::try_from(badge - NARROWED).ok();
        at.and_then(|k| self.all.get(k)).and_then(Option::as_ref).map_or(u64::MAX, |w| w.owner)
    }

    fn reach(&self, badge: u64, info: &Info) -> (u64, u64) {
        if badge < NARROWED {
            return (0, info.blocks);
        }
        let at = usize::try_from(badge - NARROWED).ok();
        at.and_then(|k| self.all.get(k)).and_then(Option::as_ref).map_or((0, 0), |w| (w.first, w.blocks))
    }

    fn nsid(&self, badge: u64, default_nsid: u32) -> u32 {
        if badge < NARROWED {
            return default_nsid;
        }
        let at = usize::try_from(badge - NARROWED).ok();
        at.and_then(|k| self.all.get(k)).and_then(Option::as_ref).map_or(default_nsid, |w| w.nsid)
    }
}

struct Flushes {
    dirty: bool,
    ok: bool,
    on_device: Option<Ticket>,
    riding: Vec<Ticket>,
    next: Vec<Ticket>,
}

pub struct Service<D: Device> {
    pub device: D,
    session: Session<D::Mapping>,
    endpoint: Cap,
    windows: Windows,
    flushes: Flushes,
    traces: [Trace; TRACES],
    next_trace: usize,
    caller: u64,
    looks: core::cell::Cell<usize>,
    wake: Option<Cap>,
    ending: Option<Ending>,
}

struct Ending {
    started: bool,
    result: Option<Result<(), Status>>,
    deadline: u64,
}

fn flush_request(ticket: Ticket) -> Request {
    Request { op: Op::Flush, memory: 0, block: 0, offset: 0, blocks: 0, tag: ticket.tag() }
}

impl<D: Device> Service<D> {
    pub fn new(device: D, wake: Cap, endpoint: Cap) -> Service<D> {
        Service {
            device,
            session: Session::new(wake),
            endpoint,
            windows: Windows::new(),
            flushes: Flushes { dirty: true, ok: true, on_device: None, riding: Vec::new(), next: Vec::new() },
            traces: [Trace::default(); TRACES],
            next_trace: 0,
            caller: 0,
            looks: core::cell::Cell::new(LOOKS),
            wake: None,
            ending: None,
        }
    }

    fn pump(&mut self) {
        self.next_flush();
        let (session, device, windows, flushes) = (&mut self.session, &mut self.device, &self.windows, &mut self.flushes);
        let (traces, next_trace) = (&mut self.traces, &mut self.next_trace);
        let default_nsid = device.namespaces().first().copied().unwrap_or(1);
        let clock = silica_rt::clock();
        let broken = session.take(|raw, ticket, region, client| {
            let traced = ticket.tag() & TRACED != 0;
            if traced {
                traces[*next_trace] = Trace { client, tag: ticket.tag(), ticket: None, taken: clock.now(), started: 0, done: 0 };
            }
            let r = Service::<D>::check_and_start(device, windows, flushes, default_nsid, raw, ticket, region, client);
            if traced {
                if let Ok(t) = r {
                    traces[*next_trace].started = clock.now();
                    traces[*next_trace].ticket = Some(t);
                }
                *next_trace = (*next_trace + 1) % TRACES;
            }
            r
        });
        if !broken.is_empty() {
            self.session.close(&broken, &mut Map(&mut self.device));
        }
        self.device.kick();
    }

    #[allow(clippy::too_many_arguments)]
    fn check_and_start(
        device: &mut D,
        windows: &Windows,
        flushes: &mut Flushes,
        default_nsid: u32,
        raw: &silica_queue::Raw,
        ticket: Ticket,
        region: Option<provider::Region>,
        client: u64,
    ) -> Result<Ticket, provider::Refusal> {
        let invalid = provider::Refusal::Fail(Status::Invalid as u32);
        let r = Request::decode(raw).ok_or(invalid)?;
        let nsid = windows.nsid(client, default_nsid);
        let info = device.namespace_info(nsid).ok_or(invalid)?;
        let (first, blocks) = windows.reach(client, &info);
        if r.op == Op::Flush {
            if blocks == 0 {
                return Err(invalid);
            }
            let ticket = ticket.without_memory();
            if !info.write_cache || (flushes.on_device.is_none() && !flushes.dirty && flushes.ok) {
                return Err(provider::Refusal::Fail(0));
            }
            if flushes.on_device.is_some() {
                if flushes.dirty {
                    flushes.next.push(ticket)
                } else {
                    flushes.riding.push(ticket)
                }
                return Ok(ticket);
            }
            device.start_ns(nsid, &r, 0, ticket)?;
            flushes.on_device = Some(ticket);
            flushes.dirty = false;
            return Ok(ticket);
        }
        let m = region.ok_or(invalid)?;
        let bytes = r.blocks as u64 * info.block_size as u64;
        let within = r.blocks != 0 && r.blocks <= info.max_blocks && r.block.checked_add(r.blocks as u64).is_some_and(|e| e <= blocks);
        let in_memory = r.offset.is_multiple_of(512) && r.offset as u64 + bytes <= m.bytes;
        let allowed = match r.op {
            Op::Read => m.writable,
            _ => !info.read_only,
        };
        if !(within && in_memory && allowed) {
            return Err(invalid);
        }
        let ticket = if r.op == Op::Write { ticket.marked() } else { ticket };
        let on_device = Request { block: first + r.block, ..r };
        device.start_ns(nsid, &on_device, m.address + r.offset as u64, ticket)?;
        Ok(ticket)
    }

    fn next_flush(&mut self) {
        let f = &mut self.flushes;
        if f.on_device.is_some() || f.next.is_empty() {
            return;
        }
        let first = f.next[0];
        match self.device.start(&flush_request(first), 0, first) {
            Ok(()) => {
                f.on_device = Some(first);
                f.dirty = false;
                f.riding = f.next.split_off(1);
                f.next.clear();
            }
            Err(Refusal::Busy) => {}
            Err(Refusal::Fail(s)) => {
                for t in core::mem::take(&mut f.next) {
                    self.session.complete(t, s as u32, 0);
                }
            }
        }
    }

    fn device_event(&mut self, bits: Option<u64>) {
        let (session, traces, flushes, ending) = (&mut self.session, &mut self.traces, &mut self.flushes, &mut self.ending);
        let clock = silica_rt::clock();
        let mut done = |ticket: Ticket, s: Result<(), Status>| {
            if ticket == provider::Ticket::own(END_FLUSH_TAG) {
                if let Some(e) = ending.as_mut() {
                    e.result = Some(s);
                }
                return;
            }
            if ticket.tag() & TRACED != 0
                && let Some(t) = traces.iter_mut().find(|t| t.ticket == Some(ticket) && t.done == 0)
            {
                t.done = clock.now();
            }
            if ticket.is_marked() && s.is_ok() {
                flushes.dirty = true;
            }
            if flushes.on_device == Some(ticket) {
                flushes.on_device = None;
                flushes.ok = s.is_ok();
                flushes.dirty |= s.is_err();
                for t in core::mem::take(&mut flushes.riding) {
                    if let Some(tr) = traces.iter_mut().find(|tr| tr.ticket == Some(t) && tr.done == 0) {
                        tr.done = clock.now();
                    }
                    session.complete(t, status(s), 0);
                }
            }
            session.complete(ticket, status(s), 0)
        };
        match bits {
            Some(bits) => self.device.signals(bits, &mut done),
            None => self.device.timeout(&mut done),
        }
        self.next_flush();
        self.session.unmap_finished(&mut Map(&mut self.device));
    }

    fn spend(&self) -> bool {
        let n = self.looks.get();
        if n > 0 {
            self.looks.set(n - 1);
        }
        n > 0
    }

    fn idle(&self, k: usize) -> bool {
        let Some(w) = self.windows.all.get(k).and_then(Option::as_ref) else { return false };
        if !self.spend() || !matches!(sys::inspect_slot(slots::SPACE, w.keep.cap().0), Ok(Some(s)) if !s.derived) {
            return false;
        }
        let badge = NARROWED + k as u64;
        !self.session.has(badge) || (self.spend() && !self.session.connected(badge))
    }

    fn unheld(&self, k: usize) -> bool {
        let Some(w) = self.windows.all.get(k).and_then(Option::as_ref) else { return false };
        if !self.idle(k) {
            return false;
        }
        if w.under.is_some() || w.inner == 0 {
            return true;
        }
        let inner = |i: &usize| self.windows.all[*i].as_ref().is_some_and(|x| x.under == Some(k));
        (0..self.windows.all.len()).filter(inner).all(|i| self.idle(i))
    }

    fn give_back(&mut self, which: impl Fn(&Window) -> bool) -> bool {
        let (n, start) = (self.windows.all.len(), self.windows.cursor);
        for step in 0..n {
            if self.looks.get() == 0 {
                return false;
            }
            let k = (start + step) % n;
            if !self.windows.all[k].as_ref().is_some_and(&which) {
                continue;
            }
            self.windows.cursor = (k + 1) % n;
            if self.unheld(k) {
                self.end_window(k);
                return true;
            }
        }
        false
    }

    fn kept(&self, whose: impl Fn(u64) -> bool + Copy) -> usize {
        self.windows.all.iter().flatten().filter(|w| whose(w.owner)).count() + self.session.kept_by(whose)
    }

    fn room(&mut self, owner: u64, need: usize) -> Result<(), Error> {
        use silica_protocols::driver_badge::{is_delegated, share};
        let program = share(owner);
        let mine = move |o: u64| share(o) == program;
        let client = move |o: u64| o == owner;
        let limits: [(&dyn Fn(u64) -> bool, usize); 2] =
            [(&mine, SHARE), (&client, if is_delegated(owner) { CLIENT_SHARE } else { SHARE })];
        for (whose, most) in limits {
            if self.kept(whose) + need <= most {
                continue;
            }
            let mut looks = self.looks.get();
            self.session.close_gone(whose, &mut looks, &mut Map(&mut self.device));
            self.looks.set(looks);
            while self.kept(whose) + need > most {
                if !self.give_back(|w| whose(w.owner)) {
                    return Err(Error::NoRoom);
                }
            }
        }
        Ok(())
    }

    fn spare(&mut self, n: usize) -> Result<(), Error> {
        loop {
            let mut taken = Vec::new();
            while taken.len() < n {
                let Some(s) = free_slot() else { break };
                taken.push(s);
            }
            let enough = taken.len() == n;
            for s in taken {
                release_slot(s);
            }
            if enough {
                return Ok(());
            }
            if !self.give_back(|_| true) {
                return Err(Error::NoRoom);
            }
        }
    }

    fn end_window(&mut self, k: usize) {
        let Some(w) = self.windows.all[k].take() else { return };
        let badge = NARROWED + k as u64;
        for t in self.traces.iter_mut().filter(|t| t.client == badge) {
            *t = Trace::default();
        }
        self.session.disconnect(badge, &mut Map(&mut self.device));
        let under = w.under;
        drop(w);
        match under {
            Some(f) => {
                if let Some(first) = self.windows.all[f].as_mut() {
                    first.inner = first.inner.saturating_sub(1);
                }
            }
            None => {
                for i in 0..self.windows.all.len() {
                    if self.windows.all[i].as_ref().is_some_and(|w| w.under == Some(k)) {
                        self.end_window(i);
                    }
                }
            }
        }
    }

    fn begin_end(&mut self) {
        if self.ending.is_some() {
            return;
        }
        if !self.device.info().write_cache {
            self.finish_end("no write cache");
        }
        self.ending = Some(Ending { started: false, result: None, deadline: silica_rt::clock().now() + END_FLUSH_NS });
        self.end_step();
    }

    fn end_step(&mut self) {
        let (device, Some(e)) = (&mut self.device, self.ending.as_mut()) else { return };
        if !e.started && e.result.is_none() {
            let ticket = provider::Ticket::own(END_FLUSH_TAG);
            match device.start(&flush_request(ticket), 0, ticket) {
                Ok(()) => {
                    e.started = true;
                    device.kick();
                }
                Err(Refusal::Busy) => {}
                Err(Refusal::Fail(_)) => e.result = Some(Err(Status::Io)),
            }
        }
        let (result, late) = (e.result, silica_rt::clock().now() >= e.deadline);
        match result {
            Some(Ok(())) => self.finish_end("its write cache flushed"),
            Some(Err(_)) => self.finish_end("its write cache's flush failed"),
            None if late => self.finish_end("its write cache's flush did not finish in time"),
            None => {}
        }
    }

    fn finish_end(&mut self, said: &str) -> ! {
        self.device.shutdown();
        silica_rt::println!("block: the driver ended in order, {said}");
        silica_rt::exit(0)
    }

    fn give_window(&self, k: usize) -> Result<Handle, Error> {
        let keep = self.windows.all[k].as_ref().ok_or(Error::NoRoom)?.keep.cap();
        let slot = free_slot().ok_or(Error::NoRoom)?;
        if sys::cap_derive(slots::SPACE, slot, keep, Rights(Rights::WRITE.0 | Rights::GRANT.0), 0).is_err() {
            release_slot(slot);
            return Err(Error::NoRoom);
        }
        Ok(Handle::new(Cap(slot)))
    }

    fn alloc_window(&mut self, owner: u64, first: u64, blocks: u64, nsid: u32, under: Option<usize>) -> Result<Handle, Error> {
        self.room(owner, 1)?;
        let k = match self.windows.all.iter().position(Option::is_none) {
            Some(k) => k,
            None if self.windows.all.len() < WINDOWS_MOST => {
                self.windows.all.try_reserve(1).map_err(|_| Error::NoRoom)?;
                self.windows.all.push(None);
                self.windows.all.len() - 1
            }
            None => {
                if !self.give_back(|_| true) {
                    return Err(Error::NoRoom);
                }
                self.windows.all.iter().position(Option::is_none).ok_or(Error::NoRoom)?
            }
        };
        let keep = match free_slot() {
            Some(s) => s,
            None => {
                self.give_back(|_| true);
                free_slot().ok_or(Error::NoRoom)?
            }
        };
        let badge = NARROWED + k as u64;
        if sys::cap_derive(slots::SPACE, keep, self.endpoint, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge).is_err() {
            release_slot(keep);
            return Err(Error::NoRoom);
        }
        self.windows.all[k] = Some(Window { owner, first, blocks, nsid, under, inner: 0, keep: Handle::new(Cap(keep)) });
        if let Some(f) = under
            && let Some(w) = self.windows.all[f].as_mut()
        {
            w.inner += 1;
        }
        self.give_window(k)
    }
}

impl<D: Device> device::Server<Handle> for Service<D> {
    fn info(&mut self) -> InfoReply {
        let default_nsid = self.device.namespaces().first().copied().unwrap_or(1);
        let nsid = self.windows.nsid(self.caller, default_nsid);
        let mut info = self.device.namespace_info(nsid).unwrap_or_else(|| self.device.info());
        info.blocks = self.windows.reach(self.caller, &info).1;
        InfoReply { info }
    }

    fn trace(&mut self, tag: u64) -> Result<TraceReply, Error> {
        let newest = (1..=TRACES).map(|back| (self.next_trace + TRACES - back) % TRACES);
        let t = newest
            .map(|i| &self.traces[i])
            .find(|t| t.tag == tag && t.client == self.caller && t.taken != 0)
            .ok_or(Error::NoSuchRequest)?;
        Ok(TraceReply { taken: t.taken, started: t.started, done: t.done })
    }

    fn narrow(&mut self, first: u64, blocks: u64) -> Result<NarrowReply<Handle>, Error> {
        let default_nsid = self.device.namespaces().first().copied().unwrap_or(1);
        let caller = self.caller;
        let nsid = self.windows.nsid(caller, default_nsid);
        let info = self.device.namespace_info(nsid).ok_or(Error::Outside)?;
        let (base, reach) = self.windows.reach(caller, &info);
        if blocks == 0 || first.checked_add(blocks).is_none_or(|end| end > reach) {
            return Err(Error::Outside);
        }
        let first = base + first;
        let owner = self.windows.owner(caller);
        let under = (caller >= NARROWED).then(|| {
            let k = (caller - NARROWED) as usize;
            self.windows.all[k].as_ref().and_then(|w| w.under).unwrap_or(k)
        });
        if let Some(f) = under {
            let full = |s: &Self| s.windows.all[f].as_ref().is_none_or(|w| w.inner >= INNER_PER_FIRST);
            if full(self) && (!self.give_back(|w| w.under == Some(f)) || full(self)) {
                return Err(Error::NoRoom);
            }
        }
        let device = self.alloc_window(owner, first, blocks, nsid, under)?;
        Ok(NarrowReply { device })
    }

    fn namespaces(&mut self) -> NamespacesReply<'_> {
        if self.caller >= NARROWED {
            return NamespacesReply { ids: silica_idl_rt::Array::new(&[]) };
        }
        NamespacesReply { ids: silica_idl_rt::Array::new(self.device.namespaces()) }
    }

    fn open_namespace(&mut self, nsid: u32) -> Result<OpenNamespaceReply<Handle>, Error> {
        if self.caller >= NARROWED {
            return Err(Error::Outside);
        }
        let info = self.device.namespace_info(nsid).ok_or(Error::NoSuchNamespace)?;
        let owner = self.windows.owner(self.caller);
        let device = self.alloc_window(owner, 0, info.blocks, nsid, None)?;
        Ok(OpenNamespaceReply { device })
    }

    fn connect(&mut self, rings: Handle, completions: Handle) -> Result<ConnectReply<Handle>, Error> {
        let owner = self.windows.owner(self.caller);
        self.room(owner, 2)?;
        self.spare(2)?;
        let requests = self.session.connect(self.caller, owner, rings, completions, &mut Map(&mut self.device)).map_err(error)?;
        Ok(ConnectReply { requests })
    }

    fn add_memory(&mut self, id: u32, frame: Handle, writable: bool) -> Result<AddMemoryReply, Error> {
        self.room(self.windows.owner(self.caller), 2)?;
        self.spare(2)?;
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
        self.looks.set(LOOKS);
        device::dispatch(self, request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        let device = bits & !(CLIENT | silica_rt::END);
        if device != 0 {
            self.device_event(Some(device));
        }
        if bits & silica_rt::END != 0 {
            self.begin_end();
        }
        self.after_event(bits & CLIENT != 0 || self.session.has_stalled());
    }

    fn deadline(&self) -> Option<u64> {
        match (self.device.deadline(), self.ending.as_ref().map(|e| e.deadline)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn take_wake(&mut self) -> Option<Cap> {
        self.wake.take()
    }

    fn timer(&mut self) {
        self.device_event(None);
        self.after_event(true);
    }
}

impl<D: Device> Service<D> {
    fn after_event(&mut self, pump: bool) {
        if self.ending.is_some() {
            self.end_step();
        } else if pump {
            self.pump();
        }
        self.wake = self.session.flush();
    }
}
