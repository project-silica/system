use crate::{
    COMPLETION_BYTES, COMPLETIONS_AT, Completion, EVENT_BYTES, EVENT_SLOTS, EVENTS_AT, MEMORIES, QUEUE, REQUEST_BYTES, RINGS_BITS, Raw,
    Refused, tag_of,
};
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::device::manager;
use silica_rt::alloc::boxed::Box;
use silica_rt::alloc::collections::VecDeque;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Memory, OwnedObject, SharedMemory};
use silica_rt::ring::{Consumer, Producer};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused(Refused),
    Gone,
    Protocol,
    NoMemory,
    Full,
    Timeout,
    BadArgument,
}

impl<E> From<CallError<E>> for Error
where
    Error: From<E>,
{
    fn from(e: CallError<E>) -> Error {
        match e {
            CallError::Error(e) => e.into(),
            CallError::Transport(TransportError::PeerGone | TransportError::Revoked) => Error::Gone,
            CallError::Transport(_) => Error::Protocol,
        }
    }
}

impl From<manager::Error> for Error {
    fn from(_: manager::Error) -> Error {
        Error::Gone
    }
}

impl From<core::convert::Infallible> for Error {
    fn from(e: core::convert::Infallible) -> Error {
        match e {}
    }
}

impl From<sys::Error> for Error {
    fn from(_: sys::Error) -> Error {
        Error::NoMemory
    }
}

impl From<Refused> for Error {
    fn from(r: Refused) -> Error {
        Error::Refused(r)
    }
}

pub trait Opener {
    fn open(&mut self, id: u32, gone: Handle) -> Result<Handle, Error>;
}

impl Opener for manager::Client<Channel, Handle> {
    fn open(&mut self, id: u32, gone: Handle) -> Result<Handle, Error> {
        Ok(manager::Client::open(self, id, Some(gone))?.driver)
    }
}

pub trait Control: Sized {
    fn open(provider: Handle) -> Result<Self, Error>;
    fn connect(&mut self, rings: Handle, completions: Handle) -> Result<Handle, Error>;
    fn add_memory(&mut self, id: u32, frame: Handle, writable: bool) -> Result<(), Error>;
    fn remove_memory(&mut self, id: u32) -> Result<(), Error>;
}

#[derive(Clone, Copy, Debug)]
struct Bits {
    first: u32,
    count: u32,
}

impl Bits {
    const OWN: Bits = Bits { first: 0, count: 64 };

    fn completed(self) -> u64 {
        1 << self.first
    }

    fn gone(self, generation: u32) -> u64 {
        1 << (self.first + 1 + generation % (self.count - 1))
    }

    fn all(self) -> u64 {
        if self.count == 64 { u64::MAX } else { ((1u64 << self.count) - 1) << self.first }
    }
}

pub const SHARED_BITS: u32 = 8;

pub const EVENTS: u64 = 1 << 63;

const MAX_SLEEP_RETRIES: u32 = 64;

struct InFlight {
    slots: Vec<Option<Raw>>,
    len: usize,
}

impl InFlight {
    const SIZE: usize = 2 * QUEUE as usize;

    fn new() -> Result<InFlight, Error> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(Self::SIZE).map_err(|_| Error::NoMemory)?;
        slots.resize(Self::SIZE, None);
        Ok(InFlight { slots, len: 0 })
    }

    fn home(tag: u64) -> usize {
        (tag.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 55) as usize & (Self::SIZE - 1)
    }

    fn find(&self, tag: u64) -> Option<usize> {
        let mut at = Self::home(tag);
        loop {
            match &self.slots[at] {
                Some(r) if tag_of(r) == tag => return Some(at),
                Some(_) => at = (at + 1) & (Self::SIZE - 1),
                None => return None,
            }
        }
    }

    fn contains(&self, tag: u64) -> bool {
        self.find(tag).is_some()
    }

    fn insert(&mut self, r: Raw) {
        let mut at = Self::home(tag_of(&r));
        while self.slots[at].is_some() {
            at = (at + 1) & (Self::SIZE - 1);
        }
        self.slots[at] = Some(r);
        self.len += 1;
    }

    fn remove(&mut self, tag: u64) -> Option<Raw> {
        let mut hole = self.find(tag)?;
        let removed = self.slots[hole].take();
        self.len -= 1;
        let mut at = (hole + 1) & (Self::SIZE - 1);
        while let Some(r) = self.slots[at] {
            let home = Self::home(tag_of(&r));
            let stays = if hole <= at { hole < home && home <= at } else { hole < home || home <= at };
            if !stays {
                self.slots[hole] = self.slots[at].take();
                hole = at;
            }
            at = (at + 1) & (Self::SIZE - 1);
        }
        removed
    }

    fn iter(&self) -> impl Iterator<Item = &Raw> {
        self.slots.iter().flatten()
    }
}

struct Link<C> {
    control: C,
    requests: Producer<REQUEST_BYTES>,
    completions: Consumer<COMPLETION_BYTES>,
    events: silica_rt::mmio::Mmio,
    seen: [u64; EVENT_SLOTS],
    _notice: Handle,
    wake: Handle,
}

impl<C> Link<C> {
    fn event(&mut self) -> Option<Completion> {
        for k in 0..EVENT_SLOTS {
            let at = k * EVENT_BYTES;
            let seq = self.events.read64(at);
            if seq & 1 != 0 || seq == self.seen[k] {
                continue;
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            let (tag, status, value) = (self.events.read64(at + 8), self.events.read32(at + 16), self.events.read32(at + 20));
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            if self.events.read64(at) != seq {
                continue;
            }
            self.seen[k] = seq;
            if tag < EVENTS {
                continue;
            }
            return Some(Completion { tag, status, value });
        }
        None
    }

    fn sleep(&mut self) -> bool {
        if !self.completions.sleep() {
            return false;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        (0..EVENT_SLOTS).all(|k| {
            let seq = self.events.read64(k * EVENT_BYTES);
            seq & 1 != 0 || seq == self.seen[k]
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub total: u64,
    pub reconnecting: u64,
    pub tries: u32,
}

pub struct Queue<C: Control> {
    devices: Box<dyn Opener>,
    id: u32,
    rings: SharedMemory,
    link: Option<Box<Link<C>>>,
    note: Cap,
    _own_note: Option<OwnedObject>,
    bits: Bits,
    generation: u32,
    memories: Vec<Option<(Cap, bool)>>,
    in_flight: InFlight,
    pending: bool,
    ready: VecDeque<Completion>,
    lost_at: u64,
    reconnected_at: u64,
    tries: u32,
    recovered_in: Option<Recovery>,
    next_try: u64,
    backoff: u64,
    told: bool,
    nap: OwnedObject,
}

const FIRST_TRY_NS: u64 = 50_000;
const LAST_TRY_NS: u64 = 4_000_000;

pub fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, Error> {
    let slot = free_slot().ok_or(Error::NoMemory)?;
    sys::cap_derive(slots::SPACE, slot, cap, rights, badge).inspect_err(|_| release_slot(slot))?;
    Ok(Handle::new(Cap(slot)))
}

impl<C: Control> Queue<C> {
    pub const QUEUE: u32 = QUEUE;
    pub const RECONNECT_NS: u64 = 5_000_000_000;

    pub fn open(devices: Cap, id: u32) -> Result<Queue<C>, Error> {
        Queue::open_with(Box::new(manager::Client::<Channel, Handle>::from(Channel::new(devices))), id)
    }

    pub fn open_with(devices: Box<dyn Opener>, id: u32) -> Result<Queue<C>, Error> {
        let note = OwnedObject::new(ObjectType::Notification, 0)?;
        Queue::open_noting(devices, id, note.cap(), Some(note), Bits::OWN)
    }

    pub fn open_on(devices: Cap, id: u32, note: Cap, first: u32) -> Result<Queue<C>, Error> {
        if first > 64 - SHARED_BITS {
            return Err(Error::BadArgument);
        }
        let opener = Box::new(manager::Client::<Channel, Handle>::from(Channel::new(devices)));
        Queue::open_noting(opener, id, note, None, Bits { first, count: SHARED_BITS })
    }

    fn open_noting(devices: Box<dyn Opener>, id: u32, note: Cap, own_note: Option<OwnedObject>, bits: Bits) -> Result<Queue<C>, Error> {
        let mut memories = Vec::new();
        memories.try_reserve_exact(MEMORIES as usize).map_err(|_| Error::NoMemory)?;
        memories.resize(MEMORIES as usize, None);
        let mut q = Queue {
            devices,
            id,
            rings: SharedMemory::new(RINGS_BITS)?,
            link: None,
            note,
            _own_note: own_note,
            bits,
            generation: 0,
            memories,
            in_flight: InFlight::new()?,
            pending: false,
            ready: VecDeque::new(),
            lost_at: 0,
            reconnected_at: 0,
            tries: 0,
            recovered_in: None,
            next_try: 0,
            backoff: 0,
            told: false,
            nap: OwnedObject::new(ObjectType::Notification, 0)?,
        };
        match q.connect() {
            Ok(()) => {}
            Err(Error::Gone) => q.recover()?,
            Err(e) => return Err(e),
        }
        Ok(q)
    }

    fn connect(&mut self) -> Result<(), Error> {
        self.generation = self.generation.wrapping_add(1);
        let gone = lend(self.note, Rights::WRITE, self.bits.gone(self.generation))?;
        let mut control = C::open(self.devices.open(self.id, gone)?)?;
        let region = self.rings.shared();
        for at in (0..region.len()).step_by(8) {
            region.write64(at, 0);
        }
        let wake = control.connect(lend(self.rings.frame(), Rights(3), 0)?, lend(self.note, Rights::WRITE, self.bits.completed())?)?;
        let (Some(req), Some(cpl)) = (region.part(0, COMPLETIONS_AT), region.part(COMPLETIONS_AT, region.len() - COMPLETIONS_AT)) else {
            return Err(Error::Protocol);
        };
        let (Some(requests), Some(completions)) = (Producer::new(req, QUEUE), Consumer::new(cpl, QUEUE)) else {
            return Err(Error::Protocol);
        };
        let notice = Handle::new(Cap(free_slot().ok_or(Error::NoMemory)?));
        sys::cap_notice(wake.cap(), self.note, notice.cap(), self.bits.gone(self.generation))?;
        let events = region.part(EVENTS_AT, EVENT_SLOTS * EVENT_BYTES).ok_or(Error::Protocol)?;
        let mut link = Box::new(Link { control, requests, completions, events, seen: [0; EVENT_SLOTS], _notice: notice, wake });
        for (id, m) in self.memories.iter().enumerate() {
            if let Some((frame, writable)) = *m {
                let rights = Rights(Rights::READ.0 | if writable { Rights::WRITE.0 } else { 0 });
                link.control.add_memory(id as u32, lend(frame, rights, 0)?, writable)?;
            }
        }
        let mut pushed = false;
        for r in self.in_flight.iter() {
            if !self.ready.iter().any(|c| c.tag == tag_of(r)) {
                link.requests.push(r).map_err(|_| Error::Protocol)?;
                pushed = true;
            }
        }
        self.link = Some(link);
        self.pending = pushed;
        self.kick();
        Ok(())
    }

    fn disconnect(&mut self) {
        self.pending = false;
        if let Some(mut link) = self.link.take() {
            if self.lost_at == 0 {
                self.lost_at = silica_rt::clock().now();
            }
            for _ in 0..QUEUE {
                let Ok(Some(raw)) = link.completions.pop() else { break };
                let c = Completion::decode(&raw);
                if c.tag >= EVENTS || (self.in_flight.contains(c.tag) && !self.ready.iter().any(|r| r.tag == c.tag)) {
                    self.ready.push_back(c);
                }
            }
        }
    }

    fn try_recover(&mut self) -> Result<bool, Error> {
        if self.link.is_some() {
            return Ok(true);
        }
        if self.ready.len() >= QUEUE as usize {
            return Err(Error::Full);
        }
        let now = silica_rt::clock().now();
        if self.lost_at == 0 {
            self.lost_at = now;
        }
        if now < self.next_try {
            return Ok(false);
        }
        self.tries += 1;
        match self.connect() {
            Ok(()) => {
                let now = silica_rt::clock().now();
                self.reconnected_at = now;
                (self.next_try, self.backoff) = (0, 0);
                if self.in_flight.iter().all(|r| self.ready.iter().any(|c| c.tag == tag_of(r))) {
                    self.recovered(now);
                }
                Ok(true)
            }
            Err(Error::Gone) if self.told => {
                self.next_try = u64::MAX;
                Ok(false)
            }
            Err(Error::Gone) if now < self.lost_at + Self::RECONNECT_NS => {
                self.backoff = (self.backoff * 2).clamp(FIRST_TRY_NS, LAST_TRY_NS);
                self.next_try = now + self.backoff;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    fn recover(&mut self) -> Result<(), Error> {
        while !self.try_recover()? {
            if self.told {
                return Err(Error::Gone);
            }
            let _ = sys::recv(self.nap.cap(), Wait::Until(self.next_try));
        }
        Ok(())
    }

    fn nap_until(&mut self, deadline: Option<u64>) -> Result<(), Error> {
        let until = deadline.map_or(self.next_try, |d| d.min(self.next_try));
        if deadline.is_some_and(|d| silica_rt::clock().now() >= d) {
            return Err(Error::Timeout);
        }
        let _ = sys::recv(self.nap.cap(), Wait::Until(until));
        Ok(())
    }

    pub fn retry_at(&self) -> Option<u64> {
        self.link.is_none().then_some(self.next_try).filter(|t| *t != u64::MAX)
    }

    pub fn provider_changed(&mut self) {
        self.told = true;
        if self.link.is_none() {
            self.next_try = 0;
        }
    }

    fn recovered(&mut self, now: u64) {
        if self.lost_at != 0 {
            let reconnected = self.reconnected_at.max(self.lost_at);
            self.recovered_in = Some(Recovery { total: now - self.lost_at, reconnecting: reconnected - self.lost_at, tries: self.tries });
            self.lost_at = 0;
            self.tries = 0;
        }
    }

    fn link(&mut self) -> Result<&mut Box<Link<C>>, Error> {
        if self.link.is_none() {
            self.recover()?;
        }
        self.link.as_mut().ok_or(Error::Gone)
    }

    pub fn connections(&self) -> u32 {
        self.generation
    }

    pub fn control(&mut self) -> Result<&mut C, Error> {
        Ok(&mut self.link()?.control)
    }

    pub fn take_recovery(&mut self) -> Option<Recovery> {
        self.recovered_in.take()
    }

    pub fn add_memory(&mut self, id: u32, memory: &Memory, writable: bool) -> Result<(), Error> {
        let slot = self.memories.get(id as usize).ok_or(Error::Refused(Refused::BadMemory))?;
        if slot.is_some() {
            return Err(Error::Refused(Refused::BadMemory));
        }
        let rights = Rights(Rights::READ.0 | if writable { Rights::WRITE.0 } else { 0 });
        loop {
            let lent = lend(memory.frame(), rights, 0)?;
            match self.link()?.control.add_memory(id, lent, writable) {
                Ok(()) => break,
                Err(Error::Gone) => self.disconnect(),
                Err(e) => return Err(e),
            }
        }
        self.memories[id as usize] = Some((memory.frame(), writable));
        Ok(())
    }

    pub fn remove_memory(&mut self, id: u32) -> Result<(), Error> {
        match self.link()?.control.remove_memory(id) {
            Ok(()) => {}
            Err(Error::Gone) => self.disconnect(),
            Err(e) => return Err(e),
        }
        if let Some(m) = self.memories.get_mut(id as usize) {
            *m = None;
        }
        Ok(())
    }

    pub fn away(&self) -> bool {
        self.link.is_none()
    }

    pub fn in_progress(&self) -> u32 {
        self.in_flight.len as u32
    }

    #[inline(always)]
    pub fn submit(&mut self, request: &Raw) -> Result<(), Error> {
        let tag = tag_of(request);
        if self.in_flight.len as u32 >= QUEUE || tag >= EVENTS || self.in_flight.contains(tag) {
            return Err(Error::Full);
        }
        if !self.try_recover()? {
            self.in_flight.insert(*request);
            return Ok(());
        }
        self.link()?.requests.push(request).map_err(|_| Error::Full)?;
        self.in_flight.insert(*request);
        self.pending = true;
        Ok(())
    }

    pub fn kick(&mut self) {
        if !self.pending {
            return;
        }
        self.pending = false;
        let Some(link) = self.link.as_mut() else { return };
        if link.requests.wake_needed() && sys::signal(link.wake.cap()).is_err() {
            self.disconnect();
        }
    }

    pub fn signalled(&mut self, bits: u64) {
        if bits & self.bits.all() & self.bits.gone(self.generation) != 0 {
            self.disconnect();
        }
    }

    pub fn sleep(&mut self) -> bool {
        self.kick();
        if !self.ready.is_empty() {
            return false;
        }
        match self.link.as_mut() {
            Some(link) => link.sleep(),
            None => true,
        }
    }

    #[inline(always)]
    pub fn poll(&mut self) -> Result<Option<Completion>, Error> {
        if let Some(c) = self.take()? {
            return Ok(Some(c));
        }
        if self._own_note.is_some()
            && let Ok(m) = sys::recv(self.note, Wait::Poll)
            && m.badge & self.bits.gone(self.generation) != 0
        {
            self.disconnect();
        }
        Ok(None)
    }

    pub fn take_ready(&mut self) -> Result<Option<Completion>, Error> {
        self.take()
    }

    fn take(&mut self) -> Result<Option<Completion>, Error> {
        if let Some(c) = self.ready.pop_front() {
            if c.tag < EVENTS {
                self.in_flight.remove(c.tag);
            }
            return Ok(Some(c));
        }
        if !self.try_recover()? {
            return Ok(None);
        }
        let Some(link) = self.link.as_mut() else { return Ok(None) };
        if let Some(e) = link.event() {
            return Ok(Some(e));
        }
        loop {
            match link.completions.pop() {
                Ok(Some(raw)) => {
                    let c = Completion::decode(&raw);
                    if c.tag >= EVENTS {
                        return Ok(Some(c));
                    }
                    if self.in_flight.remove(c.tag).is_none() {
                        continue;
                    }
                    if self.lost_at != 0 {
                        self.recovered(silica_rt::clock().now());
                    }
                    return Ok(Some(c));
                }
                Ok(None) => break,
                Err(_) => return Err(Error::Protocol),
            }
        }
        Ok(None)
    }

    pub fn kick_wait(&mut self, deadline: Option<u64>) -> Result<Completion, Error> {
        let mut spin_retries = 0u32;
        loop {
            if let Some(c) = self.take()? {
                if self.pending {
                    self.kick();
                }
                return Ok(c);
            }
            if self.link.is_none() {
                spin_retries = 0;
                self.nap_until(deadline)?;
                continue;
            }
            let asleep = self.link.as_mut().is_some_and(|l| l.sleep());
            if !asleep {
                if deadline.is_some_and(|d| silica_rt::clock().now() >= d) {
                    return Err(Error::Timeout);
                }
                spin_retries += 1;
                if spin_retries >= MAX_SLEEP_RETRIES {
                    return Err(Error::Protocol);
                }
                continue;
            }
            spin_retries = 0;
            let w = if self.pending {
                self.pending = false;
                self.link.as_ref().filter(|l| l.requests.wake_needed()).map_or(Cap::NONE, |l| l.wake.cap())
            } else {
                Cap::NONE
            };
            match sys::signal_recv(w, self.note, Cap::NONE, deadline.map_or(Wait::Forever, Wait::Until)) {
                Ok(m) if m.badge & self.bits.gone(self.generation) != 0 => self.disconnect(),
                Ok(_) => {}
                Err(e) if w != Cap::NONE && e != sys::Error::Timeout && sys::signal(w).is_err() => self.disconnect(),
                Err(_) => return Err(Error::Timeout),
            }
        }
    }

    pub fn wait(&mut self, deadline: Option<u64>) -> Result<Completion, Error> {
        let mut spin_retries = 0u32;
        loop {
            if let Some(c) = self.take()? {
                return Ok(c);
            }
            if self.link.is_none() {
                spin_retries = 0;
                self.nap_until(deadline)?;
                continue;
            }
            let asleep = self.link.as_mut().is_some_and(|l| l.sleep());
            if !asleep {
                if deadline.is_some_and(|d| silica_rt::clock().now() >= d) {
                    return Err(Error::Timeout);
                }
                spin_retries += 1;
                if spin_retries >= MAX_SLEEP_RETRIES {
                    return Err(Error::Protocol);
                }
                continue;
            }
            spin_retries = 0;
            match sys::recv(self.note, deadline.map_or(Wait::Forever, Wait::Until)) {
                Ok(m) if m.badge & self.bits.gone(self.generation) != 0 => self.disconnect(),
                Ok(_) => {}
                Err(_) => return Err(Error::Timeout),
            }
        }
    }
}

impl<C: Control> Drop for Queue<C> {
    fn drop(&mut self) {
        drop(self.link.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(tag: u64) -> Raw {
        let mut raw = [0u8; REQUEST_BYTES];
        raw[24..32].copy_from_slice(&tag.to_le_bytes());
        raw
    }

    #[test]
    fn the_in_flight_table_holds_what_was_put_in_and_not_taken_out() {
        let mut t = InFlight::new().unwrap();
        let mut model: Vec<u64> = Vec::new();
        let mut x = 12345u64;
        for step in 0..200_000u64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let tag = (x >> 33) % 600 * if step % 3 == 0 { 512 } else { 1 };
            if model.contains(&tag) {
                assert_eq!(t.remove(tag).map(|r| tag_of(&r)), Some(tag));
                model.retain(|m| *m != tag);
            } else if model.len() < QUEUE as usize {
                t.insert(r(tag));
                model.push(tag);
            }
            assert_eq!(t.len, model.len());
            if step % 1000 == 0 {
                for m in &model {
                    assert!(t.contains(*m));
                }
                assert_eq!(t.iter().count(), model.len());
            }
        }
    }

    #[test]
    fn hostile_event_tag_below_events_does_not_livelock() {
        let region = silica_rt::mmio::Mmio::test_region(1 << RINGS_BITS);
        let req_area = region.part(0, COMPLETIONS_AT).unwrap();
        let cpl_area = region.part(COMPLETIONS_AT, region.len() - COMPLETIONS_AT).unwrap();
        let events = region.part(EVENTS_AT, EVENT_SLOTS * EVENT_BYTES).unwrap();
        let mut link = Link {
            control: (),
            requests: Producer::new(req_area, QUEUE).unwrap(),
            completions: Consumer::new(cpl_area, QUEUE).unwrap(),
            events,
            seen: [0; EVENT_SLOTS],
            _notice: Handle::mint(Cap::NONE, Rights::NONE, 0),
            wake: Handle::mint(Cap::NONE, Rights::NONE, 0),
        };

        events.write64(0, 1);
        events.write64(8, 42);
        events.write32(16, 0);
        events.write32(20, 0);
        events.write64(0, 2);

        assert_eq!(link.event(), None, "invalid event tag < EVENTS must be discarded");
        assert_eq!(link.seen[0], 2, "seen sequence must advance past discarded event");
        assert!(link.sleep(), "client must be able to sleep without livelocking");

        events.write64(0, 3);
        events.write64(8, EVENTS + 7);
        events.write32(16, 1);
        events.write32(20, 99);
        events.write64(0, 4);

        assert_eq!(link.event(), Some(Completion { tag: EVENTS + 7, status: 1, value: 99 }));
        assert_eq!(link.seen[0], 4);
        assert!(link.sleep());
    }
}
