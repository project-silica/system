use crate::{
    COMPLETION_BYTES, COMPLETIONS_AT, Completion, EVENT_BYTES, EVENT_SLOTS, EVENTS_AT, MEMORIES, NO_MEMORY, QUEUE, REQUEST_BYTES,
    RINGS_BITS, Raw, Refused, memory_of, tag_of,
};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::Handle;
use silica_rt::mmio::Mmio;
use silica_rt::ring::{Consumer, Producer};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{mem, slots};

pub trait Mapper {
    type Mapping;
    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Self::Mapping), Refused>;
    fn unmap(&mut self, mapping: Self::Mapping);
}

pub const CONNECTIONS_PER_CLIENT: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    tag: u64,
    memory: u32,
    slot: u16,
    connection: u32,
    marked: bool,
}

impl Ticket {
    pub fn tag(&self) -> u64 {
        self.tag
    }

    pub fn without_memory(self) -> Ticket {
        Ticket { memory: NO_MEMORY, ..self }
    }

    pub fn marked(self) -> Ticket {
        Ticket { marked: true, ..self }
    }

    pub fn is_marked(&self) -> bool {
        self.marked
    }

    pub fn own(tag: u64) -> Ticket {
        Ticket { tag, memory: NO_MEMORY, slot: u16::MAX, connection: u32::MAX, marked: false }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Busy,
    Fail(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub bytes: u64,
    pub writable: bool,
    pub address: u64,
}

struct Memory<M> {
    frame: Handle,
    region: Region,
    busy: u32,
    mapping: M,
}

struct Connection<M> {
    generation: u32,
    client: u64,
    owner: u64,
    rings: Handle,
    _mapped: Option<mem::Lent>,
    requests: Consumer<REQUEST_BYTES>,
    completions: Producer<COMPLETION_BYTES>,
    done: Handle,
    memories: Vec<Option<Memory<M>>>,
    stalled: Option<Raw>,
    completed: bool,
    event_area: Option<Mmio>,
    event_slots: [(u64, u64); EVENT_SLOTS],
}

impl<M> Connection<M> {
    fn alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.rings.cap().0), Ok(Some(_)))
    }
}

struct Draining<M> {
    slot: u16,
    owner: u64,
    connection: u32,
    id: u32,
    busy: u32,
    mapping: M,
    _frame: Handle,
}

pub struct Session<M> {
    connections: Vec<Option<Connection<M>>>,
    draining: Vec<Draining<M>>,
    finished: Vec<M>,
    generation: u32,
    wake: Cap,
    next: usize,
    exclusive: bool,
}

impl<M> Session<M> {
    pub fn new(wake: Cap) -> Session<M> {
        Session { connections: Vec::new(), draining: Vec::new(), finished: Vec::new(), generation: 0, wake, next: 0, exclusive: false }
    }

    pub fn exclusive(wake: Cap) -> Session<M> {
        Session { exclusive: true, ..Session::new(wake) }
    }

    fn close_slot(&mut self, slot: usize, mapper: &mut impl Mapper<Mapping = M>) {
        if let Some(c) = self.connections.get_mut(slot).and_then(Option::take) {
            for (id, m) in c.memories.into_iter().enumerate() {
                match m {
                    Some(m) if m.busy != 0 => self.draining.push(Draining {
                        slot: slot as u16,
                        owner: c.owner,
                        connection: c.generation,
                        id: id as u32,
                        busy: m.busy,
                        mapping: m.mapping,
                        _frame: m.frame,
                    }),
                    Some(m) => mapper.unmap(m.mapping),
                    None => {}
                }
            }
        }
    }

    pub fn unmap_finished(&mut self, mapper: &mut impl Mapper<Mapping = M>) {
        for m in self.finished.drain(..) {
            mapper.unmap(m);
        }
    }

    pub fn close(&mut self, broken: &[u16], mapper: &mut impl Mapper<Mapping = M>) {
        for &slot in broken {
            self.close_slot(slot as usize, mapper);
        }
    }

    pub fn disconnect(&mut self, caller: u64, mapper: &mut impl Mapper<Mapping = M>) {
        if let Some(slot) = self.connections.iter().position(|c| c.as_ref().is_some_and(|c| c.client == caller)) {
            self.close_slot(slot, mapper);
        }
    }

    pub fn has_client(&self) -> bool {
        self.connections.iter().flatten().any(Connection::alive)
    }

    pub fn kept_by(&self, whose: impl Fn(u64) -> bool) -> usize {
        let live: usize =
            self.connections.iter().flatten().filter(|c| whose(c.owner)).map(|c| 2 + 2 * c.memories.iter().flatten().count()).sum();
        live + 2 * self.draining.iter().filter(|d| whose(d.owner)).count()
    }

    pub fn close_gone(&mut self, whose: impl Fn(u64) -> bool, looks: &mut usize, mapper: &mut impl Mapper<Mapping = M>) -> bool {
        let mut ended = false;
        for s in 0..self.connections.len() {
            if *looks == 0 {
                break;
            }
            if !self.connections[s].as_ref().is_some_and(|c| whose(c.owner)) {
                continue;
            }
            *looks -= 1;
            if self.connections[s].as_ref().is_some_and(|c| !c.alive()) {
                self.close_slot(s, mapper);
                ended = true;
            }
        }
        ended
    }

    pub fn has(&self, caller: u64) -> bool {
        self.connections.iter().flatten().any(|c| c.client == caller)
    }

    pub fn connected(&self, caller: u64) -> bool {
        self.connections.iter().flatten().any(|c| c.client == caller && c.alive())
    }

    fn of(&mut self, caller: u64) -> Option<&mut Connection<M>> {
        self.connections.iter_mut().flatten().find(|c| c.client == caller)
    }

    pub fn connect(
        &mut self,
        caller: u64,
        owner: u64,
        rings: Handle,
        completions: Handle,
        mapper: &mut impl Mapper<Mapping = M>,
    ) -> Result<Handle, Refused> {
        if let Some(slot) = self.connections.iter().position(|c| c.as_ref().is_some_and(|c| c.client == caller)) {
            if self.connections[slot].as_ref().is_some_and(Connection::alive) {
                return Err(Refused::Busy);
            }
            self.close_slot(slot, mapper);
        }
        if self.exclusive && self.connections.iter().flatten().any(|c| c.client != caller && c.alive()) {
            return Err(Refused::Busy);
        }
        if self.connections.iter().flatten().filter(|c| c.owner == owner).count() >= CONNECTIONS_PER_CLIENT {
            return Err(Refused::NoRoom);
        }
        let slot = match self.connections.iter().position(Option::is_none) {
            Some(s) => s,
            None => {
                if self.connections.len() >= u16::MAX as usize {
                    return Err(Refused::NoRoom);
                }
                self.connections.try_reserve(1).map_err(|_| Refused::NoRoom)?;
                self.connections.push(None);
                self.connections.len() - 1
            }
        };
        match sys::inspect_slot(slots::SPACE, rings.cap().0) {
            Ok(Some(s)) if s.bits == RINGS_BITS && s.rights.has(Rights(3)) => {}
            _ => return Err(Refused::BadMemory),
        }
        let mapped = mem::Lent::map(rings.cap(), RINGS_BITS, Rights(3)).map_err(|_| Refused::NoRoom)?;
        let region = mapped.region();
        let (Some(req), Some(cpl)) = (region.part(0, COMPLETIONS_AT), region.part(COMPLETIONS_AT, region.len() - COMPLETIONS_AT)) else {
            return Err(Refused::BadMemory);
        };
        let (Some(mut requests), Some(completions_ring)) = (Consumer::new(req, QUEUE), Producer::new(cpl, QUEUE)) else {
            return Err(Refused::BadMemory);
        };
        let _ = requests.sleep();
        let mut memories = Vec::new();
        memories.try_reserve_exact(MEMORIES as usize).map_err(|_| Refused::NoRoom)?;
        memories.resize_with(MEMORIES as usize, || None);
        let wake = silica_rt::ipc::free_slot().ok_or(Refused::NoRoom)?;
        if sys::cap_derive(slots::SPACE, wake, self.wake, Rights::WRITE, 0).is_err() {
            silica_rt::ipc::release_slot(wake);
            return Err(Refused::NoRoom);
        }
        self.generation = self.generation.wrapping_add(1);
        self.connections[slot] = Some(Connection {
            generation: self.generation,
            client: caller,
            owner,
            rings,
            _mapped: Some(mapped),
            requests,
            completions: completions_ring,
            done: completions,
            memories,
            stalled: None,
            completed: false,
            event_area: region.part(EVENTS_AT, EVENT_SLOTS * EVENT_BYTES),
            event_slots: [(0, 0); EVENT_SLOTS],
        });
        Ok(Handle::new(Cap(wake)))
    }

    pub fn add_memory(
        &mut self,
        caller: u64,
        id: u32,
        frame: Handle,
        writable: bool,
        mapper: &mut impl Mapper<Mapping = M>,
    ) -> Result<(), Refused> {
        let c = self.of(caller).ok_or(Refused::NotConnected)?;
        let slot = c.memories.get_mut(id as usize).filter(|m| m.is_none()).ok_or(Refused::BadMemory)?;
        let need = Rights(Rights::READ.0 | if writable { Rights::WRITE.0 } else { 0 });
        let bits = match sys::inspect_slot(slots::SPACE, frame.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.rights.has(need) && s.bits <= 32 => s.bits,
            _ => return Err(Refused::BadMemory),
        };
        let (address, mapping) = mapper.map(frame.cap(), bits, writable)?;
        *slot = Some(Memory { frame, region: Region { bytes: 1 << bits, writable, address }, busy: 0, mapping });
        Ok(())
    }

    pub fn remove_memory(&mut self, caller: u64, id: u32, mapper: &mut impl Mapper<Mapping = M>) -> Result<(), Refused> {
        let c = self.of(caller).ok_or(Refused::NotConnected)?;
        let slot = c.memories.get_mut(id as usize).filter(|m| m.is_some()).ok_or(Refused::BadMemory)?;
        if slot.as_ref().is_some_and(|m| m.busy != 0) {
            return Err(Refused::InUse);
        }
        if let Some(m) = slot.take() {
            mapper.unmap(m.mapping);
            drop(m.frame);
        }
        Ok(())
    }

    pub fn has_stalled(&self) -> bool {
        self.connections.iter().flatten().any(|c| c.stalled.is_some())
    }

    #[must_use]
    pub fn take(&mut self, mut start: impl FnMut(&Raw, Ticket, Option<Region>, u64) -> Result<Ticket, Refusal>) -> Vec<u16> {
        let mut broken = Vec::new();
        let n = self.connections.len().max(1);
        let first = self.next % n;
        self.next = (first + 1) % n;
        let mut more = false;
        for k in 0..self.connections.len() {
            let slot = (first + k) % n;
            let Some(c) = self.connections[slot].as_mut() else { continue };
            let mut taken = 0u32;
            let mut sleep_retries = 0u32;
            loop {
                if taken >= QUEUE {
                    if c.requests.waiting_now() != 0 || !c.requests.sleep() {
                        more = true;
                    }
                    break;
                }
                let raw = match c.stalled.take() {
                    Some(r) => r,
                    None => match c.requests.pop() {
                        Ok(Some(raw)) => raw,
                        Ok(None) => {
                            if c.requests.sleep() {
                                break;
                            }
                            sleep_retries += 1;
                            if sleep_retries >= QUEUE {
                                more = true;
                                break;
                            }
                            continue;
                        }
                        Err(_) => {
                            broken.push(slot as u16);
                            break;
                        }
                    },
                };
                taken += 1;
                let memory = memory_of(&raw);
                let ticket = Ticket { tag: tag_of(&raw), memory, slot: slot as u16, connection: c.generation, marked: false };
                let region = c.memories.get(memory as usize).and_then(Option::as_ref).map(|m| m.region);
                match start(&raw, ticket, region, c.client) {
                    Ok(t) => {
                        if let Some(m) = c.memories.get_mut(t.memory as usize).and_then(Option::as_mut) {
                            m.busy += 1;
                        }
                    }
                    Err(Refusal::Busy) => {
                        c.stalled = Some(raw);
                        return broken;
                    }
                    Err(Refusal::Fail(status)) => {
                        let _ = c.completions.push(&Completion { tag: ticket.tag, status, value: 0 }.encode());
                        c.completed = true;
                    }
                }
            }
        }
        if more && self.wake != Cap::NONE {
            let _ = sys::signal(self.wake);
        }
        broken
    }

    pub fn complete(&mut self, ticket: Ticket, status: u32, value: u32) {
        let Some(c) = self.connections.get_mut(ticket.slot as usize).and_then(Option::as_mut).filter(|c| c.generation == ticket.connection)
        else {
            let of = |d: &Draining<M>| (d.slot, d.connection, d.id) == (ticket.slot, ticket.connection, ticket.memory);
            if let Some(k) = self.draining.iter().position(of) {
                self.draining[k].busy -= 1;
                if self.draining[k].busy == 0 {
                    let d = self.draining.swap_remove(k);
                    self.finished.push(d.mapping);
                }
            }
            return;
        };
        if let Some(m) = c.memories.get_mut(ticket.memory as usize).and_then(Option::as_mut) {
            m.busy = m.busy.saturating_sub(1);
        }
        let _ = c.completions.push(&Completion { tag: ticket.tag, status, value }.encode());
        c.completed = true;
    }

    pub fn event(&mut self, tag: u64, status: u32, value: u32) {
        for c in self.connections.iter_mut().flatten() {
            let Some(area) = c.event_area else { continue };
            let Some(k) = c.event_slots.iter().position(|s| s.0 == tag).or_else(|| c.event_slots.iter().position(|s| s.1 == 0)) else {
                continue;
            };
            let seq = c.event_slots[k].1;
            let at = k * EVENT_BYTES;
            area.write64(at, seq.wrapping_add(1));
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            area.write64(at + 8, tag);
            area.write32(at + 16, status);
            area.write32(at + 20, value);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            area.write64(at, seq.wrapping_add(2));
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            c.event_slots[k] = (tag, seq.wrapping_add(2));
            c.completed = true;
        }
    }

    #[must_use]
    pub fn flush(&mut self) -> Option<Cap> {
        let mut last = None;
        for c in self.connections.iter_mut().flatten().filter(|c| c.completed) {
            c.completed = false;
            if c.completions.wake_needed()
                && let Some(w) = last.replace(c.done.cap())
            {
                let _ = sys::signal(w);
            }
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(tag: u64) -> Raw {
        let mut raw = [0u8; REQUEST_BYTES];
        raw[4..8].copy_from_slice(&NO_MEMORY.to_le_bytes());
        raw[24..32].copy_from_slice(&tag.to_le_bytes());
        raw
    }

    fn test_conn(client: u64, generation: u32) -> (Connection<()>, Producer<REQUEST_BYTES>) {
        let region = Mmio::test_region(1 << RINGS_BITS);
        let req_area = region.part(0, COMPLETIONS_AT).unwrap();
        let cpl_area = region.part(COMPLETIONS_AT, region.len() - COMPLETIONS_AT).unwrap();
        let prod = Producer::new(req_area, QUEUE).unwrap();
        let requests = Consumer::new(req_area, QUEUE).unwrap();
        let completions = Producer::new(cpl_area, QUEUE).unwrap();
        let conn = Connection {
            generation,
            client,
            owner: client,
            rings: Handle::mint(Cap::NONE, Rights::NONE, 0),
            _mapped: None,
            requests,
            completions,
            done: Handle::mint(Cap::NONE, Rights::NONE, 0),
            memories: Vec::new(),
            stalled: None,
            completed: false,
            event_area: region.part(EVENTS_AT, EVENT_SLOTS * EVENT_BYTES),
            event_slots: [(0, 0); EVENT_SLOTS],
        };
        (conn, prod)
    }

    #[test]
    fn take_bounds_per_connection_drain_and_preserves_fairness() {
        let (c0, mut p0) = test_conn(1, 1);
        let (c1, mut p1) = test_conn(2, 2);
        let mut session = Session::<()>::new(Cap::NONE);
        session.connections.push(Some(c0));
        session.connections.push(Some(c1));

        for tag in 0..QUEUE as u64 {
            assert!(p0.push(&req(tag)).is_ok());
        }
        assert!(p1.push(&req(999)).is_ok());

        let mut next_flood_tag = QUEUE as u64;
        let mut c0_seen = 0u32;
        let mut c1_seen = 0u32;
        let broken = session.take(|_raw, ticket, _region, client| {
            if client == 1 {
                c0_seen += 1;
                let _ = p0.push(&req(next_flood_tag));
                next_flood_tag += 1;
            } else if client == 2 {
                c1_seen += 1;
            }
            Ok(ticket.without_memory())
        });
        assert!(broken.is_empty());
        assert_eq!(c0_seen, QUEUE, "hostile connection must be capped at QUEUE requests per call");
        assert_eq!(c1_seen, 1, "peer connection must still be serviced without starvation");
        assert!(!p0.wake_needed(), "capped connection with pending work must skip sleep()");
        assert!(p1.wake_needed(), "drained connection must sleep cleanly");
    }
}
