//! The provider's half: the connections a class's service keeps for its
//! clients (each through a capability of its own: a disk's partitions, say,
//! each a client; at most [`CONNECTIONS_PER_CLIENT`] at once for each client
//! program, which the service names: `owner` in [`Session::connect`]). A [`Session`] owns each
//! connection's rings, its table of registered memory, the wake-ups and the
//! connection's life; the class's service decides what a request means
//! (and what a client may reach) and starts it on its device.
//!
//! The service implements its class protocol's calls by passing them on
//! ([`Session::connect`], [`Session::add_memory`], [`Session::remove_memory`]),
//! and on each wake-up takes requests with [`Session::take`], reports
//! finished ones with [`Session::complete`], and tells the client with
//! [`Session::flush`].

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

/// What lets the device reach a client's frame: the driver's part of
/// registering memory (normally `silica_driver::dma::Dma::share`).
pub trait Mapper {
    /// What a mapping is to the driver.
    type Mapping;
    /// Let the device reach `frame` (`2^bits` bytes), for writing too with
    /// `writable`. Returns the address the device uses for its first byte.
    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, Self::Mapping), Refused>;
    /// The device no longer reaches that frame.
    fn unmap(&mut self, mapping: Self::Mapping);
}

/// Most connections one client program (the `owner` a service names in
/// [`Session::connect`]) has at once. The table holds every program's: one
/// that fills its own share takes none of another's. (Once 16 connections
/// were all a driver's clients had together, and one program that opened
/// the device 16 times kept every other from connecting.) The table grows
/// with the programs connected, each bounded here; how many programs may
/// reach a provider is what the service manager's declarations give.
pub const CONNECTIONS_PER_CLIENT: usize = 16;

/// A request a service has handed to its device: given back to
/// [`Session::complete`] when the device has finished it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    tag: u64,
    memory: u32,
    /// The connection's slot, and which connection in it (its generation).
    slot: u16,
    connection: u32,
    /// The service's own mark on the request (`Ticket::marked`).
    marked: bool,
}

impl Ticket {
    /// The client's tag.
    pub fn tag(&self) -> u64 {
        self.tag
    }

    /// The same ticket for a request that uses no registered memory.
    pub fn without_memory(self) -> Ticket {
        Ticket { memory: NO_MEMORY, ..self }
    }

    /// The same ticket with the service's mark: a class's service tells
    /// its own kinds of request apart when they complete (a block
    /// service, its writes).
    pub fn marked(self) -> Ticket {
        Ticket { marked: true, ..self }
    }

    /// Whether [`Ticket::marked`] made it.
    pub fn is_marked(&self) -> bool {
        self.marked
    }

    /// A ticket for a request the service makes itself, no client's (a
    /// block service's flush as it ends): completing it reaches no
    /// connection.
    pub fn own(tag: u64) -> Ticket {
        Ticket { tag, memory: NO_MEMORY, slot: u16::MAX, connection: u32::MAX, marked: false }
    }
}

/// Why a service did not start a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The device is full: offer the request again after a completion.
    Busy,
    /// Complete it now with this status (the class's; 0: done, at once:
    /// what a service can answer without its device).
    Fail(u32),
}

/// A registered frame, as a service checks a request against it.
#[derive(Clone, Copy, Debug)]
pub struct Region {
    /// Its size in bytes.
    pub bytes: u64,
    /// Whether the device may write it.
    pub writable: bool,
    /// The device address of its first byte.
    pub address: u64,
}

struct Memory<M> {
    frame: Handle,
    region: Region,
    /// Requests in progress that use it.
    busy: u32,
    mapping: M,
}

struct Connection<M> {
    /// Which connection this is: a late completion is not given to the
    /// next one in the same slot.
    generation: u32,
    /// The badge of the capability the client calls through.
    client: u64,
    /// The client program it is charged to (`Session::connect`).
    owner: u64,
    /// The frame of the rings: gone when the client is.
    rings: Handle,
    /// Where they are mapped, with `requests` and `completions` in it: let
    /// go of with them when the connection ends.
    _mapped: Option<mem::Lent>,
    requests: Consumer<REQUEST_BYTES>,
    completions: Producer<COMPLETION_BYTES>,
    /// What to signal when completions were added and the client sleeps.
    done: Handle,
    memories: Vec<Option<Memory<M>>>,
    /// A request the device had no room for yet.
    stalled: Option<Raw>,
    /// Completions were added since the client was last told.
    completed: bool,
    /// The event slots in the client's frame (`EVENTS_AT`), and what this
    /// provider wrote in each: the tag and the sequence, its own copy (the
    /// client may write the shared one).
    event_area: Option<Mmio>,
    event_slots: [(u64, u64); EVENT_SLOTS],
}

impl<M> Connection<M> {
    /// Whether the client is still there: it is while the frame of its
    /// rings is (a client that ends, or takes the rings back, takes the
    /// capability with it).
    fn alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.rings.cap().0), Ok(Some(_)))
    }
}

/// Memory of an ended connection that requests on the device still use.
struct Draining<M> {
    slot: u16,
    /// The client program its connection was charged to: it still keeps
    /// the frame and the device's copy, so they are still its share's.
    owner: u64,
    connection: u32,
    id: u32,
    /// Requests using it still on the device.
    busy: u32,
    mapping: M,
    /// The client's frame, kept: the device's mapping is made from it.
    _frame: Handle,
}

/// A service's connections to its clients.
pub struct Session<M> {
    connections: Vec<Option<Connection<M>>>,
    /// Memory of connections that ended while requests using it were on
    /// the device: kept reachable until the last of them completes, so a
    /// client that breaks its ring cannot pull memory from under the
    /// device (where DMA is confined the device would fault, on a device
    /// other clients share; where it is not, it would write memory reused
    /// by then).
    draining: Vec<Draining<M>>,
    /// Mappings whose last request has completed, to give back
    /// ([`Session::unmap_finished`]).
    finished: Vec<M>,
    /// Counts connections.
    generation: u32,
    /// The capability clients are given to wake the service.
    wake: Cap,
    /// Where `take` starts, so no client's ring is always looked at last.
    next: usize,
    /// One client at a time ([`Session::exclusive`]).
    exclusive: bool,
}

impl<M> Session<M> {
    /// No connection yet. `wake` signals the notification the service
    /// listens on with its client bit; each client is given a copy.
    pub fn new(wake: Cap) -> Session<M> {
        Session { connections: Vec::new(), draining: Vec::new(), finished: Vec::new(), generation: 0, wake, next: 0, exclusive: false }
    }

    /// As [`Session::new`], for a device that serves one client at a time:
    /// another client's `connect` is refused (`Busy`) while the first is
    /// there. A network interface is one: the device puts each frame that
    /// arrives into whichever client's buffer comes next, so two clients
    /// would each lose what the other was given, silently.
    pub fn exclusive(wake: Cap) -> Session<M> {
        Session { exclusive: true, ..Session::new(wake) }
    }

    /// End connection `slot`: the device loses the client's memory, each
    /// piece once no request using it is on the device.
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

    /// Give back the mappings of ended connections whose last request on
    /// the device has completed. The service calls it after it has given
    /// the device's completions to [`Session::complete`].
    pub fn unmap_finished(&mut self, mapper: &mut impl Mapper<Mapping = M>) {
        for m in self.finished.drain(..) {
            mapper.unmap(m);
        }
    }

    /// End every connection `take` found broken.
    pub fn close(&mut self, broken: &[u16], mapper: &mut impl Mapper<Mapping = M>) {
        for &slot in broken {
            self.close_slot(slot as usize, mapper);
        }
    }

    /// End the connection of the client calling with badge `caller`, if it
    /// has one: what a service does when the capability it gave that
    /// client no longer reaches what it did.
    pub fn disconnect(&mut self, caller: u64, mapper: &mut impl Mapper<Mapping = M>) {
        if let Some(slot) = self.connections.iter().position(|c| c.as_ref().is_some_and(|c| c.client == caller)) {
            self.close_slot(slot, mapper);
        }
    }

    /// Whether a client is connected and still there.
    pub fn has_client(&self) -> bool {
        self.connections.iter().flatten().any(Connection::alive)
    }

    /// What the connections charged to program `owner` keep in the
    /// provider's capability space: two slots a connection (its rings and
    /// its notification) and two a registered frame (the frame and the
    /// device's copy of it).
    /// Memory of a connection that ended while requests using it were on
    /// the device counts too, until they complete: a program could
    /// otherwise end connections with requests in flight to keep frames
    /// outside its share. `whose` picks the owners counted.
    pub fn kept_by(&self, whose: impl Fn(u64) -> bool) -> usize {
        let live: usize =
            self.connections.iter().flatten().filter(|c| whose(c.owner)).map(|c| 2 + 2 * c.memories.iter().flatten().count()).sum();
        live + 2 * self.draining.iter().filter(|d| whose(d.owner)).count()
    }

    /// End connections of an owner `whose` picks whose client has gone,
    /// spending one of `looks` (a system call) on each it asks about;
    /// returns whether one ended. What a program at its share gets back of
    /// its own before it is refused.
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

    /// Whether the client calling with badge `caller` has a connection,
    /// there or gone (no system call).
    pub fn has(&self, caller: u64) -> bool {
        self.connections.iter().flatten().any(|c| c.client == caller)
    }

    /// Whether the client calling with badge `caller` is connected and
    /// still there: while it is, what its capability reaches is in use.
    pub fn connected(&self, caller: u64) -> bool {
        self.connections.iter().flatten().any(|c| c.client == caller && c.alive())
    }

    fn of(&mut self, caller: u64) -> Option<&mut Connection<M>> {
        self.connections.iter_mut().flatten().find(|c| c.client == caller)
    }

    /// The class's `connect` from the client calling with badge `caller`,
    /// charged to client program `owner` (the service says whose a badge
    /// is): returns the capability the client wakes the service with. A
    /// client connects once; another client with a capability of its own
    /// connects beside it. A program has at most [`CONNECTIONS_PER_CLIENT`]
    /// connections: past them it is refused (`NoRoom`; the service may
    /// first close its own whose client has gone, `close_gone`); no other
    /// program's is looked at.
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
        // Past its connections a program is refused; the service gives back
        // its own whose client has gone first (`close_gone`). Nobody else's
        // is looked at: a connection whose client has gone is closed when
        // its ring is next found broken (`take`).
        if self.connections.iter().flatten().filter(|c| c.owner == owner).count() >= CONNECTIONS_PER_CLIENT {
            return Err(Refused::NoRoom);
        }
        // A free slot, else a new one.
        let slot = match self.connections.iter().position(Option::is_none) {
            Some(s) => s,
            None => {
                // Tickets name a connection's slot in 16 bits, and slot
                // 65535 is the provider's own (`Ticket::own`).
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
        // If the client takes it back, the range reads as zeros, which the
        // rings report as a broken ring.
        let mapped = mem::Lent::map(rings.cap(), RINGS_BITS, Rights(3)).map_err(|_| Refused::NoRoom)?;
        let region = mapped.region();
        let (Some(req), Some(cpl)) = (region.part(0, COMPLETIONS_AT), region.part(COMPLETIONS_AT, region.len() - COMPLETIONS_AT)) else {
            return Err(Refused::BadMemory);
        };
        let (Some(mut requests), Some(completions_ring)) = (Consumer::new(req, QUEUE), Producer::new(cpl, QUEUE)) else {
            return Err(Refused::BadMemory);
        };
        // Until it is signalled the provider is asleep, and says so: the
        // client's first requests must wake it.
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

    /// The class's `add_memory` from `caller`.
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

    /// The class's `remove_memory` from `caller`.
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

    /// Whether any connection holds a request that stalled because the
    /// device was full.
    pub fn has_stalled(&self) -> bool {
        self.connections.iter().flatten().any(|c| c.stalled.is_some())
    }

    /// Take requests from every client's ring and start each with `start`,
    /// until the rings are empty (and their clients told this side sleeps)
    /// or `start` says the device is full. `start` is given the record,
    /// its ticket, the registered frame it names (`None`: no such frame,
    /// or a request with no data) and the badge of the client it came from
    /// (what the client may reach is the class's to know); it returns the
    /// ticket it handed to the device, with its memory dropped
    /// (`Ticket::without_memory`) when the request does not use it. A
    /// refused request is completed here. Returns the connections whose
    /// client broke its ring (or took it back): the service closes them
    /// (`close`).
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
                        // The ring makes no sense: the client broke the
                        // protocol, or is gone and its memory with it.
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
                        // The device is full: the rest waits for a completion.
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

    /// The device finished the request of `ticket` with `status` (0:
    /// success) and `value`: complete it to the client, if it is still the
    /// client the request came from.
    pub fn complete(&mut self, ticket: Ticket, status: u32, value: u32) {
        let Some(c) = self.connections.get_mut(ticket.slot as usize).and_then(Option::as_mut).filter(|c| c.generation == ticket.connection)
        else {
            // Its connection ended: the memory it used may now go.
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
        // The client keeps no more in progress than the ring holds; one
        // that does loses the completions that do not fit.
        let _ = c.completions.push(&Completion { tag: ticket.tag, status, value }.encode());
        c.completed = true;
    }

    /// Tell every client of news that answers no request (a class's event,
    /// such as a link coming up), with `tag` a value no request uses: its
    /// event slot holds the latest of each tag (`crate::EVENTS_AT`), never a
    /// place a completion needs. A provider with more kinds of event than
    /// slots tells of the first [`EVENT_SLOTS`] kinds.
    pub fn event(&mut self, tag: u64, status: u32, value: u32) {
        for c in self.connections.iter_mut().flatten() {
            let Some(area) = c.event_area else { continue };
            let Some(k) = c.event_slots.iter().position(|s| s.0 == tag).or_else(|| c.event_slots.iter().position(|s| s.1 == 0)) else {
                continue;
            };
            let seq = c.event_slots[k].1;
            let at = k * EVENT_BYTES;
            // Odd while it is written; even, and higher, when it is whole.
            // Release fences keep payload writes inside the seqlock window on
            // weakly ordered architectures (aarch64).
            area.write64(at, seq.wrapping_add(1));
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            area.write64(at + 8, tag);
            area.write32(at + 16, status);
            area.write32(at + 20, value);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            area.write64(at, seq.wrapping_add(2));
            // Written before the client's sleep flag is looked at (`flush`):
            // a client that said it sleeps after this sees the slot.
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            c.event_slots[k] = (tag, seq.wrapping_add(2));
            c.completed = true;
        }
    }

    /// Wake the clients completions were added for, those that sleep: all
    /// but one, whose notification is returned for the caller to signal as
    /// it waits (`silica_rt::ipc::Events::take_wake`), in one system call
    /// with its wait. The caller must signal what it is given.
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

    /// A hostile client that continuously refills its request ring is capped at
    /// `QUEUE` requests per `Session::take()` call so other connections still
    /// get serviced in the same turn and `sleep()` is skipped while work remains.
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
                // Simulate an SMP client immediately refilling its ring as slots drain.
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
