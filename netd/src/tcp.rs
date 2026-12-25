use silica_inet::share::{Payer, may_take};
use silica_inet::tcp::{ACK, Header, Options, RST, ResetRecovery, SYN, Segment};
use silica_inet::tcp_conn::{Buffers, Connection, Endpoints, Error as Failure, State, TimeWait};
use silica_inet::{IpAddr, Ipv4, Ipv6};
use silica_protocols::net::tcp::{self as proto, Endpoint, Error, Reason, SockAddr, TcpOptions};
use silica_protocols::scope;
use silica_rt::alloc::collections::BTreeMap;
use silica_rt::alloc::vec;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Handle, free_slot, release_slot};
use silica_rt::mmio::Mmio;
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{mem, slots};

pub const UDP_TX_BIT: u64 = 1 << 7;
pub const GONE: u64 = 1 << 8;
pub const FIRST_BIT: u32 = 10;
const BITS: u32 = 64 - FIRST_BIT;
pub const DELEGATED_ID_BIT: u64 = 1 << 39;
const OWNER_ID_MASK: u64 = (1u64 << scope::SHIFT) - 1;
const LISTENERS: usize = 32;
const CONNECTIONS: usize = 256;
const TIME_WAITING: usize = 1024;
const BUFFER: usize = 32 << 10;
const SEND_MOST: usize = 128 << 10;
const RECV_MOST: usize = 256 << 10;
const GROWN_MOST: usize = 4 << 20;
const MAX_LOOPBACK_QUEUE: usize = 64;
const MEMORY_BITS: core::ops::RangeInclusive<u8> = 16..=28;
const BLOCK_BITS: core::ops::RangeInclusive<u8> = 12..=24;
const EPHEMERAL: core::ops::Range<u16> = 49152..65535;

struct Client {
    badge: u64,
    payer: Payer,
    memory: mem::Lent,
    frame: Handle,
    most: usize,
}

struct Streams {
    rx: StreamProducer,
    tx: StreamConsumer,
    wake: Watched,
    offset: u64,
    bits: u8,
    rx_closed: bool,
    tx_closed: bool,
}

fn default_tcp_options() -> proto::TcpOptionsV2 {
    proto::TcpOptionsV2 {
        nodelay: true,
        keepalive: false,
        keepidle_s: 7200,
        keepintvl_s: 75,
        keepcnt: 9,
        rcvbuf_bytes: 0,
        sndbuf_bytes: 0,
        reuse_addr: false,
        ttl: 64,
        ipv6_only: false,
        dscp_tos: 0,
        user_timeout_ms: 0,
        linger_s: -1,
        dont_fragment: false,
        ecn: false,
    }
}

struct Conn {
    id: u32,
    record: Option<usize>,
    owner: u64,
    payer: Payer,
    tcp: Connection<Vec<u8>>,
    previous: Option<TimeWait>,
    streams: Option<Streams>,
    listener: Option<u32>,
    announced: bool,
    released: bool,
    opts: proto::TcpOptionsV2,
    due: bool,
}

struct Listener {
    id: u32,
    owner: u64,
    payer: Payer,
    bind: IpAddr,
    port: u16,
    ready: Watched,
}

impl Listener {
    fn matches(&self, local: IpAddr, dst_port: u16) -> bool {
        if self.port != dst_port {
            return false;
        }
        match (self.bind, local) {
            (IpAddr::V4(b), IpAddr::V4(l)) => b == Ipv4::UNSPECIFIED || b == l || (b.is_loopback() && l.is_loopback()),
            (IpAddr::V6(b), IpAddr::V6(l)) => b.is_unspecified() || b == l,
            (IpAddr::V6(b), IpAddr::V4(_)) => b.is_unspecified(),
            _ => false,
        }
    }
}

pub fn sock_to_ip(addr: &SockAddr) -> IpAddr {
    IpAddr::from_wire(addr.v6, addr.hi, addr.lo)
}

pub fn ip_to_sock(ip: IpAddr, port: u16) -> SockAddr {
    let (v6, hi, lo) = ip.to_wire();
    SockAddr { v6, hi, lo, port }
}

#[inline]
pub const fn owner_id(badge: u64) -> u64 {
    badge & OWNER_ID_MASK
}

pub const fn is_delegated(badge: u64) -> bool {
    owner_id(badge) >> 32 == DELEGATED_ID_BIT >> 32
}

pub(crate) struct Watched {
    _notice: Handle,
    pub(crate) cap: Handle,
}

impl Watched {
    pub(crate) fn new(cap: Handle, note: Cap) -> Result<Watched, Error> {
        let Some(slot) = free_slot() else {
            silica_rt::println!("netd: no capability slot left to watch a program's notification");
            return Err(Error::NoRoom);
        };
        let notice = Handle::new(Cap(slot));
        if let Err(e) = sys::cap_notice(cap.cap(), note, notice.cap(), GONE) {
            silica_rt::println!("netd: cannot watch a program's notification (slot {}): {e:?}", cap.cap().0);
            return Err(Error::NoRoom);
        }
        Ok(Watched { _notice: notice, cap })
    }

    pub(crate) fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.cap.cap().0), Ok(Some(_)))
    }
}

pub trait Out {
    fn room(&self) -> bool;
    fn send(&mut self, local: IpAddr, remote: IpAddr, segment: &[u8], partial: bool, mss: u16);
    #[allow(clippy::too_many_arguments)]
    fn send_parts(&mut self, now: u64, local: IpAddr, remote: IpAddr, head: &[u8], p1: &[u8], p2: &[u8], mss: u16);
}

pub struct Tcp {
    records: Option<Mmio>,
    recorded: Vec<bool>,
    clients: Vec<Client>,
    listeners: Vec<Listener>,
    conns: Vec<Conn>,
    index: BTreeMap<Key, usize>,
    rotor: usize,
    next: u32,
    note: Cap,
    mtu: u16,
    checksum_offload: bool,
    most_payload: u32,
    most_payload_v6: u32,
    scratch: Vec<u8>,
    segment: Vec<u8>,
    grown: usize,
    rx_grown: usize,
    next_deadline: core::cell::Cell<Option<u64>>,
    deadline_dirty: core::cell::Cell<bool>,
}

pub const RECORD: usize = 16;

pub const RECORDS_MARK: u64 = 0x3253_4e4e_4f43_5f44;

pub struct Kept {
    pub remote: Ipv4,
    pub remote_port: u16,
    pub local_port: u16,
    pub sequence: u32,
    pub acknowledges: u32,
    pub recovery: ResetRecovery,
}

pub fn kept_connections(records: &Mmio) -> Vec<Kept> {
    let kept = left_connections(records);
    clear_records(records);
    kept
}

pub fn left_connections(records: &Mmio) -> Vec<Kept> {
    let mut kept = Vec::new();
    for i in 0..records.len() / RECORD {
        let at = i * RECORD;
        let remote = Ipv4::from_u32(records.read32(at));
        let ports = records.read32(at + 4);
        let (remote_port, local_port) = (ports as u16, (ports >> 16) as u16);
        if remote == Ipv4::UNSPECIFIED || remote == Ipv4::BROADCAST || remote.is_multicast() || remote_port == 0 || local_port == 0 {
            continue;
        }
        kept.push(Kept {
            remote,
            remote_port,
            local_port,
            sequence: records.read32(at + 8),
            acknowledges: records.read32(at + 12),
            recovery: ResetRecovery::default(),
        });
    }
    kept
}

pub fn clear_records(records: &Mmio) {
    for i in 0..records.len() / RECORD {
        records.write32(i * RECORD, 0);
    }
}

fn streams_in(memory: &Mmio, offset: u64, bits: u8) -> Option<(StreamProducer, StreamConsumer)> {
    let size = 1usize << bits;
    let at = usize::try_from(offset).ok()?;
    let block = memory.part(at, size)?;
    let c = (size - 2 * STREAM_HEADER) / 2;
    let rx = StreamProducer::new(block.part(0, STREAM_HEADER)?, block.part(2 * STREAM_HEADER, c)?)?;
    let tx = StreamConsumer::new(block.part(STREAM_HEADER, STREAM_HEADER)?, block.part(2 * STREAM_HEADER + c, c)?)?;
    Some((rx, tx))
}

type Key = (IpAddr, u16, IpAddr, u16);

fn key(e: &Endpoints) -> Key {
    (e.local, e.local_port, e.remote, e.remote_port)
}

fn buffers() -> Option<Buffers<Vec<u8>>> {
    Some(Buffers { send: buffer(BUFFER)?, receive: buffer(BUFFER)? })
}

fn may_grow(tcp: &Connection<Vec<u8>>, grown: usize) -> bool {
    let capacity = tcp.send_capacity();
    tcp.buffer_limited() && capacity < SEND_MOST && grown + capacity <= GROWN_MOST
}

fn may_grow_rx(tcp: &Connection<Vec<u8>>, rx_grown: usize) -> bool {
    let capacity = tcp.receive_capacity();
    tcp.receive_buffer_limited() && capacity < RECV_MOST && rx_grown + capacity <= GROWN_MOST
}

fn buffer(bytes: usize) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(bytes).ok()?;
    v.resize(bytes, 0);
    Some(v)
}

fn reason(e: Option<Failure>) -> u32 {
    match e {
        None => Reason::Finished,
        Some(Failure::Refused) => Reason::Refused,
        Some(Failure::Reset) | Some(Failure::Aborted) => Reason::Reset,
        Some(Failure::TimedOut) => Reason::TimedOut,
    }
    .raw()
}

impl Tcp {
    pub fn new(note: Cap, mtu: u16, records: Option<Mmio>, checksum_offload: bool, most_payload: u32, most_payload_v6: u32) -> Tcp {
        let slots = records.as_ref().map_or(0, |r| r.len() / RECORD);
        let segment = 60 + (most_payload.max(most_payload_v6) as usize).max(usize::from(mtu));
        Tcp {
            records,
            recorded: vec![false; slots],
            clients: Vec::new(),
            listeners: Vec::new(),
            conns: Vec::new(),
            index: BTreeMap::new(),
            rotor: 0,
            next: 1,
            note,
            mtu,
            checksum_offload,
            most_payload,
            most_payload_v6,
            scratch: vec![0; 16 << 10],
            segment: vec![0; segment],
            grown: 0,
            rx_grown: 0,
            next_deadline: core::cell::Cell::new(None),
            deadline_dirty: core::cell::Cell::new(false),
        }
    }

    pub fn set_offloads(&mut self, mtu: u16, checksum_offload: bool, most_payload: u32, most_payload_v6: u32) {
        self.mtu = mtu;
        self.checksum_offload = checksum_offload;
        self.most_payload = most_payload;
        self.most_payload_v6 = most_payload_v6;
        let want = 60 + (most_payload.max(most_payload_v6) as usize).max(usize::from(mtu));
        if self.segment.len() < want {
            self.segment.resize(want, 0);
        }
    }

    pub fn set_records(&mut self, records: Option<Mmio>) {
        let slots = records.as_ref().map_or(0, |r| r.len() / RECORD);
        self.records = records;
        self.recorded = vec![false; slots];
    }

    fn held(&self) -> impl Iterator<Item = &Conn> {
        self.conns.iter().filter(|c| c.tcp.state() != State::TimeWait && !(c.released && c.tcp.is_closed()))
    }

    fn make_room(&mut self, owner: u64, listener: Option<u32>, out: &mut dyn Out) -> bool {
        let Some(client) = self.client(owner) else { return false };
        if self.held().filter(|c| c.owner == owner).count() < client.most
            && may_take(CONNECTIONS, self.held().map(|c| c.payer), client.payer)
        {
            return true;
        }
        let reclaimable = |c: &Conn| {
            c.owner == owner
                && !c.tcp.is_closed()
                && c.tcp.state() != State::TimeWait
                && (c.released || (listener.is_some() && c.listener == listener && c.tcp.state() == State::SynReceived))
        };
        let Some((i, c)) = self.conns.iter_mut().enumerate().filter(|(_, c)| reclaimable(c)).min_by_key(|(_, c)| (!c.released, c.id))
        else {
            return false;
        };
        if !out.room() {
            return false;
        }
        c.tcp.abort();
        let ends = c.tcp.endpoints();
        if let Some(n) = c.tcp.poll(silica_rt::clock().now(), &mut self.segment)
            && !ends.remote.is_loopback()
        {
            out.send(ends.local, ends.remote, &self.segment[..n], self.checksum_offload, c.tcp.mss() as u16);
        }
        self.drop_conn(i);
        true
    }

    fn drop_conn(&mut self, i: usize) {
        self.grown = self.grown.saturating_sub(self.conns[i].tcp.send_capacity().saturating_sub(BUFFER));
        self.rx_grown = self.rx_grown.saturating_sub(self.conns[i].tcp.receive_capacity().saturating_sub(BUFFER));
        let c = &mut self.conns[i];
        if let Some(previous) = c.previous.take() {
            c.tcp = previous.restore(self.mtu);
            if !c.tcp.endpoints().remote.is_loopback() {
                c.tcp.set_offloads(self.checksum_offload, 0);
            }
            c.listener = None;
            c.released = true;
            c.due = true;
            if let (Some(i), Some(r)) = (c.record, self.records.as_ref()) {
                r.write32(i * RECORD + 8, c.tcp.sent_to());
                r.write32(i * RECORD + 12, c.tcp.received_to());
            }
            self.deadline_dirty.set(true);
            return;
        }
        if let (Some(r), Some(records)) = (self.conns[i].record, self.records.as_ref()) {
            records.write32(r * RECORD, 0);
            self.recorded[r] = false;
        }
        self.index.remove(&key(&self.conns[i].tcp.endpoints()));
        self.conns.swap_remove(i);
        if let Some(moved) = self.conns.get(i) {
            self.index.insert(key(&moved.tcp.endpoints()), i);
        }
        self.deadline_dirty.set(true);
    }

    fn add_conn(&mut self, c: Conn) {
        self.grown += c.tcp.send_capacity().saturating_sub(BUFFER);
        self.rx_grown += c.tcp.receive_capacity().saturating_sub(BUFFER);
        self.index.insert(key(&c.tcp.endpoints()), self.conns.len());
        self.conns.push(c);
        self.deadline_dirty.set(true);
    }

    pub fn reused(&self, local: Ipv4, kept: &Kept) -> bool {
        self.index.contains_key(&key(&Endpoints::v4(local, kept.local_port, kept.remote, kept.remote_port)))
    }

    fn record(&mut self, c: &Connection<Vec<u8>>) -> Option<usize> {
        let e = c.endpoints();
        let IpAddr::V4(remote_v4) = e.remote else { return None };
        if remote_v4.is_loopback() {
            return None;
        }
        let r = self.records.as_ref()?;
        let i = self.recorded.iter().position(|u| !u)?;
        self.recorded[i] = true;
        let at = i * RECORD;
        r.write32(at, 0);
        r.write32(at + 4, e.remote_port as u32 | (e.local_port as u32) << 16);
        r.write32(at + 8, c.sent_to());
        r.write32(at + 12, c.received_to());
        r.write32(at, remote_v4.to_u32());
        Some(i)
    }

    fn number(&mut self) -> u32 {
        loop {
            let n = self.next;
            self.next = self.next.wrapping_add(1).max(1);
            if !self.conns.iter().any(|c| c.id == n) && !self.listeners.iter().any(|l| l.id == n) {
                return n;
            }
        }
    }

    pub fn segment(&mut self, now: u64, local: IpAddr, remote: IpAddr, s: &Segment<'_>, out: &mut dyn Out) -> Option<Header> {
        let h = &s.header;
        let ends = Endpoints { local, local_port: h.dst_port, remote, remote_port: h.src_port };
        let reopen = if let Some(&i) = self.index.get(&key(&ends)) {
            let c = &mut self.conns[i];
            if c.released && c.tcp.state() == State::TimeWait && s.has(SYN) && !s.has(RST) && !s.has(ACK) {
                Some(c.tcp.reopen(now, s)?)
            } else {
                c.tcp.on_segment(now, s);
                if c.previous.is_some() && matches!(c.tcp.state(), State::Established | State::CloseWait) {
                    c.previous = None;
                }
                c.due = true;
                self.deadline_dirty.set(true);
                return None;
            }
        } else {
            None
        };
        if s.has(SYN)
            && !s.has(ACK)
            && !s.has(RST)
            && let Some(l) = self
                .listeners
                .iter()
                .find(|l| l.bind.is_v6() == local.is_v6() && l.matches(local, h.dst_port))
                .or_else(|| self.listeners.iter().find(|l| l.matches(local, h.dst_port)))
        {
            let (lid, owner, payer) = (l.id, l.owner, l.payer);
            let room = self.make_room(owner, Some(lid), out);
            if !room && !out.room() {
                return None;
            }
            if room && let Some(buffers) = buffers() {
                let r = silica_rt::random::u64();
                let (mut tcp, previous) = if let Some(syn) = reopen {
                    if let Some(&i) = self.index.get(&key(&ends)) {
                        self.drop_conn(i);
                    }
                    let (tcp, prior) = syn.accept(r as u32, (r >> 32) as u32, self.mtu, buffers);
                    (tcp, Some(prior))
                } else {
                    (Connection::accept(ends, s, r as u32, (r >> 32) as u32, self.mtu, buffers), None)
                };
                tcp.set_min_rcv_scale(2);
                if !ends.remote.is_loopback() {
                    let max_seg = if ends.is_v6() { self.most_payload_v6 } else { self.most_payload };
                    tcp.set_offloads(self.checksum_offload, max_seg);
                }
                let id = self.number();
                let record = self.record(&tcp);
                self.add_conn(Conn {
                    id,
                    record,
                    owner,
                    payer,
                    tcp,
                    previous,
                    streams: None,
                    listener: Some(lid),
                    announced: false,
                    released: false,
                    opts: default_tcp_options(),
                    due: true,
                });
                return None;
            }
        }
        silica_inet::tcp::reset_reply(s)
    }

    pub fn path_mtu(&mut self, local: IpAddr, local_port: u16, remote: IpAddr, remote_port: u16, mtu: u16, seq: u32) -> bool {
        let ends = Endpoints { local, local_port, remote, remote_port };
        let Some(&i) = self.index.get(&key(&ends)) else { return false };
        let c = &mut self.conns[i];
        let smaller = c.tcp.path_mtu(mtu, seq);
        if smaller {
            c.due = true;
            self.deadline_dirty.set(true);
        }
        smaller
    }

    pub fn deadline(&self) -> Option<u64> {
        if self.deadline_dirty.get() {
            let d = self.conns.iter().filter_map(|c| c.tcp.deadline()).min();
            self.next_deadline.set(d);
            self.deadline_dirty.set(false);
        }
        self.next_deadline.get()
    }

    pub fn on_time(&mut self, now: u64) {
        if self.deadline().is_none_or(|d| d > now) {
            return;
        }
        let mut any = false;
        for c in &mut self.conns {
            if c.tcp.deadline().is_some_and(|d| d <= now) {
                c.tcp.on_time(now);
                c.due = true;
                any = true;
            }
        }
        if any {
            self.deadline_dirty.set(true);
        }
    }

    pub fn signalled(&mut self, bits: u64) {
        let ours = bits >> FIRST_BIT;
        if ours == 0 {
            return;
        }
        for c in self.conns.iter_mut() {
            if ours & (1 << (c.id % BITS)) != 0 {
                c.due = true;
            }
        }
    }

    pub fn pump(&mut self, now: u64, out: &mut dyn Out) -> bool {
        let mut more = false;
        let mut any_due = false;
        let mut grown = self.grown;
        let mut rx_grown = self.rx_grown;
        let mut loopback_pkts: Vec<(IpAddr, IpAddr, Vec<u8>)> = Vec::new();
        let (scratch, segment) = (&mut self.scratch, &mut self.segment);
        let n = self.conns.len();
        let first = if n == 0 { 0 } else { self.rotor % n };
        self.rotor = self.rotor.wrapping_add(1);
        for k in 0..n {
            let c = &mut self.conns[(first + k) % n];
            if !c.due {
                continue;
            }
            any_due = true;
            c.due = false;
            if let Some(s) = c.streams.as_mut() {
                if may_grow_rx(&c.tcp, rx_grown) {
                    let capacity = c.tcp.receive_capacity();
                    if let Some(bytes) = buffer(2 * capacity)
                        && c.tcp.grow_receive_buffer(bytes)
                    {
                        rx_grown += capacity;
                    }
                }
                let mut took = false;
                let mut gave = false;
                while !s.tx_closed {
                    if may_grow(&c.tcp, grown) && s.tx.available().is_ok_and(|n| n > 0) {
                        let capacity = c.tcp.send_capacity();
                        if let Some(bytes) = buffer(2 * capacity)
                            && c.tcp.grow_send_buffer(bytes)
                        {
                            grown += capacity;
                        }
                    }
                    let room = c.tcp.writable();
                    if room == 0 {
                        break;
                    }
                    let mut closed_or_broken = None;
                    let moved = c.tcp.send_from(room, |dst| match s.tx.read(dst) {
                        Ok(Read::Bytes(n)) => Ok(n),
                        Ok(Read::Empty) => Ok(0),
                        Ok(Read::Closed(_)) => {
                            closed_or_broken = Some(false);
                            Ok(0)
                        }
                        Err(_) => {
                            closed_or_broken = Some(true);
                            Err(())
                        }
                    });
                    match (moved, closed_or_broken) {
                        (_, Some(true)) => {
                            c.tcp.abort();
                            s.tx_closed = true;
                            if !s.rx_closed {
                                s.rx.close(Reason::Broken.raw());
                                s.rx_closed = true;
                                gave = true;
                            }
                            break;
                        }
                        (Ok(n), Some(false)) => {
                            if n > 0 {
                                took = true;
                            }
                            c.tcp.close();
                            s.tx_closed = true;
                        }
                        (Ok(n), None) if n > 0 => {
                            took = true;
                        }
                        _ => break,
                    }
                }
                loop {
                    let room = s.rx.room().min(scratch.len()).min(c.tcp.readable());
                    if room == 0 {
                        break;
                    }
                    let n = c.tcp.recv(&mut scratch[..room]);
                    s.rx.write(&scratch[..n]);
                    gave |= n > 0;
                }
                if !s.rx_closed && (c.tcp.at_end() || (c.tcp.state() == State::Closed && c.tcp.readable() == 0)) {
                    s.rx.close(reason(c.tcp.error()));
                    s.rx_closed = true;
                    gave = true;
                }
                let drained = took && s.tx.ended().is_some() && s.tx.available() == Ok(0);
                let tx_ready = drained || c.tcp.writable() > 0 || s.tx.available().is_ok_and(|a| a <= s.tx.capacity() / 4);
                let woken = (took && tx_ready && (s.tx.room_needed() || drained)) | (gave && s.rx.wake_needed());
                if woken {
                    let _ = sys::signal(s.wake.cap.cap());
                }
            }
            if !c.announced && matches!(c.tcp.state(), State::Established | State::CloseWait) {
                c.announced = true;
                let waiting = match c.listener {
                    Some(l) => self.listeners.iter().find(|x| x.id == l).map(|l| &l.ready),
                    None => c.streams.as_ref().map(|s| &s.wake),
                };
                if let Some(w) = waiting {
                    let _ = sys::signal(w.cap.cap());
                }
            }
            let ends = c.tcp.endpoints();
            if ends.remote.is_loopback() {
                while loopback_pkts.len() < MAX_LOOPBACK_QUEUE {
                    match c.tcp.poll(now, segment) {
                        Some(n) => {
                            let mut copy = Vec::new();
                            if copy.try_reserve_exact(n).is_ok() {
                                copy.extend_from_slice(&segment[..n]);
                                loopback_pkts.push((ends.local, ends.remote, copy));
                            }
                        }
                        None => break,
                    }
                }
                if loopback_pkts.len() >= MAX_LOOPBACK_QUEUE {
                    more = true;
                    c.due = true;
                }
            } else if self.checksum_offload {
                let max_len = segment.len();
                let mut head = [0u8; 60];
                while out.room() {
                    let mss = c.tcp.mss() as u16;
                    match c.tcp.poll_partial(now, &mut head, max_len) {
                        Some((hl, p1, p2)) => out.send_parts(now, ends.local, ends.remote, &head[..hl], p1, p2, mss),
                        None => break,
                    }
                }
                if !out.room() {
                    more = true;
                    c.due = true;
                }
            } else {
                while out.room() {
                    match c.tcp.poll(now, segment) {
                        Some(n) => out.send(ends.local, ends.remote, &segment[..n], false, c.tcp.mss() as u16),
                        None => break,
                    }
                }
                if !out.room() {
                    more = true;
                    c.due = true;
                }
            }
            if let (Some(i), Some(r)) = (c.record, self.records.as_ref()) {
                r.write32(i * RECORD + 8, c.tcp.sent_to());
                r.write32(i * RECORD + 12, c.tcp.received_to());
            }
            if c.released || c.tcp.readable() == 0 {
                let before_tx = c.tcp.send_capacity().saturating_sub(BUFFER);
                let before_rx = c.tcp.receive_capacity().saturating_sub(BUFFER);
                let _ = c.tcp.shed();
                let after_tx = c.tcp.send_capacity().saturating_sub(BUFFER);
                let after_rx = c.tcp.receive_capacity().saturating_sub(BUFFER);
                grown = grown.saturating_sub(before_tx - after_tx);
                rx_grown = rx_grown.saturating_sub(before_rx - after_rx);
            }
        }
        self.grown = grown;
        self.rx_grown = rx_grown;
        for (src, dst, raw) in loopback_pkts {
            if let Ok(seg) = silica_inet::tcp::parse_ip(&raw, src, dst) {
                if let Some(rst) = self.segment(now, dst, src, &seg, out) {
                    let mut rst_buf = [0u8; 64];
                    if let Some(rn) = silica_inet::tcp::build_ip(&mut rst_buf, dst, src, &rst, &Options::default(), &[])
                        && let Ok(rseg) = silica_inet::tcp::parse_ip(&rst_buf[..rn], dst, src)
                    {
                        let _ = self.segment(now, src, dst, &rseg, out);
                    }
                }
                more = true;
            }
        }
        if any_due {
            self.deadline_dirty.set(true);
        }
        let mut i = 0;
        while i < self.conns.len() {
            let c = &self.conns[i];
            if c.tcp.is_closed() && (c.released || (c.listener.is_some() && c.streams.is_none())) {
                self.drop_conn(i);
            } else {
                i += 1;
            }
        }
        let waiting = |c: &Conn| c.released && c.tcp.state() == State::TimeWait;
        while self.conns.len() > TIME_WAITING && self.conns.iter().filter(|c| waiting(c)).count() > TIME_WAITING {
            let Some(i) = self.conns.iter().enumerate().filter(|(_, c)| waiting(c)).min_by_key(|(_, c)| c.tcp.deadline()).map(|(i, _)| i)
            else {
                break;
            };
            self.drop_conn(i);
        }
        more
    }

    pub fn sleep(&mut self) -> bool {
        let mut sleep = true;
        let grown = self.grown;
        for c in &mut self.conns {
            let Some(s) = c.streams.as_mut() else { continue };
            let can_take = c.tcp.writable() > 0 || may_grow(&c.tcp, grown);
            if !s.tx_closed && can_take && !s.tx.sleep() {
                c.due = true;
                sleep = false;
            }
            if !s.rx_closed && c.tcp.readable() > 0 && !s.rx.sleep_for_room() {
                c.due = true;
                sleep = false;
            }
        }
        sleep
    }

    fn client(&self, badge: u64) -> Option<&Client> {
        let owner = owner_id(badge);
        self.clients.iter().find(|c| c.badge == owner)
    }

    fn requests(&self, id: u32) -> Result<Handle, Error> {
        let Some(slot) = free_slot() else {
            silica_rt::println!("netd: no capability slot left for connection {id}");
            return Err(Error::NoRoom);
        };
        let bit = 1u64 << (FIRST_BIT + id % BITS);
        if let Err(e) = sys::cap_derive(slots::SPACE, slot, self.note, Rights::WRITE, bit) {
            silica_rt::println!("netd: cannot make connection {id}'s capability in slot {slot}: {e:?}");
            release_slot(slot);
            return Err(Error::NoRoom);
        }
        Ok(Handle::new(Cap(slot)))
    }

    fn block(&self, badge: u64, offset: u64, bits: u8) -> Result<(StreamProducer, StreamConsumer), Error> {
        let owner = owner_id(badge);
        let client = self.client(owner).ok_or(Error::BadMemory)?;
        if !BLOCK_BITS.contains(&bits) || !offset.is_multiple_of(1 << bits) {
            return Err(Error::BadMemory);
        }
        let end = offset.checked_add(1 << bits).ok_or(Error::BadMemory)?;
        let overlaps = self.conns.iter().filter(|c| c.owner == owner).filter_map(|c| c.streams.as_ref()).any(|s| {
            let (start, stop) = (s.offset, s.offset + (1 << s.bits));
            offset < stop && start < end
        });
        if overlaps {
            return Err(Error::BadMemory);
        }
        streams_in(&client.memory.region(), offset, bits).ok_or(Error::BadMemory)
    }

    pub fn add_memory(&mut self, badge: u64, payer: Payer, memory: Handle) -> Result<proto::AddMemoryReply, Error> {
        let owner = owner_id(badge);
        if self.client(owner).is_some() {
            self.forget(owner);
        }
        let Ok(Some(info)) = sys::inspect_slot(slots::SPACE, memory.cap().0) else { return Err(Error::BadMemory) };
        if info.ty != ObjectType::Frame || !MEMORY_BITS.contains(&info.bits) {
            return Err(Error::BadMemory);
        }
        let region = mem::Lent::map(memory.cap(), info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| Error::BadMemory)?;
        let most = (1usize << info.bits) / (2 * BUFFER);
        self.clients.push(Client { badge: owner, payer, memory: region, frame: memory, most });
        Ok(proto::AddMemoryReply {})
    }

    pub fn forget_ended(&mut self) {
        let gone: Vec<u64> = self
            .clients
            .iter()
            .filter(|c| !matches!(sys::inspect_slot(slots::SPACE, c.frame.cap().0), Ok(Some(_))))
            .map(|c| c.badge)
            .collect();
        for owner in gone {
            self.forget(owner);
        }
    }

    pub fn forget(&mut self, badge_or_owner: u64) {
        let owner = owner_id(badge_or_owner);
        let listeners: Vec<u32> = self.listeners.iter().filter(|l| l.owner == owner).map(|l| l.id).collect();
        self.listeners.retain(|l| l.owner != owner);
        for c in self.conns.iter_mut() {
            let waiting = c.listener.is_some_and(|l| listeners.contains(&l));
            if !(c.owner == owner || waiting) {
                continue;
            }
            if !c.released {
                c.tcp.abort();
                c.released = true;
                c.due = true;
                c.streams = None;
            } else if !c.tcp.is_closed() && c.tcp.state() != State::TimeWait {
                c.tcp.abort();
                c.due = true;
            }
        }
        self.clients.retain(|c| c.badge != owner);
        self.deadline_dirty.set(true);
    }

    pub fn listen(&mut self, badge: u64, payer: Payer, ready: Handle) -> Result<proto::ListenGrantedReply, Error> {
        let port = scope::tcp_listen(badge).ok_or(Error::NotGranted)?;
        let rep = self.listen_v2(badge, payer, ip_to_sock(IpAddr::V4(Ipv4::UNSPECIFIED), port), ready)?;
        Ok(proto::ListenGrantedReply { listener: rep.listener, port: rep.local.port })
    }

    pub fn listen_v2(&mut self, badge: u64, payer: Payer, bind: SockAddr, ready: Handle) -> Result<proto::ListenV2Reply, Error> {
        let owner = owner_id(badge);
        let bind_ip = sock_to_ip(&bind);
        let is_lb = bind_ip.is_loopback();
        let port = if is_lb {
            if scope::tcp_loopback_listen(badge) {
                if bind.port != 0 {
                    bind.port
                } else {
                    let span = (EPHEMERAL.end - EPHEMERAL.start) as u32;
                    let start = silica_rt::random::u64() as u32 % span;
                    (0..span)
                        .map(|k| EPHEMERAL.start + ((start + k) % span) as u16)
                        .find(|p| !self.listeners.iter().any(|l| l.port == *p && l.bind.is_v6() == bind_ip.is_v6()))
                        .ok_or(Error::NoRoom)?
                }
            } else if let Some(granted) = scope::tcp_listen(badge) {
                if bind.port != 0 && bind.port != granted {
                    return Err(Error::NotGranted);
                }
                granted
            } else {
                return Err(Error::NotGranted);
            }
        } else {
            let granted = scope::tcp_listen(badge).ok_or(Error::NotGranted)?;
            if bind.port != 0 && bind.port != granted {
                return Err(Error::NotGranted);
            }
            granted
        };
        if self.listeners.iter().any(|l| l.port == port && (l.bind == bind_ip || l.bind.is_unspecified() || bind_ip.is_unspecified())) {
            return Err(Error::InUse);
        }
        if !may_take(LISTENERS, self.listeners.iter().map(|l| l.payer), payer) {
            return Err(Error::NoRoom);
        }
        let id = self.number();
        let ready = Watched::new(ready, self.note)?;
        self.listeners.push(Listener { id, owner, payer, bind: bind_ip, port, ready });
        Ok(proto::ListenV2Reply { listener: id, local: ip_to_sock(bind_ip, port) })
    }

    pub fn accept(&mut self, badge: u64, listener: u32, offset: u64, bits: u8, wake: Handle) -> Result<proto::AcceptReply<Handle>, Error> {
        let rep = self.accept_v2(badge, listener, offset, bits, wake)?;
        let peer_v4 = match sock_to_ip(&rep.peer) {
            IpAddr::V4(v4) => v4.to_u32(),
            IpAddr::V6(_) => 0,
        };
        Ok(proto::AcceptReply {
            connection: rep.connection,
            peer: Endpoint { address: peer_v4, port: rep.peer.port },
            requests: rep.requests,
        })
    }

    pub fn accept_v2(
        &mut self,
        badge: u64,
        listener: u32,
        offset: u64,
        bits: u8,
        wake: Handle,
    ) -> Result<proto::AcceptV2Reply<Handle>, Error> {
        let owner = owner_id(badge);
        if !self.listeners.iter().any(|l| l.id == listener && l.owner == owner) {
            return Err(Error::NoSuch);
        }
        let i =
            self.conns.iter().position(|c| c.listener == Some(listener) && c.announced && c.streams.is_none()).ok_or(Error::WouldBlock)?;
        let (rx, tx) = self.block(owner, offset, bits)?;
        let id = self.conns[i].id;
        let requests = self.requests(id)?;
        let wake = Watched::new(wake, self.note)?;
        let c = &mut self.conns[i];
        c.listener = None;
        c.due = true;
        c.owner = owner;
        c.streams = Some(Streams { rx, tx, wake, offset, bits, rx_closed: false, tx_closed: false });
        let ends = c.tcp.endpoints();
        Ok(proto::AcceptV2Reply {
            connection: id,
            local: ip_to_sock(ends.local, ends.local_port),
            peer: ip_to_sock(ends.remote, ends.remote_port),
            requests,
        })
    }

    pub fn connect(
        &mut self,
        badge: u64,
        local_v4: Option<Ipv4>,
        peer: Endpoint,
        (offset, bits): (u64, u8),
        wake: Handle,
        out: &mut dyn Out,
    ) -> Result<proto::ConnectReply<Handle>, Error> {
        let sock = ip_to_sock(IpAddr::V4(Ipv4::from_u32(peer.address)), peer.port);
        let rep = self.connect_v2(badge, local_v4, None, sock, (offset, bits), wake, out)?;
        Ok(proto::ConnectReply { connection: rep.connection, requests: rep.requests })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_v2(
        &mut self,
        badge: u64,
        local_v4: Option<Ipv4>,
        local_v6: Option<Ipv6>,
        peer: SockAddr,
        (offset, bits): (u64, u8),
        wake: Handle,
        out: &mut dyn Out,
    ) -> Result<proto::ConnectV2Reply<Handle>, Error> {
        let owner = owner_id(badge);
        let remote = sock_to_ip(&peer);
        if peer.port == 0 || remote.is_unspecified() {
            return Err(Error::BadArgument);
        }
        let permitted = scope::tcp_connect(badge, peer.port) || (remote.is_loopback() && scope::tcp_loopback_listen(badge));
        if !permitted {
            return Err(Error::NotGranted);
        }
        let local = match remote {
            IpAddr::V4(r) if r.is_loopback() => IpAddr::V4(r),
            IpAddr::V6(r) if r.is_loopback() => IpAddr::V6(Ipv6::LOOPBACK),
            IpAddr::V4(_) => IpAddr::V4(local_v4.ok_or(Error::NoAddress)?),
            IpAddr::V6(_) => IpAddr::V6(local_v6.ok_or(Error::NoAddress)?),
        };
        if !self.make_room(owner, None, out) {
            return Err(Error::NoRoom);
        }
        let (rx, tx) = self.block(owner, offset, bits)?;
        let payer = self.client(owner).ok_or(Error::BadMemory)?.payer;
        let span = (EPHEMERAL.end - EPHEMERAL.start) as u32;
        let start = silica_rt::random::u64() as u32 % span;
        let port = (0..span)
            .map(|k| EPHEMERAL.start + ((start + k) % span) as u16)
            .find(|p| !self.conns.iter().any(|c| c.tcp.endpoints().local_port == *p && c.tcp.endpoints().remote == remote))
            .ok_or(Error::NoRoom)?;
        let ends = Endpoints { local, local_port: port, remote, remote_port: peer.port };
        let buffers = buffers().ok_or(Error::NoRoom)?;
        let r = silica_rt::random::u64();
        let mut tcp = Connection::connect(ends, r as u32, (r >> 32) as u32, self.mtu, buffers);
        tcp.set_min_rcv_scale(2);
        if !remote.is_loopback() {
            let max_seg = if ends.is_v6() { self.most_payload_v6 } else { self.most_payload };
            tcp.set_offloads(self.checksum_offload, max_seg);
        }
        let id = self.number();
        let requests = self.requests(id)?;
        let wake = Watched::new(wake, self.note)?;
        let streams = Streams { rx, tx, wake, offset, bits, rx_closed: false, tx_closed: false };
        let record = self.record(&tcp);
        self.add_conn(Conn {
            id,
            record,
            owner,
            payer,
            tcp,
            previous: None,
            streams: Some(streams),
            listener: None,
            announced: false,
            released: false,
            opts: default_tcp_options(),
            due: true,
        });
        Ok(proto::ConnectV2Reply { connection: id, local: ip_to_sock(local, port), requests })
    }

    pub fn conn_state(&self, badge: u64, connection: u32) -> Result<proto::ConnStateReply, Error> {
        let owner = owner_id(badge);
        let c = self.conns.iter().find(|c| c.id == connection && c.owner == owner && !c.released).ok_or(Error::NoSuch)?;
        let ends = c.tcp.endpoints();
        let established = matches!(
            c.tcp.state(),
            State::Established | State::CloseWait | State::FinWait1 | State::FinWait2 | State::Closing | State::LastAck
        );
        let last_error = c.tcp.error().map_or(0, |e| reason(Some(e)));
        Ok(proto::ConnStateReply {
            established,
            local: ip_to_sock(ends.local, ends.local_port),
            peer: ip_to_sock(ends.remote, ends.remote_port),
            last_error,
        })
    }

    pub fn set_options(&mut self, badge: u64, connection: u32, options: TcpOptions) -> Result<proto::SetOptionsReply, Error> {
        let owner = owner_id(badge);
        let c = self.conns.iter_mut().find(|c| c.id == connection && c.owner == owner && !c.released).ok_or(Error::NoSuch)?;
        let mut v2 = c.opts.clone();
        v2.nodelay = options.nodelay;
        v2.keepalive = options.keepalive;
        v2.keepidle_s = options.keepidle_s;
        v2.keepintvl_s = options.keepintvl_s;
        v2.keepcnt = options.keepcnt;
        Self::apply_options_v2(c, v2);
        self.deadline_dirty.set(true);
        Ok(proto::SetOptionsReply {})
    }

    pub fn set_options_v2(&mut self, badge: u64, connection: u32, options: proto::TcpOptionsV2) -> Result<proto::SetOptionsV2Reply, Error> {
        let owner = owner_id(badge);
        let c = self.conns.iter_mut().find(|c| c.id == connection && c.owner == owner && !c.released).ok_or(Error::NoSuch)?;
        Self::apply_options_v2(c, options);
        self.deadline_dirty.set(true);
        Ok(proto::SetOptionsV2Reply {})
    }

    pub fn get_options_v2(&self, badge: u64, connection: u32) -> Result<proto::GetOptionsV2Reply, Error> {
        let owner = owner_id(badge);
        let c = self.conns.iter().find(|c| c.id == connection && c.owner == owner && !c.released).ok_or(Error::NoSuch)?;
        Ok(proto::GetOptionsV2Reply { options: c.opts.clone() })
    }

    fn apply_options_v2(c: &mut Conn, mut options: proto::TcpOptionsV2) {
        if options.ttl == 0 {
            options.ttl = 64;
        }
        let now = silica_rt::clock().now();
        c.tcp.set_nodelay(options.nodelay);
        c.tcp.set_ecn(options.ecn);
        c.tcp.set_user_timeout(options.user_timeout_ms);
        if options.keepalive {
            let idle = u64::from(options.keepidle_s.max(1)) * 1_000_000_000;
            let intvl = u64::from(options.keepintvl_s.max(1)) * 1_000_000_000;
            let cnt = options.keepcnt.clamp(1, 32) as u8;
            c.tcp.set_keepalive(idle, intvl, cnt, now);
        } else {
            c.tcp.set_keepalive(0, 1_000_000_000, 1, now);
        }
        c.opts = options;
        c.due = true;
    }

    pub fn close(&mut self, badge: u64, connection: u32) -> Result<proto::CloseReply, Error> {
        let owner = owner_id(badge);
        let c = self.conns.iter_mut().find(|c| c.id == connection && c.owner == owner && !c.released).ok_or(Error::NoSuch)?;
        if let Some(s) = c.streams.as_mut()
            && !s.tx_closed
        {
            let mut scratch = [0u8; 2048];
            loop {
                match s.tx.available() {
                    Ok(0) => {
                        if let Ok(Read::Closed(_)) = s.tx.read(&mut scratch) {
                            c.tcp.close();
                            s.tx_closed = true;
                        }
                        break;
                    }
                    Ok(_) => {
                        let room = c.tcp.writable().min(scratch.len());
                        if room == 0 {
                            if s.tx.ended().is_some() && c.tcp.error().is_none() {
                                return Err(Error::WouldBlock);
                            }
                            break;
                        }
                        let Ok(Read::Bytes(n)) = s.tx.read(&mut scratch[..room]) else { break };
                        c.tcp.send(&scratch[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
        let unread = c.tcp.readable() > 0 || c.streams.as_ref().is_some_and(|s| s.rx.unread() > 0);
        let orderly = c.streams.as_ref().is_some_and(|s| s.tx_closed) && !unread && c.tcp.error().is_none();
        if !orderly {
            c.tcp.abort();
        }
        c.tcp.release(silica_rt::clock().now());
        c.released = true;
        c.due = true;
        c.streams = None;
        self.deadline_dirty.set(true);
        Ok(proto::CloseReply {})
    }

    pub fn reset_conn(&mut self, badge: u64, connection: u32) -> Result<proto::ResetReply, Error> {
        let owner = owner_id(badge);
        let c = self.conns.iter_mut().find(|c| c.id == connection && c.owner == owner && !c.released).ok_or(Error::NoSuch)?;
        c.tcp.abort();
        c.released = true;
        c.due = true;
        c.streams = None;
        self.deadline_dirty.set(true);
        Ok(proto::ResetReply {})
    }

    pub fn address_gone(&mut self) {
        for c in self.conns.iter_mut().filter(|c| !c.tcp.is_closed()) {
            let e = c.tcp.endpoints();
            if !e.is_v6() && !e.remote.is_loopback() {
                c.tcp.abort();
                c.due = true;
            }
        }
        self.deadline_dirty.set(true);
    }

    pub fn unlisten(&mut self, badge: u64, listener: u32) -> Result<proto::UnlistenReply, Error> {
        let owner = owner_id(badge);
        let at = self.listeners.iter().position(|l| l.id == listener && l.owner == owner).ok_or(Error::NoSuch)?;
        self.listeners.remove(at);
        for c in self.conns.iter_mut().filter(|c| c.listener == Some(listener)) {
            c.tcp.abort();
            c.due = true;
        }
        self.deadline_dirty.set(true);
        Ok(proto::UnlistenReply {})
    }

    pub fn stats(&self) -> (u32, u32, u32) {
        let mut active = 0u32;
        let mut time_wait = 0u32;
        for c in &self.conns {
            if c.tcp.state() == State::TimeWait {
                time_wait += 1;
            } else if !c.tcp.is_closed() {
                active += 1;
            }
        }
        (active, time_wait, self.listeners.len() as u32)
    }

    pub fn reset(&mut self, local: IpAddr, remote: IpAddr, h: &Header, out: &mut dyn Out) {
        if !out.room() {
            return;
        }
        if let Some(n) = silica_inet::tcp::build_ip(&mut self.segment, local, remote, h, &Options::default(), &[]) {
            let seg = core::mem::take(&mut self.segment);
            out.send(local, remote, &seg[..n], false, 0);
            self.segment = seg;
        }
    }
}
