//! Capability-scoped UDP sockets (`silica.net.Udp`) and async IPv4 DNS
//! resolver (`silica.net.Dns`) multiplexed over `netd`'s single endpoint via
//! kernel-verified capability badges.

use crate::tcp::Watched;
use silica_idl_rt::Array;
use silica_inet::dhcp_client::Lease;
use silica_inet::{Ipv4, dns};
use silica_protocols::net::dns as dns_proto;
use silica_protocols::net::tcp as tcp_proto;
use silica_protocols::net::udp as udp_proto;
use silica_protocols::scope;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::Handle;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};

const SECOND: u64 = 1_000_000_000;

/// Bit 63 distinguishes child capabilities minted by `netd` (UDP sockets and
/// DNS resolvers) from service-manager `silica.net.Tcp` grants (bit 63 == 0).
pub const BADGE_CHILD_BIT: u64 = 1 << 63;
/// Within child capabilities (`BADGE_CHILD_BIT` set), bit 62 selects DNS
/// (`silica.net.Dns`); bit 62 clear selects UDP (`silica.net.Udp`).
pub const BADGE_DNS_BIT: u64 = 1 << 62;

/// Low 40 bits of a service-manager badge (consumer ID + owner field).
const CALLER_ID_MASK: u64 = (1u64 << scope::SHIFT) - 1;
/// `TCP_PORT_IS_PEER` + 16-bit port field inside `scope::of(badge)`.
const PEER_PORT_BIT: u64 = 1 << 17;
const PEER_PORT_MASK: u64 = (0xFFFFu64 << 1) | PEER_PORT_BIT;

const _: () = {
    let port_53 = ((53u64 << 1) | PEER_PORT_BIT) << scope::SHIFT;
    assert!(scope::tcp_connect(port_53, 53));
    assert!(!scope::tcp_connect(port_53, 54));
    assert!(scope::tcp_listen(port_53).is_none());
};

const MAX_SOCKETS: usize = 16;
const MAX_RX_QUEUE: usize = 8;
pub const MAX_DGRAM: usize = 1472;

const MAX_DNS_QUERIES: usize = 64;
const MAX_DNS_PER_CALLER: usize = 32;
const MAX_DNS_WIRE: usize = dns::HEADER + dns::MAX_NAME + 6;
const DNS_RETRY: u64 = SECOND;
const DNS_TIMEOUT: u64 = 5 * SECOND;

const EPHEMERAL_START: u16 = 49152;
const EPHEMERAL_SPAN: u32 = 16384;

fn is_writable_notification(cap: Cap) -> bool {
    matches!(
        sys::inspect_slot(slots::SPACE, cap.0),
        Ok(Some(info)) if info.ty == ObjectType::Notification && info.rights.has(Rights::WRITE)
    )
}

fn next_dns_server(lease: Option<&Lease>, start: usize) -> Option<(usize, Ipv4)> {
    let dns = &lease?.dns;
    for k in 0..dns.len() {
        let idx = (start + k) % dns.len();
        if dns[idx] != Ipv4::UNSPECIFIED {
            return Some((idx, dns[idx]));
        }
    }
    None
}

struct RxDatagram {
    src: Ipv4,
    src_port: u16,
    data: Vec<u8>,
}

struct UdpSocket {
    generation: u32,
    local_port: u16,
    ready: Watched,
    rx: [Option<RxDatagram>; MAX_RX_QUEUE],
    rx_head: u8,
    rx_len: u8,
}

#[allow(clippy::large_enum_variant)]
enum DnsState {
    Pending {
        txid: u16,
        local_port: u16,
        server: Ipv4,
        server_idx: usize,
        query: [u8; MAX_DNS_WIRE],
        query_len: u16,
        retry_at: u64,
        timeout_at: u64,
    },
    Done(Result<([u32; dns::MAX_ADDRS], u8, u32), dns_proto::Error>),
}

struct DnsQuery {
    id: u32,
    owner: u64,
    ready: Watched,
    state: DnsState,
}

pub struct UdpDns {
    note: Cap,
    endpoint: Cap,
    sockets: [Option<UdpSocket>; MAX_SOCKETS],
    next_gen: u32,
    rx_scratch: Vec<u8>,
    queries: Vec<Option<DnsQuery>>,
    next_query_id: u32,
    dns_addrs: [u32; dns::MAX_ADDRS],
}

impl UdpDns {
    pub fn new(endpoint: Cap, note: Cap) -> UdpDns {
        let mut queries = Vec::with_capacity(MAX_DNS_QUERIES);
        queries.resize_with(MAX_DNS_QUERIES, || None);
        UdpDns {
            note,
            endpoint,
            sockets: [const { None }; MAX_SOCKETS],
            next_gen: 1,
            rx_scratch: Vec::new(),
            queries,
            next_query_id: 1,
            dns_addrs: [0; dns::MAX_ADDRS],
        }
    }

    fn port_in_use(&self, port: u16) -> bool {
        self.sockets.iter().flatten().any(|s| s.local_port == port)
            || self.queries.iter().flatten().any(|q| matches!(q.state, DnsState::Pending { local_port, .. } if local_port == port))
    }

    fn alloc_ephemeral(&self) -> Option<u16> {
        let start = silica_rt::random::u64() as u32 % EPHEMERAL_SPAN;
        for k in 0..EPHEMERAL_SPAN {
            let port = EPHEMERAL_START.wrapping_add(((start + k) % EPHEMERAL_SPAN) as u16);
            if !self.port_in_use(port) {
                return Some(port);
            }
        }
        None
    }

    fn live_socket_slot(&self, badge: u64) -> Option<usize> {
        let slot = (badge & 0xF) as usize;
        let generation = ((badge >> 4) & 0xFFFF_FFFF) as u32;
        self.sockets.get(slot)?.as_ref().filter(|s| s.generation == generation)?;
        Some(slot)
    }

    fn find_query_slot(&self, badge: u64, query_id: u32) -> Option<usize> {
        let owner = badge & CALLER_ID_MASK;
        self.queries.iter().position(|q| q.as_ref().is_some_and(|q| q.id == query_id && q.owner == owner))
    }

    pub fn open_udp(&mut self, caller_badge: u64, port: u16, ready: Handle) -> Result<tcp_proto::OpenUdpReply<Handle>, tcp_proto::Error> {
        if !scope::has(caller_badge, scope::TCP_UDP) {
            return Err(tcp_proto::Error::NotGranted);
        }
        if !is_writable_notification(ready.cap()) {
            return Err(tcp_proto::Error::BadArgument);
        }
        let local_port = if port != 0 {
            if scope::tcp_listen(caller_badge) != Some(port) {
                return Err(tcp_proto::Error::NotGranted);
            }
            if self.port_in_use(port) {
                return Err(tcp_proto::Error::InUse);
            }
            port
        } else {
            self.alloc_ephemeral().ok_or(tcp_proto::Error::NoRoom)?
        };
        let slot = self.sockets.iter().position(Option::is_none).ok_or(tcp_proto::Error::NoRoom)?;
        let ready = Watched::new(ready, self.note)?;
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.sockets[slot] = Some(UdpSocket { generation, local_port, ready, rx: [const { None }; MAX_RX_QUEUE], rx_head: 0, rx_len: 0 });

        let caller_scopes = scope::of(caller_badge);
        let mut peer_scope = caller_scopes & scope::TCP_CONNECT;
        if caller_scopes & PEER_PORT_BIT != 0 {
            peer_scope |= caller_scopes & PEER_PORT_MASK;
        }
        let badge = BADGE_CHILD_BIT | (peer_scope << scope::SHIFT) | (u64::from(generation) << 4) | (slot as u64);
        let socket = Handle::mint(self.endpoint, Rights::WRITE, badge);
        Ok(tcp_proto::OpenUdpReply { socket, local_port })
    }

    pub fn open_dns(&self, caller_badge: u64) -> Result<tcp_proto::OpenDnsReply<Handle>, tcp_proto::Error> {
        if !scope::has(caller_badge, scope::TCP_DNS) {
            return Err(tcp_proto::Error::NotGranted);
        }
        let caller_id = caller_badge & CALLER_ID_MASK;
        let badge = BADGE_CHILD_BIT | BADGE_DNS_BIT | (scope::DNS_LOOKUP << scope::SHIFT) | caller_id;
        let resolver = Handle::mint(self.endpoint, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(tcp_proto::OpenDnsReply { resolver })
    }

    pub fn local_endpoint(&self, badge: u64, lease: Option<&Lease>) -> Result<udp_proto::LocalEndpointReply, udp_proto::Error> {
        let slot = self.live_socket_slot(badge).ok_or(udp_proto::Error::Closed)?;
        let local_port = self.sockets[slot].as_ref().ok_or(udp_proto::Error::Closed)?.local_port;
        let addr = lease.ok_or(udp_proto::Error::NoAddress)?.address;
        Ok(udp_proto::LocalEndpointReply { endpoint: udp_proto::Endpoint { address: addr.to_u32(), port: local_port } })
    }

    pub fn validate_send(
        &self,
        badge: u64,
        lease: Option<&Lease>,
        peer: &udp_proto::Endpoint,
        data_len: usize,
    ) -> Result<(Ipv4, u16, Ipv4), udp_proto::Error> {
        let slot = self.live_socket_slot(badge).ok_or(udp_proto::Error::Closed)?;
        let local_port = self.sockets[slot].as_ref().ok_or(udp_proto::Error::Closed)?.local_port;
        if peer.address == 0 || peer.port == 0 {
            return Err(udp_proto::Error::BadArgument);
        }
        if !scope::tcp_connect(badge, peer.port) {
            return Err(udp_proto::Error::NotGranted);
        }
        if data_len > MAX_DGRAM {
            return Err(udp_proto::Error::TooLarge);
        }
        let local = lease.ok_or(udp_proto::Error::NoAddress)?.address;
        Ok((local, local_port, Ipv4::from_u32(peer.address)))
    }

    pub fn recv_from(&mut self, badge: u64) -> Result<udp_proto::RecvFromReply<'_>, udp_proto::Error> {
        let slot = self.live_socket_slot(badge).ok_or(udp_proto::Error::Closed)?;
        let sock = self.sockets[slot].as_mut().ok_or(udp_proto::Error::Closed)?;
        if sock.rx_len == 0 {
            return Err(udp_proto::Error::WouldBlock);
        }
        let idx = sock.rx_head as usize;
        sock.rx_head = (sock.rx_head + 1) % MAX_RX_QUEUE as u8;
        sock.rx_len -= 1;
        let d = sock.rx[idx].take().ok_or(udp_proto::Error::WouldBlock)?;
        self.rx_scratch = d.data;
        Ok(udp_proto::RecvFromReply { peer: udp_proto::Endpoint { address: d.src.to_u32(), port: d.src_port }, data: &self.rx_scratch })
    }

    pub fn close_udp(&mut self, badge: u64) -> Result<udp_proto::CloseReply, udp_proto::Error> {
        let slot = self.live_socket_slot(badge).ok_or(udp_proto::Error::Closed)?;
        self.sockets[slot] = None;
        Ok(udp_proto::CloseReply {})
    }

    /// Start an async DNS query; returns `(query_id, slot)`.
    pub fn dns_query(
        &mut self,
        badge: u64,
        lease: Option<&Lease>,
        now: u64,
        name: &str,
        ready: Handle,
    ) -> Result<(u32, usize), dns_proto::Error> {
        if !dns::validate_name(name) {
            return Err(dns_proto::Error::InvalidName);
        }
        if !is_writable_notification(ready.cap()) {
            return Err(dns_proto::Error::Malformed);
        }
        let (server_idx, server) = next_dns_server(lease, 0).ok_or(dns_proto::Error::NoServer)?;
        let owner = badge & CALLER_ID_MASK;
        if self.queries.iter().flatten().filter(|q| q.owner == owner).count() >= MAX_DNS_PER_CALLER {
            return Err(dns_proto::Error::NoRoom);
        }
        let slot = self.queries.iter().position(Option::is_none).ok_or(dns_proto::Error::NoRoom)?;
        let local_port = self.alloc_ephemeral().ok_or(dns_proto::Error::NoRoom)?;
        let txid = (silica_rt::random::u64() & 0xFFFF) as u16;
        let mut query = [0u8; MAX_DNS_WIRE];
        let n = dns::build_query(&mut query, txid, name).ok_or(dns_proto::Error::InvalidName)?;
        let ready = Watched::new(ready, self.note).map_err(|_| dns_proto::Error::NoRoom)?;
        let id = loop {
            let cand = self.next_query_id;
            self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
            if !self.queries.iter().flatten().any(|q| q.id == cand) {
                break cand;
            }
        };
        self.queries[slot] = Some(DnsQuery {
            id,
            owner,
            ready,
            state: DnsState::Pending {
                txid,
                local_port,
                server,
                server_idx,
                query,
                query_len: n as u16,
                retry_at: now + DNS_RETRY,
                timeout_at: now + DNS_TIMEOUT,
            },
        });
        Ok((id, slot))
    }

    pub fn dns_poll(&mut self, badge: u64, query_id: u32) -> Result<dns_proto::PollReply<'_>, dns_proto::Error> {
        let slot = self.find_query_slot(badge, query_id).ok_or(dns_proto::Error::NoSuch)?;
        if matches!(self.queries[slot].as_ref().map(|q| &q.state), Some(DnsState::Pending { .. })) {
            return Err(dns_proto::Error::WouldBlock);
        }
        let Some(DnsQuery { state: DnsState::Done(res), .. }) = self.queries[slot].take() else {
            return Err(dns_proto::Error::NoSuch);
        };
        let (addrs, count, ttl_s) = res?;
        self.dns_addrs = addrs;
        Ok(dns_proto::PollReply { addrs: Array::new(&self.dns_addrs[..count as usize]), ttl_s })
    }

    pub fn dns_cancel(&mut self, badge: u64, query_id: u32) -> Result<dns_proto::CancelReply, dns_proto::Error> {
        let slot = self.find_query_slot(badge, query_id).ok_or(dns_proto::Error::NoSuch)?;
        self.queries[slot] = None;
        Ok(dns_proto::CancelReply {})
    }

    /// Route an incoming IPv4 UDP datagram to an in-flight DNS query or a
    /// bound UDP socket. Returns `true` if consumed.
    pub fn on_udp_rx(&mut self, src: Ipv4, src_port: u16, dst_port: u16, data: &[u8]) -> bool {
        if src_port == dns::PORT {
            for q in self.queries.iter_mut().flatten() {
                if let DnsState::Pending { txid, local_port, server, .. } = q.state
                    && local_port == dst_port
                    && server == src
                {
                    if data.len() < 2 || u16::from_be_bytes([data[0], data[1]]) != txid {
                        return true;
                    }
                    let outcome = match dns::parse_response(data, txid) {
                        Ok(resp) => {
                            let mut addrs = [0u32; dns::MAX_ADDRS];
                            for i in 0..resp.count {
                                addrs[i] = resp.addrs[i].to_u32();
                            }
                            Ok((addrs, resp.count as u8, resp.ttl_s))
                        }
                        Err(dns::ResponseError::NotFound) => Err(dns_proto::Error::NotFound),
                        Err(dns::ResponseError::ServerFailure) => Err(dns_proto::Error::ServerFailure),
                        Err(dns::ResponseError::Malformed) => Err(dns_proto::Error::Malformed),
                    };
                    q.state = DnsState::Done(outcome);
                    let _ = sys::signal(q.ready.cap.cap());
                    return true;
                }
            }
        }
        self.deliver_to_socket(src, src_port, dst_port, data)
    }

    pub fn deliver_to_socket(&mut self, src: Ipv4, src_port: u16, dst_port: u16, data: &[u8]) -> bool {
        let Some(sock) = self.sockets.iter_mut().flatten().find(|s| s.local_port == dst_port) else {
            return false;
        };
        if data.len() <= MAX_DGRAM && (sock.rx_len as usize) < MAX_RX_QUEUE {
            let mut copy = Vec::new();
            if copy.try_reserve_exact(data.len()).is_ok() {
                copy.extend_from_slice(data);
                let tail = ((sock.rx_head as usize) + (sock.rx_len as usize)) % MAX_RX_QUEUE;
                sock.rx[tail] = Some(RxDatagram { src, src_port, data: copy });
                sock.rx_len += 1;
                let _ = sys::signal(sock.ready.cap.cap());
            }
        }
        true
    }

    pub fn deadline(&self) -> u64 {
        let mut d = u64::MAX;
        for q in self.queries.iter().flatten() {
            if let DnsState::Pending { retry_at, timeout_at, .. } = q.state {
                d = d.min(retry_at).min(timeout_at);
            }
        }
        d
    }

    pub fn on_time(&mut self, now: u64, lease: Option<&Lease>) -> u64 {
        let mut resend_mask = 0u64;
        for (slot, slot_opt) in self.queries.iter_mut().enumerate() {
            let Some(q) = slot_opt.as_mut() else { continue };
            let DnsState::Pending { server, server_idx, retry_at, timeout_at, .. } = &mut q.state else {
                continue;
            };
            if now >= *timeout_at {
                q.state = DnsState::Done(Err(dns_proto::Error::TimedOut));
                let _ = sys::signal(q.ready.cap.cap());
            } else if now >= *retry_at {
                *retry_at = now + DNS_RETRY;
                match next_dns_server(lease, *server_idx + 1) {
                    Some((next_idx, next_srv)) => {
                        *server_idx = next_idx;
                        *server = next_srv;
                        resend_mask |= 1u64 << slot;
                    }
                    None => {
                        q.state = DnsState::Done(Err(dns_proto::Error::NoServer));
                        let _ = sys::signal(q.ready.cap.cap());
                    }
                }
            }
        }
        resend_mask
    }

    pub fn dns_pending_target(&self, slot: usize) -> Option<(Ipv4, u16, &[u8])> {
        match &self.queries.get(slot)?.as_ref()?.state {
            DnsState::Pending { server, local_port, query, query_len, .. } => Some((*server, *local_port, &query[..*query_len as usize])),
            DnsState::Done(_) => None,
        }
    }

    pub fn address_gone(&mut self) {
        for q in self.queries.iter_mut().flatten() {
            if matches!(q.state, DnsState::Pending { .. }) {
                q.state = DnsState::Done(Err(dns_proto::Error::NoServer));
                let _ = sys::signal(q.ready.cap.cap());
            }
        }
    }

    pub fn forget_ended(&mut self) {
        for slot in &mut self.sockets {
            if slot.as_ref().is_some_and(|s| !s.ready.is_alive()) {
                *slot = None;
            }
        }
        for slot in &mut self.queries {
            if slot.as_ref().is_some_and(|q| !q.ready.is_alive()) {
                *slot = None;
            }
        }
    }
}
