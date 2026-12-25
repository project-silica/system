//! Dual-stack holder-paid UDP sockets (`silica.net.Udp`) and async dual-stack
//! DNS resolver (`silica.net.Dns`) with TTL cache, local `localhost` resolution,
//! EDNS0, and TCP truncation fallback, multiplexed over `netd`'s single endpoint.

use crate::tcp::{Out, UDP_TX_BIT, Watched, ip_to_sock, owner_id, sock_to_ip};
use silica_idl_rt::Array;
use silica_inet::dhcp_client::Lease;
use silica_inet::tcp::Segment;
use silica_inet::tcp_conn::{Buffers, Connection, Endpoints, State as TcpState};
use silica_inet::{IpAddr, Ipv4, Ipv6, dns};
use silica_protocols::net::dns as dns_proto;
use silica_protocols::net::tcp as tcp_proto;
use silica_protocols::net::udp as udp_proto;
use silica_protocols::scope;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Handle, free_slot, release_slot};
use silica_rt::mem;
use silica_rt::mmio::Mmio;
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};

const SECOND: u64 = 1_000_000_000;

/// Bit 63 distinguishes child capabilities minted by `netd` (UDP sockets and
/// DNS resolvers) from service-manager `silica.net.Tcp` grants (bit 63 == 0).
pub const BADGE_CHILD_BIT: u64 = 1 << 63;
/// Within child capabilities (`BADGE_CHILD_BIT` set), bit 62 selects DNS
/// (`silica.net.Dns`); bit 62 clear selects UDP (`silica.net.Udp`).
pub const BADGE_DNS_BIT: u64 = 1 << 62;

/// `TCP_PORT_IS_PEER` + 16-bit port field inside `scope::of(badge)`.
const PEER_PORT_BIT: u64 = 1 << 17;
const PEER_PORT_MASK: u64 = (0xFFFFu64 << 1) | PEER_PORT_BIT;

const MAX_UDP_PER_CALLER: usize = 256;
const MAX_UDP_GLOBAL: usize = 1024;
const UDP_RING_BITS: core::ops::RangeInclusive<u8> = 16..=22;
/// Maximum single UDP datagram payload (IPv4 1500 MTU - 20 - 8).
pub const MAX_DGRAM: usize = 1472;
/// Maximum coalesced UDP GSO ring write when `set_gso` is enabled (64 KiB).
pub const MAX_GSO_BYTES: usize = 65536;
/// Fixed header preceding each datagram inside a holder-paid UDP ring:
/// `[flags: u8, rsv: u8, port: u16 LE, len: u32 LE, hi: u64 LE, lo: u64 LE]`.
pub const UDP_FRAME_HDR: usize = 24;

const MAX_DNS_QUERIES: usize = 256;
const MAX_DNS_PER_CALLER: usize = 64;
const MAX_DNS_CACHE: usize = 1024;
const DNS_NEG_TTL_S: u32 = 30;
const MAX_DNS_WIRE: usize = dns::HEADER + dns::MAX_NAME + 6 + 11; // +11 for EDNS0 OPT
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

fn udp_streams_in(memory: &Mmio, size: usize) -> Option<(StreamProducer, StreamConsumer)> {
    let block = memory.part(0, size)?;
    let c = (size - 2 * STREAM_HEADER) / 2;
    let rx = StreamProducer::new(block.part(0, STREAM_HEADER)?, block.part(2 * STREAM_HEADER, c)?)?;
    let tx = StreamConsumer::new(block.part(STREAM_HEADER, STREAM_HEADER)?, block.part(2 * STREAM_HEADER + c, c)?)?;
    Some((rx, tx))
}

fn encode_dgram_hdr(ip: IpAddr, port: u16, len: usize) -> [u8; UDP_FRAME_HDR] {
    let (v6, hi, lo) = ip.to_wire();
    let mut h = [0u8; UDP_FRAME_HDR];
    h[0] = u8::from(v6);
    h[2..4].copy_from_slice(&port.to_le_bytes());
    h[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    h[8..16].copy_from_slice(&hi.to_le_bytes());
    h[16..24].copy_from_slice(&lo.to_le_bytes());
    h
}

fn decode_dgram_hdr(h: &[u8; UDP_FRAME_HDR]) -> (IpAddr, u16, usize) {
    let v6 = (h[0] & 1) != 0;
    let port = u16::from_le_bytes([h[2], h[3]]);
    let len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
    let hi = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
    let lo = u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
    (IpAddr::from_wire(v6, hi, lo), port, len)
}

fn is_localhost(name: &str) -> bool {
    let s = name.strip_suffix('.').unwrap_or(name);
    s.eq_ignore_ascii_case("localhost")
}

fn dns_servers(lease: Option<&Lease>, ipv6_dns: &[Ipv6]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Some(l) = lease {
        for &d in &l.dns {
            if d != Ipv4::UNSPECIFIED {
                out.push(IpAddr::V4(d));
            }
        }
    }
    for &d in ipv6_dns {
        if !d.is_unspecified() && !d.is_multicast() {
            out.push(IpAddr::V6(d));
        }
    }
    out
}

fn next_dns_server(lease: Option<&Lease>, ipv6_dns: &[Ipv6], start: usize) -> Option<(usize, IpAddr)> {
    let list = dns_servers(lease, ipv6_dns);
    if list.is_empty() {
        return None;
    }
    let idx = start % list.len();
    Some((idx, list[idx]))
}

fn default_udp_options() -> udp_proto::UdpOptions {
    udp_proto::UdpOptions {
        rcvbuf_bytes: 0,
        sndbuf_bytes: 0,
        reuse_addr: false,
        ttl: 64,
        ipv6_only: false,
        dscp_tos: 0,
        dont_fragment: false,
    }
}

struct UdpSocket {
    id: u32,
    owner: u64,
    peer_scope: u64,
    bind: IpAddr,
    local_port: u16,
    ready: Watched,
    _lent: mem::Lent,
    frame: Handle,
    rx: StreamProducer,
    tx: StreamConsumer,
    opts: udp_proto::UdpOptions,
    /// Active UDP GSO/GRO segment size in bytes (`0` = disabled; `1..=1472` = enabled).
    gso_segment_size: u16,
    /// Learned path MTU in bytes (default 1500; clamped by ICMPv4/ICMPv6 Packet Too Big).
    path_mtu: u16,
    /// Pending RX notification coalescing flag (flushed once per RX burst via `flush_udp_rx`).
    rx_dirty: bool,
    /// Scratch for `recv_from` / `recv_from_v2` RPC reads from the holder's own ring.
    tx_hdr: [u8; UDP_FRAME_HDR],
    tx_hdr_have: usize,
    tx_body_want: usize,
    tx_body_have: usize,
    tx_body: [u8; MAX_DGRAM],
}

impl UdpSocket {
    fn is_alive(&self) -> bool {
        self.ready.is_alive() && matches!(sys::inspect_slot(slots::SPACE, self.frame.cap().0), Ok(Some(_)))
    }

    fn matches(&self, dst: IpAddr, dst_port: u16) -> bool {
        if self.local_port != dst_port {
            return false;
        }
        match (self.bind, dst) {
            (IpAddr::V4(b), IpAddr::V4(d)) => b == Ipv4::UNSPECIFIED || b == d || (b.is_loopback() && d.is_loopback()),
            (IpAddr::V6(b), IpAddr::V6(d)) => b.is_unspecified() || b == d,
            (IpAddr::V6(b), IpAddr::V4(_)) => b.is_unspecified(),
            _ => false,
        }
    }

    fn push_rx(&mut self, src: IpAddr, src_port: u16, data: &[u8]) {
        if data.len() > MAX_DGRAM {
            return;
        }
        let total = UDP_FRAME_HDR + data.len();
        if self.rx.room() < total {
            return;
        }
        let hdr = encode_dgram_hdr(src, src_port, data.len());
        self.rx.write(&hdr);
        self.rx.write(data);
        self.rx_dirty = true;
    }

    fn max_payload_for(&self, dst: IpAddr) -> usize {
        let hdr = if matches!(dst, IpAddr::V6(_)) { 48 } else { 28 };
        let by_pmtu = usize::from(self.path_mtu).saturating_sub(hdr);
        if self.opts.dont_fragment { by_pmtu.min(MAX_DGRAM) } else { MAX_DGRAM }
    }
}

/// A datagram drained from a caller's holder-paid UDP TX ring, ready to send.
pub struct TxDatagram {
    pub local: IpAddr,
    pub local_port: u16,
    pub dst: IpAddr,
    pub dst_port: u16,
    pub data: Vec<u8>,
}

type DnsCacheHit = Result<([IpAddr; dns::MAX_ADDRS], u8, u32), dns_proto::Error>;

struct DnsCacheEntry {
    name: String,
    kind: u32,
    addrs: [IpAddr; dns::MAX_ADDRS],
    count: u8,
    neg: bool,
    expires_ns: u64,
}

#[allow(clippy::large_enum_variant)]
enum DnsState {
    Pending {
        name: String,
        kind: dns_proto::QueryKind,
        rr_qtype: Option<u16>,
        phase_aaaa: bool,
        acc_addrs: [IpAddr; dns::MAX_ADDRS],
        acc_count: u8,
        acc_ttl: u32,
        txid: u16,
        local_port: u16,
        server: IpAddr,
        server_idx: usize,
        query: [u8; MAX_DNS_WIRE],
        query_len: u16,
        retry_at: u64,
        timeout_at: u64,
        /// Set when a UDP answer had `TC=1` and needs TCP port 53 fallback.
        need_tcp: bool,
    },
    Done(DnsCacheHit),
    DoneRr(Result<(Vec<u8>, u32, u32), dns_proto::Error>),
}

struct DnsQuery {
    id: u32,
    owner: u64,
    ready: Watched,
    state: DnsState,
}

struct DnsTcp {
    slot: usize,
    conn: Connection<Vec<u8>>,
    sent: bool,
    rx: Vec<u8>,
    deadline: u64,
}

pub struct UdpDns {
    note: Cap,
    sockets: Vec<UdpSocket>,
    next_sock_id: u32,
    queries: Vec<Option<DnsQuery>>,
    /// Bitmask of occupied slots in `queries` (`queries_mask == 0` skips all
    /// hot-path cache-line scans over the 24 KiB `queries` table).
    queries_mask: u64,
    next_query_id: u32,
    cache: Vec<DnsCacheEntry>,
    dns_tcp: Option<DnsTcp>,
    dns_addrs_v4: [u32; dns::MAX_ADDRS],
    dns_addrs_ip: [dns_proto::IpAddr; dns::MAX_ADDRS],
    dns_rr_buf: Vec<u8>,
}

impl UdpDns {
    /// Zero-allocation placeholder for temporary `core::mem::replace` swaps.
    pub fn new_empty(note: Cap) -> UdpDns {
        UdpDns {
            note,
            sockets: Vec::new(),
            next_sock_id: 1,
            queries: Vec::new(),
            queries_mask: 0,
            next_query_id: 1,
            cache: Vec::new(),
            dns_tcp: None,
            dns_addrs_v4: [0; dns::MAX_ADDRS],
            dns_addrs_ip: core::array::from_fn(|_| dns_proto::IpAddr { v6: false, hi: 0, lo: 0 }),
            dns_rr_buf: Vec::new(),
        }
    }

    pub fn new(note: Cap) -> UdpDns {
        Self::new_empty(note)
    }

    fn ensure_queries(&mut self) {
        if self.queries.is_empty() {
            self.queries.reserve(MAX_DNS_QUERIES);
            self.queries.resize_with(MAX_DNS_QUERIES, || None);
        }
    }

    fn set_query(&mut self, slot: usize, q: Option<DnsQuery>) {
        if q.is_some() {
            self.queries_mask |= 1u64 << slot;
        } else {
            self.queries_mask &= !(1u64 << slot);
        }
        self.queries[slot] = q;
    }

    fn take_query(&mut self, slot: usize) -> Option<DnsQuery> {
        self.queries_mask &= !(1u64 << slot);
        self.queries[slot].take()
    }

    pub fn has_udp_sockets(&self) -> bool {
        !self.sockets.is_empty()
    }

    pub fn udp_socket_count(&self) -> u32 {
        self.sockets.len() as u32
    }

    /// Fast O(1) check before borrowing `Stack` for DNS-over-TCP fallback:
    /// avoids swapping `UdpDns` or touching the 24 KiB `queries` table on the
    /// hot TCP/UDP data path when no DNS work exists.
    pub fn has_dns_tcp_work(&self) -> bool {
        if self.dns_tcp.is_some() {
            return true;
        }
        if self.queries_mask == 0 {
            return false;
        }
        self.queries.iter().any(|q| matches!(q.as_ref().map(|x| &x.state), Some(DnsState::Pending { need_tcp: true, .. })))
    }

    fn port_in_use(&self, bind: IpAddr, port: u16) -> bool {
        self.sockets.iter().any(|s| s.local_port == port && (s.bind == bind || s.bind.is_unspecified() || bind.is_unspecified()))
            || self.queries.iter().flatten().any(|q| matches!(q.state, DnsState::Pending { local_port, .. } if local_port == port))
    }

    fn alloc_ephemeral(&self, bind: IpAddr) -> Option<u16> {
        let start = silica_rt::random::u64() as u32 % EPHEMERAL_SPAN;
        for k in 0..EPHEMERAL_SPAN {
            let port = EPHEMERAL_START.wrapping_add(((start + k) % EPHEMERAL_SPAN) as u16);
            if !self.port_in_use(bind, port) {
                return Some(port);
            }
        }
        None
    }

    fn live_socket_idx(&self, badge: u64) -> Option<usize> {
        let id = (badge & 0xFFFF_FFFF) as u32;
        self.sockets.iter().position(|s| s.id == id)
    }

    fn find_query_slot(&self, badge: u64, query_id: u32) -> Option<usize> {
        let owner = owner_id(badge);
        self.queries.iter().position(|q| q.as_ref().is_some_and(|q| q.id == query_id && q.owner == owner))
    }

    fn udp_requests_cap(&self) -> Result<Handle, tcp_proto::Error> {
        let slot = free_slot().ok_or(tcp_proto::Error::NoRoom)?;
        if sys::cap_derive(slots::SPACE, slot, self.note, Rights::WRITE, UDP_TX_BIT).is_err() {
            release_slot(slot);
            return Err(tcp_proto::Error::NoRoom);
        }
        Ok(Handle::new(Cap(slot)))
    }

    /// Legacy v1 `open_udp`: callers must use `open_udp_v2` with a holder-paid
    /// ring `Frame` so `netd` never allocates heap datagrams on untrusted callers' behalf.
    pub fn open_udp(&mut self, caller_badge: u64, _port: u16, _ready: Handle) -> Result<tcp_proto::OpenUdpReply<Handle>, tcp_proto::Error> {
        if !scope::has(caller_badge, scope::TCP_UDP) {
            return Err(tcp_proto::Error::NotGranted);
        }
        Err(tcp_proto::Error::BadMemory)
    }

    /// Open a dual-stack holder-paid UDP socket backed by caller-lent `ring` (`Frame`).
    pub fn open_udp_v2(
        &mut self,
        caller_badge: u64,
        bind: tcp_proto::SockAddr,
        ring: Handle,
        ready: Handle,
        give: impl FnOnce(Rights, u64) -> Result<Handle, tcp_proto::Error>,
    ) -> Result<tcp_proto::OpenUdpV2Reply<Handle>, tcp_proto::Error> {
        if !scope::has(caller_badge, scope::TCP_UDP) {
            return Err(tcp_proto::Error::NotGranted);
        }
        if !is_writable_notification(ready.cap()) {
            return Err(tcp_proto::Error::BadArgument);
        }
        let owner = owner_id(caller_badge);
        if self.sockets.len() >= MAX_UDP_GLOBAL || self.sockets.iter().filter(|s| s.owner == owner).count() >= MAX_UDP_PER_CALLER {
            return Err(tcp_proto::Error::NoRoom);
        }
        let bind_ip = sock_to_ip(&bind);
        let local_port = if bind.port != 0 {
            if bind_ip.is_loopback() {
                if !scope::tcp_loopback_listen(caller_badge) && scope::tcp_listen(caller_badge) != Some(bind.port) {
                    return Err(tcp_proto::Error::NotGranted);
                }
            } else if scope::tcp_listen(caller_badge) != Some(bind.port) {
                return Err(tcp_proto::Error::NotGranted);
            }
            if self.port_in_use(bind_ip, bind.port) {
                return Err(tcp_proto::Error::InUse);
            }
            bind.port
        } else {
            self.alloc_ephemeral(bind_ip).ok_or(tcp_proto::Error::NoRoom)?
        };

        let Ok(Some(info)) = sys::inspect_slot(slots::SPACE, ring.cap().0) else {
            return Err(tcp_proto::Error::BadMemory);
        };
        if info.ty != ObjectType::Frame || !UDP_RING_BITS.contains(&info.bits) {
            return Err(tcp_proto::Error::BadMemory);
        }
        let lent =
            mem::Lent::map(ring.cap(), info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| tcp_proto::Error::BadMemory)?;
        let (rx, tx) = udp_streams_in(&lent.region(), 1usize << info.bits).ok_or(tcp_proto::Error::BadMemory)?;
        let ready = Watched::new(ready, self.note)?;
        let requests = self.udp_requests_cap()?;

        let id = loop {
            let cand = self.next_sock_id;
            self.next_sock_id = self.next_sock_id.wrapping_add(1).max(1);
            if !self.sockets.iter().any(|s| s.id == cand) {
                break cand;
            }
        };

        let caller_scopes = scope::of(caller_badge);
        let mut peer_scope = caller_scopes & scope::TCP_CONNECT;
        if (caller_scopes & PEER_PORT_BIT != 0) && scope::tcp_port(caller_badge).is_some() {
            peer_scope |= caller_scopes & PEER_PORT_MASK;
        }
        if scope::tcp_loopback_listen(caller_badge) {
            peer_scope |= scope::TCP_LOOPBACK_LISTEN;
        }

        let badge = BADGE_CHILD_BIT | (peer_scope << scope::SHIFT) | u64::from(id);
        let socket = give(Rights::WRITE, badge)?;
        self.sockets.push(UdpSocket {
            id,
            owner,
            peer_scope,
            bind: bind_ip,
            local_port,
            ready,
            _lent: lent,
            frame: ring,
            rx,
            tx,
            opts: default_udp_options(),
            gso_segment_size: 0,
            path_mtu: 1500,
            rx_dirty: false,
            tx_hdr: [0; UDP_FRAME_HDR],
            tx_hdr_have: 0,
            tx_body_want: 0,
            tx_body_have: 0,
            tx_body: [0; MAX_DGRAM],
        });

        Ok(tcp_proto::OpenUdpV2Reply { socket, local: ip_to_sock(bind_ip, local_port), requests })
    }

    pub fn open_dns(
        &self,
        caller_badge: u64,
        give: impl FnOnce(Rights, u64) -> Result<Handle, tcp_proto::Error>,
    ) -> Result<tcp_proto::OpenDnsReply<Handle>, tcp_proto::Error> {
        if !scope::has(caller_badge, scope::TCP_DNS) {
            return Err(tcp_proto::Error::NotGranted);
        }
        let caller_id = owner_id(caller_badge);
        let badge = BADGE_CHILD_BIT | BADGE_DNS_BIT | (scope::DNS_LOOKUP << scope::SHIFT) | caller_id;
        let resolver = give(Rights(Rights::WRITE.0 | Rights::GRANT.0), badge)?;
        Ok(tcp_proto::OpenDnsReply { resolver })
    }

    fn resolve_local_ip(&self, bind: IpAddr, lease: Option<&Lease>, ipv6_ll: Option<Ipv6>, ipv6_global: Option<Ipv6>) -> Option<IpAddr> {
        match bind {
            IpAddr::V4(v4) if v4 != Ipv4::UNSPECIFIED => Some(IpAddr::V4(v4)),
            IpAddr::V4(_) => Some(IpAddr::V4(lease.map_or(Ipv4::LOOPBACK, |l| l.address))),
            IpAddr::V6(v6) if !v6.is_unspecified() => Some(IpAddr::V6(v6)),
            IpAddr::V6(_) => Some(IpAddr::V6(ipv6_global.or(ipv6_ll).unwrap_or(Ipv6::LOOPBACK))),
        }
    }

    pub fn local_endpoint(&self, badge: u64, lease: Option<&Lease>) -> Result<udp_proto::LocalEndpointReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        let sock = &self.sockets[idx];
        let addr = match sock.bind {
            IpAddr::V4(v4) if v4 != Ipv4::UNSPECIFIED => v4,
            IpAddr::V4(_) => lease.ok_or(udp_proto::Error::NoAddress)?.address,
            IpAddr::V6(_) => return Err(udp_proto::Error::BadArgument),
        };
        Ok(udp_proto::LocalEndpointReply { endpoint: udp_proto::Endpoint { address: addr.to_u32(), port: sock.local_port } })
    }

    pub fn local_addr(
        &self,
        badge: u64,
        lease: Option<&Lease>,
        ipv6_ll: Option<Ipv6>,
        ipv6_global: Option<Ipv6>,
    ) -> Result<udp_proto::LocalAddrReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        let sock = &self.sockets[idx];
        let ip = self.resolve_local_ip(sock.bind, lease, ipv6_ll, ipv6_global).ok_or(udp_proto::Error::NoAddress)?;
        let (v6, hi, lo) = ip.to_wire();
        Ok(udp_proto::LocalAddrReply { addr: udp_proto::SockAddr { v6, hi, lo, port: sock.local_port } })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_send_ip(
        &self,
        badge: u64,
        lease: Option<&Lease>,
        ipv6_ll: Option<Ipv6>,
        ipv6_global: Option<Ipv6>,
        dst: IpAddr,
        dst_port: u16,
        data_len: usize,
    ) -> Result<(IpAddr, u16), udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        let sock = &self.sockets[idx];
        if dst.is_unspecified() || dst_port == 0 {
            return Err(udp_proto::Error::BadArgument);
        }
        let allowed = scope::tcp_connect(badge, dst_port) || (dst.is_loopback() && scope::tcp_loopback_listen(badge));
        if !allowed {
            return Err(udp_proto::Error::NotGranted);
        }
        if data_len > sock.max_payload_for(dst) {
            return Err(udp_proto::Error::TooLarge);
        }
        let local = match dst {
            IpAddr::V4(d) if d.is_loopback() => IpAddr::V4(d),
            IpAddr::V6(_) if dst.is_loopback() => IpAddr::V6(Ipv6::LOOPBACK),
            IpAddr::V4(_) => IpAddr::V4(lease.ok_or(udp_proto::Error::NoAddress)?.address),
            IpAddr::V6(d) => {
                let src = if d.is_link_local() { ipv6_ll } else { ipv6_global.or(ipv6_ll) };
                IpAddr::V6(src.ok_or(udp_proto::Error::NoAddress)?)
            }
        };
        Ok((local, sock.local_port))
    }

    /// Drain caller-lent UDP TX rings into ready-to-send datagrams (up to `limit`).
    pub fn pump_udp_tx(
        &mut self,
        lease: Option<&Lease>,
        ipv6_ll: Option<Ipv6>,
        ipv6_global: Option<Ipv6>,
        limit: usize,
    ) -> Vec<TxDatagram> {
        let mut out = Vec::new();
        for sock in &mut self.sockets {
            if out.len() >= limit {
                break;
            }
            loop {
                if out.len() >= limit {
                    break;
                }
                if sock.tx_hdr_have < UDP_FRAME_HDR {
                    match sock.tx.read(&mut sock.tx_hdr[sock.tx_hdr_have..]) {
                        Ok(Read::Bytes(n)) if n > 0 => {
                            sock.tx_hdr_have += n;
                            if sock.tx_hdr_have < UDP_FRAME_HDR {
                                break;
                            }
                            let (_dst, _port, len) = decode_dgram_hdr(&sock.tx_hdr);
                            let max_len = if sock.gso_segment_size > 0 { MAX_GSO_BYTES } else { MAX_DGRAM };
                            if len > max_len {
                                // Malformed ring framing: drop remaining bytes cleanly.
                                sock.tx_hdr_have = 0;
                                sock.tx_body_want = 0;
                                sock.tx_body_have = 0;
                                break;
                            }
                            sock.tx_body_want = len;
                            sock.tx_body_have = 0;
                        }
                        _ => break,
                    }
                }
                let seg_cap = if sock.gso_segment_size > 0 { usize::from(sock.gso_segment_size).min(MAX_DGRAM) } else { MAX_DGRAM };
                let chunk_want = sock.tx_body_want.min(seg_cap);
                if sock.tx_body_have < chunk_want {
                    match sock.tx.read(&mut sock.tx_body[sock.tx_body_have..chunk_want]) {
                        Ok(Read::Bytes(n)) if n > 0 => {
                            sock.tx_body_have += n;
                            if sock.tx_body_have < chunk_want {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                let (dst, dst_port, _total_len) = decode_dgram_hdr(&sock.tx_hdr);
                let mut data = Vec::new();
                if data.try_reserve_exact(chunk_want).is_ok() {
                    data.extend_from_slice(&sock.tx_body[..chunk_want]);
                }
                sock.tx_body_want -= chunk_want;
                sock.tx_body_have = 0;
                if sock.tx_body_want == 0 {
                    sock.tx_hdr_have = 0;
                }

                if dst.is_unspecified() || dst_port == 0 || data.len() != chunk_want {
                    continue;
                }
                let fake_badge = sock.peer_scope << scope::SHIFT;
                let allowed = scope::tcp_connect(fake_badge, dst_port) || (dst.is_loopback() && scope::tcp_loopback_listen(fake_badge));
                if !allowed {
                    continue;
                }
                let local = match dst {
                    IpAddr::V4(d) if d.is_loopback() => IpAddr::V4(d),
                    IpAddr::V6(_) if dst.is_loopback() => IpAddr::V6(Ipv6::LOOPBACK),
                    IpAddr::V4(_) => {
                        let Some(l) = lease else { continue };
                        IpAddr::V4(l.address)
                    }
                    IpAddr::V6(d) => {
                        let Some(src) = (if d.is_link_local() { ipv6_ll } else { ipv6_global.or(ipv6_ll) }) else {
                            continue;
                        };
                        IpAddr::V6(src)
                    }
                };
                out.push(TxDatagram { local, local_port: sock.local_port, dst, dst_port, data });
            }
            if sock.tx.room_needed() {
                let _ = sys::signal(sock.ready.cap.cap());
            }
        }
        out
    }

    pub fn sleep_udp(&mut self) -> bool {
        let mut sleep = true;
        for sock in &mut self.sockets {
            if !sock.tx.sleep() {
                sleep = false;
            }
        }
        sleep
    }

    pub fn recv_from(&mut self, _badge: u64) -> Result<udp_proto::RecvFromReply<'_>, udp_proto::Error> {
        // Callers read directly from their holder-paid RX ring (`open_udp_v2`).
        Err(udp_proto::Error::WouldBlock)
    }

    pub fn recv_from_v2(&mut self, _badge: u64) -> Result<udp_proto::RecvFromV2Reply<'_>, udp_proto::Error> {
        Err(udp_proto::Error::WouldBlock)
    }

    pub fn close_udp(&mut self, badge: u64) -> Result<udp_proto::CloseReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        self.sockets.swap_remove(idx);
        Ok(udp_proto::CloseReply {})
    }

    pub fn udp_set_options(
        &mut self,
        badge: u64,
        mut options: udp_proto::UdpOptions,
    ) -> Result<udp_proto::SetOptionsReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        if options.ttl == 0 {
            options.ttl = 64;
        }
        self.sockets[idx].opts = options;
        Ok(udp_proto::SetOptionsReply {})
    }

    pub fn udp_get_options(&self, badge: u64) -> Result<udp_proto::GetOptionsReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        Ok(udp_proto::GetOptionsReply { options: self.sockets[idx].opts.clone() })
    }

    pub fn udp_set_gso(&mut self, badge: u64, segment_size: u16) -> Result<udp_proto::SetGsoReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        if usize::from(segment_size) > MAX_DGRAM {
            return Err(udp_proto::Error::BadArgument);
        }
        self.sockets[idx].gso_segment_size = segment_size;
        Ok(udp_proto::SetGsoReply {})
    }

    pub fn udp_path_mtu(&self, badge: u64) -> Result<udp_proto::PathMtuReply, udp_proto::Error> {
        let idx = self.live_socket_idx(badge).ok_or(udp_proto::Error::Closed)?;
        Ok(udp_proto::PathMtuReply { mtu: self.sockets[idx].path_mtu })
    }

    /// Flush coalesced RX wakeups once per receive burst (GRO batching).
    pub fn flush_udp_rx(&mut self) {
        for sock in &mut self.sockets {
            if sock.rx_dirty {
                sock.rx_dirty = false;
                let _ = sys::signal(sock.ready.cap.cap());
            }
        }
    }

    /// Clamp learned path MTU on matching UDP socket(s) after ICMPv4
    /// Fragmentation Needed or ICMPv6 Packet Too Big.
    pub fn on_udp_pmtu(&mut self, local: IpAddr, local_port: u16, mtu: u16) {
        let min_mtu: u16 = if matches!(local, IpAddr::V6(_)) { 1280 } else { 576 };
        let clamped = mtu.max(min_mtu);
        for sock in &mut self.sockets {
            if sock.matches(local, local_port) && clamped < sock.path_mtu {
                sock.path_mtu = clamped;
                sock.rx_dirty = true;
            }
        }
    }

    fn cache_lookup(&mut self, name: &str, kind: u32, now: u64) -> Option<DnsCacheHit> {
        self.cache.retain(|e| now < e.expires_ns);
        for e in &self.cache {
            if e.kind == kind && e.name.eq_ignore_ascii_case(name) {
                if e.neg {
                    return Some(Err(dns_proto::Error::NotFound));
                }
                let rem_s = ((e.expires_ns.saturating_sub(now)) / SECOND).max(1) as u32;
                return Some(Ok((e.addrs, e.count, rem_s)));
            }
        }
        None
    }

    fn cache_insert(&mut self, name: &str, kind: u32, outcome: DnsCacheHit, now: u64) {
        let (addrs, count, ttl_s, neg) = match outcome {
            Ok((a, c, t)) => (a, c, t, false),
            Err(_) => ([IpAddr::V4(Ipv4([0; 4])); dns::MAX_ADDRS], 0, DNS_NEG_TTL_S, true),
        };
        if ttl_s == 0 || (!neg && count == 0) {
            return;
        }
        let ttl = u64::from(ttl_s.min(3600)) * SECOND;
        let expires_ns = now.saturating_add(ttl);
        if let Some(e) = self.cache.iter_mut().find(|e| e.kind == kind && e.name.eq_ignore_ascii_case(name)) {
            e.addrs = addrs;
            e.count = count;
            e.neg = neg;
            e.expires_ns = expires_ns;
            return;
        }
        if self.cache.len() >= MAX_DNS_CACHE
            && let Some((oldest_i, _)) = self.cache.iter().enumerate().min_by_key(|(_, e)| e.expires_ns)
        {
            self.cache.swap_remove(oldest_i);
        }
        let mut lower = String::new();
        for b in name.bytes() {
            lower.push(b.to_ascii_lowercase() as char);
        }
        self.cache.push(DnsCacheEntry { name: lower, kind, addrs, count, neg, expires_ns });
    }

    pub fn dns_query(
        &mut self,
        badge: u64,
        lease: Option<&Lease>,
        ipv6_dns: &[Ipv6],
        now: u64,
        name: &str,
        ready: Handle,
    ) -> Result<(u32, Option<usize>), dns_proto::Error> {
        self.dns_query_v2(badge, lease, ipv6_dns, now, name, dns_proto::QueryKind::A, ready)
    }

    /// Start an async dual-stack DNS query; returns `(query_id, Some(slot))` if
    /// a network packet should be sent immediately, or `(query_id, None)` when
    /// answered immediately from `localhost` or the TTL cache.
    #[allow(clippy::too_many_arguments)]
    pub fn dns_query_v2(
        &mut self,
        badge: u64,
        lease: Option<&Lease>,
        ipv6_dns: &[Ipv6],
        now: u64,
        name: &str,
        kind: dns_proto::QueryKind,
        ready: Handle,
    ) -> Result<(u32, Option<usize>), dns_proto::Error> {
        let trimmed = name.strip_suffix('.').unwrap_or(name);
        if !dns::validate_name(trimmed) {
            return Err(dns_proto::Error::InvalidName);
        }
        if !is_writable_notification(ready.cap()) {
            return Err(dns_proto::Error::Malformed);
        }
        let owner = owner_id(badge);
        self.ensure_queries();
        if self.queries.iter().flatten().filter(|q| q.owner == owner).count() >= MAX_DNS_PER_CALLER {
            return Err(dns_proto::Error::NoRoom);
        }
        let slot = self.queries.iter().position(Option::is_none).ok_or(dns_proto::Error::NoRoom)?;
        let id = loop {
            let cand = self.next_query_id;
            self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
            if !self.queries.iter().flatten().any(|q| q.id == cand) {
                break cand;
            }
        };

        // 1. Offline local `localhost` resolution (never hits the wire).
        if is_localhost(trimmed) {
            let mut addrs = [IpAddr::V4(Ipv4::UNSPECIFIED); dns::MAX_ADDRS];
            let count = match kind {
                dns_proto::QueryKind::A => {
                    addrs[0] = IpAddr::V4(Ipv4::LOOPBACK);
                    1
                }
                dns_proto::QueryKind::Aaaa => {
                    addrs[0] = IpAddr::V6(Ipv6::LOOPBACK);
                    1
                }
                dns_proto::QueryKind::Both => {
                    addrs[0] = IpAddr::V4(Ipv4::LOOPBACK);
                    addrs[1] = IpAddr::V6(Ipv6::LOOPBACK);
                    2
                }
                _ => return Err(dns_proto::Error::Malformed),
            };
            let ready = Watched::new(ready, self.note).map_err(|_| dns_proto::Error::NoRoom)?;
            let _ = sys::signal(ready.cap.cap());
            self.set_query(slot, Some(DnsQuery { id, owner, ready, state: DnsState::Done(Ok((addrs, count, 3600))) }));
            return Ok((id, None));
        }

        // 2. TTL cache hit (positive or negative NXDOMAIN).
        if let Some(hit) = self.cache_lookup(trimmed, kind.raw(), now) {
            let ready = Watched::new(ready, self.note).map_err(|_| dns_proto::Error::NoRoom)?;
            let _ = sys::signal(ready.cap.cap());
            self.set_query(slot, Some(DnsQuery { id, owner, ready, state: DnsState::Done(hit) }));
            return Ok((id, None));
        }

        let (server_idx, server) = next_dns_server(lease, ipv6_dns, 0).ok_or(dns_proto::Error::NoServer)?;
        let local_port = self.alloc_ephemeral(IpAddr::V4(Ipv4::UNSPECIFIED)).ok_or(dns_proto::Error::NoRoom)?;
        let txid = (silica_rt::random::u64() & 0xFFFF) as u16;
        let phase_aaaa = kind == dns_proto::QueryKind::Aaaa;
        let qtype = if phase_aaaa { dns::TYPE_AAAA } else { dns::TYPE_A };
        let mut query = [0u8; MAX_DNS_WIRE];
        let n = dns::build_query_type(&mut query, txid, trimmed, qtype, true).ok_or(dns_proto::Error::InvalidName)?;
        let ready = Watched::new(ready, self.note).map_err(|_| dns_proto::Error::NoRoom)?;
        self.set_query(
            slot,
            Some(DnsQuery {
                id,
                owner,
                ready,
                state: DnsState::Pending {
                    name: String::from(trimmed),
                    kind,
                    rr_qtype: None,
                    phase_aaaa,
                    acc_addrs: [IpAddr::V4(Ipv4::UNSPECIFIED); dns::MAX_ADDRS],
                    acc_count: 0,
                    acc_ttl: u32::MAX,
                    txid,
                    local_port,
                    server,
                    server_idx,
                    query,
                    query_len: n as u16,
                    retry_at: now + DNS_RETRY,
                    timeout_at: now + DNS_TIMEOUT,
                    need_tcp: false,
                },
            }),
        );
        Ok((id, Some(slot)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dns_query_rr(
        &mut self,
        badge: u64,
        lease: Option<&Lease>,
        ipv6_dns: &[Ipv6],
        now: u64,
        name: &str,
        qtype: u16,
        ready: Handle,
    ) -> Result<(u32, Option<usize>), dns_proto::Error> {
        let trimmed = name.strip_suffix('.').unwrap_or(name);
        if !dns::validate_name(trimmed) || qtype == 0 {
            return Err(dns_proto::Error::InvalidName);
        }
        if !is_writable_notification(ready.cap()) {
            return Err(dns_proto::Error::Malformed);
        }
        let owner = owner_id(badge);
        self.ensure_queries();
        let caller_count = self.queries.iter().flatten().filter(|q| q.owner == owner).count();
        if caller_count >= MAX_DNS_PER_CALLER {
            return Err(dns_proto::Error::NoRoom);
        }
        let slot = self.queries.iter().position(Option::is_none).ok_or(dns_proto::Error::NoRoom)?;
        let (server_idx, server) = next_dns_server(lease, ipv6_dns, 0).ok_or(dns_proto::Error::NoServer)?;
        let local_port = self.alloc_ephemeral(IpAddr::V4(Ipv4::UNSPECIFIED)).ok_or(dns_proto::Error::NoRoom)?;
        let txid = (silica_rt::random::u64() & 0xFFFF) as u16;
        let mut query = [0u8; MAX_DNS_WIRE];
        let n = dns::build_query_type(&mut query, txid, trimmed, qtype, true).ok_or(dns_proto::Error::InvalidName)?;
        let ready = Watched::new(ready, self.note).map_err(|_| dns_proto::Error::NoRoom)?;
        let id = self.next_query_id;
        self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
        self.set_query(
            slot,
            Some(DnsQuery {
                id,
                owner,
                ready,
                state: DnsState::Pending {
                    name: String::from(trimmed),
                    kind: dns_proto::QueryKind::A,
                    rr_qtype: Some(qtype),
                    phase_aaaa: false,
                    acc_addrs: [IpAddr::V4(Ipv4::UNSPECIFIED); dns::MAX_ADDRS],
                    acc_count: 0,
                    acc_ttl: u32::MAX,
                    txid,
                    local_port,
                    server,
                    server_idx,
                    query,
                    query_len: n as u16,
                    retry_at: now + DNS_RETRY,
                    timeout_at: now + DNS_TIMEOUT,
                    need_tcp: false,
                },
            }),
        );
        Ok((id, Some(slot)))
    }

    pub fn dns_poll_rr(&mut self, badge: u64, query_id: u32) -> Result<dns_proto::PollRrReply<'_>, dns_proto::Error> {
        let slot = self.find_query_slot(badge, query_id).ok_or(dns_proto::Error::NoSuch)?;
        if matches!(self.queries[slot].as_ref().map(|q| &q.state), Some(DnsState::Pending { .. })) {
            return Err(dns_proto::Error::WouldBlock);
        }
        let Some(DnsQuery { state: DnsState::DoneRr(res), .. }) = self.take_query(slot) else {
            return Err(dns_proto::Error::NoSuch);
        };
        let (bytes, count, ttl_s) = res?;
        self.dns_rr_buf = bytes;
        Ok(dns_proto::PollRrReply { records: &self.dns_rr_buf, count, ttl_s })
    }

    pub fn dns_poll(&mut self, badge: u64, query_id: u32) -> Result<dns_proto::PollReply<'_>, dns_proto::Error> {
        let slot = self.find_query_slot(badge, query_id).ok_or(dns_proto::Error::NoSuch)?;
        if matches!(self.queries[slot].as_ref().map(|q| &q.state), Some(DnsState::Pending { .. })) {
            return Err(dns_proto::Error::WouldBlock);
        }
        let Some(DnsQuery { state: DnsState::Done(res), .. }) = self.take_query(slot) else {
            return Err(dns_proto::Error::NoSuch);
        };
        let (addrs, count, ttl_s) = res?;
        let mut n = 0usize;
        for ip in addrs.iter().take(count as usize) {
            if let IpAddr::V4(v4) = *ip {
                self.dns_addrs_v4[n] = v4.to_u32();
                n += 1;
            }
        }
        if n == 0 {
            return Err(dns_proto::Error::NotFound);
        }
        Ok(dns_proto::PollReply { addrs: Array::new(&self.dns_addrs_v4[..n]), ttl_s })
    }

    pub fn dns_poll_v2(&mut self, badge: u64, query_id: u32) -> Result<dns_proto::PollV2Reply<'_>, dns_proto::Error> {
        let slot = self.find_query_slot(badge, query_id).ok_or(dns_proto::Error::NoSuch)?;
        if matches!(self.queries[slot].as_ref().map(|q| &q.state), Some(DnsState::Pending { .. })) {
            return Err(dns_proto::Error::WouldBlock);
        }
        let Some(DnsQuery { state: DnsState::Done(res), .. }) = self.take_query(slot) else {
            return Err(dns_proto::Error::NoSuch);
        };
        let (addrs, count, ttl_s) = res?;
        for i in 0..count as usize {
            let (v6, hi, lo) = addrs[i].to_wire();
            self.dns_addrs_ip[i] = dns_proto::IpAddr { v6, hi, lo };
        }
        Ok(dns_proto::PollV2Reply { addrs: Array::new(&self.dns_addrs_ip[..count as usize]), ttl_s })
    }

    pub fn dns_cancel(&mut self, badge: u64, query_id: u32) -> Result<dns_proto::CancelReply, dns_proto::Error> {
        let slot = self.find_query_slot(badge, query_id).ok_or(dns_proto::Error::NoSuch)?;
        self.set_query(slot, None);
        Ok(dns_proto::CancelReply {})
    }

    /// Apply a parsed DNS message (from UDP or TCP-53 fallback) to pending query `slot`.
    /// Returns `Some(slot)` if a follow-up UDP query (e.g. AAAA phase) should be sent now.
    fn apply_dns_message(&mut self, slot: usize, now: u64, data: &[u8], from_tcp: bool) -> Option<usize> {
        let q = self.queries.get_mut(slot)?.as_mut()?;
        let DnsState::Pending {
            name,
            kind,
            rr_qtype,
            phase_aaaa,
            acc_addrs,
            acc_count,
            acc_ttl,
            txid,
            query,
            query_len,
            retry_at,
            need_tcp,
            ..
        } = &mut q.state
        else {
            return None;
        };
        if data.len() < 2 || u16::from_be_bytes([data[0], data[1]]) != *txid {
            return None;
        }
        if let Some(want_qtype) = *rr_qtype {
            let mut buf = silica_rt::alloc::vec![0u8; 3072];
            match dns::parse_response_rr(data, *txid, want_qtype, &mut buf) {
                Ok((written, count, ttl_s, truncated)) => {
                    if !from_tcp && truncated {
                        *need_tcp = true;
                        return None;
                    }
                    buf.truncate(written);
                    q.state = DnsState::DoneRr(Ok((buf, count, ttl_s)));
                }
                Err(dns::ResponseError::NotFound) => q.state = DnsState::DoneRr(Err(dns_proto::Error::NotFound)),
                Err(dns::ResponseError::ServerFailure) => q.state = DnsState::DoneRr(Err(dns_proto::Error::ServerFailure)),
                Err(dns::ResponseError::Malformed) => q.state = DnsState::DoneRr(Err(dns_proto::Error::Malformed)),
            }
            let _ = sys::signal(q.ready.cap.cap());
            return None;
        }
        let want_v4 = !*phase_aaaa;
        let want_v6 = *phase_aaaa;
        match dns::parse_response_ip(data, *txid, want_v4, want_v6) {
            Ok(resp) => {
                if !from_tcp && resp.truncated {
                    *need_tcp = true;
                    return None;
                }
                for &addr in resp.addrs.iter().take(resp.count) {
                    if (*acc_count as usize) < dns::MAX_ADDRS {
                        acc_addrs[*acc_count as usize] = addr;
                        *acc_count += 1;
                    }
                }
                if resp.count > 0 {
                    *acc_ttl = (*acc_ttl).min(resp.ttl_s);
                }
            }
            Err(dns::ResponseError::NotFound) => {}
            Err(dns::ResponseError::ServerFailure) => {
                q.state = DnsState::Done(Err(dns_proto::Error::ServerFailure));
                let _ = sys::signal(q.ready.cap.cap());
                return None;
            }
            Err(dns::ResponseError::Malformed) => {
                q.state = DnsState::Done(Err(dns_proto::Error::Malformed));
                let _ = sys::signal(q.ready.cap.cap());
                return None;
            }
        }
        if *kind == dns_proto::QueryKind::Both && !*phase_aaaa {
            *phase_aaaa = true;
            *need_tcp = false;
            let new_txid = (silica_rt::random::u64() & 0xFFFF) as u16;
            *txid = new_txid;
            if let Some(n) = dns::build_query_type(query, new_txid, name, dns::TYPE_AAAA, true) {
                *query_len = n as u16;
                *retry_at = now + DNS_RETRY;
                return Some(slot);
            }
        }
        let final_addrs = *acc_addrs;
        let final_count = *acc_count;
        let final_ttl = if final_count == 0 { 0 } else { *acc_ttl };
        let cached_name = name.clone();
        let cached_kind = kind.raw();
        let outcome = if final_count > 0 { Ok((final_addrs, final_count, final_ttl)) } else { Err(dns_proto::Error::NotFound) };
        q.state = DnsState::Done(outcome);
        let _ = sys::signal(q.ready.cap.cap());
        self.cache_insert(&cached_name, cached_kind, outcome, now);
        None
    }

    /// Route an incoming dual-stack UDP datagram to an in-flight DNS query or a
    /// bound holder-paid UDP socket. Returns `(consumed, optional_follow_up_dns_slot)`.
    pub fn on_udp_rx(&mut self, now: u64, src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, data: &[u8]) -> (bool, Option<usize>) {
        if src_port == dns::PORT {
            let matched = self.queries.iter().position(|q_opt| {
                matches!(
                    q_opt.as_ref().map(|q| &q.state),
                    Some(DnsState::Pending { local_port, server, .. }) if *local_port == dst_port && *server == src
                )
            });
            if let Some(slot) = matched {
                let follow_up = self.apply_dns_message(slot, now, data, false);
                return (true, follow_up);
            }
        }
        (self.deliver_to_socket(src, src_port, dst, dst_port, data), None)
    }

    /// Deliver an incoming TCP segment to an active DNS-over-TCP (port 53) fallback
    /// connection. Returns `(consumed, optional_follow_up_dns_slot)`.
    pub fn on_dns_tcp_segment(&mut self, now: u64, local: IpAddr, remote: IpAddr, seg: &Segment<'_>) -> (bool, Option<usize>) {
        let Some(dt) = self.dns_tcp.as_mut() else {
            return (false, None);
        };
        let ends = dt.conn.endpoints();
        if ends.local != local || ends.remote != remote || ends.local_port != seg.header.dst_port || ends.remote_port != seg.header.src_port
        {
            return (false, None);
        }
        dt.conn.on_segment(now, seg);
        let mut tmp = [0u8; 1024];
        loop {
            let n = dt.conn.recv(&mut tmp);
            if n == 0 {
                break;
            }
            if dt.rx.len() + n <= 16384 {
                dt.rx.extend_from_slice(&tmp[..n]);
            }
        }
        if dt.rx.len() >= 2 {
            let msg_len = u16::from_be_bytes([dt.rx[0], dt.rx[1]]) as usize;
            if dt.rx.len() >= 2 + msg_len {
                let slot = dt.slot;
                let msg = dt.rx[2..2 + msg_len].to_vec();
                dt.conn.close();
                self.dns_tcp = None;
                let follow_up = self.apply_dns_message(slot, now, &msg, true);
                return (true, follow_up);
            }
        }
        if dt.conn.is_closed() || dt.conn.error().is_some() {
            let slot = dt.slot;
            self.dns_tcp = None;
            if let Some(q) = self.queries.get_mut(slot).and_then(Option::as_mut) {
                q.state = DnsState::Done(Err(dns_proto::Error::ServerFailure));
                let _ = sys::signal(q.ready.cap.cap());
            }
        }
        (true, None)
    }

    /// Drive DNS-over-TCP (port 53) fallback for any pending query marked `need_tcp`.
    pub fn pump_dns_tcp(&mut self, now: u64, local_v4: Option<Ipv4>, local_v6: Option<Ipv6>, out: &mut impl Out) {
        if self.dns_tcp.is_none() {
            let need = self.queries.iter().enumerate().find_map(|(slot, q_opt)| {
                let q = q_opt.as_ref()?;
                match &q.state {
                    DnsState::Pending { server, need_tcp: true, .. } => Some((slot, *server)),
                    _ => None,
                }
            });
            if let Some((slot, server)) = need {
                let local = match server {
                    IpAddr::V4(_) => local_v4.map(IpAddr::V4),
                    IpAddr::V6(_) => local_v6.map(IpAddr::V6),
                };
                if let (Some(local), Some(local_port)) = (local, self.alloc_ephemeral(local.unwrap_or(IpAddr::V4(Ipv4::UNSPECIFIED)))) {
                    let ends = Endpoints { local, local_port, remote: server, remote_port: dns::PORT };
                    let iss = (silica_rt::random::u64() & 0xFFFF_FFFF) as u32;
                    let ts_off = (silica_rt::random::u64() >> 32) as u32;
                    let bufs = Buffers { send: silica_rt::alloc::vec![0u8; 1024], receive: silica_rt::alloc::vec![0u8; 4096] };
                    let conn = Connection::connect(ends, iss, ts_off, 1460, bufs);
                    self.dns_tcp = Some(DnsTcp { slot, conn, sent: false, rx: Vec::new(), deadline: now + DNS_TIMEOUT });
                }
            }
        }
        let Some(dt) = self.dns_tcp.as_mut() else { return };
        if now >= dt.deadline || self.queries.get(dt.slot).and_then(Option::as_ref).is_none() {
            dt.conn.abort();
            let slot = dt.slot;
            let mut seg = [0u8; 1500];
            while out.room()
                && let Some(n) = dt.conn.poll(now, &mut seg)
            {
                let e = dt.conn.endpoints();
                out.send(e.local, e.remote, &seg[..n], false, 1460);
            }
            self.dns_tcp = None;
            if let Some(q) = self.queries.get_mut(slot).and_then(Option::as_mut)
                && matches!(q.state, DnsState::Pending { .. })
            {
                q.state = DnsState::Done(Err(dns_proto::Error::TimedOut));
                let _ = sys::signal(q.ready.cap.cap());
            }
            return;
        }
        dt.conn.on_time(now);
        if !dt.sent
            && dt.conn.state() == TcpState::Established
            && let Some(DnsState::Pending { query, query_len, .. }) = self.queries.get(dt.slot).and_then(Option::as_ref).map(|q| &q.state)
        {
            let len = *query_len as usize;
            let mut framed = [0u8; MAX_DNS_WIRE + 2];
            framed[..2].copy_from_slice(&(*query_len).to_be_bytes());
            framed[2..2 + len].copy_from_slice(&query[..len]);
            if dt.conn.send(&framed[..2 + len]) == 2 + len {
                dt.sent = true;
            }
        }
        let mut seg = [0u8; 1500];
        while out.room()
            && let Some(n) = dt.conn.poll(now, &mut seg)
        {
            let e = dt.conn.endpoints();
            out.send(e.local, e.remote, &seg[..n], false, 1460);
        }
    }

    pub fn deliver_to_socket(&mut self, src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, data: &[u8]) -> bool {
        let idx = self
            .sockets
            .iter()
            .position(|s| s.bind.is_v6() == dst.is_v6() && s.matches(dst, dst_port))
            .or_else(|| self.sockets.iter().position(|s| s.matches(dst, dst_port)));
        let Some(idx) = idx else {
            return false;
        };
        self.sockets[idx].push_rx(src, src_port, data);
        true
    }

    pub fn deadline(&self) -> u64 {
        let mut d = u64::MAX;
        if self.queries_mask != 0 {
            for q in self.queries.iter().flatten() {
                if let DnsState::Pending { retry_at, timeout_at, need_tcp, .. } = q.state {
                    d = d.min(timeout_at);
                    if !need_tcp {
                        d = d.min(retry_at);
                    }
                }
            }
        }
        if let Some(dt) = &self.dns_tcp {
            d = d.min(dt.deadline);
            if let Some(td) = dt.conn.deadline() {
                d = d.min(td);
            }
        }
        d
    }

    pub fn on_time(&mut self, now: u64, lease: Option<&Lease>, ipv6_dns: &[Ipv6]) -> u64 {
        if self.queries_mask == 0 {
            return 0;
        }
        let mut resend_mask = 0u64;
        for (slot, slot_opt) in self.queries.iter_mut().enumerate() {
            let Some(q) = slot_opt.as_mut() else { continue };
            let DnsState::Pending { server, server_idx, retry_at, timeout_at, need_tcp, .. } = &mut q.state else {
                continue;
            };
            if now >= *timeout_at {
                q.state = DnsState::Done(Err(dns_proto::Error::TimedOut));
                let _ = sys::signal(q.ready.cap.cap());
            } else if !*need_tcp && now >= *retry_at {
                *retry_at = now + DNS_RETRY;
                match next_dns_server(lease, ipv6_dns, *server_idx + 1) {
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

    pub fn dns_pending_target(&self, slot: usize) -> Option<(IpAddr, u16, &[u8])> {
        match &self.queries.get(slot)?.as_ref()?.state {
            DnsState::Pending { server, local_port, query, query_len, .. } => Some((*server, *local_port, &query[..*query_len as usize])),
            DnsState::Done(_) | DnsState::DoneRr(_) => None,
        }
    }

    pub fn address_gone(&mut self) {
        if self.queries_mask == 0 {
            return;
        }
        for q in self.queries.iter_mut().flatten() {
            if let DnsState::Pending { server, .. } = q.state
                && !server.is_v6()
            {
                q.state = DnsState::Done(Err(dns_proto::Error::NoServer));
                let _ = sys::signal(q.ready.cap.cap());
            }
        }
    }

    pub fn forget_owner(&mut self, owner: u64) {
        let id = owner_id(owner);
        self.sockets.retain(|s| s.owner != id);
        if self.queries_mask == 0 {
            return;
        }
        for (i, slot) in self.queries.iter_mut().enumerate() {
            if slot.as_ref().is_some_and(|q| q.owner == id) {
                *slot = None;
                self.queries_mask &= !(1u64 << i);
            }
        }
    }

    pub fn forget_ended(&mut self) {
        self.sockets.retain(|s| s.is_alive());
        if self.queries_mask == 0 {
            return;
        }
        for (i, slot) in self.queries.iter_mut().enumerate() {
            if slot.as_ref().is_some_and(|q| !q.ready.is_alive()) {
                *slot = None;
                self.queries_mask &= !(1u64 << i);
            }
        }
    }
}
