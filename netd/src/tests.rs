extern crate std;

use super::*;
use crate::udp_dns::{BADGE_CHILD_BIT, BADGE_DNS_BIT, RING_BITS, Taken, TxDatagram, UDP_FRAME_HDR, UdpDns, streams_in};
use silica_inet::dhcp_client::Lease;
use silica_inet::share::Payer;
use silica_inet::tcp::parse_ip;
use silica_inet::tcp_conn::{Buffers, Connection, Endpoints};
use silica_inet::{Ipv4, Ipv6, dns};
use silica_protocols::net::dns::{Error as DnsError, QueryKind};
use silica_protocols::net::tcp::Error as TcpError;
use silica_protocols::net::udp::{Error as UdpError, UdpOptions};
use silica_rt::mmio::Mmio;
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use std::cell::Cell;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

const SECOND: u64 = 1_000_000_000;
const RING: usize = 1 << *RING_BITS.start();
const ME: Ipv4 = Ipv4([10, 0, 0, 2]);
const DNS: [Ipv4; 2] = [Ipv4([10, 0, 0, 53]), Ipv4([10, 0, 0, 54])];
const PEER: IpAddr = IpAddr::V4(Ipv4([10, 0, 0, 9]));
const LOOP: IpAddr = IpAddr::V4(Ipv4::LOOPBACK);
const ANY: IpAddr = IpAddr::V4(Ipv4::UNSPECIFIED);
const ALL: u64 = scope::TCP_UDP | scope::TCP_CONNECT;

std::thread_local! {
    static RANDOM: Cell<u64> = const { Cell::new(1) };
}

struct Test;

#[derive(Clone, Default)]
struct Note(Rc<(Cell<u32>, Cell<bool>)>);

impl Lives for Note {
    fn is_alive(&self) -> bool {
        !self.0.1.get()
    }
}

impl Ready for Note {
    fn signal(&self) {
        self.0.0.set(self.0.0.get() + 1);
    }
}

impl World for Test {
    type Ready = Note;
    type Memory = Note;

    fn random() -> u64 {
        RANDOM.with(|r| {
            r.set(r.get().wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407));
            r.get() ^ r.get() >> 29
        })
    }
}

fn lease() -> Lease {
    Lease {
        address: ME,
        prefix: 24,
        router: None,
        dns: [DNS[0], DNS[1], Ipv4::UNSPECIFIED],
        ntp: [Ipv4::UNSPECIFIED; 3],
        server: DNS[0],
        seconds: u32::MAX,
        renew_at: u64::MAX,
        rebind_at: u64::MAX,
        expires_at: u64::MAX,
    }
}

fn badge(owner: u64, scopes: u64) -> u64 {
    owner | scopes << scope::SHIFT
}

struct Program {
    socket: u64,
    port: u16,
    ready: Note,
    memory: Note,
    rx: StreamConsumer,
    tx: StreamProducer,
}

impl Program {
    fn open(net: &mut UdpDns<Test>, caller: u64, bind: IpAddr, port: u16) -> Result<Program, TcpError> {
        let region = Mmio::test_region(RING);
        let (ready, memory) = (Note::default(), Note::default());
        let (give_ready, give_memory) = (ready.clone(), memory.clone());
        let c = (RING - 2 * STREAM_HEADER) / 2;
        let rx = StreamConsumer::new(region.part(0, STREAM_HEADER).unwrap(), region.part(2 * STREAM_HEADER, c).unwrap()).unwrap();
        let tx = StreamProducer::new(region.part(STREAM_HEADER, STREAM_HEADER).unwrap(), region.part(2 * STREAM_HEADER + c, c).unwrap())
            .unwrap();
        let take = move || {
            let (rx, tx) = streams_in(&region, RING).ok_or(TcpError::BadMemory)?;
            Ok(Taken { memory: give_memory, rx, tx, ready: give_ready })
        };
        let (socket, local) = net.open_udp(caller, Payer::service(owner_id(caller)), ip_to_sock(bind, port), take, Ok)?;
        assert_eq!(sock_to_ip(&local), bind);
        Ok(Program { socket, port: local.port, ready, memory, rx, tx })
    }

    fn write(&mut self, to: IpAddr, port: u16, len: usize, data: &[u8]) -> bool {
        let (v6, hi, lo) = to.to_wire();
        let mut h = [0u8; UDP_FRAME_HDR];
        h[0] = u8::from(v6);
        h[2..4].copy_from_slice(&port.to_le_bytes());
        h[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        h[8..16].copy_from_slice(&hi.to_le_bytes());
        h[16..24].copy_from_slice(&lo.to_le_bytes());
        self.tx.room() >= h.len() + data.len() && self.tx.write(&h) + self.tx.write(data) == h.len() + data.len()
    }

    fn send(&mut self, to: IpAddr, port: u16, data: &[u8]) -> bool {
        self.write(to, port, data.len(), data)
    }

    fn receive(&mut self) -> Option<(u16, Vec<u8>)> {
        let mut h = [0u8; UDP_FRAME_HDR];
        let Ok(Read::Bytes(UDP_FRAME_HDR)) = self.rx.read(&mut h) else { return None };
        let mut data = vec![0; u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize];
        assert!(data.is_empty() || matches!(self.rx.read(&mut data), Ok(Read::Bytes(n)) if n == data.len()));
        Some((u16::from_le_bytes([h[2], h[3]]), data))
    }
}

fn pump(net: &mut UdpDns<Test>) -> Vec<TxDatagram> {
    net.pump_udp_tx(Some(&lease()), None, None, 64)
}

fn told(sent: &[TxDatagram]) -> Vec<(u16, IpAddr, u16, &[u8])> {
    sent.iter().map(|d| (d.local_port, d.dst, d.dst_port, &d.data[..])).collect()
}

#[test]
fn a_program_that_never_stops_sending_does_not_stop_another() {
    let mut net = UdpDns::<Test>::default();
    let mut greedy = Program::open(&mut net, badge(1, ALL), ANY, 0).unwrap();
    let mut other = Program::open(&mut net, badge(2, ALL), ANY, 0).unwrap();
    let mut last = Program::open(&mut net, badge(3, ALL), ANY, 0).unwrap();
    let mut heard = 0;
    for turn in 0..12 {
        while greedy.send(PEER, 9, b"") {}
        assert!(other.send(PEER, 9, &[turn]) && last.send(PEER, 9, &[turn]));
        let sent = pump(&mut net);
        assert!(sent.len() <= 64 && sent.iter().any(|d| d.local_port == greedy.port) | (turn > 0));
        heard += sent.iter().filter(|d| d.local_port != greedy.port).count();
    }
    assert!(heard >= 16, "two programs with one datagram a turn sent {heard} in 12 turns");
}

#[test]
fn a_program_binds_and_reaches_only_what_it_was_granted() {
    let mut net = UdpDns::<Test>::default();
    let port = |p: u64| p << 1;
    let peer = scope::TCP_LOOPBACK_LISTEN;
    let mut refused = |scopes, bind, port| Program::open(&mut net, badge(1, scopes), bind, port).err();
    assert_eq!(refused(scope::TCP_CONNECT, ANY, 0), Some(TcpError::NotGranted));
    assert_eq!(refused(ALL, ANY, 80), Some(TcpError::NotGranted));
    assert_eq!(refused(ALL, LOOP, 80), Some(TcpError::NotGranted));
    assert_eq!(refused(ALL | peer, ANY, 80), Some(TcpError::NotGranted));
    assert_eq!(refused(ALL | port(81), ANY, 80), Some(TcpError::NotGranted));
    assert_eq!(refused(scope::TCP_UDP | peer | port(80), LOOP, 80), Some(TcpError::NotGranted));
    assert_eq!(refused(ALL | peer, LOOP, 80), None);
    assert_eq!(refused(ALL | port(80), ANY, 80), Some(TcpError::InUse));
    assert_eq!(refused(ALL | port(81), ANY, 81), None);

    let outside = Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
    for (scopes, port, to, to_port, reaches) in [
        (ALL, 0, PEER, 9, true),
        (scope::TCP_UDP | port(80), 80, PEER, 9, false),
        (scope::TCP_UDP | peer | port(53), 0, PEER, 53, true),
        (scope::TCP_UDP | peer | port(53), 0, PEER, 54, false),
        (scope::TCP_UDP | peer, 0, PEER, 9, false),
        (scope::TCP_UDP | peer, 0, LOOP, 9, true),
        (scope::TCP_UDP | peer, 0, IpAddr::V6(Ipv6::LOOPBACK), 9, true),
        (scope::TCP_UDP, 0, LOOP, 9, false),
        (ALL, 0, ANY, 9, false),
        (ALL, 0, PEER, 0, false),
        (ALL, 0, IpAddr::V6(outside), 9, false),
    ] {
        let mut net = UdpDns::<Test>::default();
        let mut p = Program::open(&mut net, badge(1, scopes), ANY, port).unwrap();
        assert!(p.socket & BADGE_CHILD_BIT != 0 && p.socket & BADGE_DNS_BIT == 0);
        assert!(p.send(to, to_port, b"x"));
        assert_eq!(pump(&mut net).len(), usize::from(reaches), "{scopes:x} to {to:?} {to_port} by its ring");
        let call = net.validate_send_ip(p.socket, Some(&lease()), None, None, to, to_port, 1);
        assert_eq!(call.is_ok(), reaches, "{scopes:x} to {to:?} {to_port} by a call");
    }
}

#[test]
fn what_a_program_writes_into_its_ring_harms_only_itself() {
    let mut net = UdpDns::<Test>::default();
    let mut p = Program::open(&mut net, badge(1, ALL), ANY, 0).unwrap();
    let mut other = Program::open(&mut net, badge(2, ALL), ANY, 0).unwrap();
    assert!(p.send(PEER, 1, &[1; 1472]) && p.send(PEER, 2, b"") && p.send(PEER, 3, b"abc"));
    let sent = pump(&mut net);
    assert_eq!(told(&sent), [(p.port, PEER, 1, &[1; 1472][..]), (p.port, PEER, 2, b""), (p.port, PEER, 3, b"abc")]);
    assert!(p.write(PEER, 1, 5, b"ab") && pump(&mut net).is_empty());
    assert!(p.tx.write(b"cde") == 3);
    assert_eq!(told(&pump(&mut net)), [(p.port, PEER, 1, &b"abcde"[..])]);
    for len in [1473, 65_537, u32::MAX as usize] {
        assert!(p.write(PEER, 1, len, b"") && other.send(PEER, 9, b"o"));
        assert_eq!(told(&pump(&mut net)), [(other.port, PEER, 9, &b"o"[..])], "{len}");
    }
    net.udp_set_gso(p.socket, 1000).unwrap();
    assert!(p.send(PEER, 4, &[7; 2500]));
    let sent = pump(&mut net);
    assert_eq!(sent.iter().map(|d| (d.dst_port, d.data.len())).collect::<Vec<_>>(), [(4, 1000), (4, 1000), (4, 500)]);
    let mut seed = 5u64;
    for _ in 0..2000 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let noise = seed.to_le_bytes();
        let n = p.tx.room().min(8);
        p.tx.write(&noise[..n]);
        assert!(other.send(PEER, 9, b"o"));
        let sent = pump(&mut net);
        assert_eq!(sent.iter().filter(|d| d.local_port == other.port).count(), 1);
        assert!(sent.iter().all(|d| d.data.len() <= 1472));
    }
}

#[test]
fn a_datagram_goes_to_the_socket_it_is_for() {
    let mut net = UdpDns::<Test>::default();
    let caller = badge(1, ALL | scope::TCP_LOOPBACK_LISTEN);
    let mut a = Program::open(&mut net, caller, ANY, 0).unwrap();
    let mut b = Program::open(&mut net, caller, LOOP, 80).unwrap();
    let to = |net: &mut UdpDns<Test>, dst, port, data: &[u8]| net.on_udp_rx(0, PEER, 7, dst, port, data);
    assert_eq!(to(&mut net, IpAddr::V4(ME), a.port, b"one"), (true, None));
    assert_eq!(to(&mut net, IpAddr::V4(ME), 80, b"not from outside"), (false, None));
    assert_eq!(to(&mut net, LOOP, 80, b"two"), (true, None));
    assert_eq!(to(&mut net, IpAddr::V6(Ipv6::LOOPBACK), a.port, b"no"), (false, None));
    to(&mut net, IpAddr::V4(ME), a.port, &[0; 1473]);
    assert_eq!((a.ready.0.0.get(), b.ready.0.0.get()), (0, 0));
    net.flush_udp_rx();
    net.flush_udp_rx();
    assert_eq!((a.ready.0.0.get(), b.ready.0.0.get()), (1, 1));
    assert_eq!((a.receive(), a.receive()), (Some((7, b"one".to_vec())), None));
    assert_eq!((b.receive(), b.receive()), (Some((7, b"two".to_vec())), None));
    for i in 0..60 {
        to(&mut net, IpAddr::V4(ME), a.port, &[i; 1000]);
    }
    let mut got = 0;
    while let Some(d) = a.receive() {
        assert_eq!(d.1, [got; 1000]);
        got += 1;
    }
    assert!((20..60).contains(&got), "{got}");

    net.on_udp_pmtu(IpAddr::V4(ME), a.port, 100);
    net.on_udp_pmtu(IpAddr::V4(ME), a.port, 1400);
    assert_eq!((net.udp_path_mtu(a.socket).unwrap().mtu, net.udp_path_mtu(b.socket).unwrap().mtu), (576, 1500));
    let size = |net: &UdpDns<Test>, len| net.validate_send_ip(a.socket, Some(&lease()), None, None, PEER, 9, len).map(|_| ());
    assert_eq!((size(&net, 1472), size(&net, 1473)), (Ok(()), Err(UdpError::TooLarge)));
    let whole = UdpOptions { dont_fragment: true, ..net.udp_get_options(a.socket).unwrap().options };
    net.udp_set_options(a.socket, whole).unwrap();
    assert_eq!((size(&net, 548), size(&net, 549)), (Ok(()), Err(UdpError::TooLarge)));
}

#[test]
fn one_programs_sockets_and_names_leave_room_for_others() {
    let mut net = UdpDns::<Test>::default();
    let mut held = Vec::new();
    let refused = loop {
        match Program::open(&mut net, badge(1, ALL), ANY, 0) {
            Ok(p) => held.push(p.port),
            Err(e) => break e,
        }
    };
    assert!(refused == TcpError::NoRoom && (256..1024).contains(&held.len()));
    assert!(Program::open(&mut net, badge(2, ALL), ANY, 0).is_ok());
    held.sort_unstable();
    held.dedup();
    assert_eq!(held.len() as u32 + 1, net.udp_socket_count());

    let name = |i: u32| std::format!("n{i}.example");
    let mut kept = 0;
    for i in 0..1100 {
        let a = ask(&mut net, 1, 0, &name(i), QueryKind::A).unwrap();
        reply(&mut net, &a, 0, 0, &[(dns::TYPE_A, 100 + i, &[1, 2, 3, 4])]);
        addresses(&mut net, 1, a.id).unwrap();
    }
    for i in 0..1100 {
        let a = ask(&mut net, 1, 0, &name(i), QueryKind::A).unwrap();
        kept += usize::from(a.slot.is_none());
        assert!(i < 76 || a.slot.is_none());
        net.dns_cancel(1, a.id).unwrap();
    }
    assert_eq!(kept, 1024);
}

#[test]
fn a_socket_ends_with_its_owner_its_memory_or_a_close() {
    let mut net = UdpDns::<Test>::default();
    let caller = |owner| badge(owner, ALL | scope::TCP_LOOPBACK_LISTEN);
    let open = |net: &mut UdpDns<Test>, owner, port| Program::open(net, caller(owner), LOOP, port).unwrap();
    let all: Vec<_> = (1..=5).map(|i| open(&mut net, i, i as u16)).collect();
    net.close_udp(all[0].socket).unwrap();
    assert_eq!(net.close_udp(all[0].socket).err(), Some(UdpError::Closed));
    all[1].ready.0.1.set(true);
    all[2].memory.0.1.set(true);
    net.forget_ended();
    net.forget_owner(caller(4));
    assert_eq!(net.udp_socket_count(), 1);
    assert!(net.local_endpoint(all[4].socket, None).is_ok());
    for i in 1..5 {
        assert_eq!(net.local_endpoint(all[i as usize - 1].socket, None).err(), Some(UdpError::Closed));
        open(&mut net, 6, i);
    }
    assert!(Program::open(&mut net, caller(7), LOOP, 5).err() == Some(TcpError::InUse));
}

fn answer(query: &[u8], flags: u16, records: &[(u16, u32, &[u8])]) -> Vec<u8> {
    let mut end = dns::HEADER;
    while query[end] != 0 {
        end += 1 + query[end] as usize;
    }
    let mut r = query[..end + 5].to_vec();
    r[2..4].copy_from_slice(&(0x8180 | flags).to_be_bytes());
    r[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    r[8..12].fill(0);
    for (kind, ttl, data) in records {
        r.extend_from_slice(&[0xc0, 12]);
        r.extend_from_slice(&kind.to_be_bytes());
        r.extend_from_slice(&[0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(data);
    }
    r
}

struct Asked {
    id: u32,
    slot: Option<usize>,
    ready: Note,
}

fn ask(net: &mut UdpDns<Test>, owner: u64, now: u64, name: &str, kind: QueryKind) -> Result<Asked, DnsError> {
    let ready = Note::default();
    let give = ready.clone();
    net.dns_query_v2(owner, Payer::service(owner), Some(&lease()), &[], now, name, kind, move || Ok(give)).map(|(id, slot)| Asked {
        id,
        slot,
        ready,
    })
}

fn ask_rr(net: &mut UdpDns<Test>, owner: u64, now: u64) -> Asked {
    let ready = Note::default();
    let give = ready.clone();
    let (id, slot) =
        net.dns_query_rr(owner, Payer::service(owner), Some(&lease()), &[], now, "a.example", dns::TYPE_TXT, move || Ok(give)).unwrap();
    Asked { id, slot, ready }
}

fn target(net: &UdpDns<Test>, a: &Asked) -> (IpAddr, u16, Vec<u8>) {
    let (server, port, query) = net.dns_pending_target(a.slot.unwrap()).unwrap();
    (server, port, query.to_vec())
}

fn reply(net: &mut UdpDns<Test>, a: &Asked, now: u64, flags: u16, records: &[(u16, u32, &[u8])]) -> Option<usize> {
    let (server, port, query) = target(net, a);
    let (ours, more) = net.on_udp_rx(now, server, dns::PORT, IpAddr::V4(ME), port, &answer(&query, flags, records));
    assert!(ours);
    more
}

fn addresses(net: &mut UdpDns<Test>, owner: u64, id: u32) -> Result<(Vec<IpAddr>, u32), DnsError> {
    net.dns_poll_v2(owner, id).map(|r| (r.addrs.iter().map(|a| IpAddr::from_wire(a.v6, a.hi, a.lo)).collect(), r.ttl_s))
}

const FOUR: (u16, u32, &[u8]) = (dns::TYPE_A, 60, &[1, 2, 3, 4]);
const SIX: (u16, u32, &[u8]) = (dns::TYPE_AAAA, 20, &[0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

#[test]
fn a_name_is_asked_answered_and_kept_as_long_as_the_answer_says() {
    let mut net = UdpDns::<Test>::default();
    let four = IpAddr::V4(Ipv4([1, 2, 3, 4]));
    let a = ask(&mut net, 1, 0, "WWW.example.", QueryKind::A).unwrap();
    assert_eq!(target(&net, &a).0, IpAddr::V4(DNS[0]));
    assert_eq!((addresses(&mut net, 1, a.id), a.ready.0.0.get()), (Err(DnsError::WouldBlock), 0));
    assert_eq!(reply(&mut net, &a, 0, 0, &[FOUR]), None);
    assert_eq!((addresses(&mut net, 2, a.id), a.ready.0.0.get()), (Err(DnsError::NoSuch), 1));
    assert_eq!(addresses(&mut net, 1, a.id), Ok((vec![four], 60)));
    assert_eq!(addresses(&mut net, 1, a.id), Err(DnsError::NoSuch));
    let kept = ask(&mut net, 2, 59 * SECOND, "www.EXAMPLE", QueryKind::A).unwrap();
    assert_eq!((kept.slot, kept.ready.0.0.get(), addresses(&mut net, 2, kept.id)), (None, 1, Ok((vec![four], 1))));
    assert!(ask(&mut net, 1, 59 * SECOND, "www.example", QueryKind::Aaaa).unwrap().slot.is_some());
    assert!(ask(&mut net, 1, 60 * SECOND, "www.example", QueryKind::A).unwrap().slot.is_some());

    let both = ask(&mut net, 1, 0, "both.example", QueryKind::Both).unwrap();
    let first = target(&net, &both).2;
    assert_eq!(reply(&mut net, &both, 0, 0, &[FOUR]), both.slot);
    assert_eq!(addresses(&mut net, 1, both.id), Err(DnsError::WouldBlock));
    let (server, port, second) = target(&net, &both);
    assert_ne!(first[..2], second[..2]);
    assert_eq!(net.on_udp_rx(0, server, dns::PORT, IpAddr::V4(ME), port, &answer(&first, 0, &[FOUR])), (true, None));
    assert_eq!(reply(&mut net, &both, 0, 0, &[SIX]), None);
    let (all, ttl) = addresses(&mut net, 1, both.id).unwrap();
    assert!(all.len() == 2 && all[0] == four && all[1].is_v6() && ttl == 20);

    let ten: (u16, u32, &[u8]) = (dns::TYPE_A, 10, &[1, 2, 3, 4]);
    let both = ask(&mut net, 1, 0, "sooner.example", QueryKind::Both).unwrap();
    reply(&mut net, &both, 0, 0, &[ten]);
    reply(&mut net, &both, 0, 0, &[SIX]);
    assert_eq!(addresses(&mut net, 1, both.id).unwrap().1, 10);
    let long = ask(&mut net, 1, 0, "ever.example", QueryKind::A).unwrap();
    reply(&mut net, &long, 0, 0, &[(dns::TYPE_A, u32::MAX >> 1, &[1, 2, 3, 4])]);
    assert!(ask(&mut net, 1, 3599 * SECOND, "ever.example", QueryKind::A).unwrap().slot.is_none());
    assert!(ask(&mut net, 1, 3600 * SECOND, "ever.example", QueryKind::A).unwrap().slot.is_some());

    let none = ask(&mut net, 1, 0, "none.example", QueryKind::A).unwrap();
    reply(&mut net, &none, 0, 3, &[]);
    assert_eq!(addresses(&mut net, 1, none.id), Err(DnsError::NotFound));
    let again = ask(&mut net, 1, 29 * SECOND, "none.example", QueryKind::A).unwrap();
    assert_eq!((again.slot, addresses(&mut net, 1, again.id)), (None, Err(DnsError::NotFound)));
    let later = ask(&mut net, 1, 30 * SECOND, "none.example", QueryKind::A).unwrap();
    reply(&mut net, &later, 0, 2, &[]);
    assert_eq!(addresses(&mut net, 1, later.id), Err(DnsError::ServerFailure));
    assert!(ask(&mut net, 1, 30 * SECOND, "none.example", QueryKind::A).unwrap().slot.is_some());

    let local = ask(&mut net, 1, 0, "LocalHost.", QueryKind::Both).unwrap();
    assert_eq!(addresses(&mut net, 1, local.id).unwrap().0, [LOOP, IpAddr::V6(Ipv6::LOOPBACK)]);
    assert_eq!(ask(&mut net, 1, 0, "a..b", QueryKind::A).err(), Some(DnsError::InvalidName));
}

#[test]
fn only_the_server_that_was_asked_is_believed() {
    let mut net = UdpDns::<Test>::default();
    let a = ask(&mut net, 1, 0, "a.example", QueryKind::A).unwrap();
    let (server, port, query) = target(&net, &a);
    let good = answer(&query, 0, &[FOUR]);
    let me = IpAddr::V4(ME);
    assert_eq!(net.on_udp_rx(0, PEER, dns::PORT, me, port, &good), (false, None));
    assert_eq!(net.on_udp_rx(0, server, 5353, me, port, &good), (false, None));
    assert_eq!(net.on_udp_rx(0, server, dns::PORT, me, port ^ 1, &good), (false, None));
    for bit in 0..16 {
        let mut other = good.clone();
        other[bit / 8] ^= 1 << (bit % 8);
        net.on_udp_rx(0, server, dns::PORT, me, port, &other);
    }
    net.on_udp_rx(0, server, dns::PORT, me, port, &good[..1]);
    assert_eq!((addresses(&mut net, 1, a.id), a.ready.0.0.get()), (Err(DnsError::WouldBlock), 0));
    assert_eq!(Program::open(&mut net, badge(1, ALL | u64::from(port) << 1), ANY, port).err(), Some(TcpError::InUse));
    assert_eq!(net.on_udp_rx(0, server, dns::PORT, me, port, &good), (true, None));
    assert!(addresses(&mut net, 1, a.id).is_ok());
}

#[test]
fn a_silent_server_is_left_for_the_next_and_the_caller_hears_of_it() {
    let mut net = UdpDns::<Test>::default();
    let a = ask(&mut net, 1, 0, "a.example", QueryKind::A).unwrap();
    let rr = ask_rr(&mut net, 1, 0);
    assert_eq!(net.deadline(), SECOND);
    assert!(net.on_time(SECOND - 1, Some(&lease()), &[]).is_empty());
    assert_eq!(net.on_time(SECOND, Some(&lease()), &[]).len(), 2);
    assert_eq!((target(&net, &a).0, net.deadline()), (IpAddr::V4(DNS[1]), 2 * SECOND));
    net.on_time(2 * SECOND, Some(&lease()), &[]);
    assert_eq!(target(&net, &a).0, IpAddr::V4(DNS[0]));
    assert!(net.on_time(5 * SECOND, Some(&lease()), &[]).is_empty());
    assert_eq!((a.ready.0.0.get(), rr.ready.0.0.get(), net.deadline()), (1, 1, u64::MAX));
    assert_eq!(addresses(&mut net, 1, a.id), Err(DnsError::TimedOut));
    assert_eq!(net.dns_poll_rr(1, rr.id).err(), Some(DnsError::TimedOut));

    let (a, rr) = (ask(&mut net, 1, 0, "a.example", QueryKind::A).unwrap(), ask_rr(&mut net, 1, 0));
    net.address_gone();
    assert_eq!(addresses(&mut net, 1, a.id), Err(DnsError::NoServer));
    assert_eq!(net.dns_poll_rr(1, rr.id).err(), Some(DnsError::NoServer));
    let none = net.dns_query_v2(1, Payer::service(1), None, &[], 0, "a.example", QueryKind::A, || Ok(Note::default()));
    assert_eq!(none.err(), Some(DnsError::NoServer));
}

#[test]
fn one_programs_queries_leave_room_and_go_with_it() {
    let mut net = UdpDns::<Test>::default();
    let mut held = Vec::new();
    let refused = loop {
        match ask(&mut net, 1, 0, "a.example", QueryKind::A) {
            Ok(a) => held.push(a),
            Err(e) => break e,
        }
    };
    assert!(refused == DnsError::NoRoom && (64..256).contains(&held.len()));
    let other = ask(&mut net, 2, 0, "a.example", QueryKind::A).unwrap();
    assert_eq!(net.dns_cancel(2, held[0].id).err(), Some(DnsError::NoSuch));
    net.dns_cancel(1, held[0].id).unwrap();
    ask(&mut net, 1, 0, "a.example", QueryKind::A).unwrap();
    assert!(ask(&mut net, 1, 0, "a.example", QueryKind::A).is_err());
    held[1].ready.0.1.set(true);
    net.forget_ended();
    assert_eq!(net.dns_poll_v2(1, held[1].id).err(), Some(DnsError::NoSuch));
    net.forget_owner(1);
    assert_eq!(net.dns_poll_v2(1, held[2].id).err(), Some(DnsError::NoSuch));
    assert_eq!(net.dns_poll_v2(2, other.id).err(), Some(DnsError::WouldBlock));
}

#[derive(Default)]
struct Wire(Vec<Vec<u8>>);

impl Out for Wire {
    fn room(&self) -> bool {
        true
    }

    fn send(&mut self, _: IpAddr, _: IpAddr, segment: &[u8], _: bool, _: u16) {
        self.0.push(segment.to_vec());
    }

    fn send_parts(&mut self, _: u64, _: IpAddr, _: IpAddr, _: &[u8], _: &[u8], _: &[u8], _: u16) {
        unreachable!();
    }
}

struct Server {
    at: IpAddr,
    conn: Option<Connection<Vec<u8>>>,
}

impl Server {
    fn turn(&mut self, net: &mut UdpDns<Test>, now: u64, serve: impl FnOnce(&mut Connection<Vec<u8>>)) -> usize {
        let me = IpAddr::V4(ME);
        let mut wire = Wire::default();
        net.pump_dns_tcp(now, Some(ME), None, &mut wire);
        for s in &wire.0 {
            let seg = parse_ip(s, me, self.at).unwrap();
            let conn = self.conn.get_or_insert_with(|| {
                let ends = Endpoints { local: self.at, local_port: dns::PORT, remote: me, remote_port: seg.header.src_port };
                Connection::accept(ends, &seg, 9, 9, 1460, Buffers { send: vec![0; 8192], receive: vec![0; 8192] })
            });
            conn.on_segment(now, &seg);
        }
        let Some(conn) = self.conn.as_mut() else { return 0 };
        serve(conn);
        let mut back = [0u8; 1500];
        while let Some(n) = conn.poll(now, &mut back) {
            net.on_dns_tcp_segment(now, me, self.at, &parse_ip(&back[..n], self.at, me).unwrap());
        }
        wire.0.len()
    }
}

#[test]
fn an_answer_too_long_for_a_datagram_is_fetched_by_tcp() {
    let mut net = UdpDns::<Test>::default();
    let a = ask(&mut net, 1, 0, "long.example", QueryKind::A).unwrap();
    assert!(!net.has_dns_tcp_work());
    reply(&mut net, &a, 0, 0x200, &[]);
    assert!(net.has_dns_tcp_work() && net.on_time(SECOND, Some(&lease()), &[]).is_empty() && net.deadline() == 5 * SECOND);
    let mut server = Server { at: IpAddr::V4(DNS[0]), conn: None };
    let mut asked = Vec::new();
    for _ in 0..6 {
        server.turn(&mut net, 0, |conn| {
            let mut buf = [0; 512];
            let n = conn.recv(&mut buf);
            asked.extend_from_slice(&buf[..n]);
            if n > 0 {
                let r = answer(&asked[2..], 0, &[FOUR]);
                assert_eq!(asked.len(), 2 + usize::from(u16::from_be_bytes([asked[0], asked[1]])));
                conn.send(&(r.len() as u16).to_be_bytes());
                conn.send(&r);
            }
        });
    }
    assert_eq!((addresses(&mut net, 1, a.id).map(|r| r.1), a.ready.0.0.get()), (Ok(60), 1));
    assert!(!net.has_dns_tcp_work());

    let rr = ask_rr(&mut net, 1, 0);
    reply(&mut net, &rr, 0, 0x200, &[]);
    let mut server = Server { at: IpAddr::V4(DNS[0]), conn: None };
    for _ in 0..4 {
        server.turn(&mut net, 0, Connection::abort);
    }
    assert_eq!(net.dns_poll_rr(1, rr.id).err(), Some(DnsError::ServerFailure));
}

#[test]
fn a_connection_that_fails_ends_only_the_query_it_was_for() {
    for fail in 0..3 {
        let mut net = UdpDns::<Test>::default();
        let a = ask(&mut net, 1, 0, "long.example", QueryKind::A).unwrap();
        reply(&mut net, &a, 0, 0x200, &[]);
        let mut server = Server { at: IpAddr::V4(DNS[0]), conn: None };
        server.turn(&mut net, 0, |_| ());
        if fail == 2 {
            net.dns_cancel(1, a.id).unwrap();
            server.turn(&mut net, 0, |_| ());
            assert!(!net.has_dns_tcp_work(), "a connection for nobody goes on");
            continue;
        }
        net.dns_cancel(1, a.id).unwrap();
        let other = ask(&mut net, 2, 4 * SECOND, "other.example", QueryKind::A).unwrap();
        assert_eq!(other.slot, a.slot);
        if fail == 0 {
            let conn = server.conn.as_mut().unwrap();
            conn.abort();
            let mut back = [0u8; 1500];
            let n = conn.poll(4 * SECOND, &mut back).unwrap();
            net.on_dns_tcp_segment(4 * SECOND, IpAddr::V4(ME), server.at, &parse_ip(&back[..n], server.at, IpAddr::V4(ME)).unwrap());
        }
        server.turn(&mut net, 5 * SECOND, |_| ());
        server.turn(&mut net, 5 * SECOND, |_| ());
        assert_eq!((addresses(&mut net, 2, other.id), other.ready.0.0.get()), (Err(DnsError::WouldBlock), 0), "{fail}");
        reply(&mut net, &other, 5 * SECOND, 0, &[FOUR]);
        assert!(addresses(&mut net, 2, other.id).is_ok() && !net.has_dns_tcp_work());
    }
}
