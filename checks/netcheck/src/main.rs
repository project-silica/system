//! Checks every network interface the device manager has a driver for,
//! against QEMU's user-mode network (the interface is 10.0.2.15 there and
//! the gateway 10.0.2.2): an ARP request for the gateway must be answered,
//! then ICMP echo requests to it. The frames are built by hand, with no
//! network stack: this is the driver's and the data path's test, sending
//! from and receiving into the program's own memory. Prints `TEST
//! <driver>.<name> PASS` for each check and the round trip of a ping as a
//! `BENCH` line (the user-mode network's, not a gate: it answers in the
//! emulator's own time).
//!
//! Where the host's benchmark echo answers (`os/bench/net/echo.c`, on a tap
//! interface: frames of EtherType 0x88B5 come back, 0x88B6 are dropped),
//! it then measures what `tools/bench.sh` compares with Linux: the round
//! trip of a 60-byte frame (`net_rtt`, median and p99 of 20,000 after 2,000
//! to warm up), and how many 1514-byte frames a second the interface sends
//! with 128 in flight (`net_tx`). On the user-mode network there is no echo,
//! and no benchmark.

#![no_std]
#![no_main]

use silica_idl_rt::CallError;
use silica_net::client::Interface;
use silica_net::dns::{self as net_dns, DnsResolver, QueryKind};
use silica_net::tcp::{self as net_tcp, Read as TcpRead, Tcp};
use silica_net::udp::{self as net_udp, DEFAULT_RING_BITS, UdpSocket};
use silica_net::{Completion, LINK, Op, Request};
use silica_protocols::device::manager;
use silica_protocols::net::tcp as tcp_proto;
use silica_protocols::scope;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Memory, Object, OwnedObject};
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const SECOND: u64 = 1_000_000_000;
/// Receive buffers kept offered, each `BUFFER` bytes, at the start of memory.
const BUFFERS: u64 = 16;
const BUFFER: u32 = 2048;
/// Where frames to send are built.
const OUT: u32 = 48 * 1024;
const ME: [u8; 4] = [10, 0, 2, 15];
const GATEWAY: [u8; 4] = [10, 0, 2, 2];
/// Tags of transmits: from here up (receives are 1 to `BUFFERS`).
const SENT: u64 = 1 << 32;
/// The benchmark echo's EtherTypes: sent back, and dropped.
const ECHO: [u8; 2] = [0x88, 0xB5];
const SINK: [u8; 2] = [0x88, 0xB6];

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            println!("ERROR: netcheck: {e}");
            1
        }
    }
}

fn why<E: core::fmt::Debug>(e: E, what: &'static str) -> &'static str {
    println!("netcheck: {what}: {e:?}");
    what
}

fn interfaces(devices: &mut manager::Client<Channel, Handle>) -> Result<Vec<(u32, String)>, &'static str> {
    let deadline = silica_rt::clock().now() + 10 * SECOND;
    loop {
        let (mut found, mut from) = (Vec::new(), 0);
        loop {
            let part = devices.list(manager::Class::Network, from).map_err(|e| why(e, "the device manager does not answer"))?;
            found.extend(part.devices.iter().map(|d| (d.id, String::from(d.driver))));
            if part.next <= from {
                break;
            }
            from = part.next;
        }
        if !found.is_empty() {
            return Ok(found);
        }
        if silica_rt::clock().now() > deadline {
            return Err("no network interface has a driver after 10 s");
        }
        silica_rt::sys::yield_now();
    }
}

fn run() -> Result<(), &'static str> {
    if silica_rt::option("udp_dns").is_some() {
        return check_udp_dns();
    }
    if silica_rt::option("offline").is_some() {
        return check_offline_loopback();
    }
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(Cap(slots::FIRST_GRANT)));
    for (id, driver) in interfaces(&mut devices)? {
        println!("netcheck: interface {id:#x}, driven by {driver}");
        let nic = Interface::open(Cap(slots::FIRST_GRANT), id).map_err(|e| why(e, "cannot open the interface"))?;
        check(nic, &driver)?;
    }
    Ok(())
}

/// Grants for `netcheck.udp_dns=1` (when `netd` is running):
/// 1: `silica.net.Tcp:observe` (no udp/dns/connect/listen)
/// 2: `silica.net.Tcp:udp+dns+connect` (no listen)
/// 3: `silica.net.Tcp:udp+connect=53` (peer port 53 only)
/// 4: `silica.net.Tcp:udp+listen=55333` (bind 55333 only, no connect)
/// 5: `silica.net.Tcp:loopback-listen+connect+udp+dns`
const GRANT_OBSERVE: Cap = Cap(slots::FIRST_GRANT + 1);
const GRANT_UDP_DNS: Cap = Cap(slots::FIRST_GRANT + 2);
const GRANT_UDP_CONN53: Cap = Cap(slots::FIRST_GRANT + 3);
const GRANT_UDP_LISTEN: Cap = Cap(slots::FIRST_GRANT + 4);
const GRANT_LOOPBACK: Cap = Cap(slots::FIRST_GRANT + 5);

fn sock_v4(ip: u32, port: u16) -> tcp_proto::SockAddr {
    tcp_proto::SockAddr { v6: false, hi: u64::from(ip) << 32, lo: 0, port }
}

fn sock_v6(hi: u64, lo: u64, port: u16) -> tcp_proto::SockAddr {
    tcp_proto::SockAddr { v6: true, hi, lo, port }
}

fn loopback_v4(port: u16) -> tcp_proto::SockAddr {
    sock_v4(0x7f00_0001, port)
}

fn loopback_v6(port: u16) -> tcp_proto::SockAddr {
    sock_v6(0, 1, port)
}

fn verify_loopback_tcp_and_udp(cap: Cap) -> Result<(), &'static str> {
    let clock = silica_rt::clock();
    // 1. IPv4 (127.0.0.1) and IPv6 (::1) TCP loopback listen/connect/conn_state/keepalive/data.
    let mut tcp = Tcp::new(cap, 20).map_err(|e| why(e, "Tcp::new failed"))?;
    for bind in [loopback_v4(0), loopback_v6(0)] {
        let (lid, bound) = tcp.listen_v2(bind).map_err(|e| why(e, "loopback listen_v2 failed"))?;
        if bound.port == 0 {
            return Err("loopback listen_v2 returned port 0");
        }
        let mut client = tcp.connect_v2(bound.clone()).map_err(|e| why(e, "loopback connect_v2 failed"))?;
        let deadline = clock.now() + 3 * SECOND;
        // The stack says when the connection is made: its program waits for
        // that without writing to it. (Bit 0 is the listener's.)
        while tcp.wait(Some(deadline)) & !1 == 0 {
            if clock.now() >= deadline {
                return Err("a connection was made and its program was not told");
            }
        }
        let mut server = loop {
            if let Some(s) = tcp.accept(lid).map_err(|e| why(e, "loopback accept failed"))? {
                break s;
            }
            if clock.now() >= deadline {
                return Err("loopback accept timed out");
            }
            tcp.wait(Some(clock.now() + 20_000_000));
        };
        // Verify conn_state reports established + real addresses, and set_options (keepalive) succeeds.
        let (est, loc, rem, err_r) = tcp.conn_state(&client).map_err(|e| why(e, "conn_state failed"))?;
        if !est || err_r != 0 || loc.port == 0 || rem.port != bound.port {
            return Err("loopback conn_state mismatch");
        }
        tcp.set_options(&client, tcp_proto::TcpOptions { nodelay: true, keepalive: true, keepidle_s: 30, keepintvl_s: 5, keepcnt: 3 })
            .map_err(|e| why(e, "set_options failed"))?;

        let msg = if bound.v6 { b"hello-ipv6-loopback" } else { b"hello-ipv4-loopback" };
        if client.write(msg).map_err(|e| why(e, "loopback tcp write failed"))? != msg.len() {
            return Err("loopback tcp short write");
        }
        let mut buf = [0u8; 64];
        let mut got = 0usize;
        while got < msg.len() {
            match server.read(&mut buf[got..]) {
                Ok(TcpRead::Bytes(n)) => got += n,
                Ok(TcpRead::Empty) => {
                    if clock.now() >= deadline {
                        return Err("loopback tcp read timed out");
                    }
                    if server.sleep_read() {
                        tcp.wait(Some(clock.now() + 20_000_000));
                    }
                }
                other => {
                    println!("netcheck: unexpected loopback tcp read: {other:?}");
                    return Err("loopback tcp read failed");
                }
            }
        }
        if &buf[..got] != msg {
            return Err("loopback tcp payload mismatch");
        }
        tcp.close(client).map_err(|e| why(e, "close loopback client failed"))?;
        tcp.close(server).map_err(|e| why(e, "close loopback server failed"))?;
        tcp.unlisten(lid).map_err(|e| why(e, "unlisten loopback failed"))?;
    }

    // 2. IPv4 (127.0.0.1) and IPv6 (::1) UDP holder-paid ring loopback.
    for bind in [loopback_v4(0), loopback_v6(0)] {
        let mut rx = UdpSocket::open_v2(cap, bind.clone(), DEFAULT_RING_BITS).map_err(|e| why(e, "loopback udp rx open failed"))?;
        let mut tx = UdpSocket::open_v2(cap, bind.clone(), DEFAULT_RING_BITS).map_err(|e| why(e, "loopback udp tx open failed"))?;
        let dst = rx.bound_addr();
        let payload = if dst.v6 { b"udp-v6-ring" } else { b"udp-v4-ring" };
        tx.send_to_ring(dst.clone(), payload).map_err(|e| why(e, "udp send_to_ring failed"))?;
        let _ = rx.wait(Some(clock.now() + 2 * SECOND));
        let mut rbuf = [0u8; 64];
        let (n, from) = rx.recv_from_v2(&mut rbuf).map_err(|e| why(e, "udp recv_from_v2 failed"))?;
        if &rbuf[..n] != payload || from.v6 != dst.v6 || from.port != tx.local_port() {
            return Err("loopback udp ring payload or peer mismatch");
        }
        tx.close().map_err(|e| why(e, "close loopback udp tx failed"))?;
        rx.close().map_err(|e| why(e, "close loopback udp rx failed"))?;
    }

    // 3. Offline local `localhost` dual-stack DNS resolution (`127.0.0.1` + `::1`).
    let mut resolver = DnsResolver::open(cap).map_err(|e| why(e, "open_dns on loopback grant failed"))?;
    let res = resolver
        .resolve_v2("localhost", QueryKind::Both, Some(clock.now() + 2 * SECOND))
        .map_err(|e| why(e, "localhost dual-stack resolve failed"))?;
    let mut has_v4 = false;
    let mut has_v6 = false;
    for ip in res.addrs() {
        if !ip.v6 && ip.hi == (0x7f00_0001u64 << 32) {
            has_v4 = true;
        }
        if ip.v6 && ip.hi == 0 && ip.lo == 1 {
            has_v6 = true;
        }
    }
    if !has_v4 || !has_v6 {
        return Err("localhost QueryKind::Both did not return both 127.0.0.1 and ::1");
    }
    Ok(())
}

fn check_offline_loopback() -> Result<(), &'static str> {
    let mut observer = tcp_proto::Client::<Channel, Handle>::from(Channel::new(GRANT_OBSERVE));
    let st = observer.inspect_v2().map_err(|e| why(e, "offline inspect_v2 failed"))?;
    if st.status.ipv4 != 0 || st.status.ipv6_ll_hi != 0 {
        return Err("offline_loopback expects no NIC lease");
    }
    verify_loopback_tcp_and_udp(GRANT_LOOPBACK)?;
    println!("TEST offline_loopback PASS");
    Ok(())
}

fn check_udp_dns() -> Result<(), &'static str> {
    let clock = silica_rt::clock();
    let note = Object::new(ObjectType::Notification, 0).map_err(|e| why(e, "no notification"))?;

    // Wait for netd to acquire a DHCP lease (up to 20 s).
    let mut observer = tcp_proto::Client::<Channel, Handle>::from(Channel::new(GRANT_OBSERVE));
    let deadline = clock.now() + 20 * SECOND;
    let local_ip = loop {
        let st = observer.inspect().map_err(|e| why(e, "inspect failed"))?;
        if st.ipv4 != 0 {
            break st.ipv4;
        }
        if clock.now() >= deadline {
            return Err("netd has no IPv4 lease after 20 s");
        }
        let _ = sys::recv(note.cap(), Wait::Until(clock.now() + 100_000_000));
    };
    println!("netcheck: udp_dns: netd lease {:#010x}", local_ip);

    // 1. Attack: calling open_udp / open_dns without udp/dns scope must fail NotGranted.
    if UdpSocket::open(GRANT_OBSERVE, 0).err() != Some(net_udp::Failure::Open(tcp_proto::Error::NotGranted)) {
        return Err("open_udp without udp scope was not refused NotGranted");
    }
    if DnsResolver::open(GRANT_OBSERVE).err() != Some(net_dns::Failure::Open(tcp_proto::Error::NotGranted)) {
        return Err("open_dns without dns scope was not refused NotGranted");
    }
    println!("TEST udp_dns.scope_denied PASS");

    // 2. Attack: binding an ungranted UDP port must fail NotGranted; granted port succeeds once.
    if UdpSocket::open(GRANT_UDP_DNS, 8080).err() != Some(net_udp::Failure::Open(tcp_proto::Error::NotGranted)) {
        return Err("open_udp on ungranted port 8080 was not refused NotGranted");
    }
    if UdpSocket::open(GRANT_UDP_LISTEN, 55334).err() != Some(net_udp::Failure::Open(tcp_proto::Error::NotGranted)) {
        return Err("open_udp on ungranted port 55334 was not refused NotGranted");
    }
    let mut rx_sock = UdpSocket::open(GRANT_UDP_LISTEN, 55333).map_err(|e| why(e, "open_udp on granted port 55333 failed"))?;
    if rx_sock.local_port() != 55333 {
        return Err("open_udp returned wrong local port");
    }
    if UdpSocket::open(GRANT_UDP_LISTEN, 55333).err() != Some(net_udp::Failure::Open(tcp_proto::Error::InUse)) {
        return Err("duplicate open_udp on port 55333 was not refused InUse");
    }
    println!("TEST udp_dns.port_scope PASS");

    // 3. Attack: UDP peer-port connect scope, payload limit, and bad argument checks.
    let target_local = net_udp::Endpoint { address: local_ip, port: 55333 };
    if rx_sock.send_to(target_local.clone(), b"no-connect") != Err(net_udp::Failure::Refused(net_udp::Error::NotGranted)) {
        return Err("UDP send_to without connect scope was not refused NotGranted");
    }
    let mut restricted = UdpSocket::open(GRANT_UDP_CONN53, 0).map_err(|e| why(e, "open_udp connect=53 failed"))?;
    if restricted.send_to(target_local.clone(), b"wrong-port") != Err(net_udp::Failure::Refused(net_udp::Error::NotGranted)) {
        return Err("UDP send_to to port 55333 with connect=53 was not refused NotGranted");
    }
    let port53 = net_udp::Endpoint { address: local_ip, port: 53 };
    let oversized = [0xAAu8; net_udp::MAX_DATAGRAM + 1];
    if restricted.send_to(port53, &oversized) != Err(net_udp::Failure::Refused(net_udp::Error::TooLarge)) {
        return Err("oversized UDP datagram was not refused TooLarge");
    }
    if restricted.send_to(net_udp::Endpoint { address: 0, port: 53 }, b"zero")
        != Err(net_udp::Failure::Refused(net_udp::Error::BadArgument))
    {
        return Err("zero peer address was not refused BadArgument");
    }
    restricted.close().map_err(|e| why(e, "close restricted udp socket failed"))?;
    println!("TEST udp_dns.send_scope PASS");

    // 4. Attack: minted DNS capability cannot invoke TCP methods (connect / open_udp).
    let mut resolver = DnsResolver::open(GRANT_UDP_DNS).map_err(|e| why(e, "open_dns failed"))?;
    let mut forged_tcp = tcp_proto::Client::<Channel, Handle>::from(Channel::new(resolver.cap()));
    let wake_slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
    sys::cap_derive(slots::SPACE, wake_slot, note.cap(), Rights::WRITE, 1).map_err(|_| "cap_derive failed")?;
    let wake = Handle::new(Cap(wake_slot));
    if !matches!(forged_tcp.connect(tcp_proto::Endpoint { address: local_ip, port: 80 }, 0, 12, wake), Err(CallError::Transport(_))) {
        return Err("DNS capability was able to invoke Tcp::connect");
    }
    let wake_slot2 = silica_rt::ipc::free_slot().ok_or("no free slot")?;
    sys::cap_derive(slots::SPACE, wake_slot2, note.cap(), Rights::WRITE, 1).map_err(|_| "cap_derive failed")?;
    let wake2 = Handle::new(Cap(wake_slot2));
    if !matches!(forged_tcp.open_udp(0, wake2), Err(CallError::Transport(_))) {
        return Err("DNS capability was able to invoke Tcp::open_udp");
    }
    println!("TEST udp_dns.dns_isolation PASS");

    // 5. Functional: UDP loopback round-trip + ready notification + clean close.
    let mut buf = [0u8; 64];
    if rx_sock.recv_from(&mut buf) != Err(net_udp::Failure::Refused(net_udp::Error::WouldBlock)) {
        return Err("empty UDP recv_from did not return WouldBlock");
    }
    let ep = rx_sock.local_endpoint().map_err(|e| why(e, "local_endpoint failed"))?;
    if ep.address != local_ip || ep.port != 55333 {
        return Err("local_endpoint mismatch");
    }
    let mut tx_sock = UdpSocket::open(GRANT_UDP_DNS, 0).map_err(|e| why(e, "open_udp ephemeral failed"))?;
    let msg = b"silica-udp-ok";
    let sent = tx_sock.send_to(target_local, msg).map_err(|e| why(e, "UDP send_to failed"))?;
    if sent != msg.len() {
        return Err("UDP send_to short write");
    }
    let _ = rx_sock.wait(Some(clock.now() + 2 * SECOND));
    let (n, peer) = rx_sock.recv_from(&mut buf).map_err(|e| why(e, "UDP recv_from failed"))?;
    if &buf[..n] != msg || peer.address != local_ip || peer.port != tx_sock.local_port() {
        return Err("UDP received payload or peer mismatch");
    }
    tx_sock.close().map_err(|e| why(e, "close tx_sock failed"))?;
    rx_sock.close().map_err(|e| why(e, "close rx_sock failed"))?;
    println!("TEST udp_dns.udp_roundtrip PASS");

    // 6. Functional: DNS hostname validation, cancel, per-caller quota, and live query.
    for bad in ["", "bad..host", "-leading.example", "trailing-.example", "bad_char.example"] {
        if resolver.query(bad) != Err(net_dns::Failure::Refused(net_dns::Error::InvalidName)) {
            return Err("invalid DNS hostname was not refused InvalidName");
        }
    }
    // Per-caller quota: 64 concurrent queries succeed, 65th returns NoRoom, cancel frees slots.
    let mut ids = [0u32; 64];
    for slot in &mut ids {
        *slot = resolver.query("quota.invalid").map_err(|e| why(e, "dns query within quota failed"))?;
    }
    if resolver.query("over-quota.invalid") != Err(net_dns::Failure::Refused(net_dns::Error::NoRoom)) {
        return Err("65th concurrent DNS query was not refused NoRoom");
    }
    for id in ids {
        resolver.cancel(id).map_err(|e| why(e, "dns cancel failed"))?;
        if resolver.poll(id) != Err(net_dns::Failure::Refused(net_dns::Error::NoSuch)) {
            return Err("polling cancelled DNS query did not return NoSuch");
        }
    }
    // Live query against QEMU user-net DNS server (10.0.2.3:53).
    match resolver.resolve("example.com", Some(clock.now() + 4 * SECOND)) {
        Ok(res) if !res.addrs().is_empty() => {
            println!("netcheck: udp_dns: resolved example.com -> {} addr(s), ttl={}s", res.addrs().len(), res.ttl_s);
        }
        Err(net_dns::Failure::Refused(net_dns::Error::NotFound | net_dns::Error::ServerFailure | net_dns::Error::TimedOut)) => {
            // Acceptable in offline/airgapped QEMU sandboxes with no upstream DNS.
            println!("netcheck: udp_dns: DNS server unreachable/offline (bounded timeout/error handled cleanly)");
        }
        other => {
            println!("netcheck: udp_dns: unexpected DNS result: {other:?}");
            return Err("unexpected DNS query outcome");
        }
    }
    println!("TEST udp_dns.dns_resolver PASS");

    // 7. Attack: UDP starvation / DoS (>16 sockets across callers & hostile RX ring flood).
    {
        let mut socks = Vec::new();
        for i in 0..20usize {
            let g = if i % 2 == 0 { GRANT_UDP_DNS } else { GRANT_LOOPBACK };
            let s =
                UdpSocket::open_v2(g, loopback_v4(0), DEFAULT_RING_BITS).map_err(|e| why(e, "open >16 holder-paid UDP sockets failed"))?;
            socks.push(s);
        }
        let victim_addr = socks[0].bound_addr();
        let peer_addr = socks[19].bound_addr();
        let flood = [0x5Au8; 1024];
        // Flood victim's holder-paid ring past capacity without reading it.
        for _ in 0..64 {
            let _ = socks[1].send_to_ring(victim_addr.clone(), &flood);
        }
        // Unrelated socket pair must remain completely unaffected and unstarved.
        socks[18].send_to_ring(peer_addr.clone(), b"unstarved").map_err(|e| why(e, "unstarved send failed"))?;
        let _ = socks[19].wait(Some(clock.now() + 2 * SECOND));
        let mut rbuf = [0u8; 32];
        let (n, _) = socks[19].recv_from_v2(&mut rbuf).map_err(|e| why(e, "unstarved recv failed"))?;
        if &rbuf[..n] != b"unstarved" {
            return Err("UDP flood starved unrelated socket");
        }
        for s in socks {
            s.close().map_err(|e| why(e, "close holder-paid UDP socket failed"))?;
        }
    }
    println!("TEST udp_dns.udp_starvation PASS");

    // 8. Attack: `net:loopback-listen` must refuse wildcard/LAN binds and allow IPv4+IPv6 loopback.
    {
        let mut lb_tcp = Tcp::new(GRANT_LOOPBACK, 20).map_err(|e| why(e, "lb Tcp::new failed"))?;
        for forbidden in [sock_v4(0, 9999), sock_v4(local_ip, 9999), sock_v6(0, 0, 9999)] {
            if lb_tcp.listen_v2(forbidden).err() != Some(net_tcp::Failure::Refused(tcp_proto::Error::NotGranted)) {
                return Err("loopback-listen was able to bind non-loopback TCP address");
            }
        }
        for forbidden in [sock_v4(0, 9999), sock_v6(0, 0, 9999)] {
            if UdpSocket::open_v2(GRANT_LOOPBACK, forbidden, DEFAULT_RING_BITS).err()
                != Some(net_udp::Failure::Open(tcp_proto::Error::NotGranted))
            {
                return Err("loopback-listen was able to bind non-loopback UDP port");
            }
        }
        drop(lb_tcp);
        verify_loopback_tcp_and_udp(GRANT_LOOPBACK)?;
    }
    println!("TEST udp_dns.loopback_scope PASS");

    // 9. Attack: `Tcp::delegate` scope escalation refusal + live O(1) `CapRevoke` teardown.
    {
        let mut delegator = tcp_proto::Client::<Channel, Handle>::from(Channel::new(GRANT_LOOPBACK));
        let watch_gate = Object::new(ObjectType::Notification, 0).map_err(|e| why(e, "watch_gate alloc failed"))?;
        let parent_slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
        sys::cap_derive(slots::SPACE, parent_slot, watch_gate.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0), 0)
            .map_err(|_| "derive parent watch failed")?;
        let watch_parent = Handle::new(Cap(parent_slot));
        let mk_watch = || -> Result<Handle, &'static str> {
            let slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
            sys::cap_derive(slots::SPACE, slot, watch_parent.cap(), Rights::WRITE, 1).map_err(|_| "derive watch failed")?;
            Ok(Handle::new(Cap(slot)))
        };
        // Escalation attempt: GRANT_LOOPBACK does not hold TCP_CONTROL.
        if !matches!(delegator.delegate(scope::TCP_CONTROL, mk_watch()?), Err(CallError::Error(tcp_proto::Error::NotGranted))) {
            return Err("delegate allowed scope escalation to TCP_CONTROL");
        }
        // Legitimate attenuated delegation.
        let sub_scopes = scope::TCP_LOOPBACK_LISTEN | scope::TCP_UDP | scope::TCP_CONNECT;
        let sub = delegator.delegate(sub_scopes, mk_watch()?).map_err(|e| why(e, "delegate failed"))?.net;
        let mut sub_tcp = Tcp::new(sub.cap(), 20).map_err(|e| why(e, "delegated Tcp::new failed"))?;
        let (_lid, bound_tcp) = sub_tcp.listen_v2(loopback_v4(0)).map_err(|e| why(e, "delegated listen_v2 failed"))?;
        let sub_udp =
            UdpSocket::open_v2(sub.cap(), loopback_v4(0), DEFAULT_RING_BITS).map_err(|e| why(e, "delegated open_udp_v2 failed"))?;
        let bound_udp_port = sub_udp.local_port();
        let before = observer.inspect_v2().map_err(|e| why(e, "inspect_v2 before revoke failed"))?.status;
        if before.listeners == 0 || before.udp_sockets == 0 {
            return Err("delegated resources not visible in inspect_v2");
        }
        // Live CapRevoke of watch_parent MUST tear down delegated TCP listener + UDP socket immediately!
        watch_parent.revoke().map_err(|_| "watch_parent.revoke failed")?;
        let wait_until = clock.now() + 2 * SECOND;
        loop {
            let after = observer.inspect_v2().map_err(|e| why(e, "inspect_v2 after revoke failed"))?.status;
            if after.listeners < before.listeners && after.udp_sockets < before.udp_sockets {
                break;
            }
            if clock.now() >= wait_until {
                return Err("live CapRevoke did not tear down delegated TCP/UDP resources");
            }
            let _ = sys::recv(note.cap(), Wait::Until(clock.now() + 10_000_000));
        }
        // Freed loopback ports must be immediately reusable by another caller!
        let reuse_udp = UdpSocket::open_v2(GRANT_LOOPBACK, loopback_v4(bound_udp_port), DEFAULT_RING_BITS)
            .map_err(|e| why(e, "revoked UDP port was not freed for reuse"))?;
        reuse_udp.close().map_err(|e| why(e, "close reuse_udp failed"))?;
        let mut reuse_tcp = Tcp::new(GRANT_LOOPBACK, 20).map_err(|e| why(e, "reuse Tcp::new failed"))?;
        let (rlid, _) = reuse_tcp.listen_v2(bound_tcp).map_err(|e| why(e, "revoked TCP port was not freed for reuse"))?;
        reuse_tcp.unlisten(rlid).map_err(|e| why(e, "unlisten reuse_tcp failed"))?;
        drop(sub_udp);
        drop(sub_tcp);
        drop(sub);
    }
    println!("TEST udp_dns.live_revoke PASS");

    // Attack: a delegated client, as an application is, delegates to another, as
    // it does to a program it starts. When the first is taken away, so is the
    // second, and neither may do anything more.
    {
        let watch = || {
            let object = OwnedObject::new(ObjectType::Notification, 0).map_err(|e| why(e, "watch alloc failed"))?;
            let slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
            sys::cap_derive(slots::SPACE, slot, object.cap(), Rights::READ, 0).map_err(|_| "derive watch failed")?;
            Ok::<_, &'static str>((object, Handle::new(Cap(slot))))
        };
        let delegated = |from: Cap, watch: Handle| {
            let mut stack = tcp_proto::Client::<Channel, Handle>::from(Channel::new(from));
            stack.delegate(scope::TCP_LOOPBACK_LISTEN, watch).map(|r| r.net).map_err(|e| why(e, "delegate failed"))
        };
        let (first_watch, seen) = watch()?;
        let first = delegated(GRANT_LOOPBACK, seen)?;
        let (_second_watch, seen) = watch()?;
        let second = delegated(first.cap(), seen)?;
        let listens = |cap: Cap| {
            let mut tcp = Tcp::new(cap, 20).ok()?;
            let bound = tcp.listen_v2(loopback_v4(0)).ok()?.1;
            Some((tcp, bound))
        };
        let (_tcp, bound) = listens(second.cap()).ok_or("a delegate's delegate cannot listen")?;
        drop(first_watch);
        let until = clock.now() + 2 * SECOND;
        let mut other = Tcp::new(GRANT_LOOPBACK, 20).map_err(|e| why(e, "Tcp::new failed"))?;
        while other.listen_v2(bound.clone()).is_err() {
            if clock.now() >= until {
                return Err("what a client delegated outlived it");
            }
            let _ = sys::recv(note.cap(), Wait::Until(clock.now() + 10_000_000));
        }
        if listens(first.cap()).is_some() || listens(second.cap()).is_some() {
            return Err("a client whose delegation is over still listens");
        }
    }
    println!("TEST udp_dns.delegates_go PASS");

    // 10. IPv6 stack check: link-local `fe80::` configured automatically on NIC attach.
    {
        let st = observer.inspect_v2().map_err(|e| why(e, "inspect_v2 failed"))?.status;
        if (st.ipv6_ll_hi >> 54) != 0x3fa || st.ipv6_ll_lo == 0 {
            return Err("netd inspect_v2 missing valid fe80:: IPv6 link-local address");
        }
    }
    println!("TEST udp_dns.ipv6_stack PASS");
    Ok(())
}

/// The internet checksum of `bytes` in `m` from `at`.
fn checksum(m: &Mmio, at: usize, len: usize) -> u16 {
    let mut sum = 0u32;
    for i in (0..len).step_by(2) {
        let hi = m.read8(at + i) as u32;
        let lo = if i + 1 < len { m.read8(at + i + 1) as u32 } else { 0 };
        sum += hi << 8 | lo;
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

struct Check {
    nic: Interface,
    m: Mmio,
    mac: [u8; 6],
    sent: u64,
}

impl Check {
    fn put(&self, at: usize, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            self.m.write8(at + i, *b);
        }
    }

    fn get(&self, at: usize, n: usize) -> Vec<u8> {
        (0..n).map(|i| self.m.read8(at + i)).collect()
    }

    fn offer(&mut self, tag: u64) -> Result<(), &'static str> {
        let r = Request {
            op: Op::Receive,
            memory: 0,
            offset: (tag as u32 - 1) * BUFFER,
            length: BUFFER,
            tag,
            offload: silica_net::Offload::NONE,
        };
        self.nic.submit(&r).map_err(|e| why(e, "cannot offer a receive buffer"))
    }

    /// Send the `len` bytes built at `OUT` (the driver is told as
    /// `receive` waits).
    fn send(&mut self, len: u32) -> Result<(), &'static str> {
        self.sent += 1;
        let r = Request {
            op: Op::Transmit,
            memory: 0,
            offset: OUT,
            length: len.max(60),
            tag: SENT + self.sent,
            offload: silica_net::Offload::NONE,
        };
        self.nic.submit(&r).map_err(|e| why(e, "cannot send"))?;
        Ok(())
    }

    /// Wait for a received frame `wanted` accepts (it is given the frame's
    /// offset and length), offering every buffer again; until `deadline`.
    fn receive(&mut self, deadline: u64, wanted: &mut dyn FnMut(&Check, usize, usize) -> bool) -> Result<(), &'static str> {
        loop {
            // What was sent and offered goes to the driver as this waits.
            let c: Completion = self.nic.kick_wait(Some(deadline)).map_err(|e| why(e, "nothing arrived in time"))?;
            if c.tag == LINK || c.tag >= SENT {
                if let Err(e) = c.result {
                    return Err(why(e, "a frame could not be sent"));
                }
                continue;
            }
            let n = c.result.map_err(|e| why(e, "a receive failed"))? as usize;
            let at = (c.tag as usize - 1) * BUFFER as usize;
            let ok = wanted(self, at, n);
            self.offer(c.tag)?;
            if ok {
                return Ok(());
            }
        }
    }
}

fn check(mut nic: Interface, driver: &str) -> Result<(), &'static str> {
    let pass = |name: &str| println!("TEST {driver}.{name} PASS");
    let info = nic.info().map_err(|e| why(e, "no info"))?;
    let a = info.address.to_le_bytes();
    let mac = [a[0], a[1], a[2], a[3], a[4], a[5]];
    println!("netcheck: MTU {}, link {}", info.mtu, if info.link_up { "up" } else { "down" });
    if info.receive_bytes > BUFFER {
        println!("netcheck: the interface needs receive buffers of {} bytes, more than {BUFFER}", info.receive_bytes);
        return Err("the interface needs larger receive buffers");
    }
    if silica_rt::option("link") == Some("cycle") {
        println!("netcheck: ready for link down");
        for up in [false, true] {
            let deadline = silica_rt::clock().now() + 5 * SECOND;
            let event = nic.kick_wait(Some(deadline)).map_err(|e| why(e, "link change timed out"))?;
            if event.tag != LINK || event.result != Ok(u32::from(up)) {
                return Err("unexpected link change");
            }
            if nic.info().map_err(|e| why(e, "cannot read changed link state"))?.link_up != up {
                return Err("interface info disagrees with the link change");
            }
            println!("netcheck: confirmed link {}", if up { "up" } else { "down" });
        }
        pass("link_cycle");
    }
    let memory = Memory::new(16).map_err(|e| why(e, "no memory"))?;
    nic.add_memory(0, &memory, true).map_err(|e| why(e, "cannot register memory with the driver"))?;
    // In the same boot as the checks below (they need the same image): a
    // full queue while the link changes, then the interface goes on as ever.
    if silica_rt::option("crowd").is_some() {
        crowd(&mut nic, memory.shared(), mac)?;
    }
    let mut c = Check { nic, m: memory.shared(), mac, sent: 0 };
    for tag in 1..=BUFFERS {
        c.offer(tag)?;
    }
    c.nic.kick();
    let o = OUT as usize;

    // ARP: who has the gateway's address? The answer names its Ethernet address.
    c.put(o, &[0xFF; 6]);
    c.put(o + 6, &c.mac);
    c.put(o + 12, &[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    c.put(o + 22, &c.mac);
    c.put(o + 28, &ME);
    c.put(o + 32, &[0; 6]);
    c.put(o + 38, &GATEWAY);
    c.put(o + 42, &[0; 18]);
    c.send(42)?;
    let mut gateway = [0u8; 6];
    let answered = c.receive(silica_rt::clock().now() + 2 * SECOND, &mut |c, at, n| {
        let f = c.get(at, n.min(42));
        let reply = n >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2] && f[28..32] == GATEWAY && f[0..6] == c.mac;
        if reply {
            gateway.copy_from_slice(&f[22..28]);
        }
        reply
    });
    if answered.is_err() {
        // Not the user-mode network (a tap): no gateway, no ARP or ping.
        println!("netcheck: no gateway answers on this network");
        return bench(&mut c, driver);
    }
    println!(
        "netcheck: the gateway is at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        gateway[0], gateway[1], gateway[2], gateway[3], gateway[4], gateway[5]
    );
    pass("arp");

    // Ping the gateway: ICMP echo requests, each answered with its own
    // sequence number.
    let clock = silica_rt::clock();
    let mut times = Vec::new();
    for seq in 0..200u16 {
        c.put(o, &gateway);
        c.put(o + 6, &c.mac);
        c.put(o + 12, &[0x08, 0x00]);
        // IPv4: 20 bytes of header, then 8 of ICMP and 32 of payload.
        c.put(o + 14, &[0x45, 0, 0, 60, (seq >> 8) as u8, seq as u8, 0, 0, 64, 1, 0, 0]);
        c.put(o + 26, &ME);
        c.put(o + 30, &GATEWAY);
        let sum = checksum(&c.m, o + 14, 20);
        c.put(o + 24, &sum.to_be_bytes());
        c.put(o + 34, &[8, 0, 0, 0, 0x51, 0x1C, (seq >> 8) as u8, seq as u8]);
        for i in 0..32 {
            c.m.write8(o + 42 + i, i as u8);
        }
        let sum = checksum(&c.m, o + 34, 40);
        c.put(o + 36, &sum.to_be_bytes());
        let t = clock.now();
        c.send(74)?;
        c.receive(clock.now() + 5 * SECOND, &mut |c, at, n| {
            let f = c.get(at, n.min(74));
            n >= 74
                && f[12..14] == [0x08, 0x00]
                && f[23] == 1
                && f[26..30] == GATEWAY
                && f[34] == 0
                && f[38..40] == [0x51, 0x1C]
                && f[40..42] == [(seq >> 8) as u8, seq as u8]
                && (0..32).all(|i| f[42 + i] == i as u8)
        })?;
        times.push(clock.now() - t);
    }
    pass("ping");
    if silica_rt::option("unplug").is_some() {
        unplug(&mut c, gateway)?;
        pass("unplug");
    }
    times.sort_unstable();
    println!("BENCH {driver}_ping_user_mode {} ns", times[times.len() / 2]);
    bench(&mut c, driver)
}

/// `netcheck.unplug`: the cable pulled during traffic. It says it is ready
/// (the harness takes the link down), sends eight frames while the link is
/// down, and waits longer than the driver's transmit limit: every one must
/// be answered (sent or dropped) and the driver must carry on, not end as a
/// device that died (the 2026-11-25 drivers review: an 82574 holds
/// transmits while its link is down, and its driver timed them out and gave
/// the device up, so every cable pull restarted it). Then it says so (the
/// harness brings the link back) and the gateway must answer an ARP again.
fn unplug(c: &mut Check, gateway: [u8; 6]) -> Result<(), &'static str> {
    let clock = silica_rt::clock();
    let o = OUT as usize;
    println!("netcheck: ready for unplug");
    loop {
        let e = c.nic.kick_wait(Some(clock.now() + 5 * SECOND)).map_err(|e| why(e, "the link never went down"))?;
        if e.tag == LINK && e.result == Ok(0) {
            break;
        }
    }
    let first = c.sent + 1;
    for _ in 0..8 {
        c.put(o, &[0xFF; 6]);
        c.put(o + 6, &c.mac);
        c.put(o + 12, &[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        c.put(o + 22, &c.mac);
        c.put(o + 28, &ME);
        c.put(o + 32, &[0; 6]);
        c.put(o + 38, &GATEWAY);
        c.put(o + 42, &[0; 18]);
        c.send(42)?;
    }
    c.nic.kick();
    // Longer than the driver's transmit limit (1 s while a fault is armed,
    // 5 s otherwise).
    let until = clock.now() + 6 * SECOND;
    let mut answered = 0;
    while clock.now() < until {
        match c.nic.kick_wait(Some(until)) {
            Ok(x) if x.tag >= SENT + first && x.tag < SENT + first + 8 => answered += 1,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    println!("netcheck: unplugged: {answered} of 8 transmits answered while the link was down");
    if answered != 8 {
        return Err("transmits while the link was down were never answered");
    }
    println!("netcheck: ready for link up");
    loop {
        let e = c.nic.kick_wait(Some(clock.now() + 5 * SECOND)).map_err(|e| why(e, "the link never came back"))?;
        if e.tag == LINK && e.result == Ok(1) {
            break;
        }
    }
    c.put(o, &[0xFF; 6]);
    c.put(o + 6, &c.mac);
    c.put(o + 12, &[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    c.put(o + 22, &c.mac);
    c.put(o + 28, &ME);
    c.put(o + 32, &[0; 6]);
    c.put(o + 38, &GATEWAY);
    c.put(o + 42, &[0; 18]);
    c.send(42)?;
    c.receive(clock.now() + 3 * SECOND, &mut |c, at, n| {
        let f = c.get(at, n.min(42));
        n >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2] && f[22..28] == gateway
    })
}

/// The benchmarks, where the host's echo answers.
fn bench(c: &mut Check, driver: &str) -> Result<(), &'static str> {
    let o = OUT as usize;
    let clock = silica_rt::clock();
    // virtio-net's are the gated `net_*`; another driver's are named after it.
    let prefix = if driver == "virtio-net" { "net" } else { driver };
    // Pre-fill the constant 14-byte Ethernet header once; only the 4-byte
    // sequence number at offset 14 changes per probe.
    c.put(o, &[0xFF; 6]);
    c.put(o + 6, &c.mac);
    c.put(o + 12, &ECHO);
    let mac0 = u32::from_le_bytes([c.mac[0], c.mac[1], c.mac[2], c.mac[3]]);
    let mac1 = u16::from_le_bytes([c.mac[4], c.mac[5]]);
    let echo_ty = u16::from_le_bytes(ECHO);
    let echo = |c: &mut Check, seq: u32| -> Result<(), &'static str> {
        c.m.write16(o + 14, seq as u16);
        c.m.write16(o + 16, (seq >> 16) as u16);
        c.send(60)
    };
    let back = |seq: u32| {
        let lo = seq as u16;
        let hi = (seq >> 16) as u16;
        move |c: &Check, at: usize, n: usize| -> bool {
            n >= 18
                && c.m.read16(at + 14) == lo
                && c.m.read16(at + 16) == hi
                && c.m.read16(at + 12) == echo_ty
                && c.m.read32(at) == mac0
                && c.m.read16(at + 4) == mac1
        }
    };
    echo(c, 0)?;
    if c.receive(clock.now() + SECOND / 4, &mut back(0)).is_err() {
        println!("netcheck: no benchmark echo on this network");
        return Ok(());
    }
    let mut times = Vec::with_capacity(20_000);
    // When each measured round trip started, for where the slow ones fall.
    let mut starts = Vec::with_capacity(20_000);
    for seq in 1..=22_000u32 {
        let t = clock.now();
        echo(c, seq)?;
        c.receive(t + SECOND, &mut back(seq))?;
        if seq > 2000 {
            times.push(clock.now() - t);
            starts.push(t);
        }
    }
    let samples = times.clone();
    times.sort_unstable();
    let at = |q: usize| times[(times.len() * q / 1000).min(times.len() - 1)];
    println!("BENCH {prefix}_rtt {} ns", times[times.len() / 2]);
    println!("BENCH {prefix}_rtt_p99 {} ns", times[times.len() * 99 / 100]);
    // The tail's shape (not gated): how many round trips were more than a
    // microsecond slower than the median, and how far apart they started,
    // which says whether something periodic makes them.
    let slow_at = times[times.len() / 2] + 1000;
    let slow: Vec<u64> = samples.iter().zip(&starts).filter(|(t, _)| **t > slow_at).map(|(_, s)| *s).collect();
    let mut gaps: Vec<u64> = slow.windows(2).map(|w| w[1] - w[0]).collect();
    gaps.sort_unstable();
    let gap = |q: usize| gaps.get(gaps.len() * q / 100).map_or(0, |g| g / 1000);
    println!(
        "netcheck: {prefix} round trips: p90 {} p99 {} p99.9 {} max {} ns; {} of {} slower than the median by 1 us, {} us apart (p10 {} p50 {} p90 {})",
        at(900),
        at(990),
        at(999),
        times[times.len() - 1],
        slow.len(),
        times.len(),
        gap(50),
        gap(10),
        gap(50),
        gap(90)
    );

    // Transmit: the same 1514-byte frame, 128 in flight, for a second.
    c.put(o, &[0xFF; 6]);
    c.put(o + 6, &c.mac);
    c.put(o + 12, &SINK);
    let (mut sent, mut done) = (0u64, 0u64);
    let start = clock.now();
    let end = start + SECOND;
    let mut now = start;
    while now < end || done < sent {
        while sent - done < 128 && now < end {
            sent += 1;
            let r = Request {
                op: Op::Transmit,
                memory: 0,
                offset: OUT,
                length: 1514,
                tag: SENT + c.sent + sent,
                offload: silica_net::Offload::NONE,
            };
            c.nic.submit(&r).map_err(|e| why(e, "cannot send"))?;
        }
        let mut got = c.nic.kick_wait(Some(end + SECOND)).map_err(|e| why(e, "a frame was not sent in time"))?;
        loop {
            if got.tag > SENT + c.sent {
                got.result.map_err(|e| why(e, "a frame could not be sent"))?;
                done += 1;
            } else if got.tag <= BUFFERS {
                c.offer(got.tag)?;
            }
            match c.nic.take_ready().map_err(|e| why(e, "a frame was not sent in time"))? {
                Some(next) => got = next,
                None => break,
            }
        }
        now = clock.now();
    }
    let ns = clock.now() - start;
    println!("BENCH {prefix}_tx {} frames/s", done * SECOND / ns.max(1));
    Ok(())
}

/// `netcheck.crowd`: a client at full queue depth while the link changes.
/// It says it is ready (the harness takes the link down: the driver tells
/// the client), submits as many transmits as the queue holds, and does not
/// look at its completions for a second (the harness brings the link back
/// up meanwhile): every one of them must then be there. Before (the
/// 2026-11-24 audit), the link's news was a record in the completion ring,
/// which holds as many records as requests can be in flight: it took the
/// place of the last transmit's completion, which was dropped, and the
/// client waited for it for ever.
fn crowd(nic: &mut Interface, m: Mmio, mac: [u8; 6]) -> Result<(), &'static str> {
    // A broadcast frame of a type nobody answers.
    let o = OUT as usize;
    for (i, b) in [[0xFF; 6], mac].concat().iter().chain(SINK.iter()).enumerate() {
        m.write8(o + i, *b);
    }
    println!("netcheck: crowd: ready for the link to change");
    let pause = |ns: u64| {
        let until = silica_rt::clock().now() + ns;
        while silica_rt::clock().now() < until {
            silica_rt::sys::yield_now();
        }
    };
    // The link goes down meanwhile, with nothing in flight.
    pause(SECOND);
    let depth = silica_queue::QUEUE as u64;
    for n in 0..depth {
        let r = Request { op: Op::Transmit, memory: 0, offset: OUT, length: 60, tag: SENT + n, offload: silica_net::Offload::NONE };
        nic.submit(&r).map_err(|e| why(e, "cannot send"))?;
    }
    nic.kick();
    println!("netcheck: crowd: {depth} transmits in flight");
    // The device completes them, and the link comes back up, while the
    // client does not look.
    pause(SECOND);
    let (mut sent, mut links) = (0u64, 0u64);
    let deadline = silica_rt::clock().now() + 5 * SECOND;
    while sent < depth {
        match nic.wait(Some(deadline)) {
            Ok(c) if c.tag == LINK => links += 1,
            Ok(c) if (SENT..SENT + depth).contains(&c.tag) => {
                c.result.map_err(|e| why(e, "a frame could not be sent"))?;
                sent += 1;
            }
            Ok(_) => return Err("a completion of a request never made"),
            Err(_) => {
                println!("netcheck: crowd: {sent} of {depth} transmits completed, {links} link changes heard");
                return Err("a completion was lost while the link changed at full queue depth");
            }
        }
    }
    // The link's news, after its completions: its latest state, up.
    let deadline = silica_rt::clock().now() + 2 * SECOND;
    while nic.info().map_err(|e| why(e, "cannot read the link"))?.link_up && links == 0 {
        match nic.wait(Some(deadline)) {
            Ok(c) if c.tag == LINK => links += 1,
            _ => break,
        }
    }
    println!("netcheck: crowd: {sent} of {depth} transmits completed, {links} link changes heard");
    if links == 0 {
        return Err("the link's changes were never told");
    }
    println!("TEST crowd PASS");
    Ok(())
}
