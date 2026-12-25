//! The network stack, first slice: it takes the machine's network interface
//! (waiting for one to have a driver, without waking until one does), gets
//! it an IPv4 address by DHCP and keeps it (renewing, rebinding, starting
//! over when it is lost), answers ARP for that address and pings to it,
//! and checks once bound that the router answers a ping.
//!
//! Frames arrive in buffers the device writes. Each is copied once into the
//! stack's own memory and parsed there (`silica_inet`): the device, which a
//! driver the stack does not trust controls, may go on writing the buffer,
//! and reading it in place twice could see two different packets. What is
//! malformed or not for this host is dropped and counted by reason.
//!
//! It sets the wall clock from up to three time servers named by the lease.
//! A test image can select a server with `netd.ntp=<address>[:<port>]`.
//! It asks when bound and then every 64 s doubling to 1,024 s. An answer is
//! taken only from the server asked, to the port asked from, echoing the
//! question's random number. A step past 1,000 s waits for a second answer
//! that agrees, from another server where one is known: where only one is,
//! that guards against a wrong answer, not against the server (or anyone on
//! the path to it) answering both; authenticated time (NTS) is owed.
//!
//! It provides TCP to programs (`silica.net.Tcp`, the `tcp` module), in the
//! same thread and the same wait as its interface: one notification, the
//! interface's bits below `tcp::GONE`, then the kernel's notice that a
//! program using TCP ended, the device manager's word that an interface
//! gained or lost its driver ([`DEVICES_CHANGED`]), then the programs' bits.
//!
//! What it does not do yet (spec/SPEC.md section 7, M4): UDP for programs,
//! IPv6, more than one interface, reassembly; a program's call made before
//! the machine has an interface is answered once it has one.

#![no_std]
#![no_main]

use silica_idl_rt::CapList;
use silica_inet::config::Settings;
use silica_inet::dhcp_client::{self, Client, Event, Lease, To};
use silica_inet::neighbours::{NEIGHBOURS, Neighbours};
use silica_inet::{IpAddr, Ipv4, Ipv6, Mac, Malformed, arp, dhcp, dhcpv6, ether, icmp, icmpv6, ipv4, ipv6, ndp, ntp, udp};
use silica_net::client::Interface;
use silica_net::{Completion, LINK, Op, Request};
use silica_protocols::device::manager;
use silica_protocols::net::{dns as dns_proto, tcp as proto, udp as udp_proto};
use silica_protocols::scope;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::Events;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{self, Memory, Object};
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

mod tcp;
mod udp_dns;

const SECOND: u64 = 1_000_000_000;
/// The endpoint it provides `silica.net.Tcp` on: its first grant; the
/// device manager: its second.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 1);
/// The owner's `net.config` (`files=`): an empty slot when the image has none.
const CONFIG: Cap = Cap(slots::FIRST_GRANT + 2);
/// Receive buffers kept offered (tags 1 to `BUFFERS`), each `BUFFER` bytes
/// from the start of the memory; then `SLOTS` transmit buffers.
const BUFFERS: u64 = 16;
const BUFFER: usize = 2048;
const SLOTS: usize = 8;
/// Transmit tags: `SENT + slot`, then `SENT + SLOTS + burst`.
const SENT: u64 = 1 << 32;
/// Transmit buffers for TCP segments the interface cuts (its segmentation
/// offload): `BURSTS` of `BURST` bytes in memory 1, registered only with an
/// interface that cuts. A frame of 64 KiB holds 45 segments of 1448 bytes.
const BURSTS: usize = 4;
const BURST: usize = 1 << 16;
/// Packets waiting for their next hop's address: one for each hop asked
/// about at once (a newer one for the same hop replaces it).
const HELD: usize = 4;
/// How long an address is asked for before what waits for it is dropped.
const RESOLVE_WAIT: u64 = 3 * SECOND;

fn main(info: &'static ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: netd: {e}");
            1
        }
    }
}

/// A copy of `cap` in a free slot of this program, with `rights` and
/// `badge`, to hand to another program in a call.
fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, &'static str> {
    let slot = free_slot().ok_or("no free capability slot")?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, badge).is_err() {
        release_slot(slot);
        return Err("cannot lend a capability");
    }
    Ok(Handle::new(Cap(slot)))
}

/// The bit of the stack's notification the device manager signals when a
/// network interface gains or loses its driver (its `watch`): how the stack
/// hears that the driver of the interface it uses is back, and that there
/// is an interface at all. Between `tcp::GONE` and the programs' bits.
const DEVICES_CHANGED: u64 = 1 << 9;

fn run(start: &ProcessInfo) -> Result<core::convert::Infallible, &'static str> {
    // Options that do not parse stop the stack, rather than have it guess.
    let (settings, said) = settings()?;
    // One notification for everything, for as long as the stack runs: the
    // interface's bits, the device manager's, then the programs' (`tcp`).
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
    devices
        .watch(manager::Class::Network, lend(note.cap(), Rights::WRITE, DEVICES_CHANGED)?)
        .map_err(|_| "the device manager does not answer")?;
    let keep = mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
    let config = keep.as_ref().and_then(kept_config).unwrap_or_else(|| config_from_settings(&settings));
    let left = (start.grants > 3).then(|| Cap(slots::FIRST_GRANT + start.grants - 1));
    let clock = mem::peer(slots::TIME, 12, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
    let now = silica_rt::clock().now();
    let mut s = Stack {
        nic: None,
        id: 0,
        devices,
        note: note.cap(),
        said,
        left,
        said_no_nic: false,
        _memory: None,
        m: None,
        mac: Mac::ZERO,
        free: 0,
        _burst_memory: None,
        bursts: None,
        bursts_free: 0,
        rx_checksum_offload: false,
        dhcp: None,
        lease: None,
        ipv6: ndp::Ipv6State::new(Mac::ZERO, now),
        neighbors6: ndp::NeighborCache::new(),
        held6: [const { None }; HELD],
        held6_mask: 0,
        dhcpv6_xid: [
            (silica_rt::random::u64() & 0xFF) as u8,
            ((silica_rt::random::u64() >> 8) & 0xFF) as u8,
            ((silica_rt::random::u64() >> 16) & 0xFF) as u8,
        ],
        dhcpv6_sent: false,
        dhcpv6_next: 0,
        config,
        keep,
        neighbours: Neighbours::new(),
        defended: 0,
        held: [const { None }; HELD],
        held_mask: 0,
        ip_id: (silica_rt::random::u64() & 0xFFFF) as u16,
        rx_buf: silica_rt::alloc::vec![0u8; BUFFER],
        out: [0; BUFFER],
        probe: None,
        dropped: Dropped::default(),
        tcp: Some(tcp::Tcp::new(note.cap(), 1500, None, false, 0, 0)),
        udp_dns: udp_dns::UdpDns::new(note.cap()),
        delegations: Delegations::new(ENDPOINT, note.cap()),
        resets: Vec::new(),
        resets_until: 0,
        resets_next: 0,
        resets_from: None,
        time: TimeClient::new(clock, now, settings.ntp),
        caller: 0,
        more: true,
    };
    s.try_attach_nic();
    silica_rt::ipc::serve_events(ENDPOINT, note.cap(), &mut s)
}

/// The ports the time-server client asks from: a random one of these for
/// each question, so that an answer must reach the one it was asked from.
const TIME_PORTS: core::ops::Range<u16> = 50_000..60_000;

/// The time-server client's state (SNTP to the servers it knows, one at a
/// time).
struct TimeClient {
    /// The time page, writable (this service `sets_time`); none: no clock
    /// to set, and no question asked.
    page: Option<Mmio>,
    /// The server the boot options name (`ntp=<address>[:<port>]`).
    configured: Option<(Ipv4, u16)>,
    /// The question in flight: the random number it carried as its
    /// transmit timestamp, its time (ns since 1970 by this clock), and
    /// the port it was asked from, and the server asked (`server_key`).
    asked: Option<(u64, u64, u16, (Ipv4, u16))>,
    /// When to ask next, questions sent since the last answer, seconds
    /// between answers, and whether the clock was set: by the firmware, by
    /// this instance, or by one before it (the time page says which), for
    /// what is said of a step (the step limit holds whether or not).
    next: u64,
    tries: u32,
    poll: u64,
    set: bool,
    /// Steps past the limit, taken only when answers agree.
    steps: ntp::Steps,
}

impl TimeClient {
    /// `configured`: the time server the settings name (`ntp=`), if any.
    fn new(page: Option<Mmio>, now: u64, configured: Option<(Ipv4, u16)>) -> TimeClient {
        let set = page.as_ref().is_some_and(|p| silica_rt::time::read(p).1 != silica_rt::time::Source::None);
        TimeClient { page, configured, asked: None, next: now, tries: 0, poll: 64, set, steps: ntp::Steps::new() }
    }

    /// The servers that may be asked: the configured one, else the lease's
    /// (up to three), and how many there are.
    fn servers(&self, lease: Option<&Lease>) -> ([(Ipv4, u16); 3], usize) {
        let mut out = [(Ipv4::UNSPECIFIED, 0); 3];
        if let Some(c) = self.configured {
            out[0] = c;
            return (out, 1);
        }
        let mut n = 0;
        for a in lease.map_or(&[][..], |l| &l.ntp[..]).iter().filter(|a| **a != Ipv4::UNSPECIFIED) {
            out[n] = (*a, ntp::PORT);
            n += 1;
        }
        (out, n)
    }

    /// The server to ask: the first, or, while a step waits to be
    /// confirmed, another than the one that asked for it, where there is
    /// one (`ntp::Steps`).
    fn server(&self, lease: Option<&Lease>) -> Option<(Ipv4, u16)> {
        let (list, n) = self.servers(lease);
        let list = &list[..n];
        let waiting = self.steps.waiting_on();
        list.iter().find(|s| n > 1 && waiting.is_some_and(|w| w != server_key(**s))).or(list.first()).copied()
    }
}

/// The mark of a lease in the page kept across restarts.
const KEPT_LEASE: u64 = 0x4553_4145_4c5f_4454; // "TD_LEASE"
/// The mark of a persisted `NetConfig` at bytes 88..112 of the keep page.
const KEPT_CONFIG: u64 = 0x4746_435f_4454_3031;

fn kept_config(k: &Mmio) -> Option<proto::NetConfig> {
    if k.read64(88) != KEPT_CONFIG {
        return None;
    }
    let w1 = k.read64(96);
    let w2 = k.read64(104);
    let cfg = proto::NetConfig {
        dhcp: ((w1 >> 40) & 1) != 0,
        ipv4: w1 as u32,
        prefix: (w1 >> 32) as u8,
        router: w2 as u32,
        dns: (w2 >> 32) as u32,
    };
    validate_net_config(&cfg).ok().map(|()| cfg)
}

fn save_config(keep: Option<Mmio>, cfg: &proto::NetConfig) {
    let Some(k) = keep else { return };
    k.write64(88, 0);
    k.write64(96, u64::from(cfg.ipv4) | (u64::from(cfg.prefix) << 32) | (u64::from(cfg.dhcp) << 40));
    k.write64(104, u64::from(cfg.router) | (u64::from(cfg.dns) << 32));
    k.write64(88, KEPT_CONFIG);
}

fn config_from_settings(settings: &Settings) -> proto::NetConfig {
    match settings.lease {
        Some(l) => proto::NetConfig {
            dhcp: false,
            ipv4: l.address.to_u32(),
            prefix: l.prefix,
            router: l.router.map_or(0, Ipv4::to_u32),
            dns: l.dns[0].to_u32(),
        },
        None => proto::NetConfig { dhcp: true, ipv4: 0, prefix: 0, router: 0, dns: 0 },
    }
}

fn validate_net_config(cfg: &proto::NetConfig) -> Result<(), proto::Error> {
    if cfg.dhcp {
        return Ok(());
    }
    if cfg.ipv4 == 0 || cfg.prefix == 0 || cfg.prefix > 32 {
        return Err(proto::Error::BadArgument);
    }
    Ok(())
}

fn lease_from_config(cfg: &proto::NetConfig) -> Option<Lease> {
    if cfg.dhcp {
        return None;
    }
    Some(Lease {
        address: Ipv4::from_u32(cfg.ipv4),
        prefix: cfg.prefix,
        router: (cfg.router != 0).then(|| Ipv4::from_u32(cfg.router)),
        dns: [if cfg.dns != 0 { Ipv4::from_u32(cfg.dns) } else { Ipv4::UNSPECIFIED }, Ipv4::UNSPECIFIED, Ipv4::UNSPECIFIED],
        ntp: [Ipv4::UNSPECIFIED; 3],
        server: Ipv4::UNSPECIFIED,
        seconds: u32::MAX,
        renew_at: u64::MAX,
        rebind_at: u64::MAX,
        expires_at: u64::MAX,
    })
}

/// A client `silica.net.Tcp::delegate` made: an identity of its own, for as
/// long as whoever asked for it holds the object behind `watch`.
struct DelegatedClient {
    owner: u64,
    /// The stack's endpoint. Every capability the client is given derives
    /// from this one, so they all go with it, wherever they were passed to.
    door: Handle,
    /// The client that asked for it, and the first delegated client above it
    /// (itself, when a program of the system's asked).
    by: u64,
    root: u64,
    watch: tcp::Watched,
}

/// The delegated clients, each after the one that made it. One ends when its
/// watched object does, and with it every client it made: what an
/// application passed on is no more its programs' than it is its own.
struct Delegations {
    endpoint: Cap,
    note: Cap,
    next_id: u32,
    clients: Vec<DelegatedClient>,
}

/// How many clients there may be, how many of them the delegated ones may
/// have made, and how many may come from one application. No application, nor
/// a few together, can leave the system without a client to give the next.
const DELEGATED: usize = 256;
const DELEGATED_AGAIN: usize = 192;
const DELEGATED_BY_ONE: usize = 48;

impl Delegations {
    fn new(endpoint: Cap, note: Cap) -> Self {
        Self { endpoint, note, next_id: 1, clients: Vec::new() }
    }

    fn client(&self, badge: u64) -> Option<&DelegatedClient> {
        let owner = tcp::owner_id(badge);
        self.clients.iter().find(|c| c.owner == owner)
    }

    /// `badge` as the stack is to see it: with no scope at all when it is
    /// that of a delegated client that has ended, whose last calls were
    /// waiting here as its capabilities went.
    fn admitted(&self, badge: u64) -> u64 {
        if !tcp::is_delegated(badge) || self.client(badge).is_some() { badge } else { badge & !(scope::of(u64::MAX) << scope::SHIFT) }
    }

    /// A capability to the stack for the client behind `caller`, with `badge`.
    fn give(&self, caller: u64, rights: Rights, badge: u64) -> Result<Handle, proto::Error> {
        match self.client(caller) {
            Some(client) => lend(client.door.cap(), rights, badge).map_err(|_| proto::Error::NoRoom),
            None => Ok(Handle::mint(self.endpoint, rights, badge)),
        }
    }

    fn delegate(&mut self, caller_badge: u64, requested_scopes: u64, watch: Handle) -> Result<proto::DelegateReply<Handle>, proto::Error> {
        let held = scope::of(caller_badge);
        // Fail closed if caller requests any scope bit it does not hold, or tries to mint a port scope.
        if requested_scopes == 0 || (requested_scopes & !held) != 0 {
            return Err(proto::Error::NotGranted);
        }
        // Reject forging specific port scopes via bit manipulation unless caller already holds the exact port bits.
        if scope::tcp_port(requested_scopes << scope::SHIFT).is_some()
            && scope::tcp_port(requested_scopes << scope::SHIFT) != scope::tcp_port(caller_badge)
        {
            return Err(proto::Error::NotGranted);
        }
        let by = tcp::owner_id(caller_badge);
        let above = self.client(by).map(|c| c.root);
        if let Some(root) = above {
            let again = self.clients.iter().filter(|c| c.root != c.owner).count();
            let of_one = self.clients.iter().filter(|c| c.root == root && c.owner != root).count();
            if again >= DELEGATED_AGAIN || of_one >= DELEGATED_BY_ONE {
                return Err(proto::Error::NoRoom);
            }
        }
        if self.clients.len() >= DELEGATED {
            return Err(proto::Error::NoRoom);
        }
        let owner = loop {
            let owner = tcp::DELEGATED_ID_BIT | u64::from(self.next_id);
            self.next_id = self.next_id.wrapping_add(1);
            if self.client(owner).is_none() {
                break owner;
            }
        };
        let watch = tcp::Watched::new(watch, self.note)?;
        let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
        let door = lend(self.endpoint, rights, 0).map_err(|_| proto::Error::NoRoom)?;
        let net = lend(door.cap(), rights, owner | (requested_scopes << scope::SHIFT)).map_err(|_| proto::Error::NoRoom)?;
        self.clients.push(DelegatedClient { owner, door, by, root: above.unwrap_or(owner), watch });
        Ok(proto::DelegateReply { net })
    }

    fn reap_revoked(&mut self, mut tcp: Option<&mut tcp::Tcp>, udp_dns: &mut udp_dns::UdpDns) {
        let mut dead = Vec::new();
        self.clients.retain(|c| {
            let lives = c.watch.is_alive() && !dead.contains(&c.by);
            if !lives {
                dead.push(c.owner);
            }
            lives
        });
        for owner in dead {
            if let Some(t) = tcp.as_mut() {
                t.forget(owner);
            }
            udp_dns.forget_owner(owner);
        }
    }
}

/// The stack's settings (`silica_inet::config`): the owner's `net.config`,
/// provisioned for this machine in the boot archive and given as a file
/// (`files=`), when it has one; else, on a test image, the boot command
/// line's `netd.<key>=` words (a machine's service manager gives a service
/// none: the unsigned line is not the owner's). Nothing: DHCP and the
/// lease's time servers. `Err` for settings that do not parse, which stops
/// the stack rather than guess. Also says where they came from.
fn settings() -> Result<(Settings, &'static str), &'static str> {
    if let Some(info) = sys::inspect_slot(slots::SPACE, CONFIG.0).ok().flatten() {
        let region = silica_rt::mem::peer(CONFIG, info.bits, Rights::READ).map_err(|_| "net.config cannot be read")?;
        let mut bytes = silica_rt::alloc::vec![0u8; region.len()];
        region.read_bytes(0, &mut bytes);
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        let text = core::str::from_utf8(&bytes[..end]).map_err(|_| "net.config is not text")?;
        return Ok((silica_inet::config::parse(text)?, "net.config says"));
    }
    let mut words = String::new();
    for key in ["address", "router", "dns", "ntp"] {
        if let Some(v) = silica_rt::option(key) {
            words.push_str(key);
            words.push('=');
            words.push_str(v);
            words.push(' ');
        }
    }
    Ok((silica_inet::config::parse(&words)?, "the boot options say"))
}

/// The lease an earlier instance kept in `k`, if there is one, for the
/// interface `mac`.
fn kept_lease(k: &Mmio, mac: Mac) -> Option<Lease> {
    if k.read64(0) != KEPT_LEASE {
        return None;
    }
    let m = k.read64(8).to_le_bytes();
    if m[..6] != mac.0 {
        return None;
    }
    let lo = |w: u64| Ipv4::from_u32(w as u32);
    let hi = |w: u64| Ipv4::from_u32((w >> 32) as u32);
    let (a, r, d, e) = (k.read64(16), k.read64(24), k.read64(32), k.read64(40));
    let prefix = (a >> 32) as u8;
    if prefix > 32 {
        return None;
    }
    Some(Lease {
        address: lo(a),
        prefix,
        router: ((a >> 40) & 1 != 0).then(|| lo(r)),
        dns: [lo(d), hi(d), lo(e)],
        ntp: [if (k.read64(72) >> 32) & 1 != 0 { lo(k.read64(72)) } else { Ipv4::UNSPECIFIED }, lo(k.read64(80)), hi(k.read64(80))],
        server: hi(r),
        seconds: (e >> 32) as u32,
        renew_at: k.read64(48),
        rebind_at: k.read64(56),
        expires_at: k.read64(64),
    })
}

/// A packet waiting for its next hop's Ethernet address.
struct Held {
    hop: Ipv4,
    since: u64,
    asked: u64,
    len: usize,
    packet: [u8; BUFFER],
}

/// An IPv6 packet waiting for NDP neighbor resolution.
struct Held6 {
    hop: Ipv6,
    since: u64,
    asked: u64,
    len: usize,
    packet: [u8; BUFFER],
}

/// Frames dropped, by why.
#[derive(Default)]
struct Dropped {
    malformed: [u64; 5],
    not_ours: u64,
    unresolved: u64,
    no_slot: u64,
}

impl Dropped {
    fn malformed(&mut self, m: Malformed) {
        self.malformed[m as usize] += 1;
    }
}

/// The ping to the router once bound: its sequence number and when it left.
struct Probe {
    router: Ipv4,
    sent: u64,
    until: u64,
}

struct Stack {
    nic: Option<Interface>,
    /// The interface's identity, and the device manager to ask about it.
    id: u32,
    devices: manager::Client<Channel, Handle>,
    note: Cap,
    said: &'static str,
    left: Option<Cap>,
    said_no_nic: bool,
    _memory: Option<Memory>,
    m: Option<Mmio>,
    mac: Mac,
    /// Free transmit slots, a bit each.
    free: u32,
    /// The burst buffers (memory 1) and which are free, with an interface
    /// that cuts TCP segments.
    _burst_memory: Option<Memory>,
    bursts: Option<Mmio>,
    bursts_free: u32,
    /// Whether the attached NIC advertises [`silica_net::OFFLOAD_RX_CHECKSUM`]
    /// and sets valid RX checksum flags in receive completion values.
    rx_checksum_offload: bool,
    dhcp: Option<Client>,
    lease: Option<Lease>,
    ipv6: ndp::Ipv6State,
    neighbors6: ndp::NeighborCache,
    held6: [Option<Held6>; HELD],
    held6_mask: u16,
    dhcpv6_xid: [u8; 3],
    dhcpv6_sent: bool,
    dhcpv6_next: u64,
    config: proto::NetConfig,
    /// The page kept across restarts (`slots::KEEP`), the lease in it.
    keep: Option<Mmio>,
    /// Who is where on the link, and the questions in flight.
    neighbours: Neighbours<NEIGHBOURS>,
    /// When another host was last told this address is ours (a conflict).
    defended: u64,
    held: [Option<Held>; HELD],
    held_mask: u16,
    ip_id: u16,
    /// Scratch buffer for received frames copied out of shared DMA memory.
    rx_buf: Vec<u8>,
    /// The frame being built.
    out: [u8; BUFFER],
    probe: Option<Probe>,
    dropped: Dropped,
    /// TCP; out of its place only while it sends through the stack.
    tcp: Option<tcp::Tcp>,
    /// Capability-scoped UDP sockets and async DNS resolver.
    udp_dns: udp_dns::UdpDns,
    /// The clients made by `silica.net.Tcp::delegate`.
    delegations: Delegations,
    /// The badge of the call being answered.
    caller: u64,
    /// The last stack's connections whose peers have not yet said they no
    /// longer hold them (`send_resets`).
    resets: Vec<tcp::Kept>,
    /// When those still unanswered are given up (their peers, or their
    /// hops, never answered); set when the first is asked.
    resets_until: u64,
    /// When they are asked again.
    resets_next: u64,
    /// The address those connections were on, when another program's
    /// page says so: they are reset only from that address.
    resets_from: Option<Ipv4>,
    time: TimeClient,
    /// Work is left (a completion there, segments with no transmit slot):
    /// look again at once rather than wait.
    more: bool,
}

impl Stack {
    fn try_attach_nic(&mut self) {
        if self.nic.is_some() {
            return;
        }
        let Ok(listed) = self.devices.list(manager::Class::Network, 0) else { return };
        let Some(d) = listed.devices.iter().next() else {
            if !self.said_no_nic {
                println!("netd: no network interface yet; serving loopback/inspect/config while waiting for one");
                self.said_no_nic = true;
            }
            return;
        };
        let id = d.id;
        println!("netd: interface {id:#x}, driven by {}", d.driver);
        let mut nic = match Interface::open_on(DEVICES, id, self.note, 0) {
            Ok(n) => n,
            Err(e) => {
                let why = match e {
                    silica_net::client::Error::Refused(silica_queue::Refused::Busy) => "another program has it",
                    silica_net::client::Error::Gone => "its driver ended",
                    _ => "it cannot be opened (its driver does not keep to the protocol)",
                };
                println!("netd: interface {id:#x}: {why}; waiting for its driver to change");
                return;
            }
        };
        nic.provider_changed();
        let Ok(info) = nic.info() else {
            println!("netd: interface {id:#x}: the interface says nothing about itself");
            return;
        };
        let a = info.address.to_le_bytes();
        let mac = Mac([a[0], a[1], a[2], a[3], a[4], a[5]]);
        println!("netd: {mac}, MTU {}, link {}", info.mtu, if info.link_up { "up" } else { "down" });
        if info.receive_bytes as usize > BUFFER {
            println!("netd: the interface needs receive buffers of {} bytes; netd's are {BUFFER}", info.receive_bytes);
            return;
        }
        let Ok(memory) = Memory::new(16) else { return };
        if nic.add_memory(0, &memory, true).is_err() {
            return;
        }
        let checksum_offload = info.offloads & silica_net::OFFLOAD_CHECKSUM != 0;
        let rx_checksum_offload = info.offloads & silica_net::OFFLOAD_RX_CHECKSUM != 0;
        let cuts = checksum_offload && info.offloads & silica_net::OFFLOAD_TCP4_SEGMENT != 0 && info.segment_bytes as usize >= 2 * BUFFER;
        let cuts_v6 =
            checksum_offload && info.offloads & silica_net::OFFLOAD_TCP6_SEGMENT != 0 && info.segment_bytes as usize >= 2 * BUFFER;
        let burst_memory = if cuts || cuts_v6 {
            let Ok(m) = Memory::new(BURST.trailing_zeros() as u8 + BURSTS.trailing_zeros() as u8) else { return };
            if nic.add_memory(1, &m, false).is_err() {
                return;
            }
            Some(m)
        } else {
            None
        };
        let most_payload = if cuts { (info.segment_bytes as usize).min(BURST) - ether::HEADER - ipv4::HEADER - 60 } else { 0 };
        let most_payload_v6 = if cuts_v6 { (info.segment_bytes as usize).min(BURST) - ether::HEADER - ipv6::HEADER - 60 } else { 0 };
        println!(
            "netd: offloads: tx-csum {}, rx-csum {}, tso4 {}, tso6 {}",
            if checksum_offload { "on" } else { "off" },
            if rx_checksum_offload { "on" } else { "off" },
            if cuts { "on" } else { "off" },
            if cuts_v6 { "on" } else { "off" }
        );
        let now = silica_rt::clock().now();
        let fixed = lease_from_config(&self.config);
        let kept = self.keep.as_ref().and_then(|k| kept_lease(k, mac));
        let dhcp = match (fixed, kept) {
            (Some(l), _) | (None, Some(l)) => Client::resume(mac, l, now),
            (None, None) => Client::new(mac, now),
        };
        let lease = dhcp.lease().copied();
        let records = self.keep.as_ref().and_then(|k| k.part(128, 4096 - 128));
        let resets = match (&self.keep, &records) {
            (Some(k), Some(r)) if k.read64(120) == tcp::RECORDS_MARK => tcp::kept_connections(r),
            (Some(k), Some(r)) => {
                tcp::clear_records(r);
                k.write64(120, tcp::RECORDS_MARK);
                Vec::new()
            }
            _ => Vec::new(),
        };
        let left = self.left.take().and_then(|c| mem::peer(c, 12, Rights::READ).ok());
        let (left_resets, resets_from) = match left.as_ref().and_then(|k| Some((k, k.part(128, 4096 - 128)?))) {
            Some((k, r)) if k.read64(120) == tcp::RECORDS_MARK => {
                (tcp::left_connections(&r), (k.read64(0) == KEPT_LEASE).then(|| Ipv4::from_u32(k.read64(16) as u32)))
            }
            _ => (Vec::new(), None),
        };
        if !left_resets.is_empty() {
            println!("netd: {} connections of the program before this one to reset", left_resets.len());
        }
        self.resets_from = if resets.is_empty() { resets_from } else { None };
        self.resets = if resets.is_empty() { left_resets } else { resets };
        if let Some(t) = self.tcp.as_mut() {
            t.set_offloads(info.mtu.min(1500) as u16, checksum_offload, most_payload as u32, most_payload_v6 as u32);
            t.set_records(records);
        }
        self.id = id;
        self.m = Some(memory.shared());
        self._memory = Some(memory);
        self.bursts = burst_memory.as_ref().map(|m| m.shared());
        self._burst_memory = burst_memory;
        self.rx_checksum_offload = rx_checksum_offload;
        self.mac = mac;
        self.free = u32::MAX >> (32 - SLOTS);
        self.bursts_free = (1 << BURSTS) - 1;
        self.dhcp = Some(dhcp);
        self.lease = lease;
        self.ipv6 = ndp::Ipv6State::new(mac, now);
        self.nic = Some(nic);
        for tag in 1..=BUFFERS {
            if self.offer(tag).is_err() {
                self.nic = None;
                return;
            }
        }
        if let Some(l) = lease {
            if fixed.is_some() {
                println!(
                    "netd: {}/{} as {}{}",
                    l.address,
                    l.prefix,
                    self.said,
                    l.router.map(|r| silica_rt::alloc::format!(", router {r}")).unwrap_or_default()
                );
            } else {
                println!(
                    "netd: {}/{} kept from before it started again; {} connections of the stack before it to reset",
                    l.address,
                    l.prefix,
                    self.resets.len()
                );
            }
            if let Some(r) = l.router {
                self.ping(now, r);
            }
        }
        self.more = true;
    }

    fn offer(&mut self, tag: u64) -> Result<(), &'static str> {
        let Some(nic) = self.nic.as_mut() else { return Ok(()) };
        let r = Request {
            op: Op::Receive,
            memory: 0,
            offset: (tag as usize - 1) as u32 * BUFFER as u32,
            length: BUFFER as u32,
            tag,
            offload: silica_net::Offload::NONE,
        };
        nic.submit(&r).map_err(|_| "cannot offer a receive buffer")
    }

    /// Send the `len` bytes built in `out`: copied into a free transmit
    /// slot, padded to the shortest frame. With every slot busy the frame
    /// is dropped and counted (the next one is sent when one completes).
    fn transmit(&mut self, len: usize) {
        let (Some(nic), Some(m)) = (self.nic.as_mut(), self.m.as_ref()) else { return };
        if self.free == 0 {
            self.dropped.no_slot += 1;
            return;
        }
        let slot = self.free.trailing_zeros() as usize;
        self.free &= !(1 << slot);
        let len = ether::pad(&mut self.out, len);
        let at = (BUFFERS as usize + slot) * BUFFER;
        m.write_bytes(at, &self.out[..len]);
        let r = Request {
            op: Op::Transmit,
            memory: 0,
            offset: at as u32,
            length: len as u32,
            tag: SENT + slot as u64,
            offload: silica_net::Offload::NONE,
        };
        if nic.submit(&r).is_err() {
            self.free |= 1 << slot;
            self.dropped.no_slot += 1;
        }
    }

    /// Everything there is to do now: timers, the interface's completions
    /// (frames in, transmit slots back), and TCP's connections. Then
    /// whether to look again before waiting.
    fn work(&mut self) {
        let now = silica_rt::clock().now();
        if self.nic.is_some() {
            if let Some(dhcp) = self.dhcp.as_mut()
                && now >= dhcp.deadline()
            {
                let step = dhcp.step(now, None, silica_rt::random::u64());
                self.dhcp_step(now, step);
            }
            self.timers(now);
        }
        let mut tcp = self.tcp.take().expect("TCP is in its place between turns");
        tcp.on_time(now);
        self.tcp = Some(tcp);
        if self.nic.is_some() {
            let mut rx = core::mem::take(&mut self.rx_buf);
            loop {
                let c: Completion = match self.nic.as_mut().unwrap().poll() {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(_) => {
                        println!("ERROR: netd: the interface failed");
                        silica_rt::exit(1);
                    }
                };
                if c.tag == LINK {
                    println!("netd: link {}", if c.result == Ok(1) { "up" } else { "down" });
                    continue;
                }
                if c.tag >= SENT {
                    let k = c.tag - SENT;
                    if k < SLOTS as u64 {
                        self.free |= 1 << k;
                    } else if k - (SLOTS as u64) < BURSTS as u64 {
                        self.bursts_free |= 1 << (k - SLOTS as u64);
                    }
                    continue;
                }
                if let Ok(val) = c.result {
                    let rx_flags = if self.rx_checksum_offload { val & !silica_net::RX_LEN_MASK } else { 0 };
                    let n = ((val & silica_net::RX_LEN_MASK) as usize).min(BUFFER);
                    if let Some(m) = self.m.as_ref() {
                        m.read_bytes((c.tag as usize - 1) * BUFFER, &mut rx[..n]);
                    }
                    if self.offer(c.tag).is_err() {
                        println!("ERROR: netd: the interface takes no more receive buffers");
                        silica_rt::exit(1);
                    }
                    self.receive(&rx[..n], rx_flags);
                } else if self.offer(c.tag).is_err() {
                    println!("ERROR: netd: the interface takes no more receive buffers");
                    silica_rt::exit(1);
                }
            }
            self.rx_buf = rx;
            self.send_resets(now);
            self.ask_time(now);
        }
        // Drain caller-lent holder-paid UDP TX rings (loopback works even offline).
        if self.udp_dns.has_udp_sockets() {
            let (ipv6_ll, ipv6_global) = if self.nic.is_some() { (Some(self.ipv6.link_local), self.ipv6.global) } else { (None, None) };
            let udp_tx = self.udp_dns.pump_udp_tx(self.lease.as_ref(), ipv6_ll, ipv6_global, 64);
            for d in udp_tx {
                self.dispatch_udp_tx(d.local, d.local_port, d.dst, d.dst_port, &d.data);
            }
            self.udp_dns.flush_udp_rx();
        }
        if self.nic.is_some() && self.udp_dns.has_dns_tcp_work() {
            let local_v4 = self.lease.map(|l| l.address);
            let local_v6 = self.ipv6.global.or(Some(self.ipv6.link_local));
            let mut ud = core::mem::replace(&mut self.udp_dns, udp_dns::UdpDns::new_empty(self.note));
            ud.pump_dns_tcp(now, local_v4, local_v6, self);
            self.udp_dns = ud;
        }
        let mut tcp = self.tcp.take().expect("TCP is in its place between turns");
        let blocked = tcp.pump(now, self);
        let asleep = tcp.sleep() && self.udp_dns.sleep_udp();
        self.tcp = Some(tcp);
        let nic_asleep = self.nic.as_mut().is_none_or(Interface::sleep);
        self.more = (blocked && tcp::Out::room(self)) || !asleep || !nic_asleep;
    }

    fn dispatch_udp_tx(&mut self, local: IpAddr, local_port: u16, dst: IpAddr, dst_port: u16, data: &[u8]) {
        let is_local = dst.is_loopback()
            || match dst {
                IpAddr::V4(v4) => self.lease.is_some_and(|l| l.address == v4),
                IpAddr::V6(v6) => self.nic.is_some() && self.ipv6.is_mine(v6),
            };
        if is_local {
            self.udp_dns.deliver_to_socket(local, local_port, dst, dst_port, data);
            self.udp_dns.flush_udp_rx();
        } else if self.nic.is_some() {
            match dst {
                IpAddr::V4(v4) => self.send_udp(v4, local_port, dst_port, data),
                IpAddr::V6(v6) => self.send_udp_v6(v6, local_port, dst_port, data),
            }
        }
    }

    /// The soonest of what waits for a time.
    fn deadline(&self) -> u64 {
        let mut d = u64::MAX;
        if let Some(t) = self.tcp.as_ref().and_then(|t| t.deadline()) {
            d = d.min(t);
        }
        d = d.min(self.udp_dns.deadline());
        if let Some(nic) = self.nic.as_ref() {
            if let Some(dhcp) = self.dhcp.as_ref() {
                d = d.min(dhcp.deadline());
            }
            if let Some(t6) = self.ipv6.deadline() {
                d = d.min(t6);
            }
            if self.dhcpv6_next != 0 {
                d = d.min(self.dhcpv6_next);
            }
            if self.held_mask != 0 {
                for h in self.held.iter().flatten() {
                    d = d.min(h.asked + SECOND).min(h.since + RESOLVE_WAIT);
                }
            }
            if self.held6_mask != 0 {
                for h in self.held6.iter().flatten() {
                    d = d.min(h.asked + SECOND).min(h.since + RESOLVE_WAIT);
                }
            }
            d = d.min(self.neighbours.refresh_at());
            if let Some(p) = &self.probe {
                d = d.min(p.until);
            }
            if !self.resets.is_empty() && self.lease.is_some() && self.resets_until != 0 {
                d = d.min(self.resets_until);
                // A transmit completion wakes us when a slot opens.
                if self.free != 0 {
                    d = d.min(self.resets_next);
                }
            }
            if self.time.server(self.lease.as_ref()).is_some() && self.time.page.is_some() {
                d = d.min(self.time.next);
            }
            if let Some(t) = nic.retry_at() {
                d = d.min(t);
            }
        }
        d
    }

    fn timers(&mut self, now: u64) {
        if self.held_mask != 0 {
            for k in 0..HELD {
                let Some(h) = &self.held[k] else { continue };
                if now >= h.since + RESOLVE_WAIT {
                    println!("netd: {} does not answer ARP; what was for it is dropped", h.hop);
                    self.held[k] = None;
                    self.held_mask &= !(1u16 << k);
                    self.dropped.unresolved += 1;
                } else if now >= h.asked + SECOND {
                    let hop = h.hop;
                    self.ask(hop);
                    if let Some(h) = self.held[k].as_mut() {
                        h.asked = now;
                    }
                }
            }
        }
        // Neighbours in use whose entries end soon: asked again, so what
        // is sent to them never waits for an answer.
        while let Some(ip) = self.neighbours.refresh(now) {
            self.arp_request(ip);
        }
        if let Some(p) = &self.probe
            && now >= p.until
        {
            println!("netd: the router {} does not answer a ping", p.router);
            self.probe = None;
        }
        // IPv6 SLAAC Router Solicitation, timers, NDP held packets, and DHCPv6.
        self.ipv6.tick(now);
        if self.ipv6.poll_rs(now) {
            self.send_rs();
        }
        if self.dhcpv6_next != 0 && now >= self.dhcpv6_next {
            self.dhcpv6_next = 0;
            self.send_dhcpv6_solicit();
        }
        if self.held6_mask != 0 {
            for k in 0..HELD {
                let Some(h) = &self.held6[k] else { continue };
                if now >= h.since + RESOLVE_WAIT {
                    self.held6[k] = None;
                    self.held6_mask &= !(1u16 << k);
                    self.dropped.unresolved += 1;
                } else if now >= h.asked + SECOND {
                    let hop = h.hop;
                    self.send_ns(hop);
                    if let Some(h) = self.held6[k].as_mut() {
                        h.asked = now;
                    }
                }
            }
        }
        let ipv6_dns = &self.ipv6.dns[..self.ipv6.dns_count];
        let mut resend_mask = self.udp_dns.on_time(now, self.lease.as_ref(), ipv6_dns);
        while resend_mask != 0 {
            let slot = resend_mask.trailing_zeros() as usize;
            resend_mask &= resend_mask - 1;
            self.send_dns_slot(slot);
        }
    }

    #[inline(never)]
    fn send_dns_slot(&mut self, slot: usize) {
        let mut wire = [0u8; silica_inet::dns::MAX_QUERY];
        let Some((server, local_port, q)) = self.udp_dns.dns_pending_target(slot) else { return };
        let len = q.len().min(wire.len());
        wire[..len].copy_from_slice(&q[..len]);
        match server {
            IpAddr::V4(v4) => self.send_udp(v4, local_port, silica_inet::dns::PORT, &wire[..len]),
            IpAddr::V6(v6) => self.send_udp_v6(v6, local_port, silica_inet::dns::PORT, &wire[..len]),
        }
    }

    fn dhcp_step(&mut self, now: u64, step: dhcp_client::Step) {
        match step.event {
            Some(Event::Bound(l)) => {
                // A new address (the old lease ended while the stack was not
                // running, or another was given): nothing on the old one lives.
                if self.lease.is_some_and(|old| old.address != l.address)
                    && let Some(tcp) = self.tcp.as_mut()
                {
                    tcp.address_gone();
                }
                let dns = l.dns.iter().filter(|d| **d != Ipv4::UNSPECIFIED);
                let mut servers = silica_rt::alloc::string::String::new();
                for d in dns {
                    use core::fmt::Write;
                    let _ = write!(servers, "{}{d}", if servers.is_empty() { "" } else { ", " });
                }
                let router = l.router.map(|r| silica_rt::alloc::format!("{r}")).unwrap_or_else(|| "none".into());
                let lease = if l.seconds == u32::MAX { "for ever".into() } else { silica_rt::alloc::format!("{} s", l.seconds) };
                println!("netd: {}/{} from DHCP server {}, router {router}, DNS {servers}, lease {lease}", l.address, l.prefix, l.server);
                let mut l = l;
                if self.config.dns != 0 {
                    l.dns[0] = Ipv4::from_u32(self.config.dns);
                }
                self.lease = Some(l);
                self.keep_lease();
                if let Some(r) = l.router {
                    self.ping(now, r);
                }
            }
            Some(Event::Renewed(mut l)) => {
                if self.config.dns != 0 {
                    l.dns[0] = Ipv4::from_u32(self.config.dns);
                }
                self.lease = Some(l);
                self.keep_lease();
            }
            Some(Event::Lost) => {
                if let Some(l) = self.lease.take() {
                    println!("netd: the lease of {} ended; its connections end, and the stack asks again", l.address);
                    if let Some(tcp) = self.tcp.as_mut() {
                        tcp.address_gone();
                    }
                    self.udp_dns.address_gone();
                }
                self.keep_lease();
            }
            None => {}
        }
        if let Some(m) = step.send {
            self.send_dhcp(m);
        }
    }

    /// The interface's driver is away and the device manager says the
    /// machine's interfaces changed. A driver being started again is
    /// waited for, for as long as the device manager takes: it signals
    /// again when there is one, and the connections wait as they do for a
    /// cable put back. If the device itself is gone and the machine has
    /// another interface, the stack starts again on that one. (Before, the
    /// stack looked every 50 us to 4 ms for 5 s and then ended, whatever
    /// the device manager knew.)
    fn interface_away(&mut self) {
        let Ok(listed) = self.devices.list(manager::Class::Network, 0) else { return };
        let mut others = listed.devices.iter().filter(|d| d.id != self.id);
        if listed.devices.iter().all(|d| d.id != self.id)
            && let Some(other) = others.next()
        {
            println!("netd: interface {:#x} is gone and {:#x} is there: starting again on it", self.id, other.id);
            silica_rt::exit(1);
        }
    }

    /// Reset the connections the last stack had (`tcp::kept_connections`),
    /// once the lease is held and each first hop's Ethernet address known.
    /// A peer still waiting for its SYN-ACK needs a reset acknowledging
    /// its SYN. One with data in flight may silently reject the recorded
    /// sequence number. `ResetRecovery` follows the reset with a probe:
    /// the peer answers with the byte it expects (and `Tcp::segment` then
    /// resets it at that number), or confirms closure with a reset of its
    /// own ([`Stack::reset_answered`]). Stop after `2 * RESOLVE_WAIT` if
    /// the network peer never answers.
    fn send_resets(&mut self, now: u64) {
        let Some(l) = self.lease else { return };
        if self.resets.is_empty() {
            return;
        }
        if let Some(from) = self.resets_from.take()
            && from != l.address
        {
            println!("netd: {} connections of the program before this one were on {from}, not {}: not reset", self.resets.len(), l.address);
            self.resets.clear();
            return;
        }
        let hop = |r: Ipv4| if l.address.same_subnet(r, l.prefix) { Some(r) } else { l.router };
        if self.resets_until == 0 {
            self.resets_until = now + 2 * RESOLVE_WAIT;
        }
        if now >= self.resets_until {
            println!(
                "netd: {} connections of the stack before it are not known to be reset: their peers did not answer",
                self.resets.len()
            );
            self.resets.clear();
            return;
        }
        if now < self.resets_next {
            return;
        }
        // Every peer whose next hop is known is asked; one whose hop is
        // not waits, its hop asked for (once while it is unanswered).
        let mut next = now.saturating_add(SECOND);
        let mut i = self.resets.len();
        while i > 0 {
            i -= 1;
            if self.free == 0 {
                next = now;
                break;
            }
            let k = &self.resets[i];
            if k.recovery.deadline() > now {
                next = next.min(k.recovery.deadline());
                continue;
            }
            if self.tcp.as_ref().is_some_and(|t| t.reused(l.address, k)) {
                self.resets.swap_remove(i);
                continue;
            }
            let Some(h) = hop(self.resets[i].remote) else {
                self.resets.swap_remove(i);
                continue;
            };
            if self.neighbour(h, now).is_none() {
                if !self.neighbours.asking(h) {
                    self.ask(h);
                }
                continue;
            }
            let remote = self.resets[i].remote;
            while self.free != 0 {
                let k = &mut self.resets[i];
                let Some(header) = k.recovery.poll(now, k.local_port, k.remote_port, k.sequence, k.acknowledges) else { break };
                let mut seg = [0u8; 64];
                if let Some(n) = silica_inet::tcp::build(&mut seg, l.address, remote, &header, &silica_inet::tcp::Options::default(), &[]) {
                    self.send_ip(remote, ipv4::TCP, &seg[..n]);
                }
            }
            next = next.min(self.resets[i].recovery.deadline());
        }
        self.resets_next = next;
    }

    /// A segment `s` from `remote` that no connection took: if it is the
    /// answer of a peer of the last stack's connections that it no longer
    /// holds one (a reset), that connection is done; when the last is, the
    /// stack says so.
    fn reset_answered(&mut self, remote: Ipv4, s: &silica_inet::tcp::Segment<'_>) {
        if self.resets.is_empty() || !s.has(silica_inet::tcp::RST) {
            return;
        }
        let h = &s.header;
        let before = self.resets.len();
        self.resets.retain(|k| !(k.remote == remote && k.remote_port == h.src_port && k.local_port == h.dst_port));
        if self.resets.len() < before && self.resets.is_empty() {
            println!("netd: the connections of the stack before it are reset");
        }
    }

    /// Ask the time server, when it is time to (and the clock is ours to set).
    fn ask_time(&mut self, now: u64) {
        let Some((server, port)) = self.time.server(self.lease.as_ref()) else { return };
        let Some(page) = self.time.page else { return };
        // Not before the address: a question sent without one goes nowhere
        // and used up one of the quick tries.
        if now < self.time.next || self.lease.is_none() {
            return;
        }
        // The question's time, by this clock (the firmware's, or none yet:
        // the offset is relative to whatever it says).
        let (offset, _) = silica_rt::time::read(&page);
        let t1 = offset.wrapping_add(now);
        // Not the clock (anyone can guess it) but a random number, and a
        // random port: an answer comes from whoever got the question.
        let r = silica_rt::random::u64();
        let nonce = r | 1 << 63;
        let from = TIME_PORTS.start + (r as u32 % TIME_PORTS.len() as u32) as u16;
        let mut q = [0u8; ntp::LEN];
        ntp::request(&mut q, nonce);
        self.time.asked = Some((nonce, t1, from, (server, port)));
        self.time.tries += 1;
        self.time.next = if self.time.tries < 3 { now + 2 * SECOND } else { now + self.time.poll * SECOND };
        if self.time.tries >= 3 {
            self.time.tries = 0;
        }
        self.send_udp(server, from, port, &q);
    }

    /// The time server answered: set the clock if it answers our question.
    fn time_answer(&mut self, now: u64, r: &ntp::Reply) {
        let Some(page) = self.time.page else { return };
        let Some((nonce, t1, _, asked_of)) = self.time.asked else { return };
        // Only the answer to the question in flight: a blind sender does
        // not know its number.
        if r.originate != nonce {
            return;
        }
        let (Some(t2), Some(t3)) = (ntp::to_unix_ns(r.receive), ntp::to_unix_ns(r.transmit)) else { return };
        self.time.asked = None;
        let (offset, _) = silica_rt::time::read(&page);
        let t4 = offset.wrapping_add(now);
        let alone = self.time.servers(self.lease.as_ref()).1 <= 1;
        let (shift, delay) = match self.time.steps.judge([t1, t2, t3, t4], now, server_key(asked_of), alone) {
            Ok(j) => j,
            Err(ntp::Refused::Impossible) => {
                println!("netd: a time server's answer gives times that cannot be; not believed");
                return;
            }
            Err(ntp::Refused::Slow(delay)) => {
                println!("netd: a time server's answer took {} ms; not believed", delay / 1_000_000);
                return;
            }
            Err(ntp::Refused::Step(shift)) => {
                println!("netd: a time server would move the clock by {} s; not believed", shift / SECOND as i64);
                return;
            }
            Err(ntp::Refused::Unconfirmed(shift)) => {
                // Asked again soon, from another port with another number:
                // a second answer that agrees takes the step.
                println!(
                    "netd: a time server would move the clock by {} s; not believed until another answer agrees",
                    shift / SECOND as i64
                );
                self.time.next = now + 2 * SECOND;
                return;
            }
        };
        let Some(wall) = t4.checked_add_signed(shift) else { return };
        silica_rt::time::set(&page, wall, now, silica_rt::time::Source::Network);
        if !self.time.set || shift.unsigned_abs() > SECOND {
            let (server, port) = asked_of;
            println!(
                "netd: the wall clock is {} from {server}:{port} (moved {:+} ms, round trip {} us)",
                silica_rt::time::Civil::from_unix(wall / SECOND),
                shift / 1_000_000,
                delay / 1000
            );
        }
        self.time.set = true;
        self.time.tries = 0;
        self.time.next = now + self.time.poll * SECOND;
        self.time.poll = (self.time.poll * 2).min(1024);
    }

    /// Put the lease held (or none) in the page kept across restarts.
    fn keep_lease(&mut self) {
        let Some(k) = self.keep else { return };
        // The mark first out and last in: a lease half written is no lease.
        k.write64(0, 0);
        let Some(l) = self.lease else { return };
        let ip = |a: Ipv4| a.to_u32() as u64;
        k.write64(8, u64::from_le_bytes([self.mac.0[0], self.mac.0[1], self.mac.0[2], self.mac.0[3], self.mac.0[4], self.mac.0[5], 0, 0]));
        k.write64(16, ip(l.address) | (l.prefix as u64) << 32 | (l.router.is_some() as u64) << 40);
        k.write64(24, ip(l.router.unwrap_or(Ipv4::UNSPECIFIED)) | ip(l.server) << 32);
        k.write64(32, ip(l.dns[0]) | ip(l.dns[1]) << 32);
        k.write64(40, ip(l.dns[2]) | (l.seconds as u64) << 32);
        k.write64(48, l.renew_at);
        k.write64(56, l.rebind_at);
        k.write64(64, l.expires_at);
        k.write64(72, ip(l.ntp[0]) | ((l.ntp[0] != Ipv4::UNSPECIFIED) as u64) << 32);
        k.write64(80, ip(l.ntp[1]) | ip(l.ntp[2]) << 32);
        k.write64(0, KEPT_LEASE);
    }

    fn send_dhcp(&mut self, m: dhcp_client::Send) {
        let mut msg = [0u8; 300];
        let Some(n) = dhcp::build(&mut msg, m.ask, self.mac, m.xid, m.secs) else { return };
        match m.to {
            To::Broadcast => {
                // From the address held, when rebinding; from none before.
                let src = match m.ask {
                    dhcp::Ask::Renew { address } => address,
                    _ => Ipv4::UNSPECIFIED,
                };
                self.send_udp_raw(Mac::BROADCAST, src, Ipv4::BROADCAST, dhcp::CLIENT_PORT, dhcp::SERVER_PORT, &msg[..n]);
            }
            To::Server(server) => self.send_udp(server, dhcp::CLIENT_PORT, dhcp::SERVER_PORT, &msg[..n]),
        }
    }

    /// A UDP datagram straight to an Ethernet address (DHCP before the
    /// client has an address, and broadcasts).
    fn send_udp_raw(&mut self, dst_mac: Mac, src: Ipv4, dst: Ipv4, src_port: u16, dst_port: u16, data: &[u8]) {
        let mac = self.mac;
        let id = self.next_id();
        let Some(payload) = ether::header(&mut self.out, dst_mac, mac, ether::IPV4) else { return };
        let Some(seg) = ipv4::header(payload, src, dst, ipv4::UDP, id, udp::HEADER + data.len()) else { return };
        if udp::build(seg, src, src_port, dst, dst_port, data).is_none() {
            return;
        }
        self.transmit(ether::HEADER + ipv4::HEADER + udp::HEADER + data.len());
    }

    /// A UDP datagram from the leased address, routed.
    fn send_udp(&mut self, dst: Ipv4, src_port: u16, dst_port: u16, data: &[u8]) {
        let Some(l) = self.lease else { return };
        let mut seg = [0u8; BUFFER];
        let Some(n) = udp::build(&mut seg, l.address, src_port, dst, dst_port, data) else { return };
        self.send_ip(dst, ipv4::UDP, &seg[..n]);
    }

    fn next_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    /// An IPv4 packet from the leased address to `dst`, through the router
    /// when `dst` is off the subnet; held while its next hop is resolved.
    fn send_ip(&mut self, dst: Ipv4, protocol: u8, payload: &[u8]) {
        let Some(l) = self.lease else { return };
        let hop = if l.address.same_subnet(dst, l.prefix) {
            dst
        } else if let Some(r) = l.router {
            r
        } else {
            self.dropped.unresolved += 1;
            return;
        };
        let id = self.next_id();
        let mut packet = [0u8; BUFFER];
        let Some(p) = ipv4::header(&mut packet, l.address, dst, protocol, id, payload.len()) else { return };
        p.copy_from_slice(payload);
        let len = ipv4::HEADER + payload.len();
        let now = silica_rt::clock().now();
        match self.neighbour(hop, now) {
            Some(mac) => self.frame_out(mac, &packet[..len]),
            None => {
                // One packet waits for each hop asked about: a newer one
                // for the same hop replaces it, and with every place taken
                // the oldest goes (each is sent again if lost).
                let k = self
                    .held
                    .iter()
                    .position(|h| h.as_ref().is_some_and(|h| h.hop == hop))
                    .or_else(|| self.held.iter().position(Option::is_none))
                    .unwrap_or_else(|| (0..HELD).min_by_key(|&k| self.held[k].as_ref().map_or(0, |h| h.since)).unwrap_or(0));
                if self.held[k].is_some() {
                    self.dropped.unresolved += 1;
                }
                self.held[k] = Some(Held { hop, since: now, asked: now, len, packet });
                self.held_mask |= 1u16 << k;
                self.ask(hop);
            }
        }
    }

    /// A TCP segment whose checksum the interface finishes (it holds the
    /// pseudo-header's sum), and that it cuts when it carries more than
    /// `mss` bytes of data: its Ethernet and IPv4 headers and the segment
    /// written straight into a transmit buffer, a burst buffer for one to
    /// cut. A segment whose next hop is not known yet is finished here and
    /// held as any packet; one to cut is dropped and counted (TCP sends it
    /// again), as is one with no buffer free.
    fn send_tcp(&mut self, dst: Ipv4, segment: &[u8], mss: u16) {
        self.send_tcp_parts(silica_rt::clock().now(), dst, segment, &[], &[], mss);
    }

    fn send_tcp_parts(&mut self, now: u64, dst: Ipv4, tcp_head: &[u8], p1: &[u8], p2: &[u8], mss: u16) {
        let Some(l) = self.lease else { return };
        let hop = if l.address.same_subnet(dst, l.prefix) {
            dst
        } else if let Some(r) = l.router {
            r
        } else {
            self.dropped.unresolved += 1;
            return;
        };
        let seg_len = tcp_head.len() + p1.len() + p2.len();
        let header = usize::from(tcp_head[12] >> 4) * 4;
        let cut = seg_len - header > usize::from(mss);
        let Some(mac) = self.neighbour(hop, now) else {
            if cut || seg_len > BUFFER - ether::HEADER - ipv4::HEADER {
                self.dropped.unresolved += 1;
                return;
            }
            let mut whole = [0u8; BUFFER];
            let s = &mut whole[..seg_len];
            s[..tcp_head.len()].copy_from_slice(tcp_head);
            s[tcp_head.len()..tcp_head.len() + p1.len()].copy_from_slice(p1);
            s[tcp_head.len() + p1.len()..].copy_from_slice(p2);
            silica_inet::tcp::seal(s, l.address, dst);
            return self.send_ip(dst, ipv4::TCP, s);
        };
        let mut head = [0u8; ether::HEADER + ipv4::HEADER];
        let id = self.next_id();
        let _ = ether::header(&mut head, mac, self.mac, ether::IPV4);
        if ipv4::header_only(&mut head[ether::HEADER..], l.address, dst, ipv4::TCP, id, seg_len).is_none() {
            return;
        }
        let len = head.len() + seg_len;
        let (memory, at, tag, m) = if len <= BUFFER && !cut {
            if self.free == 0 {
                self.dropped.no_slot += 1;
                return;
            }
            let Some(m) = self.m.as_ref() else { return };
            let slot = self.free.trailing_zeros() as usize;
            self.free &= !(1 << slot);
            (0, (BUFFERS as usize + slot) * BUFFER, SENT + slot as u64, m)
        } else {
            let Some(m) = self.bursts.as_ref().filter(|_| self.bursts_free != 0 && len <= BURST) else {
                self.dropped.no_slot += 1;
                return;
            };
            let burst = self.bursts_free.trailing_zeros() as usize;
            self.bursts_free &= !(1 << burst);
            (1, burst * BURST, SENT + (SLOTS + burst) as u64, m)
        };
        m.write_bytes(at, &head);
        let mut off = at + head.len();
        m.write_bytes(off, tcp_head);
        off += tcp_head.len();
        if !p1.is_empty() {
            m.write_bytes(off, p1);
            off += p1.len();
        }
        if !p2.is_empty() {
            m.write_bytes(off, p2);
        }
        // Do not pad behind a checksum-offloaded TCP frame: NICs that derive
        // the L4 length from the descriptor length (such as 82574L/e1000e with
        // TUCSE=0) would include trailing pad bytes in the pseudo-header length,
        // and hardware (TCTL.PSP / virtio) pads short Ethernet frames on the wire
        // after checksum insertion.
        let length = len;
        let start = head.len() as u16;
        let offload = silica_net::Offload {
            checksum: true,
            segmentation: cut,
            ipv6: false,
            checksum_start: start,
            checksum_offset: 16,
            segment: if cut { mss } else { 0 },
            header_bytes: if cut { start + header as u16 } else { 0 },
        };
        let r = Request { op: Op::Transmit, memory, offset: at as u32, length: length as u32, tag, offload };
        if self.nic.as_mut().is_none_or(|nic| nic.submit(&r).is_err()) {
            if memory == 0 {
                self.free |= 1 << (tag - SENT);
            } else {
                self.bursts_free |= 1 << (tag - SENT - SLOTS as u64);
            }
            self.dropped.no_slot += 1;
        }
    }

    /// IPv6 mirror of [`Stack::send_tcp_parts`]: offloads TCP checksum and
    /// optional TSO6 directly into a shared transmit or burst DMA slot.
    #[allow(clippy::too_many_arguments)]
    fn send_tcp_v6_parts(&mut self, now: u64, src: Ipv6, dst: Ipv6, tcp_head: &[u8], p1: &[u8], p2: &[u8], mss: u16) {
        let Some(hop) = self.ipv6.next_hop(dst) else {
            self.dropped.unresolved += 1;
            return;
        };
        let seg_len = tcp_head.len() + p1.len() + p2.len();
        let header = usize::from(tcp_head[12] >> 4) * 4;
        let cut = seg_len - header > usize::from(mss);
        let Some(mac) = self.neighbors6.lookup(hop, now) else {
            if cut || seg_len > BUFFER - ether::HEADER - ipv6::HEADER {
                self.dropped.unresolved += 1;
                return;
            }
            let mut whole = [0u8; BUFFER];
            let s = &mut whole[..seg_len];
            s[..tcp_head.len()].copy_from_slice(tcp_head);
            s[tcp_head.len()..tcp_head.len() + p1.len()].copy_from_slice(p1);
            s[tcp_head.len() + p1.len()..].copy_from_slice(p2);
            silica_inet::tcp::seal_ip(s, IpAddr::V6(src), IpAddr::V6(dst));
            return self.send_ip_v6(src, dst, ipv6::TCP, ipv6::DEFAULT_HOP_LIMIT, s);
        };
        let mut head = [0u8; ether::HEADER + ipv6::HEADER];
        let _ = ether::header(&mut head, mac, self.mac, ether::IPV6);
        if ipv6::header_only(&mut head[ether::HEADER..], src, dst, ipv6::TCP, ipv6::DEFAULT_HOP_LIMIT, seg_len).is_none() {
            return;
        }
        let len = head.len() + seg_len;
        let (memory, at, tag, m) = if len <= BUFFER && !cut {
            if self.free == 0 {
                self.dropped.no_slot += 1;
                return;
            }
            let Some(m) = self.m.as_ref() else { return };
            let slot = self.free.trailing_zeros() as usize;
            self.free &= !(1 << slot);
            (0, (BUFFERS as usize + slot) * BUFFER, SENT + slot as u64, m)
        } else {
            let Some(m) = self.bursts.as_ref().filter(|_| self.bursts_free != 0 && len <= BURST) else {
                self.dropped.no_slot += 1;
                return;
            };
            let burst = self.bursts_free.trailing_zeros() as usize;
            self.bursts_free &= !(1 << burst);
            (1, burst * BURST, SENT + (SLOTS + burst) as u64, m)
        };
        m.write_bytes(at, &head);
        let mut off = at + head.len();
        m.write_bytes(off, tcp_head);
        off += tcp_head.len();
        if !p1.is_empty() {
            m.write_bytes(off, p1);
            off += p1.len();
        }
        if !p2.is_empty() {
            m.write_bytes(off, p2);
        }
        let start = head.len() as u16;
        let offload = silica_net::Offload {
            checksum: true,
            segmentation: cut,
            ipv6: true,
            checksum_start: start,
            checksum_offset: 16,
            segment: if cut { mss } else { 0 },
            header_bytes: if cut { start + header as u16 } else { 0 },
        };
        let r = Request { op: Op::Transmit, memory, offset: at as u32, length: len as u32, tag, offload };
        if self.nic.as_mut().is_none_or(|nic| nic.submit(&r).is_err()) {
            if memory == 0 {
                self.free |= 1 << (tag - SENT);
            } else {
                self.bursts_free |= 1 << (tag - SENT - SLOTS as u64);
            }
            self.dropped.no_slot += 1;
        }
    }

    fn frame_out(&mut self, dst: Mac, packet: &[u8]) {
        let mac = self.mac;
        let Some(p) = ether::header(&mut self.out, dst, mac, ether::IPV4) else { return };
        let Some(p) = p.get_mut(..packet.len()) else { return };
        p.copy_from_slice(packet);
        self.transmit(ether::HEADER + packet.len());
    }

    fn frame_out_v6(&mut self, dst: Mac, packet: &[u8]) {
        let mac = self.mac;
        let Some(p) = ether::header(&mut self.out, dst, mac, ether::IPV6) else { return };
        let Some(p) = p.get_mut(..packet.len()) else { return };
        p.copy_from_slice(packet);
        self.transmit(ether::HEADER + packet.len());
    }

    fn send_ip_v6(&mut self, src: Ipv6, dst: Ipv6, next_header: u8, hop_limit: u8, payload: &[u8]) {
        let mut packet = [0u8; BUFFER];
        let Some(len) = ipv6::build(&mut packet, src, dst, next_header, hop_limit, payload) else { return };
        if dst.is_multicast() {
            self.frame_out_v6(dst.multicast_mac(), &packet[..len]);
            return;
        }
        let Some(hop) = self.ipv6.next_hop(dst) else {
            self.dropped.unresolved += 1;
            return;
        };
        let now = silica_rt::clock().now();
        match self.neighbors6.lookup(hop, now) {
            Some(mac) => self.frame_out_v6(mac, &packet[..len]),
            None => {
                let k = self
                    .held6
                    .iter()
                    .position(|h| h.as_ref().is_some_and(|h| h.hop == hop))
                    .or_else(|| self.held6.iter().position(Option::is_none))
                    .unwrap_or_else(|| (0..HELD).min_by_key(|&k| self.held6[k].as_ref().map_or(0, |h| h.since)).unwrap_or(0));
                if self.held6[k].is_some() {
                    self.dropped.unresolved += 1;
                }
                self.held6[k] = Some(Held6 { hop, since: now, asked: now, len, packet });
                self.held6_mask |= 1u16 << k;
                self.send_ns(hop);
            }
        }
    }

    fn send_udp_v6(&mut self, dst: Ipv6, src_port: u16, dst_port: u16, data: &[u8]) {
        let src = self.ipv6.source_for(dst);
        let mut seg = [0u8; BUFFER];
        let Some(n) = udp::build_v6(&mut seg, src, src_port, dst, dst_port, data) else { return };
        self.send_ip_v6(src, dst, ipv6::UDP, ipv6::DEFAULT_HOP_LIMIT, &seg[..n]);
    }

    fn send_rs(&mut self) {
        let src = self.ipv6.link_local;
        let mut msg = [0u8; 32];
        if let Some(n) = icmpv6::build_router_solicitation(&mut msg, src, Some(self.mac)) {
            self.send_ip_v6(src, Ipv6::ALL_ROUTERS_LINK_LOCAL, ipv6::ICMPV6, ipv6::NDP_HOP_LIMIT, &msg[..n]);
        }
    }

    fn send_ns(&mut self, target: Ipv6) {
        let src = self.ipv6.link_local;
        let dst = target.solicited_node();
        let mut msg = [0u8; 40];
        if let Some(n) = icmpv6::build_neighbor_solicitation(&mut msg, src, dst, target, Some(self.mac)) {
            self.send_ip_v6(src, dst, ipv6::ICMPV6, ipv6::NDP_HOP_LIMIT, &msg[..n]);
        }
    }

    fn send_dhcpv6_solicit(&mut self) {
        let msg_type = if self.ipv6.managed_dhcpv6 { dhcpv6::MSG_SOLICIT } else { dhcpv6::MSG_INFO_REQUEST };
        let mut body = [0u8; 128];
        if let Some(n) = dhcpv6::build_solicit(&mut body, msg_type, self.dhcpv6_xid, self.mac, 1) {
            self.send_udp_v6(Ipv6::ALL_DHCP_RELAY_SERVERS, dhcpv6::CLIENT_PORT, dhcpv6::SERVER_PORT, &body[..n]);
        }
    }

    fn learned6(&mut self, ip: Ipv6, mac: Mac) {
        if self.held6_mask == 0 {
            return;
        }
        for k in 0..HELD {
            if self.held6[k].as_ref().is_some_and(|h| h.hop == ip)
                && let Some(h) = self.held6[k].take()
            {
                self.held6_mask &= !(1u16 << k);
                self.frame_out_v6(mac, &h.packet[..h.len]);
            }
        }
    }

    fn neighbour(&mut self, ip: Ipv4, now: u64) -> Option<Mac> {
        self.neighbours.lookup(ip, now)
    }

    /// `ip` was learned to be at `mac`: what waited for it goes.
    fn learned(&mut self, ip: Ipv4, mac: Mac) {
        if self.held_mask != 0 {
            for k in 0..HELD {
                if self.held[k].as_ref().is_some_and(|h| h.hop == ip)
                    && let Some(h) = self.held[k].take()
                {
                    self.held_mask &= !(1u16 << k);
                    self.frame_out(mac, &h.packet[..h.len]);
                }
            }
        }
        // Any kept connections waiting for this hop's Ethernet address can be
        // reset immediately instead of waiting a full second for resets_next.
        if !self.resets.is_empty() {
            self.resets_next = 0;
        }
    }

    /// Ask who has `ip`: its answer is believed (`Neighbours`).
    fn ask(&mut self, ip: Ipv4) {
        self.neighbours.asked(ip);
        self.arp_request(ip);
    }

    /// Send an ARP request for `ip` from the leased address (for our own
    /// address: an announcement that it is ours).
    fn arp_request(&mut self, ip: Ipv4) {
        let Some(l) = self.lease else { return };
        let a = arp::Arp { op: arp::REQUEST, sender_mac: self.mac, sender_ip: l.address, target_mac: Mac::ZERO, target_ip: ip };
        let mac = self.mac;
        let Some(p) = ether::header(&mut self.out, Mac::BROADCAST, mac, ether::ARP) else { return };
        if arp::build(p, &a).is_some() {
            self.transmit(ether::HEADER + arp::LEN);
        }
    }

    fn ping(&mut self, now: u64, router: Ipv4) {
        let mut m = [0u8; 64];
        let data: [u8; 32] = core::array::from_fn(|i| i as u8);
        let Some(n) = icmp::echo(&mut m, icmp::ECHO_REQUEST, 0x5E71, 1, &data) else { return };
        self.probe = Some(Probe { router, sent: now, until: now + RESOLVE_WAIT + SECOND });
        self.send_ip(router, ipv4::ICMP, &m[..n]);
    }

    /// A received Ethernet frame.
    fn receive(&mut self, frame: &[u8], rx_flags: u32) {
        let f = match ether::parse(frame) {
            Ok(f) => f,
            Err(e) => return self.dropped.malformed(e),
        };
        if f.dst != self.mac && !f.dst.is_group() {
            self.dropped.not_ours += 1;
            return;
        }
        let ip_csum_ok = rx_flags & silica_net::RX_FLAG_IP_CSUM_VALID != 0;
        let l4_csum_ok = rx_flags & silica_net::RX_FLAG_L4_CSUM_VALID != 0;
        let now = silica_rt::clock().now();
        match f.ethertype {
            ether::ARP => match arp::parse(f.payload) {
                Ok(a) => self.arp(now, &a),
                Err(e) => self.dropped.malformed(e),
            },
            ether::IPV4 => {
                let parsed = if ip_csum_ok { ipv4::parse_unchecked(f.payload) } else { ipv4::parse(f.payload) };
                match parsed {
                    Ok(p) => self.ip(now, f.src, &p, l4_csum_ok),
                    Err(e) => self.dropped.malformed(e),
                }
            }
            ether::IPV6 => match ipv6::parse(f.payload) {
                Ok(p) => self.ip6(now, f.src, &p, l4_csum_ok),
                Err(e) => self.dropped.malformed(e),
            },
            _ => self.dropped.not_ours += 1,
        }
    }

    fn arp(&mut self, now: u64, a: &arp::Arp) {
        let Some(l) = self.lease else { return };
        // What the packet teaches is the table's to say: only answers to
        // our questions and strangers asking for us (one unsolicited packet
        // redirected all our traffic for a host, the router's included).
        let h = self.neighbours.heard(a, (l.address, self.mac), l.router, now);
        if let Some(other) = h.conflict {
            // Another host says our address is its: a conflict. Said, and
            // our claim announced, no more than every ten seconds.
            if now >= self.defended + 10 * SECOND {
                self.defended = now;
                println!("netd: {other} says {} is its address too", l.address);
                self.arp_request(l.address);
            }
            return;
        }
        if let Some((ip, mac)) = h.learned {
            self.learned(ip, mac);
        }
        if let Some(ip) = h.ask {
            self.ask(ip);
        }
        if h.answer {
            let r =
                arp::Arp { op: arp::REPLY, sender_mac: self.mac, sender_ip: l.address, target_mac: a.sender_mac, target_ip: a.sender_ip };
            let mac = self.mac;
            let Some(p) = ether::header(&mut self.out, a.sender_mac, mac, ether::ARP) else { return };
            if arp::build(p, &r).is_some() {
                self.transmit(ether::HEADER + arp::LEN);
            }
        }
    }

    fn ip(&mut self, now: u64, from: Mac, p: &ipv4::Packet<'_>, l4_csum_ok: bool) {
        let ours = self.lease.is_some_and(|l| p.dst == l.address);
        let broadcast = p.dst == Ipv4::BROADCAST || self.lease.is_some_and(|l| p.dst.to_u32() | silica_inet::mask(l.prefix) == u32::MAX);
        // Before an address, a DHCP answer may come to the one offered.
        let offered = self.lease.is_none() && p.protocol == ipv4::UDP;
        if !ours && !broadcast && !offered {
            self.dropped.not_ours += 1;
            return;
        }
        match p.protocol {
            ipv4::ICMP if ours => match icmp::parse(p.payload) {
                Ok(m) => self.icmp(now, from, p, &m),
                Err(e) => self.dropped.malformed(e),
            },
            ipv4::UDP => match if l4_csum_ok { udp::parse_unchecked(p.payload, p.src, p.dst) } else { udp::parse(p.payload, p.src, p.dst) }
            {
                Ok(d) if d.dst_port == dhcp::CLIENT_PORT && d.src_port == dhcp::SERVER_PORT => match dhcp::parse(d.data) {
                    Ok(r) => {
                        if let Some(dhcp) = self.dhcp.as_mut() {
                            let step = dhcp.step(now, Some(&r), silica_rt::random::u64());
                            self.dhcp_step(now, step);
                        }
                    }
                    Err(e) => self.dropped.malformed(e),
                },
                Ok(d)
                    if ours
                        && self.time.asked.is_some_and(|(_, _, from, _)| from == d.dst_port)
                        && self.time.asked.is_some_and(|(_, _, _, s)| s == (p.src, d.src_port)) =>
                {
                    match ntp::parse(d.data) {
                        Ok(r) => self.time_answer(now, &r),
                        Err(e) => self.dropped.malformed(e),
                    }
                }
                Ok(d) if ours => {
                    let (consumed, follow_up) =
                        self.udp_dns.on_udp_rx(now, IpAddr::V4(p.src), d.src_port, IpAddr::V4(p.dst), d.dst_port, d.data);
                    if let Some(slot) = follow_up {
                        self.send_dns_slot(slot);
                    }
                    if !consumed {
                        self.dropped.not_ours += 1;
                    }
                }
                Ok(_) => self.dropped.not_ours += 1,
                Err(e) => self.dropped.malformed(e),
            },
            ipv4::TCP if ours => match if l4_csum_ok {
                silica_inet::tcp::parse_unchecked(p.payload, p.src, p.dst)
            } else {
                silica_inet::tcp::parse(p.payload, p.src, p.dst)
            } {
                Ok(seg) => {
                    let Some(l) = self.lease else { return };
                    let (consumed, follow_up) = self.udp_dns.on_dns_tcp_segment(now, IpAddr::V4(l.address), IpAddr::V4(p.src), &seg);
                    if let Some(slot) = follow_up {
                        self.send_dns_slot(slot);
                    }
                    if consumed {
                        return;
                    }
                    let mut tcp = self.tcp.take().expect("TCP is in its place between turns");
                    if let Some(reset) = tcp.segment(now, IpAddr::V4(l.address), IpAddr::V4(p.src), &seg, self) {
                        tcp.reset(IpAddr::V4(l.address), IpAddr::V4(p.src), &reset, self);
                    }
                    self.tcp = Some(tcp);
                    self.reset_answered(p.src, &seg);
                }
                Err(e) => self.dropped.malformed(e),
            },
            _ => self.dropped.not_ours += 1,
        }
    }

    fn ip6(&mut self, now: u64, from: Mac, p: &ipv6::Packet<'_>, l4_csum_ok: bool) {
        let ours = self.ipv6.is_mine(p.dst);
        let mcast = p.dst.is_multicast();
        if !ours && !mcast {
            self.dropped.not_ours += 1;
            return;
        }
        match p.next_header {
            ipv6::ICMPV6 => match icmpv6::parse(p.payload, p.src, p.dst) {
                Ok(msg) => self.icmp6(now, from, p, &msg),
                Err(e) => self.dropped.malformed(e),
            },
            ipv6::UDP if ours => {
                match if l4_csum_ok { udp::parse_v6_unchecked(p.payload, p.src, p.dst) } else { udp::parse_v6(p.payload, p.src, p.dst) } {
                    Ok(d) if d.dst_port == dhcpv6::CLIENT_PORT && d.src_port == dhcpv6::SERVER_PORT => {
                        if let Ok(rep) = dhcpv6::parse_reply(d.data, self.dhcpv6_xid, self.mac) {
                            if rep.msg_type == dhcpv6::MSG_ADVERTISE
                                && let Some((addr, _)) = rep.addr
                            {
                                let mut body = [0u8; 160];
                                if let Some(n) = dhcpv6::build_request(
                                    &mut body,
                                    self.dhcpv6_xid,
                                    self.mac,
                                    &rep.server_duid[..rep.server_duid_len],
                                    1,
                                    addr,
                                ) {
                                    self.send_udp_v6(Ipv6::ALL_DHCP_RELAY_SERVERS, dhcpv6::CLIENT_PORT, dhcpv6::SERVER_PORT, &body[..n]);
                                }
                            } else if rep.msg_type == dhcpv6::MSG_REPLY {
                                self.ipv6.apply_dhcpv6(rep.addr, &rep.dns[..rep.dns_count], now);
                            }
                        }
                    }
                    Ok(d) => {
                        let (consumed, follow_up) =
                            self.udp_dns.on_udp_rx(now, IpAddr::V6(p.src), d.src_port, IpAddr::V6(p.dst), d.dst_port, d.data);
                        if let Some(slot) = follow_up {
                            self.send_dns_slot(slot);
                        }
                        if !consumed {
                            self.dropped.not_ours += 1;
                        }
                    }
                    Err(e) => self.dropped.malformed(e),
                }
            }
            ipv6::TCP if ours => match if l4_csum_ok {
                silica_inet::tcp::parse_v6_unchecked(p.payload, p.src, p.dst)
            } else {
                silica_inet::tcp::parse_v6(p.payload, p.src, p.dst)
            } {
                Ok(seg) => {
                    let (consumed, follow_up) = self.udp_dns.on_dns_tcp_segment(now, IpAddr::V6(p.dst), IpAddr::V6(p.src), &seg);
                    if let Some(slot) = follow_up {
                        self.send_dns_slot(slot);
                    }
                    if consumed {
                        return;
                    }
                    let mut tcp = self.tcp.take().expect("TCP is in its place between turns");
                    if let Some(reset) = tcp.segment(now, IpAddr::V6(p.dst), IpAddr::V6(p.src), &seg, self) {
                        tcp.reset(IpAddr::V6(p.dst), IpAddr::V6(p.src), &reset, self);
                    }
                    self.tcp = Some(tcp);
                }
                Err(e) => self.dropped.malformed(e),
            },
            _ => self.dropped.not_ours += 1,
        }
    }

    fn icmp6(&mut self, now: u64, from: Mac, p: &ipv6::Packet<'_>, msg: &icmpv6::Message<'_>) {
        match *msg {
            icmpv6::Message::EchoRequest { id, seq, data } => {
                let src = if self.ipv6.is_mine(p.dst) { p.dst } else { self.ipv6.source_for(p.src) };
                let mut reply = [0u8; BUFFER];
                if let Some(n) = icmpv6::build_echo(&mut reply, src, p.src, true, id, seq, data) {
                    let mut pkt = [0u8; BUFFER];
                    if let Some(plen) = ipv6::build(&mut pkt, src, p.src, ipv6::ICMPV6, ipv6::DEFAULT_HOP_LIMIT, &reply[..n]) {
                        self.frame_out_v6(from, &pkt[..plen]);
                    }
                }
            }
            icmpv6::Message::NeighborSolicitation { target, src_mac } => {
                if p.hop_limit != ipv6::NDP_HOP_LIMIT || !self.ipv6.is_mine(target) {
                    return;
                }
                if let Some(mac) = src_mac
                    && !p.src.is_unspecified()
                {
                    self.neighbors6.learn(p.src, mac, now);
                    self.learned6(p.src, mac);
                }
                let dst = if p.src.is_unspecified() { Ipv6::ALL_NODES_LINK_LOCAL } else { p.src };
                let flags = icmpv6::NA_OVERRIDE | if p.src.is_unspecified() { 0 } else { icmpv6::NA_SOLICITED };
                let mut na = [0u8; 40];
                if let Some(n) = icmpv6::build_neighbor_advertisement(&mut na, target, dst, target, flags, Some(self.mac)) {
                    let dst_mac = if dst.is_multicast() { dst.multicast_mac() } else { from };
                    let mut pkt = [0u8; BUFFER];
                    if let Some(plen) = ipv6::build(&mut pkt, target, dst, ipv6::ICMPV6, ipv6::NDP_HOP_LIMIT, &na[..n]) {
                        self.frame_out_v6(dst_mac, &pkt[..plen]);
                    }
                }
            }
            icmpv6::Message::NeighborAdvertisement { target, target_mac, .. } => {
                if p.hop_limit != ipv6::NDP_HOP_LIMIT {
                    return;
                }
                if let Some(mac) = target_mac {
                    self.neighbors6.learn(target, mac, now);
                    self.learned6(target, mac);
                }
            }
            icmpv6::Message::RouterAdvertisement(ref ra) => {
                if p.hop_limit != ipv6::NDP_HOP_LIMIT {
                    return;
                }
                let prev_global = self.ipv6.global;
                self.ipv6.on_ra(p.src, ra, &mut self.neighbors6, now);
                if let Some(mac) = ra.src_mac {
                    self.learned6(p.src, mac);
                }
                if self.ipv6.global != prev_global
                    && let Some(g) = self.ipv6.global
                {
                    println!("netd: IPv6 {}/{} (SLAAC), router {}", g, self.ipv6.prefix_len, p.src);
                }
                if (self.ipv6.managed_dhcpv6 || self.ipv6.other_dhcpv6) && !self.dhcpv6_sent {
                    self.dhcpv6_sent = true;
                    self.dhcpv6_next = now;
                }
            }
            icmpv6::Message::PacketTooBig { mtu, quoted } => {
                let Some(q) = icmpv6::parse_quoted_v6(quoted) else { return };
                if !self.ipv6.is_mine(q.src) {
                    return;
                }
                let mtu16 = mtu.clamp(1280, u32::from(u16::MAX)) as u16;
                match q.proto {
                    ipv6::TCP => {
                        if let Some(t) = self.tcp.as_mut() {
                            t.path_mtu(IpAddr::V6(q.src), q.src_port, IpAddr::V6(q.dst), q.dst_port, mtu16, q.tcp_seq);
                        }
                    }
                    ipv6::UDP => {
                        self.udp_dns.on_udp_pmtu(IpAddr::V6(q.src), q.src_port, mtu16);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn icmp(&mut self, now: u64, from: Mac, p: &ipv4::Packet<'_>, m: &icmp::Message<'_>) {
        match m.kind {
            icmp::ECHO_REQUEST => {
                // The asker is a neighbour, or behind one: answer the way it came.
                let mut reply = [0u8; BUFFER];
                let Some(n) = icmp::echo(&mut reply, icmp::ECHO_REPLY, m.id(), m.seq(), m.data) else { return };
                let Some(l) = self.lease else { return };
                let id = self.next_id();
                let mut packet = [0u8; BUFFER];
                let Some(body) = ipv4::header(&mut packet, l.address, p.src, ipv4::ICMP, id, n) else { return };
                body.copy_from_slice(&reply[..n]);
                self.frame_out(from, &packet[..ipv4::HEADER + n]);
            }
            icmp::ECHO_REPLY => {
                if let Some(probe) = &self.probe
                    && p.src == probe.router
                    && m.id() == 0x5E71
                {
                    println!("netd: the router {} answers a ping in {} us", probe.router, (now - probe.sent) / 1000);
                    self.probe = None;
                }
            }
            icmp::UNREACHABLE => {
                let Some(l) = self.lease else { return };
                if let (Some((mtu, q)), Some(t)) = (icmp::too_big(m), self.tcp.as_mut())
                    && q.src == l.address
                {
                    t.path_mtu(IpAddr::V4(q.src), q.src_port, IpAddr::V4(q.dst), q.dst_port, mtu, q.seq);
                } else if let Some((mtu, q)) = icmp::too_big_udp(m)
                    && q.src == l.address
                {
                    self.udp_dns.on_udp_pmtu(IpAddr::V4(q.src), q.src_port, mtu);
                }
            }
            _ => {}
        }
    }
}

impl tcp::Out for Stack {
    fn room(&self) -> bool {
        self.nic.is_none() || (self.free != 0 && (self.bursts.is_none() || self.bursts_free != 0))
    }

    fn send(&mut self, local: IpAddr, remote: IpAddr, segment: &[u8], partial: bool, mss: u16) {
        if self.nic.is_none() {
            return;
        }
        match (local, remote) {
            (IpAddr::V4(_), IpAddr::V4(r)) => {
                if partial {
                    self.send_tcp(r, segment, mss);
                } else {
                    self.send_ip(r, ipv4::TCP, segment);
                }
            }
            (IpAddr::V6(l), IpAddr::V6(r)) => {
                if partial {
                    self.send_tcp_v6_parts(silica_rt::clock().now(), l, r, segment, &[], &[], mss);
                } else {
                    self.send_ip_v6(l, r, ipv6::TCP, ipv6::DEFAULT_HOP_LIMIT, segment);
                }
            }
            _ => {}
        }
    }

    fn send_parts(&mut self, now: u64, local: IpAddr, remote: IpAddr, head: &[u8], p1: &[u8], p2: &[u8], mss: u16) {
        if self.nic.is_none() {
            return;
        }
        match (local, remote) {
            (IpAddr::V4(_), IpAddr::V4(r)) => self.send_tcp_parts(now, r, head, p1, p2, mss),
            (IpAddr::V6(l), IpAddr::V6(r)) => self.send_tcp_v6_parts(now, l, r, head, p1, p2, mss),
            _ => {}
        }
    }
}

impl Events for Stack {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        let is_socket = badge & udp_dns::BADGE_CHILD_BIT != 0 && badge & udp_dns::BADGE_DNS_BIT == 0;
        // A socket's own number is in its badge, and it ends with its owner.
        let badge = if is_socket { badge } else { self.delegations.admitted(badge) };
        self.caller = badge;
        let n = if badge & udp_dns::BADGE_CHILD_BIT == 0 {
            proto::dispatch(self, request, caps, reply, reply_caps)
        } else if !is_socket {
            let caller = silica_idl_rt::Caller::new(silica_protocols::scope::of(badge));
            dns_proto::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
        } else {
            udp_proto::dispatch(self, request, caps, reply, reply_caps)
        };
        // What the call changed (a connection made) goes now.
        self.work();
        n
    }

    fn signals(&mut self, signals: u64) {
        let changed = signals & DEVICES_CHANGED != 0;
        if let Some(nic) = self.nic.as_mut() {
            nic.signalled(signals);
            if changed {
                nic.provider_changed();
            }
        } else if changed {
            self.try_attach_nic();
        }
        if signals & tcp::GONE != 0 {
            self.delegations.reap_revoked(self.tcp.as_mut(), &mut self.udp_dns);
            self.udp_dns.forget_ended();
        }
        if let Some(t) = self.tcp.as_mut() {
            if signals & tcp::GONE != 0 {
                t.forget_ended();
            }
            // The connections whose programs signalled.
            t.signalled(signals);
        }
        self.work();
        if changed && self.nic.as_ref().is_some_and(Interface::away) {
            self.interface_away();
        }
    }

    fn deadline(&self) -> Option<u64> {
        if self.more {
            return Some(0);
        }
        let d = Stack::deadline(self);
        (d != u64::MAX).then_some(d)
    }

    fn timer(&mut self) {
        self.work();
    }
}

impl proto::Server<Handle> for Stack {
    fn add_memory(&mut self, memory: Handle) -> Result<proto::AddMemoryReply, proto::Error> {
        let badge = self.caller;
        if scope::of(badge) == 0 {
            return Err(proto::Error::NotGranted);
        }
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.add_memory(badge, memory)
    }

    /// Retired: naming a port is never the authority to listen on it.
    fn listen(&mut self, _port: u16, _backlog: u32, _ready: Handle) -> Result<proto::ListenReply, proto::Error> {
        Err(proto::Error::NotGranted)
    }

    /// Retired: a backlog is a second bound beside the memory the caller lent.
    fn listen_given(&mut self, _backlog: u32, _ready: Handle) -> Result<proto::ListenGivenReply, proto::Error> {
        Err(proto::Error::NotGranted)
    }

    fn listen_granted(&mut self, ready: Handle) -> Result<proto::ListenGrantedReply, proto::Error> {
        let badge = self.caller;
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.listen(badge, ready)
    }

    fn accept(&mut self, listener: u32, offset: u64, bits: u8, wake: Handle) -> Result<proto::AcceptReply<Handle>, proto::Error> {
        let badge = self.caller;
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.accept(badge, listener, offset, bits, wake)
    }

    fn connect(&mut self, peer: proto::Endpoint, offset: u64, bits: u8, wake: Handle) -> Result<proto::ConnectReply<Handle>, proto::Error> {
        let (badge, local) = (self.caller, self.lease.map(|l| l.address));
        let mut tcp = self.tcp.take().ok_or(proto::Error::NoRoom)?;
        let result = tcp.connect(badge, local, peer, (offset, bits), wake, self);
        self.tcp = Some(tcp);
        result
    }

    fn close(&mut self, connection: u32) -> Result<proto::CloseReply, proto::Error> {
        let badge = self.caller;
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.close(badge, connection)
    }

    fn reset(&mut self, connection: u32) -> Result<proto::ResetReply, proto::Error> {
        let badge = self.caller;
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.reset_conn(badge, connection)
    }

    fn unlisten(&mut self, listener: u32) -> Result<proto::UnlistenReply, proto::Error> {
        let badge = self.caller;
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.unlisten(badge, listener)
    }

    fn inspect(&mut self) -> Result<proto::InspectReply, proto::Error> {
        if !silica_protocols::scope::has(self.caller, silica_protocols::scope::TCP_OBSERVE) {
            return Err(proto::Error::NotGranted);
        }
        let (ipv4, prefix, router) = match self.lease {
            Some(l) => (l.address.to_u32(), l.prefix, l.router.map_or(0, |r| r.to_u32())),
            None => (0, 0, 0),
        };
        let rx_dropped =
            self.dropped.malformed.iter().sum::<u64>() + self.dropped.not_ours + self.dropped.unresolved + self.dropped.no_slot;
        let (active_conns, time_wait_conns, listeners) = self.tcp.as_ref().map_or((0, 0, 0), tcp::Tcp::stats);
        Ok(proto::InspectReply { ipv4, prefix, router, rx_dropped, active_conns, time_wait_conns, listeners })
    }

    fn open_udp(&mut self, port: u16, ready: Handle) -> Result<proto::OpenUdpReply<Handle>, proto::Error> {
        self.udp_dns.open_udp(self.caller, port, ready)
    }

    fn open_dns(&mut self) -> Result<proto::OpenDnsReply<Handle>, proto::Error> {
        let caller = self.caller;
        self.udp_dns.open_dns(caller, |rights, badge| self.delegations.give(caller, rights, badge))
    }

    fn get_config(&mut self) -> Result<proto::GetConfigReply, proto::Error> {
        if !silica_protocols::scope::has(self.caller, silica_protocols::scope::TCP_OBSERVE) {
            return Err(proto::Error::NotGranted);
        }
        Ok(proto::GetConfigReply { config: self.config.clone() })
    }

    fn set_config(&mut self, config: proto::NetConfig) -> Result<proto::SetConfigReply, proto::Error> {
        if !silica_protocols::scope::has(self.caller, silica_protocols::scope::TCP_CONTROL) {
            return Err(proto::Error::NotGranted);
        }
        validate_net_config(&config)?;
        let now = silica_rt::clock().now();
        let prev_addr = self.lease.map(|l| l.address);
        save_config(self.keep, &config);
        let static_lease = lease_from_config(&config);
        self.config = config;
        if self.nic.is_none() {
            return Ok(proto::SetConfigReply {});
        }
        if let Some(static_lease) = static_lease {
            if prev_addr != Some(static_lease.address) {
                if let Some(tcp) = self.tcp.as_mut() {
                    tcp.address_gone();
                }
                self.udp_dns.address_gone();
            }
            self.dhcp = Some(Client::resume(self.mac, static_lease, now));
            self.lease = Some(static_lease);
            self.keep_lease();
            if let Some(r) = static_lease.router {
                self.ping(now, r);
            }
            println!("netd: switched to static {}/{}", static_lease.address, static_lease.prefix);
        } else {
            if prev_addr.is_some() {
                if let Some(tcp) = self.tcp.as_mut() {
                    tcp.address_gone();
                }
                self.udp_dns.address_gone();
            }
            self.lease = None;
            if let Some(k) = self.keep {
                k.write64(0, 0);
            }
            self.dhcp = Some(Client::new(self.mac, now));
            self.more = true;
            println!("netd: switched to DHCP");
        }
        Ok(proto::SetConfigReply {})
    }

    fn delegate(&mut self, scopes: u64, watch: Handle) -> Result<proto::DelegateReply<Handle>, proto::Error> {
        self.delegations.delegate(self.caller, scopes, watch)
    }

    fn listen_v2(&mut self, bind: proto::SockAddr, ready: Handle) -> Result<proto::ListenV2Reply, proto::Error> {
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.listen_v2(self.caller, bind, ready)
    }

    fn accept_v2(&mut self, listener: u32, offset: u64, bits: u8, wake: Handle) -> Result<proto::AcceptV2Reply<Handle>, proto::Error> {
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.accept_v2(self.caller, listener, offset, bits, wake)
    }

    fn connect_v2(
        &mut self,
        peer: proto::SockAddr,
        offset: u64,
        bits: u8,
        wake: Handle,
    ) -> Result<proto::ConnectV2Reply<Handle>, proto::Error> {
        let badge = self.caller;
        let local_v4 = self.lease.map(|l| l.address);
        let local_v6 = self
            .nic
            .is_some()
            .then(|| if peer.v6 { self.ipv6.source_for(Ipv6::from_u64_pair(peer.hi, peer.lo)) } else { self.ipv6.link_local });
        let mut tcp = self.tcp.take().ok_or(proto::Error::NoRoom)?;
        let result = tcp.connect_v2(badge, local_v4, local_v6, peer, (offset, bits), wake, self);
        self.tcp = Some(tcp);
        result
    }

    fn conn_state(&mut self, connection: u32) -> Result<proto::ConnStateReply, proto::Error> {
        self.tcp.as_ref().ok_or(proto::Error::NoRoom)?.conn_state(self.caller, connection)
    }

    fn set_options(&mut self, connection: u32, options: proto::TcpOptions) -> Result<proto::SetOptionsReply, proto::Error> {
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.set_options(self.caller, connection, options)
    }

    fn set_options_v2(&mut self, connection: u32, options: proto::TcpOptionsV2) -> Result<proto::SetOptionsV2Reply, proto::Error> {
        self.tcp.as_mut().ok_or(proto::Error::NoRoom)?.set_options_v2(self.caller, connection, options)
    }

    fn get_options_v2(&mut self, connection: u32) -> Result<proto::GetOptionsV2Reply, proto::Error> {
        self.tcp.as_ref().ok_or(proto::Error::NoRoom)?.get_options_v2(self.caller, connection)
    }

    fn open_udp_v2(&mut self, bind: proto::SockAddr, ring: Handle, ready: Handle) -> Result<proto::OpenUdpV2Reply<Handle>, proto::Error> {
        let caller = self.caller;
        self.udp_dns.open_udp_v2(caller, bind, ring, ready, |rights, badge| self.delegations.give(caller, rights, badge))
    }

    fn inspect_v2(&mut self) -> Result<proto::InspectV2Reply, proto::Error> {
        if !scope::has(self.caller, scope::TCP_OBSERVE) {
            return Err(proto::Error::NotGranted);
        }
        let (ipv4, ipv4_prefix, ipv4_router) = match self.lease {
            Some(l) => (l.address.to_u32(), l.prefix, l.router.map_or(0, |r| r.to_u32())),
            None => (0, 0, 0),
        };
        let (ipv6_ll_hi, ipv6_ll_lo) = if self.nic.is_some() { self.ipv6.link_local.to_u64_pair() } else { (0, 0) };
        let (ipv6_global_hi, ipv6_global_lo) = if self.nic.is_some() { self.ipv6.global.map_or((0, 0), Ipv6::to_u64_pair) } else { (0, 0) };
        let (ipv6_router_hi, ipv6_router_lo) = if self.nic.is_some() { self.ipv6.router.map_or((0, 0), Ipv6::to_u64_pair) } else { (0, 0) };
        let rx_dropped =
            self.dropped.malformed.iter().sum::<u64>() + self.dropped.not_ours + self.dropped.unresolved + self.dropped.no_slot;
        let (active_conns, time_wait_conns, listeners) = self.tcp.as_ref().map_or((0, 0, 0), tcp::Tcp::stats);
        Ok(proto::InspectV2Reply {
            status: proto::NetStatus {
                ipv4,
                ipv4_prefix,
                ipv4_router,
                ipv6_ll_hi,
                ipv6_ll_lo,
                ipv6_global_hi,
                ipv6_global_lo,
                ipv6_prefix: self.ipv6.prefix_len,
                ipv6_router_hi,
                ipv6_router_lo,
                rx_dropped,
                active_conns,
                time_wait_conns,
                listeners,
                udp_sockets: self.udp_dns.udp_socket_count(),
            },
        })
    }
}

impl udp_proto::Server<Handle> for Stack {
    fn local_endpoint(&mut self) -> Result<udp_proto::LocalEndpointReply, udp_proto::Error> {
        self.udp_dns.local_endpoint(self.caller, self.lease.as_ref())
    }

    fn send_to<'a>(&'a mut self, peer: udp_proto::Endpoint, data: &'a [u8]) -> Result<udp_proto::SendToReply, udp_proto::Error> {
        let dst = IpAddr::V4(Ipv4::from_u32(peer.address));
        let (ipv6_ll, ipv6_global) = if self.nic.is_some() { (Some(self.ipv6.link_local), self.ipv6.global) } else { (None, None) };
        let (local, local_port) =
            self.udp_dns.validate_send_ip(self.caller, self.lease.as_ref(), ipv6_ll, ipv6_global, dst, peer.port, data.len())?;
        if !dst.is_loopback() && self.nic.is_none() {
            return Err(udp_proto::Error::NoAddress);
        }
        if !dst.is_loopback() && self.lease.is_some_and(|l| l.address != Ipv4::from_u32(peer.address)) && self.free == 0 {
            return Err(udp_proto::Error::NoRoom);
        }
        self.dispatch_udp_tx(local, local_port, dst, peer.port, data);
        Ok(udp_proto::SendToReply { sent: data.len() as u32 })
    }

    fn recv_from<'a>(&'a mut self) -> Result<udp_proto::RecvFromReply<'a>, udp_proto::Error> {
        self.udp_dns.recv_from(self.caller)
    }

    fn close(&mut self) -> Result<udp_proto::CloseReply, udp_proto::Error> {
        self.udp_dns.close_udp(self.caller)
    }

    fn local_addr(&mut self) -> Result<udp_proto::LocalAddrReply, udp_proto::Error> {
        let (ipv6_ll, ipv6_global) = if self.nic.is_some() { (Some(self.ipv6.link_local), self.ipv6.global) } else { (None, None) };
        self.udp_dns.local_addr(self.caller, self.lease.as_ref(), ipv6_ll, ipv6_global)
    }

    fn send_to_v2<'a>(&'a mut self, peer: udp_proto::SockAddr, data: &'a [u8]) -> Result<udp_proto::SendToV2Reply, udp_proto::Error> {
        let dst = IpAddr::from_wire(peer.v6, peer.hi, peer.lo);
        let (ipv6_ll, ipv6_global) = if self.nic.is_some() { (Some(self.ipv6.link_local), self.ipv6.global) } else { (None, None) };
        let (local, local_port) =
            self.udp_dns.validate_send_ip(self.caller, self.lease.as_ref(), ipv6_ll, ipv6_global, dst, peer.port, data.len())?;
        if !dst.is_loopback() && self.nic.is_none() {
            return Err(udp_proto::Error::NoAddress);
        }
        if !dst.is_loopback() && self.free == 0 {
            return Err(udp_proto::Error::NoRoom);
        }
        self.dispatch_udp_tx(local, local_port, dst, peer.port, data);
        Ok(udp_proto::SendToV2Reply { sent: data.len() as u32 })
    }

    fn recv_from_v2<'a>(&'a mut self) -> Result<udp_proto::RecvFromV2Reply<'a>, udp_proto::Error> {
        self.udp_dns.recv_from_v2(self.caller)
    }

    fn set_options(&mut self, options: udp_proto::UdpOptions) -> Result<udp_proto::SetOptionsReply, udp_proto::Error> {
        self.udp_dns.udp_set_options(self.caller, options)
    }

    fn get_options(&mut self) -> Result<udp_proto::GetOptionsReply, udp_proto::Error> {
        self.udp_dns.udp_get_options(self.caller)
    }

    fn set_gso(&mut self, segment_size: u16) -> Result<udp_proto::SetGsoReply, udp_proto::Error> {
        self.udp_dns.udp_set_gso(self.caller, segment_size)
    }

    fn path_mtu(&mut self) -> Result<udp_proto::PathMtuReply, udp_proto::Error> {
        self.udp_dns.udp_path_mtu(self.caller)
    }
}

impl dns_proto::Server<Handle> for Stack {
    fn query<'a>(&'a mut self, name: &'a str, ready: Handle) -> Result<dns_proto::QueryReply, dns_proto::Error> {
        let now = silica_rt::clock().now();
        let ipv6_dns = self.ipv6.dns;
        let ipv6_dns_count = if self.nic.is_some() { self.ipv6.dns_count } else { 0 };
        let (query_id, slot) = self.udp_dns.dns_query(self.caller, self.lease.as_ref(), &ipv6_dns[..ipv6_dns_count], now, name, ready)?;
        if let Some(slot) = slot {
            self.send_dns_slot(slot);
        }
        Ok(dns_proto::QueryReply { query_id })
    }

    fn poll<'a>(&'a mut self, query_id: u32) -> Result<dns_proto::PollReply<'a>, dns_proto::Error> {
        self.udp_dns.dns_poll(self.caller, query_id)
    }

    fn cancel(&mut self, query_id: u32) -> Result<dns_proto::CancelReply, dns_proto::Error> {
        self.udp_dns.dns_cancel(self.caller, query_id)
    }

    fn query_v2<'a>(
        &'a mut self,
        name: &'a str,
        kind: dns_proto::QueryKind,
        ready: Handle,
    ) -> Result<dns_proto::QueryV2Reply, dns_proto::Error> {
        let now = silica_rt::clock().now();
        let ipv6_dns = self.ipv6.dns;
        let ipv6_dns_count = if self.nic.is_some() { self.ipv6.dns_count } else { 0 };
        let (query_id, slot) =
            self.udp_dns.dns_query_v2(self.caller, self.lease.as_ref(), &ipv6_dns[..ipv6_dns_count], now, name, kind, ready)?;
        if let Some(slot) = slot {
            self.send_dns_slot(slot);
        }
        Ok(dns_proto::QueryV2Reply { query_id })
    }

    fn poll_v2<'a>(&'a mut self, query_id: u32) -> Result<dns_proto::PollV2Reply<'a>, dns_proto::Error> {
        self.udp_dns.dns_poll_v2(self.caller, query_id)
    }

    fn query_rr<'a>(&'a mut self, name: &'a str, qtype: u16, ready: Handle) -> Result<dns_proto::QueryRrReply, dns_proto::Error> {
        let now = silica_rt::clock().now();
        let ipv6_dns = self.ipv6.dns;
        let ipv6_dns_count = if self.nic.is_some() { self.ipv6.dns_count } else { 0 };
        let (query_id, slot) =
            self.udp_dns.dns_query_rr(self.caller, self.lease.as_ref(), &ipv6_dns[..ipv6_dns_count], now, name, qtype, ready)?;
        if let Some(slot) = slot {
            self.send_dns_slot(slot);
        }
        Ok(dns_proto::QueryRrReply { query_id })
    }

    fn poll_rr<'a>(&'a mut self, query_id: u32) -> Result<dns_proto::PollRrReply<'a>, dns_proto::Error> {
        self.udp_dns.dns_poll_rr(self.caller, query_id)
    }
}

/// How a time server is named to `ntp::Steps`: its address and port.
fn server_key((a, port): (Ipv4, u16)) -> u64 {
    u64::from(a.to_u32()) << 16 | u64::from(port)
}
