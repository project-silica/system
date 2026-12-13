//! The remote management service (component D21): an owner on another
//! machine inspects, steers and updates this one.
//!
//! It listens on TCP port 22 (`silica.remote.Session`'s page is the wire;
//! `silica_remote` the framing) and answers only owners: a connection's
//! first message is a Noise IK handshake whose initiator key must be one
//! of the owners the machine was given (the boot archive's `remote.owners`),
//! sealed to this machine's key (its `key`, made on the machine), and made later than every
//! first message taken from that owner before (`silica_remote::stamp`;
//! the newest time of each kept across this service's restarts in its kept
//! page), so a recorded one sent again is refused at once. Anyone else is
//! closed on without an answer and said in the log. A connection is an
//! owner's session only once its first sealed message opens: until then
//! (10 s at most) it holds one of eight places, two from any one address:
//! a connection that has not given an owner's handshake in its first
//! second gives its place to newer ones, the oldest first, and one an
//! owner's handshake was answered on never does (`make_room`). A session
//! is closed when no whole message has come for an hour
//! (or what that owner's line of `remote.owners` says: `idle=<seconds>`); bytes that
//! make no message keep nothing open.
//!
//! After the handshake every call a session makes is the same IDL request
//! a program here would make, and goes on to the provider unchanged:
//! channel 1 is the service manager (`silica.system.Manager`), 2 the log
//! (`silica.log.Reader`), 3 the device manager, 4 the network stack, 5 the
//! system as it is installed (`silica.system.Slots`), 6 the package store
//! (`silica.pkg.Store`: a bundle's manifest and pieces are sent as a
//! program is, and taken in only if one of the machine's keys signed it;
//! only an owner whose line names `packages` takes one in). Each
//! goes through a capability the service manager minted for that owner
//! alone from their line of `remote.owners` (`owners=` in this service's
//! declaration): what they may do (`observe`, `control`, `update`, `power`,
//! or a role: `observer`, `operator`, `deployer`), to which services
//! (`controls=`, within this declaration's), under which policy
//! (`policy=`), and whether the local operator froze remote management. The
//! providers hold each owner to it; this service holds no capability to
//! them of its own, so a program run in its place holds no more than its
//! owners were given (`remote-rogue`), and nothing a session sends is
//! trusted here beyond its framing. A call whose answer is a capability
//! (`program`) is not made: a session carries none. A program an owner
//! sends (`send`, a piece a call, up to 64 KiB of calls ahead of their
//! answers) is held here, in this service's own memory, one for each
//! owner, until that owner's `update`: the service manager then lends that
//! owner memory for it (`program`), this service writes the program there
//! and passes the `update` on. The service manager holds nothing an owner
//! sent before that, and no owner waits for another. A new system is sent
//! the same way, a piece of it at a time: a `silica.system.Slots` `write`
//! from a session, whose frame no session can carry, is written from what
//! its owner sent, in a frame this service makes for that one call.
//!
//! The log names who did what: every session's start and end with its
//! owner's name and address, and every call that changes the system
//! (stop, start, restart, update, revert, shutdown; a new system put on
//! trial, the one before put back).
//!
//! Without a key or an owner, it says so and ends: remote management is
//! off on a machine that was not provisioned for it.
#![no_std]
#![no_main]

use silica_crypto::noise::{self, Keypair, Responder, Transport};
use silica_idl_rt::{CapList, Transport as _, TransportError};
use silica_net::tcp::{Read, Stream, Tcp};
use silica_protocols::device::manager as devices;
use silica_protocols::net::tcp as net_tcp;
use silica_protocols::pkg::store as pkg_store;
use silica_protocols::remote::session;
use silica_protocols::scope;
use silica_protocols::system::manager;
use silica_protocols::system::slots as system_slots;
use silica_remote::{Floor, Frames, MAX_FRAME, MAX_MESSAGE, PROLOGUE, Policy, Stamp, Status, TAG};
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

/// Grants, in the order the declaration's needs, files, key and owners give
/// them: after the key, for each owner of `remote.owners` in the file's
/// order, a capability to each of [`PROTOCOLS`] the service manager minted
/// for that owner (an empty slot where their line gives none of it).
const TCP: u64 = slots::FIRST_GRANT;
const OWNERS_FILE: u64 = slots::FIRST_GRANT + 1;
const KEY: u64 = slots::FIRST_GRANT + 2;
const OWNER_BLOCK: u64 = slots::FIRST_GRANT + 3;

/// The protocols a session carries, on channels 1..=6: the declaration's
/// `owners=`, in its order.
const PROTOCOLS: [&str; 6] =
    [manager::NAME, silica_protocols::log::reader::NAME, devices::NAME, net_tcp::NAME, system_slots::NAME, pkg_store::NAME];

/// Owner `o`'s capability to `PROTOCOLS[c]`, if the service manager minted one.
fn owner_slot(o: usize, c: usize) -> Option<Cap> {
    let slot = OWNER_BLOCK + (o * PROTOCOLS.len() + c) as u64;
    matches!(sys::inspect_slot(slots::SPACE, slot), Ok(Some(_))).then_some(Cap(slot))
}
/// Owners' sessions at once; a connection past them is closed at once.
const MAX_SESSIONS: usize = 8;
/// The bytes of calls a session may send before their answers (version 4),
/// and of answers it may leave unread before it is read no more: a bound on
/// each peer, in this service's own memory (eight sessions, some 1 MiB).
const WINDOW: usize = 64 << 10;
/// Connections not yet proven an owner's (no handshake, or one answered
/// that no authenticated message has followed) at once, and from one
/// address: a new one past them takes the place of the oldest, so nobody
/// who is not an owner can keep the owners out (eight idle connections
/// every ten seconds did, and so did a recorded handshake replayed).
const MAX_UNPROVEN: usize = 8;
const MAX_UNPROVEN_FROM_ONE: usize = 2;
/// A connection not proven an owner's in this long is closed.
const HANDSHAKE: u64 = 10_000_000_000;
/// How long a new connection has to give an owner's handshake before a
/// newer one may take its place.
const GRACE: u64 = 1_000_000_000;
/// A session no whole message arrived on for this long is closed, unless
/// its owner's line of `remote.owners` sets another (`idle=<seconds>`): the
/// bound on a peer is given where the peer is named.
const IDLE: u64 = 3_600_000_000_000;

enum State {
    /// Waiting for the owner's handshake message.
    Handshake,
    Open(Transport),
}

struct Session {
    s: Stream,
    peer: String,
    /// The owner, once the handshake named one.
    owner: Option<usize>,
    /// The address it comes from.
    from: u32,
    /// An authenticated message has come since the handshake: the peer
    /// holds the handshake's keys, and is the owner (a first handshake
    /// message recorded and replayed is answered, but its sender cannot
    /// read the answer nor send one message that opens).
    proven: bool,
    /// Its handshake was answered while this machine did not know the
    /// time, so whether it is new could not be judged: the time its first
    /// message carries, by which `make_room` bounds such handshakes.
    unjudged: Option<u64>,
    state: State,
    /// What arrived and is not yet a whole message.
    input: Vec<u8>,
    /// What is to be sent, from `sent` on.
    output: Vec<u8>,
    sent: usize,
    /// When it was accepted, and when something last arrived.
    since: u64,
    last: u64,
    calls: u64,
    /// Closing: nothing more is read; it ends once its output is sent.
    closing: bool,
    done: bool,
    /// Single-use human-approved `plan_hash` awaiting the next matching mutating call.
    approved_plan: Option<[u8; 32]>,
}

struct OwnerInfo {
    key: [u8; 32],
    name: String,
    may: u64,
    idle: u64,
    controls: String,
    policy: Policy,
    approver: Option<[u8; 32]>,
    last_approve_nonce: u64,
}

/// What the service holds for every session.
struct Machine {
    key: Keypair,
    /// Each owner's key, name, scopes, idle timeout, `controls=` reach, and
    /// configured autonomy policy (`remote.owners`): what this service says
    /// of them (`whoami`) and judges its own `send` by. What an owner may do
    /// on each channel is what the provider holds their capability to.
    owners: Vec<OwnerInfo>,
    /// The program each owner is sending (`send`), held here until that
    /// owner's `update` takes it or its last session ends: at most
    /// [`MAX_PROGRAM`] bytes an owner, and no more than this service's own
    /// memory holds.
    sending: Vec<silica_remote::Sending>,
    /// The time of the newest first message taken from each owner
    /// (`silica_remote::stamp`), kept in the page the service manager keeps
    /// across this service's restarts (`keep`): one taken before a restart
    /// is no more taken after it.
    newest: Vec<u64>,
    /// The clock first messages are judged by (`silica_remote::Floor`): a
    /// step back of the machine's clock does not move it back. Kept after
    /// the newest times.
    floor: Floor,
    keep: Option<silica_rt::mmio::Mmio>,
}

impl Machine {
    /// The newest times kept for `owners` owners, the clock first messages are
    /// judged by (`silica_remote::Floor`), and each owner's last approval
    /// nonce, or zeros when the page is fresh.
    fn kept(keep: Option<&silica_rt::mmio::Mmio>, owners: usize) -> (Vec<u64>, Floor, Vec<u64>) {
        match keep {
            Some(k) => silica_remote::decode_kept(k.len() / 8, owners, |i| k.read64(8 * i)),
            None => (silica_rt::alloc::vec![0; owners], Floor::default(), silica_rt::alloc::vec![0; owners]),
        }
    }

    /// Keep the newest times, floor, and approval nonces in the keep page, whole.
    fn save(&self) {
        let Some(k) = &self.keep else { return };
        let nonces: Vec<u64> = self.owners.iter().map(|o| o.last_approve_nonce).collect();
        let _ = silica_remote::encode_kept(k.len() / 8, &self.newest, self.floor, &nonces, |i, v| k.write64(8 * i, v));
    }

    /// A first message of owner `o` made at `made` was taken.
    fn took(&mut self, o: usize, made: u64) {
        self.newest[o] = made;
        self.save();
    }

    /// The wall clock first messages are judged by now (`Floor`): the
    /// machine's, never earlier than this service has read it.
    fn judging_clock(&mut self) -> Option<u64> {
        let before = self.floor;
        let wall = self.floor.read(silica_rt::time::now().map(|w| w.ns), silica_rt::clock().now());
        if self.floor != before {
            self.save();
        }
        wall
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    // The key's text is as secret as the key (`read_key` wipes it).
    let key = match read_key(KEY) {
        Some(mut k) => {
            let pair = Keypair::new(k);
            silica_crypto::wipe(&mut k);
            pair
        }
        None => {
            println!("remote: no machine key (the service manager gives none without the machine's secret): remote management is off");
            return 0;
        }
    };
    let mut owners = Vec::new();
    if let Some(text) = read_file(OWNERS_FILE) {
        // The service manager read the same file at boot, checked every line
        // (scopes, `controls=`) and minted each owner's capabilities from it;
        // here it gives keys, names, bounds and what `whoami` says.
        for o in silica_remote::parse_owners(&text) {
            match o {
                Ok(entry) => {
                    owners.push(OwnerInfo {
                        key: entry.key,
                        name: String::from(entry.name),
                        may: silica_remote::line_scopes(entry.scopes).unwrap_or(0),
                        idle: entry.idle.map_or(IDLE, |s| s.saturating_mul(1_000_000_000)),
                        controls: String::from(entry.controls.unwrap_or("")),
                        policy: entry.policy,
                        approver: entry.approver,
                        last_approve_nonce: 0,
                    });
                }
                Err(silica_remote::BadLine(n)) => {
                    println!(
                        "ERROR: remote: line {n} of remote.owners is not an owner (a key, a name, then its scopes and idle=<seconds> if any); remote management is off"
                    );
                    return 1;
                }
            }
        }
    }
    if owners.is_empty() {
        println!("remote: no owners (the boot archive's remote.owners): remote management is off");
        return 0;
    }
    // Owners the service manager minted nothing for: it refused the file
    // (its log says which line and why), or names more than it mints.
    if owners.len() > silica_remote::MAX_OWNERS || (0..owners.len()).all(|o| (0..PROTOCOLS.len()).all(|c| owner_slot(o, c).is_none())) {
        println!(
            "ERROR: remote: the service manager gave the owners of remote.owners no capability (its log says why); remote management is off"
        );
        return 1;
    }
    let mut tcp = match Tcp::on(Cap(TCP), 20, slots::EVENTS, 32, 1) {
        Ok(t) => t,
        Err(e) => {
            println!("ERROR: remote: no TCP: {e:?}");
            return 1;
        }
    };
    // On the port its declaration was given (`listen=<port>`).
    let (listener, port) = match tcp.listen() {
        Ok(l) => l,
        Err(e) => {
            println!("ERROR: remote: cannot listen on the port it was given: {e:?}");
            return 1;
        }
    };
    println!(
        "remote: listening on port {port} for {} owner{}; this machine's key is {}",
        owners.len(),
        if owners.len() == 1 { "" } else { "s" },
        core::str::from_utf8(&silica_remote::key_text(&key.public)).unwrap_or("?")
    );
    // No request loop of the runtime's: it serves from here.
    silica_rt::serving();
    // A page of 4 KiB, read and written one access at a time.
    let keep = silica_rt::mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
    let (newest, floor, approve_nonces) = Machine::kept(keep.as_ref(), owners.len());
    for (owner, nonce) in owners.iter_mut().zip(approve_nonces) {
        owner.last_approve_nonce = nonce;
    }
    let sending = owners.iter().map(|_| silica_remote::Sending::default()).collect();
    let mut m = Machine { key, owners, sending, newest, floor, keep };
    // The clock as it reads at the start, before any time server could step
    // it back (`Floor`).
    let _ = m.judging_clock();
    let mut sessions: Vec<Session> = Vec::new();
    // Asked to end (the machine goes down): every session's answers are
    // sent, then its FIN, before this service exits, so the owner who
    // asked for the shutdown hears the answer and the end of the session
    // instead of waiting on a connection nobody will end.
    let mut ending = false;
    loop {
        let now = silica_rt::clock().now();
        let mut progress = false;
        if ending && sessions.is_empty() && tcp.closing() == 0 {
            println!("remote: every session ended in order");
            return 0;
        }
        loop {
            if ending {
                break;
            }
            match tcp.accept(listener) {
                Ok(Some(s)) => {
                    progress = true;
                    let peer = s.peer.as_ref().map(|p| address(p.address, p.port)).unwrap_or_default();
                    let from = s.peer.as_ref().map_or(0, |p| p.address);
                    let mut session = Session {
                        s,
                        peer,
                        owner: None,
                        from,
                        proven: false,
                        unjudged: None,
                        state: State::Handshake,
                        input: Vec::new(),
                        output: Vec::new(),
                        sent: 0,
                        since: now,
                        last: now,
                        calls: 0,
                        closing: false,
                        done: false,
                        approved_plan: None,
                    };
                    if sessions.iter().filter(|s| s.proven && !s.closing).count() >= MAX_SESSIONS {
                        println!("remote: a connection from {} closed: {MAX_SESSIONS} sessions are open", session.peer);
                        session.close();
                    }
                    sessions.push(session);
                }
                Ok(None) => break,
                // Out of room, here or in the stack: the waiting ones wait.
                Err(silica_net::tcp::Failure::NoRoom | silica_net::tcp::Failure::Refused(silica_net::tcp::Error::NoRoom)) => break,
                Err(e) => {
                    println!("ERROR: remote: accept: {e:?}");
                    return 1;
                }
            }
        }
        let mut proven = sessions.iter().filter(|s| s.proven && !s.closing).count();
        for s in sessions.iter_mut() {
            let was_proven = s.proven && !s.closing && !s.done;
            progress |= s.step(&mut m, now, proven);
            let is_proven = s.proven && !s.closing && !s.done;
            if is_proven && !was_proven {
                proven += 1;
            } else if was_proven && !is_proven {
                proven = proven.saturating_sub(1);
            }
        }
        progress |= make_room(&mut sessions, now);
        // Ended: closed and sent, or broken.
        let mut i = 0;
        while i < sessions.len() {
            if sessions[i].done {
                let s = sessions.swap_remove(i);
                if let Some(o) = s.owner {
                    println!("remote: {}'s session from {} ended after {} calls", m.owners[o].name, s.peer, s.calls);
                    // What the owner was sending goes with its last session.
                    if !sessions.iter().any(|other| other.owner == Some(o)) {
                        m.sending[o] = silica_remote::Sending::default();
                    }
                }
                let _ = tcp.close(s.s);
                progress = true;
            } else {
                i += 1;
            }
        }
        if progress {
            continue;
        }
        // Nothing moved: each session says what it waits for, then wait
        // until the first deadline.
        let mut may_sleep = true;
        let mut deadline = u64::MAX;
        for s in sessions.iter_mut() {
            if !s.closing && !s.s.sleep_read() {
                may_sleep = false;
            }
            if s.sent < s.output.len() && !s.s.sleep_write() {
                may_sleep = false;
            }
            deadline = deadline.min(s.deadline(&m));
            // A stranger past its second may be closed for room (`make_room`).
            if !s.proven && matches!(s.state, State::Handshake) && s.since + GRACE > now {
                deadline = deadline.min(s.since + GRACE);
            }
        }
        if may_sleep {
            let bits = tcp.wait((deadline != u64::MAX).then_some(deadline));
            if bits & silica_rt::END != 0 && !ending {
                ending = true;
                for s in sessions.iter_mut() {
                    s.close();
                }
            }
        }
    }
}

/// Keep the connections not yet proven an owner's within their room, once
/// every one has been read: a connection that has given no owner's
/// handshake (a stranger, so far) and has had [`GRACE`] to give one gives
/// its place, the oldest first, while its address has more than
/// [`MAX_UNPROVEN_FROM_ONE`] such or all together more than
/// [`MAX_UNPROVEN`]. Younger ones wait their second (the stack bounds how
/// many there are), so a stream of newcomers cannot push out an owner's
/// connection before its first message is read; one whose owner's
/// handshake was answered (a fresh one: a replay is refused, `stamp`) is
/// the owner's, a round trip from proving it, and is never closed for room.
/// Handshakes answered while the machine did not know the time (`unjudged`: a
/// recording would be answered too) are bounded apart: more than
/// `MAX_UNJUDGED` close the oldest made, never an owner's new one.
/// Whether any was closed.
fn make_room(sessions: &mut [Session], now: u64) -> bool {
    let stranger = |s: &Session| !s.proven && !s.closing && matches!(s.state, State::Handshake) && now >= s.since + GRACE;
    let mut closed = false;
    // Handshakes answered while the time is unknown, unproven: a bound of
    // their own, the oldest made closed first (`unjudged_to_close`), so an
    // owner's new one outlasts recordings and is never a stranger's to lose.
    let unjudged = |s: &Session| if !s.proven && !s.closing { s.unjudged } else { None };
    while let Some(i) = silica_remote::unjudged_to_close(sessions.iter().enumerate().filter_map(|(i, s)| unjudged(s).map(|m| (i, m)))) {
        println!("remote: a connection from {} closed: newer handshakes this machine cannot judge need its place", sessions[i].peer);
        sessions[i].close();
        closed = true;
    }
    loop {
        let waiting = sessions.iter().filter(|s| !s.proven && !s.closing).count();
        let crowded = sessions
            .iter()
            .filter(|s| stranger(s))
            .map(|s| s.from)
            .find(|&a| sessions.iter().filter(|s| stranger(s) && s.from == a).count() > MAX_UNPROVEN_FROM_ONE);
        if crowded.is_none() && waiting <= MAX_UNPROVEN {
            return closed;
        }
        let Some(oldest) = sessions.iter_mut().filter(|s| stranger(s) && crowded.is_none_or(|a| s.from == a)).min_by_key(|s| s.since)
        else {
            return closed;
        };
        println!("remote: a connection from {} closed: newer ones need its place", oldest.peer);
        oldest.close();
        closed = true;
    }
}

impl Session {
    /// How long this session may stay without a whole message: its owner's.
    fn idle(&self, m: &Machine) -> u64 {
        self.owner.map_or(IDLE, |o| m.owners[o].idle)
    }

    fn deadline(&self, m: &Machine) -> u64 {
        if self.proven { self.last.saturating_add(self.idle(m)) } else { self.since + HANDSHAKE }
    }

    /// Send what is pending, then end.
    fn close(&mut self) {
        self.closing = true;
        self.input.clear();
    }

    /// Send, read and answer; whether anything moved.
    fn step(&mut self, m: &mut Machine, now: u64, proven: usize) -> bool {
        let mut progress = false;
        while self.sent < self.output.len() {
            match self.s.write(&self.output[self.sent..]) {
                Ok(0) => break,
                Ok(n) => {
                    self.sent += n;
                    progress = true;
                }
                Err(_) => {
                    self.done = true;
                    return true;
                }
            }
        }
        if self.sent == self.output.len() {
            self.output.clear();
            self.sent = 0;
            if self.closing && !self.done {
                self.s.finish();
                self.done = true;
                return true;
            }
        }
        if self.closing {
            return progress;
        }
        if now >= self.deadline(m) {
            if self.proven {
                println!("remote: {}'s session from {} closed: no message for {} s", self.who(m), self.peer, self.idle(m) / 1_000_000_000);
            } else {
                println!("remote: a connection from {} closed: no owner proven within 10 s", self.peer);
            }
            self.close();
            return true;
        }
        // Read only while fewer than a window of answers wait to be sent: a
        // peer that does not read its answers is not served more.
        if self.output.len() < WINDOW {
            let mut buf = [0u8; 4096];
            let room = (WINDOW + 2 + MAX_FRAME).saturating_sub(self.input.len()).min(buf.len());
            match self.s.read(&mut buf[..room]) {
                Ok(Read::Bytes(n)) => {
                    // Bytes alone keep nothing open: only a whole message that
                    // opens does (`message`).
                    self.input.extend_from_slice(&buf[..n]);
                    progress = true;
                }
                Ok(Read::Empty) => {}
                Ok(Read::Closed(_)) | Err(_) => {
                    self.close();
                    return true;
                }
            }
        }
        // Each whole message, in order, its answer after the last's: an owner
        // may send calls before their answers come (version 4), up to a window.
        while self.output.len() < WINDOW && !self.closing {
            match Frames::next(&self.input) {
                Ok(None) => break,
                Ok(Some((range, used))) => {
                    let mut frame = [0u8; MAX_FRAME];
                    let n = range.len();
                    frame[..n].copy_from_slice(&self.input[range]);
                    self.input.drain(..used);
                    self.message(m, &mut frame[..n], now, proven);
                    progress = true;
                }
                Err(silica_remote::BadLength(n)) => {
                    println!("remote: a connection from {} closed: a message of {n} bytes is not this protocol's", self.peer);
                    self.close();
                    progress = true;
                }
            }
        }
        progress
    }

    /// One whole message from the peer.
    fn message(&mut self, m: &mut Machine, frame: &mut [u8], now: u64, proven: usize) {
        match &mut self.state {
            State::Handshake => self.handshake(m, frame),
            State::Open(t) => {
                let Ok(n) = t.open(frame) else {
                    println!("remote: {}'s session from {} closed: a message did not open", self.who(m), self.peer);
                    return self.close();
                };
                self.last = now;
                if !self.proven {
                    if proven >= MAX_SESSIONS {
                        println!("remote: a connection from {} closed: {MAX_SESSIONS} sessions are open", self.peer);
                        return self.close();
                    }
                    self.proven = true;
                    println!("remote: {} connected from {}", self.who(m), self.peer);
                    println!("AUDIT: remote auth-ok owner={} peer={}", self.who(m), self.peer);
                }
                let mut answer = [0u8; MAX_FRAME];
                let Some(len) = self.call(m, &frame[..n], &mut answer) else {
                    println!("remote: {}'s session from {} closed: a message is not a call", self.who(m), self.peer);
                    return self.close();
                };
                let State::Open(t) = &mut self.state else { return };
                if t.seal(&mut answer[..len + TAG]).is_err() {
                    return self.close();
                }
                self.send(&answer[..len + TAG]);
            }
        }
    }

    fn who<'m>(&self, m: &'m Machine) -> &'m str {
        self.owner.map_or("?", |o| m.owners[o].name.as_str())
    }

    fn send(&mut self, frame: &[u8]) {
        self.output.extend_from_slice(&Frames::length(frame.len()));
        self.output.extend_from_slice(frame);
    }

    fn handshake(&mut self, m: &mut Machine, frame: &mut [u8]) {
        let (r, payload) = match Responder::read(PROLOGUE, &m.key, frame) {
            Ok(r) => r,
            Err(e) => {
                println!("remote: a connection from {} closed: its handshake did not open ({e:?})", self.peer);
                return self.close();
            }
        };
        let Some(o) = m.owners.iter().position(|owner| silica_crypto::equal(&owner.key, r.peer())) else {
            println!(
                "remote: a connection from {} closed: its key {} is no owner's",
                self.peer,
                core::str::from_utf8(&silica_remote::key_text(r.peer())).unwrap_or("?")
            );
            println!("AUDIT: remote auth-fail peer={}", self.peer);
            return self.close();
        };
        // Made after every first message taken from this owner: one seen
        // before, by anyone who saw it pass, opens nothing (`stamp`).
        let Some(made) = silica_remote::stamp_of(&frame[..payload]) else {
            println!("remote: a connection from {} closed: its handshake carries no time", self.peer);
            return self.close();
        };
        // Made long before this machine's clock: a recording, even when the
        // newest times were lost (the kept page is empty after a boot and
        // after this service's program changes), as long as the machine
        // knows the time (by a clock a step back does not move back:
        // `Floor`). An owner's clock may lag it by `STAMP_WINDOW`.
        // While it does not, a recording made after the newest kept cannot
        // be told from a new message: it is answered (the owner may need
        // this machine before it knows the time), but holds no place until
        // its sender proves itself, which a recording cannot (`make_room`).
        match silica_remote::judge_stamp(made, m.newest[o], m.judging_clock()) {
            Stamp::Fresh => {}
            Stamp::Unjudged => self.unjudged = Some(made),
            Stamp::Replayed => {
                println!(
                    "remote: a connection from {} closed: a handshake of {} made no later than the last taken from them (replayed, or their clock went back)",
                    self.peer, m.owners[o].name
                );
                return self.close();
            }
            Stamp::Stale(behind) => {
                println!(
                    "remote: a connection from {} closed: a handshake of {} made {} s before this machine's clock (replayed, or their clock is behind)",
                    self.peer,
                    m.owners[o].name,
                    behind / 1_000_000_000
                );
                return self.close();
            }
        }
        m.took(o, made);
        let mut e = [0u8; 32];
        silica_rt::random::fill(&mut e);
        let mut out = [0u8; noise::SECOND];
        match r.answer(&mut e, &[], &mut out) {
            Ok((t, n)) => {
                self.send(&out[..n]);
                // Not connected yet: whoever sent this first message may have
                // recorded it; the owner proves itself with its next.
                self.state = State::Open(t);
                self.owner = Some(o);
            }
            Err(e) => {
                println!("remote: a connection from {} closed: {e:?}", self.peer);
                self.close();
            }
        }
    }

    /// Answer the call in `plain` into `answer` (channel, status, reply);
    /// the answer's length, or `None` for a plaintext that is no call.
    fn call(&mut self, m: &mut Machine, plain: &[u8], answer: &mut [u8; MAX_FRAME]) -> Option<usize> {
        let (channel, request) = silica_remote::call(plain)?;
        if request.len() > MAX_MESSAGE {
            return None;
        }
        self.calls += 1;
        answer[0] = channel;
        let reply = &mut answer[2..2 + MAX_MESSAGE];
        let mut caps = CapList::new();
        let (status, n) = match channel {
            silica_remote::SESSION => {
                let before_nonce = self.owner.map(|o| m.owners[o].last_approve_nonce);
                let mut none = silica_remote::Sending::default();
                let mut dummy_nonce = 0u64;
                let dummy_key = [0u8; 32];
                let (owner_name, owner_key, may, controls, policy, approver, last_approve_nonce, program) = match self.owner {
                    Some(o) => {
                        let info = &mut m.owners[o];
                        (
                            info.name.as_str(),
                            &info.key,
                            info.may,
                            info.controls.as_str(),
                            info.policy,
                            info.approver,
                            &mut info.last_approve_nonce,
                            &mut m.sending[o],
                        )
                    }
                    None => ("", &dummy_key, 0, "", Policy::ReadOnly, None, &mut dummy_nonce, &mut none),
                };
                let frozen = remote_is_frozen(self.owner);
                let req_plan_hash = silica_remote::plan_hash(silica_remote::SESSION, request);
                let mut srv = SessionServer {
                    owner: owner_name,
                    owner_key,
                    machine_secret: &m.key.secret,
                    may,
                    controls,
                    policy,
                    approver,
                    last_approve_nonce,
                    approved_plan: &mut self.approved_plan,
                    req_plan_hash,
                    frozen,
                    program,
                };
                let out = (Status::Reply, session::dispatch(&mut srv, request, CapList::new(), reply, &mut caps));
                if let Some(o) = self.owner
                    && Some(m.owners[o].last_approve_nonce) != before_nonce
                {
                    m.save();
                }
                out
            }
            // The machine's protocols: the call goes on unchanged through the
            // capability the service manager minted for this owner to it, and
            // its provider holds the owner to their line (scopes, `controls=`,
            // policy, the local operator's freeze). Nothing is checked here
            // that a provider does not check: this service holds no authority
            // of its own to lend an owner, and none to refuse them.
            c @ 1..=6 => {
                let channel = usize::from(c) - 1;
                let Some(o) = self.owner else {
                    answer[1] = Status::Revoked as u8;
                    return Some(2);
                };
                let Some(cap) = owner_slot(o, channel) else {
                    // Their line gives none of it.
                    answer[1] = Status::Revoked as u8;
                    return Some(2);
                };
                let mut to = if channel == 2 { Channel::within(cap, silica_rt::ipc::DRIVER_CALL_LIMIT) } else { Channel::new(cap) };
                let ordinal = silica_idl_rt::request_ordinal(request).unwrap_or(0);
                // A session carries no capability either way, so a call whose
                // answer is one (`program`: memory the service manager lends)
                // would leave it lent to nobody: not made. This service makes
                // it for the owner's `update` (`lend_program`).
                if channel == 0 && ordinal == manager::ProgramRequest::ORDINAL {
                    let n = silica_idl_rt::encode_error_reply(reply, &mut caps, ordinal, manager::VERSION, &manager::Error::Refused)
                        .unwrap_or(0);
                    answer[1] = Status::Reply as u8;
                    return Some(2 + n);
                }
                if channel == 0
                    && let Some(what) = changes(ordinal)
                {
                    let name = name_in(request).unwrap_or("?");
                    println!("remote: {} asks the service manager to {what} {}", self.who(m), inert(name));
                    if m.owners[o].policy == Policy::ApproveMutations {
                        let ph = silica_remote::plan_hash(c, request);
                        if self.approved_plan == Some(ph) {
                            self.approved_plan = None;
                            println!("AUDIT: remote approve-consume owner={} action={what} service={}", self.who(m), inert(name));
                        } else {
                            println!("AUDIT: remote approval-required owner={} action={what} service={}", self.who(m), inert(name));
                            let n =
                                silica_idl_rt::encode_error_reply(reply, &mut caps, ordinal, manager::VERSION, &manager::Error::Refused)
                                    .unwrap_or(0);
                            answer[1] = Status::Reply as u8;
                            return Some(2 + n);
                        }
                    }
                }
                if channel == 4
                    && let Some(what) = system_changes(ordinal)
                {
                    println!("remote: {} asks to {what}", self.who(m));
                    if m.owners[o].policy == Policy::ApproveMutations {
                        let ph = silica_remote::plan_hash(c, request);
                        if self.approved_plan == Some(ph) {
                            self.approved_plan = None;
                            println!("AUDIT: remote approve-consume owner={} action=system-{}", self.who(m), ordinal);
                        } else {
                            println!("AUDIT: remote approval-required owner={} action=system-{}", self.who(m), ordinal);
                            let n = silica_idl_rt::encode_error_reply(
                                reply,
                                &mut caps,
                                ordinal,
                                system_slots::VERSION,
                                &system_slots::Error::NotReady,
                            )
                            .unwrap_or(0);
                            answer[1] = Status::Reply as u8;
                            return Some(2 + n);
                        }
                    }
                }
                // A new system's piece: written from what this owner sent.
                if channel == 4 && ordinal == system_slots::WriteRequest::<Handle>::ORDINAL {
                    let sent = core::mem::take(&mut m.sending[o]);
                    let (status, n) = write_slot(cap, &sent, request, reply);
                    answer[1] = status as u8;
                    return Some(2 + n);
                }
                if channel == 5
                    && let Some((what, logged)) = package_changes(ordinal)
                {
                    if logged {
                        println!("remote: {} asks the package store to {what}", self.who(m));
                    }
                    if m.owners[o].policy == Policy::ApproveMutations {
                        let ph = silica_remote::plan_hash(c, request);
                        if self.approved_plan == Some(ph) {
                            self.approved_plan = None;
                            println!("AUDIT: remote approve-consume owner={} action=package-{ordinal}", self.who(m));
                        } else {
                            println!("AUDIT: remote approval-required owner={} action=package-{ordinal}", self.who(m));
                            let n = silica_idl_rt::encode_error_reply(
                                reply,
                                &mut caps,
                                ordinal,
                                pkg_store::VERSION,
                                &pkg_store::Error::NotReady,
                            )
                            .unwrap_or(0);
                            answer[1] = Status::Reply as u8;
                            return Some(2 + n);
                        }
                    }
                    // A bundle's manifest or piece: in a frame made from what
                    // this owner sent, which is let go of whatever the answer.
                    if ordinal == pkg_store::BeginRequest::<Handle>::ORDINAL || ordinal == pkg_store::PutRequest::<Handle>::ORDINAL {
                        let sent = core::mem::take(&mut m.sending[o]);
                        let (status, n) = package_with_frame(cap, &sent, request, reply);
                        answer[1] = status as u8;
                        return Some(2 + n);
                    }
                }
                if channel == 2 && ordinal == devices::RestartRequest::ORDINAL {
                    println!("remote: {} asks the device manager to restart a driver", self.who(m));
                    if m.owners[o].policy == Policy::ApproveMutations {
                        let ph = silica_remote::plan_hash(c, request);
                        if self.approved_plan == Some(ph) {
                            self.approved_plan = None;
                            println!("AUDIT: remote approve-consume owner={} action=device-restart", self.who(m));
                        } else {
                            println!("AUDIT: remote approval-required owner={} action=device-restart", self.who(m));
                            let n =
                                silica_idl_rt::encode_error_reply(reply, &mut caps, ordinal, devices::VERSION, &devices::Error::Refused)
                                    .unwrap_or(0);
                            answer[1] = Status::Reply as u8;
                            return Some(2 + n);
                        }
                    }
                }
                // An update runs what this owner sent: written into memory
                // the service manager lends this owner for it, in this one
                // turn, so no other session's update comes between the two
                // calls. What was sent is let go of whatever the answer.
                let lent = if channel == 0 && ordinal == manager::UpdateRequest::ORDINAL {
                    let program = core::mem::take(&mut m.sending[o]);
                    lend_program(cap, &program, request)
                } else {
                    Ok(())
                };
                match lent {
                    Ok(()) => forward(&mut to, request, reply),
                    Err(e) => {
                        (Status::Reply, silica_idl_rt::encode_error_reply(reply, &mut caps, ordinal, manager::VERSION, &e).unwrap_or(0))
                    }
                }
            }
            _ => (Status::NoChannel, 0),
        };
        answer[1] = status as u8;
        Some(2 + n)
    }
}

/// Make the call `request` through `to`, its reply into `reply`.
fn forward(to: &mut Channel, request: &[u8], reply: &mut [u8]) -> (Status, usize) {
    let n = request.len();
    reply[..n].copy_from_slice(request);
    let mut caps = CapList::new();
    match to.call(reply, n, CapList::new(), &mut caps) {
        // A capability in a reply has nowhere to go: dropping it lets it go.
        Ok(m) => (Status::Reply, m),
        Err(TransportError::Revoked) => (Status::Revoked, 0),
        Err(_) => (Status::PeerGone, 0),
    }
}

/// The verb of a service manager call that changes the system, for the log.
fn changes(ordinal: u32) -> Option<&'static str> {
    Some(match ordinal {
        manager::StopRequest::ORDINAL => "stop",
        manager::StartRequest::ORDINAL => "start",
        manager::RestartRequest::ORDINAL => "restart",
        manager::UpdateRequest::ORDINAL => "update",
        manager::RevertRequest::ORDINAL => "revert",
        manager::ShutdownRequest::ORDINAL => "shut down",
        _ => return None,
    })
}

/// What a `silica.system.Slots` call that changes the system does, for the
/// log: staging a new system, putting it on trial, or putting the one before back.
fn system_changes(ordinal: u32) -> Option<&'static str> {
    Some(match ordinal {
        system_slots::BeginRequest::ORDINAL => "begin writing a new system",
        system_slots::WriteRequest::<Handle>::ORDINAL => "write a piece of a new system",
        system_slots::CommitRequest::ORDINAL => "put a new system on trial",
        system_slots::RevertRequest::ORDINAL => "put the system before back on trial",
        system_slots::InstallRequest::ORDINAL => "install the system on another disk",
        _ => return None,
    })
}

/// What a `silica.pkg.Store` call that changes the machine's software does,
/// for the log and for an owner's approval; `logged`: said in the log (a
/// bundle's pieces are not, one by one: its beginning and its end are).
fn package_changes(ordinal: u32) -> Option<(&'static str, bool)> {
    Some(match ordinal {
        pkg_store::BeginRequest::<Handle>::ORDINAL => ("begin taking in a bundle", true),
        pkg_store::PutRequest::<Handle>::ORDINAL => ("put a piece of a bundle", false),
        pkg_store::CommitRequest::ORDINAL => ("take in a bundle", true),
        pkg_store::RemoveRequest::ORDINAL => ("remove a bundle", true),
        pkg_store::CollectRequest::ORDINAL => ("free the files no bundle names", true),
        _ => return None,
    })
}

/// A frame made here holding what an owner sent (`sent`), read-only to the
/// provider the call goes to, and the capability list a request naming it
/// as its first capability is decoded with. `None`: no memory for it.
fn sent_frame(sent: &silica_remote::Sending) -> Option<(silica_rt::mem::Memory, CapList<Handle>)> {
    let bits = (sent.len().max(1) as u64).next_power_of_two().trailing_zeros().max(12) as u8;
    let memory = silica_rt::mem::Memory::new(bits).ok()?;
    let slot = silica_rt::ipc::free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, memory.frame(), Rights::READ, 0).is_err() {
        silica_rt::ipc::release_slot(slot);
        return None;
    }
    for (off, part) in sent.parts(sent.len())? {
        memory.shared().write_bytes(off, part);
    }
    let mut frame = CapList::new();
    let _ = frame.push(Handle::new(Cap(slot)));
    Some((memory, frame))
}

/// A session's `silica.pkg.Store` `begin` or `put` (`request`): its frame,
/// which the session could not carry, is one made here holding what the
/// owner sent (`sent`: for `begin` the manifest and then its signature, for
/// `put` the piece, `len` bytes of it at most), and the call goes on through
/// the owner's capability (`owners_store`) with it, which holds them to
/// their scopes and checks every byte against the bundle's signature. Its
/// reply into `reply`.
fn package_with_frame(owners_store: Cap, sent: &silica_remote::Sending, request: &[u8], reply: &mut [u8]) -> (Status, usize) {
    let ordinal = silica_idl_rt::request_ordinal(request).unwrap_or(0);
    let mut caps = CapList::new();
    let refuse = |reply: &mut [u8], caps: &mut CapList<Handle>, e: pkg_store::Error| {
        (Status::Reply, silica_idl_rt::encode_error_reply(reply, caps, ordinal, pkg_store::VERSION, &e).unwrap_or(0))
    };
    let Some((_memory, frame)) = sent_frame(sent) else { return refuse(reply, &mut caps, pkg_store::Error::NoSpace) };
    let mut to = pkg_store::Client::<Channel, Handle>::from(Channel::new(owners_store));
    let r = if ordinal == pkg_store::BeginRequest::<Handle>::ORDINAL {
        let Ok(b) = silica_idl_rt::decode_request::<Handle, pkg_store::BeginRequest<Handle>>(request, frame, ordinal) else {
            return refuse(reply, &mut caps, pkg_store::Error::Invalid);
        };
        to.begin(b.frame, b.manifest).map(|r| {
            let mut id = [0u8; 32];
            let n = r.id.len().min(id.len());
            id[..n].copy_from_slice(&r.id[..n]);
            (id, n)
        })
    } else {
        let Ok(p) = silica_idl_rt::decode_request::<Handle, pkg_store::PutRequest<Handle>>(request, frame, ordinal) else {
            return refuse(reply, &mut caps, pkg_store::Error::Invalid);
        };
        // More than was sent would be read from zeros the owner never sent.
        if p.len as usize > sent.len() {
            return refuse(reply, &mut caps, pkg_store::Error::Invalid);
        }
        to.put(p.index, p.frame, p.len, p.last).map(|_| ([0u8; 32], 0))
    };
    match r {
        Ok((id, n)) if ordinal == pkg_store::BeginRequest::<Handle>::ORDINAL => {
            let r = silica_idl_rt::encode_reply(reply, &mut caps, ordinal, pkg_store::VERSION, pkg_store::BeginReply { id: &id[..n] });
            (Status::Reply, r.unwrap_or(0))
        }
        Ok(_) => {
            (Status::Reply, silica_idl_rt::encode_reply(reply, &mut caps, ordinal, pkg_store::VERSION, pkg_store::PutReply {}).unwrap_or(0))
        }
        Err(silica_idl_rt::CallError::Error(e)) => refuse(reply, &mut caps, e),
        Err(silica_idl_rt::CallError::Transport(TransportError::Revoked)) => (Status::Revoked, 0),
        Err(_) => (Status::PeerGone, 0),
    }
}

/// A session's `silica.system.Slots` `write` (`request`): its frame, which
/// the session could not carry, is a frame made here holding the first
/// `len` bytes the owner sent (`sent`), and the call goes on through the
/// owner's capability (`owners_slots`) with it. Its reply into `reply`.
fn write_slot(owners_slots: Cap, sent: &silica_remote::Sending, request: &[u8], reply: &mut [u8]) -> (Status, usize) {
    let ordinal = system_slots::WriteRequest::<Handle>::ORDINAL;
    let mut caps = CapList::new();
    let refuse = |reply: &mut [u8], caps: &mut CapList<Handle>, e: system_slots::Error| {
        (Status::Reply, silica_idl_rt::encode_error_reply(reply, caps, ordinal, system_slots::VERSION, &e).unwrap_or(0))
    };
    // The frame: as large as what the owner sent, read-only to the slots
    // service. The request names it as its first capability, and is decoded
    // with it there.
    let bits = (sent.len().max(1) as u64).next_power_of_two().trailing_zeros().max(12) as u8;
    let Ok(memory) = silica_rt::mem::Memory::new(bits) else { return refuse(reply, &mut caps, system_slots::Error::TooLarge) };
    let Some(slot) = silica_rt::ipc::free_slot() else { return refuse(reply, &mut caps, system_slots::Error::TooLarge) };
    if sys::cap_derive(slots::SPACE, slot, memory.frame(), Rights::READ, 0).is_err() {
        silica_rt::ipc::release_slot(slot);
        return refuse(reply, &mut caps, system_slots::Error::TooLarge);
    }
    let mut frame = CapList::new();
    let _ = frame.push(Handle::new(Cap(slot)));
    let Ok(w) = silica_idl_rt::decode_request::<Handle, system_slots::WriteRequest<Handle>>(request, frame, ordinal) else {
        return refuse(reply, &mut caps, system_slots::Error::Invalid);
    };
    let Some(parts) = sent.parts(w.len as usize) else { return refuse(reply, &mut caps, system_slots::Error::Invalid) };
    for (off, part) in parts {
        memory.shared().write_bytes(off, part);
    }
    let mut to = system_slots::Client::<Channel, Handle>::from(Channel::new(owners_slots));
    let r = to.write(w.at, w.frame, w.len);
    let e = match r {
        Ok(_) => None,
        Err(silica_idl_rt::CallError::Error(e)) => Some(e),
        Err(silica_idl_rt::CallError::Transport(TransportError::Revoked)) => return (Status::Revoked, 0),
        Err(_) => return (Status::PeerGone, 0),
    };
    match e {
        None => {
            let n = silica_idl_rt::encode_reply(reply, &mut caps, ordinal, system_slots::VERSION, system_slots::WriteReply {});
            (Status::Reply, n.unwrap_or(0))
        }
        Some(e) => refuse(reply, &mut caps, e),
    }
}

/// The service a call names: each of those methods' first parameter is the
/// service's name (`shutdown`'s is not, and names nothing).
fn name_in(request: &[u8]) -> Option<&str> {
    let ordinal = silica_idl_rt::request_ordinal(request).ok()?;
    macro_rules! named {
        ($($t:ident),*) => {
            $(if ordinal == manager::$t::ORDINAL {
                return silica_idl_rt::decode_request::<Handle, manager::$t<'_>>(request, CapList::new(), ordinal).ok().map(|r| r.name);
            })*
        };
    }
    named!(StopRequest, StartRequest, RestartRequest, UpdateRequest, RevertRequest);
    (ordinal == manager::ShutdownRequest::ORDINAL).then_some("the machine")
}

/// A name a session sent, as it is shown in the log: every control
/// character, line ends among them, as `?`, so that no name ends a log line
/// or starts a forged one, or reaches a terminal as anything but text.
fn inert(name: &str) -> String {
    name.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// The largest program an owner sends: the largest the service manager
/// runs a service on.
const MAX_PROGRAM: u64 = 16 << 20;
/// What this service keeps of its own memory for its sessions and its
/// answers: a program an owner sends is given none of the last of it.
const RESERVE: u64 = 1 << 20;

/// Write the first bytes of `program` (as many as the `update` in
/// `request` names) into memory the service manager lends for them
/// (`program`), for the `update` that follows to run. `too_large` when the
/// owner sent fewer; a request that is no `update` is the service
/// manager's to refuse.
fn lend_program(owners_manager: Cap, program: &silica_remote::Sending, request: &[u8]) -> Result<(), manager::Error> {
    let ordinal = manager::UpdateRequest::ORDINAL;
    let Ok(update) = silica_idl_rt::decode_request::<Handle, manager::UpdateRequest<'_>>(request, CapList::new(), ordinal) else {
        return Ok(());
    };
    let length = usize::try_from(update.length).map_err(|_| manager::Error::TooLarge)?;
    let parts = program.parts(length).ok_or(manager::Error::TooLarge)?;
    let mut system = manager::Client::<Channel, Handle>::from(Channel::new(owners_manager));
    let memory = match system.program(update.length) {
        Ok(r) => r.memory,
        Err(silica_idl_rt::CallError::Error(e)) => return Err(e),
        Err(_) => return Err(manager::Error::Refused),
    };
    let bits = sys::inspect_slot(slots::SPACE, memory.cap().0).ok().flatten().ok_or(manager::Error::Refused)?.bits;
    let lent =
        silica_rt::mem::Lent::map(memory.cap(), bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| manager::Error::Refused)?;
    if lent.region().len() < length {
        return Err(manager::Error::Refused);
    }
    for (at, part) in parts {
        lent.region().write_bytes(at, part);
    }
    Ok(())
}

/// Whether the local operator has frozen remote mutating authority, as owner
/// `o`'s capability to the service manager can ask (`observe`; without
/// it, the owner changes nothing anyway, and it is said unfrozen).
fn remote_is_frozen(o: Option<usize>) -> bool {
    let Some(cap) = o.and_then(|o| owner_slot(o, 0)) else { return false };
    let mut system = manager::Client::<Channel, Handle>::from(Channel::new(cap));
    system.policy(manager::PolicyAction::Status).is_ok_and(|r| r.remote_frozen)
}

/// A session's own calls: owner identity, scopes, reach, policy, freeze status,
/// and the program that owner is sending.
struct SessionServer<'a> {
    owner: &'a str,
    owner_key: &'a [u8; 32],
    machine_secret: &'a [u8; 32],
    may: u64,
    controls: &'a str,
    policy: Policy,
    approver: Option<[u8; 32]>,
    last_approve_nonce: &'a mut u64,
    approved_plan: &'a mut Option<[u8; 32]>,
    req_plan_hash: [u8; 32],
    frozen: bool,
    program: &'a mut silica_remote::Sending,
}

impl session::Server<Handle> for SessionServer<'_> {
    fn protocols<'a>(&'a mut self) -> session::ProtocolsReply<'a> {
        session::ProtocolsReply { names: silica_idl_rt::Array::new(&PROTOCOLS) }
    }

    fn send(&mut self, at: u64, data: &[u8]) -> Result<session::SendReply, session::Error> {
        if self.may & (scope::SYSTEM_UPDATE | silica_remote::LINE_SYSTEM | silica_remote::LINE_PACKAGES) == 0
            || self.policy == Policy::ReadOnly
            || self.frozen
        {
            return Err(session::Error::NotAllowed);
        }
        if self.policy == Policy::ApproveMutations {
            if *self.approved_plan == Some(self.req_plan_hash) {
                *self.approved_plan = None;
            } else {
                println!("AUDIT: remote approval-required owner={} action=send", self.owner);
                return Err(session::Error::ApprovalRequired);
            }
        }
        if at == 0 {
            // Another program: the last one's memory goes first.
            *self.program = silica_remote::Sending::default();
        }
        // Held in this service's own memory (its declaration's), down to
        // what it keeps for itself: never in the service manager's.
        if at.saturating_add(data.len() as u64) > self.program.room() as u64 && silica_rt::mem::available() < RESERVE {
            return Err(session::Error::NoRoom);
        }
        match self.program.write(at, data, MAX_PROGRAM) {
            Ok(()) => Ok(session::SendReply {}),
            Err(silica_remote::NotKept::TooLarge) => Err(session::Error::TooLarge),
            Err(silica_remote::NotKept::NoRoom) => Err(session::Error::NoRoom),
        }
    }

    fn whoami<'a>(&'a mut self) -> session::WhoamiReply<'a> {
        let policy = match self.policy {
            Policy::Autonomous => session::PolicyMode::Autonomous,
            Policy::ApproveMutations => session::PolicyMode::ApproveMutations,
            Policy::ReadOnly => session::PolicyMode::ReadOnly,
        };
        let avail = silica_rt::mem::available().saturating_sub(RESERVE);
        let max_program = (self.program.room() as u64).saturating_add(avail).min(MAX_PROGRAM);
        session::WhoamiReply { owner: self.owner, scopes: self.may, controls: self.controls, policy, frozen: self.frozen, max_program }
    }

    fn approve(&mut self, plan_hash: &[u8], nonce: u64, signature: &[u8]) -> Result<session::ApproveReply, session::Error> {
        if self.policy == Policy::ReadOnly || self.frozen {
            println!("AUDIT: remote approve-rejected owner={} reason=read-only-or-frozen", self.owner);
            return Err(session::Error::NotAllowed);
        }
        let Some(approver_pub) = self.approver else {
            println!("AUDIT: remote approve-rejected owner={} reason=no-approver", self.owner);
            return Err(session::Error::NotAllowed);
        };
        let Ok(ph): Result<[u8; 32], _> = plan_hash.try_into() else {
            println!("AUDIT: remote approve-rejected owner={} reason=bad-hash-len", self.owner);
            return Err(session::Error::NotAllowed);
        };
        if nonce <= *self.last_approve_nonce {
            println!("AUDIT: remote approve-rejected owner={} reason=replay nonce={nonce}", self.owner);
            return Err(session::Error::NotAllowed);
        }
        if !silica_remote::verify_approval(self.machine_secret, &approver_pub, self.owner_key, &ph, nonce, signature) {
            println!("AUDIT: remote approve-rejected owner={} reason=bad-signature", self.owner);
            return Err(session::Error::NotAllowed);
        }
        *self.last_approve_nonce = nonce;
        *self.approved_plan = Some(ph);
        println!("AUDIT: remote approve-accepted owner={} nonce={nonce}", self.owner);
        Ok(session::ApproveReply {})
    }
}

/// A file the service manager gave in `slot` (`files=`): its text, up to
/// the first zero byte, or `None` for an empty slot or a file that is not
/// text.
fn read_file(slot: u64) -> Option<String> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok()??;
    let region = silica_rt::mem::peer(Cap(slot), info.bits, Rights::READ).ok()?;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 256];
    for at in (0..region.len()).step_by(chunk.len()) {
        region.read_bytes(at, &mut chunk);
        match chunk.iter().position(|b| *b == 0) {
            Some(end) => {
                bytes.extend_from_slice(&chunk[..end]);
                break;
            }
            None => bytes.extend_from_slice(&chunk),
        }
    }
    String::from_utf8(bytes).ok()
}

fn address(a: u32, port: u16) -> String {
    let [x, y, z, w] = a.to_be_bytes();
    silica_rt::alloc::format!("{x}.{y}.{z}.{w}:{port}")
}
/// The machine's key: the 32 bytes of this service's own key (`key` in its
/// declaration: made on the machine from its secret, the same at every
/// boot), from the frame in `slot`, the mapping let go of before it
/// returns. A key file on the boot disk (`remote.key`, as provisioned
/// before) is no longer read: every program that reaches the disk's
/// blocks could read it.
fn read_key(slot: u64) -> Option<[u8; 32]> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok()??;
    let lent = silica_rt::mem::Lent::map(Cap(slot), info.bits, Rights::READ).ok()?;
    let region = lent.region();
    let mut key = [0u8; 32];
    if region.len() < key.len() {
        return None;
    }
    region.read_bytes(0, &mut key);
    drop(lent);
    Some(key)
}
