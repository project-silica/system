#![no_std]
#![no_main]

use silica_manifest as manifest;

use libsys::root::{KIND_DEVICE, KIND_FIRMWARE, RootInfo, SLOT_DEVICES, SLOT_FIRST_UNTYPED, SLOT_INFO, SLOT_IRQS, SLOT_KLOG};
use libsys::{self as sys, ObjectType, Rights, Wait};
use manifest::{Cpu, Service, Start};
use silica_formats::ramdisk;
#[cfg(feature = "harness")]
use silica_proc::root::finish;
use silica_proc::root::{self, Root};
use silica_proc::{Child, FAULT_BADGE, Grant, Program, Restarts, spawn};
use silica_protocols::device::manager as devices;
use silica_protocols::scope;
use silica_protocols::system::manager;
use silica_protocols::watchdog::device as watchdog;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle, Listener};
use silica_rt::log::directory;
use silica_rt::mem::Object;
use silica_rt::{AGAIN_LABEL, EXIT_LABEL, println};

macro_rules! fail {
    ($($a:tt)*) => {{
        silica_rt::print!("ERROR: init: ");
        println!($($a)*);
        halt(false)
    }};
}

macro_rules! fail_with {
    ($m:expr, $($a:tt)*) => {{
        $m.last_words();
        silica_rt::print!("ERROR: init: ");
        println!($($a)*);
        halt(false)
    }};
}

fn halt(ok: bool) -> ! {
    #[cfg(feature = "harness")]
    finish(ok);
    #[cfg(not(feature = "harness"))]
    {
        let _ = ok;
        println!("init: the system cannot start; this machine stands still until it is reset");
        loop {
            let _ = sys::thread_suspend(sys::Cap(libsys::root::SLOT_THREAD));
        }
    }
}

const ADDED: u64 = 4;

fn alive(h: &Handle) -> bool {
    matches!(sys::inspect_slot(sys::Cap(libsys::root::SLOT_CAPSPACE), h.cap().0), Ok(Some(_)))
}

const SECOND: u64 = 1_000_000_000;
const CONSUMERS: u64 = 1 << 32;
const SERVICE_IDS: u64 = 1000;
const OWNER_RIGHTS: Rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);

fn serving_bit(i: usize) -> u64 {
    1u64.checked_shl(1 + i as u32).unwrap_or(0)
}
const END_WAIT: u64 = 10 * SECOND;
const MAX_PROGRAM: u64 = 16 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Status(i64),
    Fault,
    Again,
}

#[derive(Clone)]
struct CrashInfo {
    mono_ns: u64,
    instance_gen: u32,
    cause: u32,
    ip: u64,
    addr: u64,
    summary: String,
}

struct Running {
    child: Option<Child>,
    given: Vec<(u64, u64)>,
    starts: u64,
    restarts: Restarts,
    stopped: bool,
    program: Option<Vec<u8>>,
    trial: Option<Option<Vec<u8>>>,
    hash: Option<[u8; 32]>,
    files: Vec<Option<silica_rt::mem::Memory>>,
    key: Option<silica_rt::mem::Memory>,
    last_crash: Option<CrashInfo>,
    actual_memory: u8,
}

#[derive(Default)]
struct Watchdog {
    devices: Option<devices::Client<Channel, Handle>>,
    note: Option<Object>,
    driver: Option<watchdog::Client<Channel, Handle>>,
    next: u64,
    every: u64,
    said_none: bool,
}

struct Manager {
    root: Root,
    drivers: Option<silica_rt::mem::Memory>,
    info: &'static RootInfo,
    services: Vec<Service>,
    endpoints: Vec<Option<Object>>,
    running: Vec<Running>,
    events: Vec<(Object, Vec<Handle>)>,
    kept: Vec<Option<Object>>,
    sched: Vec<Object>,
    left: Vec<Option<(Object, bool)>>,
    time: silica_rt::mem::Memory,
    options: Vec<Vec<u8>>,
    order: Vec<usize>,
    described: String,
    caller: u64,
    going_down: Option<bool>,
    lent: Vec<(u64, u8, Object)>,
    log: Option<LogSetup>,
    dog: Watchdog,
    remote_frozen: bool,
    owners: Vec<Owner>,
    gates: Vec<(&'static str, Handle)>,
    served: u64,
    up: bool,
}

struct Owner {
    name: String,
    line: u64,
    controls: String,
    policy: silica_remote::Policy,
}

fn owners_of(archive: &[u8], services: &[Service]) -> Vec<Owner> {
    let Some(bytes) = ramdisk::find(archive, silica_remote::OWNERS_FILE) else {
        return Vec::new();
    };
    let Ok(text) = core::str::from_utf8(bytes) else {
        println!("ERROR: init: {} is not text; no owner is given anything", silica_remote::OWNERS_FILE);
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in silica_remote::parse_owners(text) {
        let Ok(e) = entry else {
            println!("ERROR: init: a line of {} is not an owner; no owner is given anything", silica_remote::OWNERS_FILE);
            return Vec::new();
        };
        let refuse = |why: &str| {
            println!("ERROR: init: line {} of {} {why}; no owner is given anything", e.line, silica_remote::OWNERS_FILE);
            Vec::new()
        };
        let passed = scope::SYSTEM_OBSERVE
            | scope::SYSTEM_CONTROL
            | scope::SYSTEM_UPDATE
            | scope::SYSTEM_POWER
            | silica_remote::LINE_SYSTEM
            | silica_remote::LINE_PACKAGES;
        let line = match silica_remote::line_scopes(e.scopes) {
            Ok(l) if l & !passed == 0 => l,
            Ok(_) => return refuse("gives a scope no session passes on (only observe, control, update, power, system and packages)"),
            Err(_) => return refuse("names a scope the service manager does not have"),
        };
        if line & (scope::SYSTEM_CONTROL | scope::SYSTEM_UPDATE) != 0 && e.controls.is_none() {
            return refuse("lets its owner control or update services but names none (controls=)");
        }
        if e.controls.is_some_and(|c| c.split(',').any(|n| n != "*" && !services.iter().any(|s| s.name == n))) {
            return refuse("names a service that is not declared (controls=)");
        }
        out.push(Owner { name: String::from(e.name), line, controls: String::from(e.controls.unwrap_or("")), policy: e.policy });
    }
    if out.len() > silica_remote::MAX_OWNERS {
        println!(
            "ERROR: init: {} names more than {} owners; no owner is given anything",
            silica_remote::OWNERS_FILE,
            silica_remote::MAX_OWNERS
        );
        return Vec::new();
    }
    out
}

struct LogSetup {
    service: usize,
    rings: Vec<Option<Object>>,
    added: sys::Cap,
    given: Vec<Option<(String, Handle)>>,
    first: Vec<usize>,
    directory: silica_rt::mem::Memory,
}

#[cfg(feature = "harness")]
fn option(cmdline: &'static [u8], key: &str) -> Option<&'static [u8]> {
    cmdline.split(|b| b.is_ascii_whitespace()).find_map(|w| w.strip_prefix(key.as_bytes())?.strip_prefix(b"="))
}

#[cfg(not(feature = "harness"))]
fn not_obeyed(cmdline: &'static [u8], services: &[Service]) {
    let words: Vec<&str> = cmdline
        .split(|b| b.is_ascii_whitespace())
        .filter(|w| {
            w.starts_with(b"off=")
                || services.iter().any(|s| w.strip_prefix(s.name.as_bytes()).is_some_and(|rest| rest.first() == Some(&b'.')))
        })
        .map(|w| core::str::from_utf8(w).unwrap_or("(not text)"))
        .collect();
    if !words.is_empty() {
        let shown = words.join(" ");
        println!("init: the boot command line configures no service on this image; not obeyed: {}", silica_rt::text::printable(&shown));
    }
}

impl Manager {
    fn grants(&self, i: usize) -> Result<(Vec<Grant>, [u64; 8]), &'static str> {
        let s = &self.services[i];
        let mut grants = Vec::new();
        let mut args = [0u64; 8];
        if let Some(ep) = &self.endpoints[i] {
            grants.push(Grant::lend(ep.cap(), Rights::ALL));
        }
        for (n, need) in s.needs.iter().enumerate() {
            let ep = if *need == manifest::ROOT_PROTOCOL {
                self.root.parent.exit
            } else {
                let p = self.services.iter().position(|p| p.provides == Some(*need)).ok_or("a need with no provider")?;
                self.endpoints[p].as_ref().ok_or("a provider without an endpoint")?.cap()
            };
            let scopes = s.scopes.get(n).copied().unwrap_or(0) << silica_protocols::scope::SHIFT;
            grants.push(Grant::badged(ep, Rights(Rights::WRITE.0 | Rights::GRANT.0), CONSUMERS | scopes | i as u64));
        }
        for f in &self.running[i].files {
            grants.push(match f {
                Some(m) => Grant::lend(m.frame(), Rights::READ),
                None => Grant::none(),
            });
        }
        if s.key {
            grants.push(self.running[i].key.as_ref().map_or(Grant::none(), |m| Grant::lend(m.frame(), Rights::READ)));
        }
        debug_assert!(s.owners.is_empty() || grants.len() == self.owner_block(i));
        for o in 0..if s.owners.is_empty() { 0 } else { self.owners.len() } {
            for p in 0..s.owners.len() {
                grants.push(match self.owner_cap(i, o, p) {
                    Some((gate, badge)) => Grant::badged(gate, OWNER_RIGHTS, badge),
                    None => Grant::none(),
                });
            }
        }
        if let Some(log) = self.log.as_ref().filter(|l| l.service == i) {
            debug_assert_eq!(grants.len() as u64, self.log_grants());
            grants.push(Grant::lend(self.events[i].0.cap(), Rights::ALL));
            grants.push(Grant::lend(log.directory.frame(), Rights::READ));
            let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
            for r in &log.rings {
                grants.push(match r {
                    Some(f) => Grant::lend(f.cap(), rw),
                    None => Grant::none(),
                });
            }
            for place in &log.given {
                grants.push(match place {
                    Some((_, ring)) if alive(ring) => Grant::lend(ring.cap(), rw),
                    _ => Grant::none(),
                });
            }
            args[0] = (log.rings.len() + log.given.len()) as u64;
            if matches!(sys::inspect_slot(sys::Cap(libsys::root::SLOT_CAPSPACE), SLOT_KLOG), Ok(Some(_))) {
                args[1] = grants.len() as u64;
                grants.push(Grant::lend(sys::Cap(SLOT_KLOG), Rights::READ));
            }
        }
        if s.machine {
            let info = self.info;
            grants.push(Grant::lend(sys::Cap(SLOT_INFO), Rights::READ));
            grants.push(Grant::lend(sys::Cap(SLOT_DEVICES), Rights::ALL));
            grants.push(Grant::lend(sys::Cap(SLOT_IRQS), Rights::ALL));
            let has_ports = matches!(sys::inspect_slot(sys::Cap(libsys::root::SLOT_CAPSPACE), self.root.ports.0), Ok(Some(_)));
            grants.push(if has_ports { Grant::lend(self.root.ports, Rights::ALL) } else { Grant::none() });
            grants.push(self.dog.note.as_ref().map_or(Grant::none(), |n| Grant::badged(n.cap(), Rights::WRITE, 1)));
            grants.push(Grant::lend(sys::Cap(libsys::root::SLOT_SCHED), Rights::WRITE));
            grants.push(self.drivers.as_ref().map_or(Grant::none(), |d| Grant::lend(d.frame(), Rights::READ)));
            let untyped = &info.untyped[..info.untyped_count as usize];
            let device = untyped.iter().enumerate().filter(|(_, d)| d.kind == KIND_DEVICE || d.kind == KIND_FIRMWARE);
            let before = grants.len();
            grants.extend(device.map(|(n, _)| Grant::give(sys::Cap(SLOT_FIRST_UNTYPED + n as u64))));
            args[0] = self.drivers.is_some() as u64;
            args[1] = (grants.len() - before) as u64;
        }
        if s.seed {
            let seed = silica_proc::seed(&self.root.secret, s.name, self.running[i].starts);
            for (k, word) in seed.as_chunks::<8>().0.iter().enumerate() {
                args[4 + k] = u64::from_le_bytes(*word);
            }
            args[3] = self.info.entropy_sources;
        }
        if s.keeps {
            grants.push(match &self.left[i] {
                Some((page, false)) => Grant::lend(page.cap(), Rights::READ),
                _ => Grant::none(),
            });
        }
        Ok((grants, args))
    }

    fn log_grants(&self) -> u64 {
        let l = self.log.as_ref().map_or(0, |l| l.service);
        self.endpoints[l].is_some() as u64 + self.services[l].needs.len() as u64
    }

    fn log_slot(&self, entry: usize) -> u64 {
        silica_rt::slots::FIRST_GRANT + self.log_grants() + 2 + entry as u64
    }

    fn spawn(&mut self, i: usize) -> Result<(), &'static str> {
        let s = &self.services[i];
        let image = match &self.running[i].program {
            Some(p) => p.as_slice(),
            None => ramdisk::find(self.root.archive, s.program).ok_or("its program is not in the boot archive")?,
        };
        if let Some((page, true)) = self.left[i].take_if(|(_, given)| *given) {
            #[allow(unsafe_code)]
            unsafe {
                page.destroy()
            };
        }
        let (grants, args) = self.grants(i)?;
        let log = self.log.as_ref().and_then(|l| Some((l.rings.get(i)?.as_ref()?.cap(), self.events[l.service].0.cap())));
        let events = self.events[i].0.cap();
        let _ = sys::recv(events, Wait::Poll);
        let mut mem_bits = s.memory;
        if s.provides == Some("silica.session.Manager") {
            let avail = silica_rt::mem::available();
            let remaining_need: u64 = self
                .services
                .iter()
                .enumerate()
                .filter(|(j, other)| {
                    *j != i
                        && !self.running[*j].stopped
                        && self.running[*j].child.is_none()
                        && matches!(other.start, Start::Boot | Start::Desktop)
                })
                .map(|(_, other)| 1u64.checked_shl(u32::from(other.memory)).unwrap_or(0))
                .fold(0u64, u64::saturating_add);
            let reserve = remaining_need.saturating_add(64u64 << 20).max(avail / 4);
            if avail > reserve {
                let budget = avail - reserve;
                let bits = (63 - budget.leading_zeros()) as u8;
                mem_bits = mem_bits.max(bits.min(36));
            }
        } else if s.provides == Some("silica.fs.Directory") {
            let avail = silica_rt::mem::available();
            let remaining_need: u64 = self
                .services
                .iter()
                .enumerate()
                .filter(|(j, other)| {
                    *j != i
                        && !self.running[*j].stopped
                        && self.running[*j].child.is_none()
                        && matches!(other.start, Start::Boot | Start::Desktop)
                })
                .map(|(_, other)| 1u64.checked_shl(u32::from(other.memory)).unwrap_or(0))
                .fold(0u64, u64::saturating_add);
            if avail > remaining_need.saturating_add(64u64 << 20) {
                let share = avail / 8;
                if share > 0 {
                    let bits = (63 - share.leading_zeros()) as u8;
                    mem_bits = mem_bits.max(bits.min(32));
                }
            }
        }
        let space_bits = if s.machine || mem_bits >= 30 {
            13
        } else if mem_bits >= 29 {
            12
        } else {
            10
        };
        let aspace_bits = if mem_bits >= 30 {
            21
        } else if mem_bits >= 29 {
            20
        } else if mem_bits >= 28 {
            19
        } else {
            18
        };
        let sched_grant = s.provides == Some("silica.session.Manager");
        let program = Program {
            grants: &grants,
            args,
            log,
            events: Some(events),
            keep: self.kept[i].as_ref().map(|p| p.cap()),
            sched: Some(self.sched[i].cap()),
            sched_grant,
            time: Some((self.time.frame(), self.services[i].sets_time)),
            options: &self.options[i],
            mem_bits,
            space_bits,
            aspace_bits,
            stack_bits: 18,
            isolated: s.secrets,
            contiguous: s.prefer_contiguous,
            says_serving: (self.running[i].trial.is_some() || s.provides.is_some())
                .then_some(self.dog.note.as_ref())
                .flatten()
                .map(|n| (n.cap(), serving_bit(i))),
            ..Program::new(image, SERVICE_IDS + i as u64)
        };
        let child = spawn(&self.root.parent, &program).map_err(|e| {
            println!("init: cannot start {}: {e:?} (2^{} bytes asked, {} bytes free)", s.name, mem_bits, silica_rt::mem::available());
            "it could not be started"
        })?;
        self.running[i].actual_memory = mem_bits;
        self.running[i].starts += 1;
        if let Some((_, given)) = &mut self.left[i] {
            *given = true;
        }
        self.running[i].restarts.started(silica_rt::clock().now());
        self.running[i].given =
            grants.iter().enumerate().filter(|(_, g)| g.give).map(|(n, g)| (silica_rt::slots::FIRST_GRANT + n as u64, g.cap.0)).collect();
        self.running[i].child = Some(child);
        Ok(())
    }

    fn end(&mut self, i: usize, child: Child) {
        self.take_lent_if(|c| c & 0xFFFF_FFFF == i as u64);
        let name = self.services[i].name;
        let given = core::mem::take(&mut self.running[i].given);
        for &(at, slot) in &given {
            if child.take_back(at, slot).is_err() {
                println!("ERROR: init: cannot take back what {name} was given (its slot {at})");
            }
        }
        if child.destroy().is_err() {
            println!("ERROR: init: cannot take back the memory of {name}");
        }
        for &(_, slot) in &given {
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_revoke(sys::Cap(slot)) };
        }
    }

    fn borrower(&self) -> Result<u64, manager::Error> {
        let id = 0xFFFF_FFFF | scope::owner_bits(scope::MAX_OWNERS);
        (self.caller & CONSUMERS != 0).then_some(self.caller & id).ok_or(manager::Error::Refused)
    }

    fn take_lent(&mut self, caller: u64) {
        self.take_lent_if(|c| c == caller);
    }

    fn take_lent_if(&mut self, which: impl Fn(u64) -> bool) {
        while let Some(k) = self.lent.iter().position(|(c, _, _)| which(*c)) {
            let (_, _, frame) = self.lent.swap_remove(k);
            #[allow(unsafe_code)]
            unsafe {
                frame.destroy()
            };
        }
    }

    fn ended(&mut self, m: &sys::Message) -> Option<(usize, End)> {
        let fault = m.badge & FAULT_BADGE != 0;
        let i = (m.badge & !FAULT_BADGE).checked_sub(SERVICE_IDS)? as usize;
        if i >= self.services.len() || self.running[i].child.is_none() {
            return None;
        }
        let how = match m.info.label() {
            _ if fault => End::Fault,
            EXIT_LABEL => End::Status(m.words[0] as i64),
            AGAIN_LABEL => End::Again,
            _ => return None,
        };
        if fault && self.running[i].child.as_mut().is_some_and(|c| c.answer_peer_fault(m)) {
            return None;
        }
        if fault {
            let cause = m.info.label().saturating_sub(sys::FAULT_LABEL) as u32;
            let ip = m.words[0];
            let addr = m.words[1];
            let mono_ns = silica_rt::clock().now();
            let inst_gen = self.running[i].starts as u32;
            let summary = silica_rt::alloc::format!("fault cause={cause} ip={ip:#x} addr={addr:#x}");
            println!("AUDIT: init crash service={} gen={} {}", self.services[i].name, inst_gen, summary);
            self.running[i].last_crash = Some(CrashInfo { mono_ns, instance_gen: inst_gen, cause, ip, addr, summary });
        } else if let End::Status(s) = how
            && s != 0
        {
            let mono_ns = silica_rt::clock().now();
            let inst_gen = self.running[i].starts as u32;
            let summary = silica_rt::alloc::format!("exit status={s}");
            println!("AUDIT: init crash service={} gen={} {}", self.services[i].name, inst_gen, summary);
            self.running[i].last_crash = Some(CrashInfo { mono_ns, instance_gen: inst_gen, cause: s as u32, ip: 0, addr: 0, summary });
        }
        let child = self.running[i].child.take()?;
        self.end(i, child);
        Some((i, how))
    }

    fn serves(&mut self, i: usize) {
        if self.running[i].child.is_some() && self.running[i].trial.take().is_some() {
            println!("init: {}'s new program serves; it is kept", self.services[i].name);
        }
        self.served |= serving_bit(i);
        self.check_up();
    }

    fn check_up(&mut self) {
        if self.up {
            return;
        }
        let waiting = (0..self.services.len()).any(|i| {
            let s = &self.services[i];
            s.start == Start::Boot && s.provides.is_some() && !self.running[i].stopped && self.served & serving_bit(i) == 0
        });
        if waiting {
            return;
        }
        self.up = true;
        println!("init: the system is up: every service started at boot serves");
        for i in 0..self.services.len() {
            if self.services[i].up && self.running[i].child.is_some() {
                self.tell_up(i);
            }
        }
    }

    fn tell_up(&self, i: usize) {
        let Some(slot) = silica_rt::ipc::free_slot() else { return };
        let made = sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), slot, self.events[i].0.cap(), Rights::WRITE, silica_rt::UP);
        if made.and_then(|()| sys::signal(sys::Cap(slot))).is_err() {
            println!("init: cannot tell {} the system is up", self.services[i].name);
        }
        #[allow(unsafe_code)]
        let _ = unsafe { sys::cap_delete(sys::Cap(slot)) };
        silica_rt::ipc::release_slot(slot);
    }

    fn start(&mut self, p: usize) -> Result<(), &'static str> {
        self.spawn(p)?;
        if self.up && self.services[p].up {
            self.tell_up(p);
        }
        let Some(protocol) = self.services[p].provides else { return Ok(()) };
        for (c, s) in self.services.iter().enumerate() {
            if c == p || self.running[c].child.is_none() {
                continue;
            }
            if let Some(n) = s.needs.iter().position(|need| *need == protocol)
                && let Some(note) = self.events[c].1.get(n)
            {
                let _ = sys::signal(note.cap());
            }
        }
        Ok(())
    }

    fn say_end(&self, i: usize, how: End) {
        let name = self.services[i].name;
        match how {
            End::Status(0) => println!("init: {name} ended"),
            End::Status(s) => println!("init: {name} ended with status {s}"),
            End::Fault => println!("init: {name} faulted"),
            End::Again => println!("init: {name} ended asking to be started again, which only a driver's device needs: a failure"),
        }
    }

    fn after(&mut self, i: usize, how: End) {
        let name = self.services[i].name;
        self.say_end(i, how);
        let failed = how != End::Status(0);
        if failed && self.running[i].trial.is_some() && !self.running[i].stopped {
            println!("init: {name}'s new program failed before it served; it is started on the program before it");
            self.undo_update(i);
            self.start_again(i, " on the program before its update");
            return;
        }
        if !failed || !self.services[i].restart || self.running[i].stopped {
            return;
        }
        let now = silica_rt::clock().now();
        let due = self.running[i].restarts.failed(now);
        if due > now {
            let r = self.running[i].restarts;
            println!("init: {name} has failed {} times in a row; it is started again in {} ms", r.streak, (due - now) / 1_000_000);
            return;
        }
        self.start_again(i, "");
    }

    fn start_again(&mut self, i: usize, how: &str) {
        let name = self.services[i].name;
        match self.start(i) {
            Ok(()) => println!("init: {name} started again{how}"),
            Err(e) => {
                let now = silica_rt::clock().now();
                let due = self.running[i].restarts.failed(now);
                println!("ERROR: init: {name}: {e}; tried again in {} ms", (due - now) / 1_000_000);
            }
        }
    }

    fn restart_due(&mut self) -> Option<u64> {
        let now = silica_rt::clock().now();
        for i in 0..self.services.len() {
            let r = &self.running[i];
            if r.restarts.due != 0 && r.restarts.due <= now && r.child.is_none() && !r.stopped {
                self.start_again(i, "");
            }
        }
        self.running.iter().filter(|r| r.restarts.due != 0 && r.child.is_none() && !r.stopped).map(|r| r.restarts.due).min()
    }

    fn watch_watchdog(&mut self) {
        let Some(p) = self.services.iter().position(|s| s.provides == Some("silica.device.Manager")) else { return };
        let Some(ep) = self.endpoints[p].as_ref().map(Object::cap) else { return };
        let badge = (CONSUMERS + self.services.len() as u64) | (scope::DEVICE_WATCHDOG << scope::SHIFT);
        let Some(slot) = silica_rt::ipc::free_slot() else { return };
        if sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), slot, ep, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge).is_err() {
            silica_rt::ipc::release_slot(slot);
            return;
        }
        self.dog.devices =
            Some(devices::Client::from(Channel::owned_within(Handle::new(sys::Cap(slot)), silica_rt::ipc::DRIVER_CALL_LIMIT)));
    }

    fn find_watchdog(&mut self) {
        if self.dog.driver.as_mut().is_some_and(|d| d.pet().is_ok()) {
            return;
        }
        self.dog.driver = None;
        let Some(devs) = self.dog.devices.as_mut() else { return };
        let id = match devs.list(devices::Class::Watchdog, 0) {
            Ok(r) => r.devices.iter().next().map(|d| d.id),
            Err(e) => {
                println!("init: the device manager did not list watchdogs ({e:?}); asked again when it next says it has one");
                return;
            }
        };
        let Some(id) = id else {
            self.dog.driver = None;
            if !self.dog.said_none {
                println!("init: this machine has no hardware watchdog: a hung machine is not reset");
                self.dog.said_none = true;
            }
            return;
        };
        let opened = match devs.open(id, None) {
            Ok(o) => o,
            Err(e) => {
                println!(
                    "init: the device manager did not hand over the watchdog's driver ({e:?}); asked again when it next says it has one"
                );
                return;
            }
        };
        let mut driver = watchdog::Client::from(Channel::owned_within(opened.driver, silica_rt::ipc::DRIVER_CALL_LIMIT));
        let info = match driver.info() {
            Ok(i) => i,
            Err(e) => {
                println!(
                    "ERROR: init: the watchdog's driver did not say what it is ({e:?}): nothing pets the watchdog, which resets this machine"
                );
                return;
            }
        };
        if info.reset_last_boot {
            println!("init: the last boot was reset by the watchdog");
        }
        self.dog.every = (info.timeout_ms as u64 * 1_000_000 / 3).max(1_000_000);
        println!(
            "init: the watchdog resets this machine {} s after the last pet; petted every {} s",
            info.timeout_ms / 1000,
            self.dog.every / SECOND
        );
        self.dog.driver = Some(driver);
        self.dog.next = 0;
        self.pet_watchdog();
    }

    fn pet_watchdog(&mut self) -> Option<u64> {
        let driver = self.dog.driver.as_mut()?;
        let now = silica_rt::clock().now();
        if now >= self.dog.next {
            if driver.pet().is_err() {
                self.dog.driver = None;
                return None;
            }
            self.dog.next = now + self.dog.every;
        }
        Some(self.dog.next)
    }

    fn tend_watchdog(&mut self) -> Option<u64> {
        self.pet_watchdog()
    }

    fn step(&mut self, listener: &mut Listener, wait: Wait, watch: Option<usize>) -> Result<Option<(usize, End)>, ()> {
        let pet = self.tend_watchdog();
        let until = match (wait, pet) {
            (Wait::Until(t), Some(p)) => Wait::Until(t.min(p)),
            (Wait::Forever, Some(p)) => Wait::Until(p),
            (w, _) => w,
        };
        let got = match self.dog.note.as_ref() {
            Some(note) => listener.recv_listening(note.cap(), until),
            None => listener.recv(until),
        };
        let m = match got {
            Ok(m) => m,
            Err(_) if matches!(wait, Wait::Forever) || matches!(wait, Wait::Until(t) if silica_rt::clock().now() < t) => {
                self.tend_watchdog();
                return Ok(None);
            }
            Err(_) => return Err(()),
        };
        if m.info == sys::MsgInfo::NOTIFIED {
            for i in 0..self.services.len().min(63) {
                if m.badge & serving_bit(i) != 0 {
                    self.serves(i);
                }
            }
            if m.badge & 1 != 0 {
                self.find_watchdog();
            }
            return Ok(None);
        }
        if m.badge >= CONSUMERS && m.badge & FAULT_BADGE == 0 {
            self.caller = m.badge;
            listener.answer(&m, |request, caps, reply, reply_caps| {
                if silica_idl_rt::Header::decode(request).is_ok_and(|h| !h.reply && h.ordinal == manager::ListRequest::ORDINAL) {
                    self.answer_list(request, caps, reply, reply_caps)
                } else {
                    manager::dispatch(self, request, caps, reply, reply_caps)
                }
            });
            if let Some(reboot) = self.going_down.take() {
                self.go_down(reboot);
            }
            return Ok(None);
        }
        match self.ended(&m) {
            Some((j, how)) if Some(j) == watch => Ok(Some((j, how))),
            Some((j, how)) => {
                self.after(j, how);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    fn end_in_order(&mut self, i: usize) {
        let name = self.services[i].name;
        let slot = silica_rt::ipc::free_slot();
        let asked = slot.is_some_and(|s| {
            let made = sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), s, self.events[i].0.cap(), Rights::WRITE, silica_rt::END);
            let ok = made.and_then(|()| sys::signal(sys::Cap(s))).is_ok();
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_delete(sys::Cap(s)) };
            silica_rt::ipc::release_slot(s);
            ok
        });
        if !asked {
            println!("init: cannot ask {name} to end; it is ended where it stands");
            return;
        }
        let id = SERVICE_IDS + i as u64;
        let deadline = silica_rt::clock().now() + END_WAIT;
        let exit = self.root.parent.exit;
        match silica_proc::wait_for_end(
            deadline,
            || silica_rt::clock().now(),
            |d| sys::recv(exit, Wait::Until(d)),
            |m| {
                if m.badge & !FAULT_BADGE != id {
                    if let Some((j, how)) = self.ended(&m) {
                        self.say_end(j, how);
                    }
                    return silica_proc::EndStep::Continue;
                }
                let fault = m.badge & FAULT_BADGE != 0;
                if fault && self.running[i].child.as_mut().is_some_and(|c| c.answer_peer_fault(&m)) {
                    return silica_proc::EndStep::Continue;
                }
                if !fault && m.info.label() != EXIT_LABEL {
                    return silica_proc::EndStep::Continue;
                }
                if !fault && m.words[0] == 0 { silica_proc::EndStep::InOrder } else { silica_proc::EndStep::Failed }
            },
        ) {
            silica_proc::EndOutcome::InOrder => println!("init: {name} ended in order"),
            silica_proc::EndOutcome::Failed => println!("init: {name} did not end in order"),
            silica_proc::EndOutcome::TimedOut => {
                println!("init: {name} did not end within {} s; it is ended where it stands", END_WAIT / SECOND);
            }
        }
    }

    fn last_words(&mut self) {
        if let Some(l) = self.log.as_ref().map(|l| l.service)
            && self.running[l].child.is_some()
        {
            self.end_in_order(l);
            self.stop(l);
        }
    }

    fn gave_logs(&self, i: usize) -> bool {
        self.log
            .as_ref()
            .is_some_and(|l| l.given[l.first[i]..l.first[i] + self.services[i].logs as usize].iter().flatten().any(|(_, ring)| alive(ring)))
    }

    fn stop(&mut self, i: usize) -> bool {
        self.running[i].stopped = true;
        self.running[i].restarts.cancel();
        match self.running[i].child.take() {
            Some(child) => {
                self.end(i, child);
                true
            }
            None => false,
        }
    }

    fn undo_update(&mut self, i: usize) {
        if let Some(before) = self.running[i].trial.take() {
            self.running[i].program = before;
            self.running[i].hash = None;
            self.fresh_keep(i);
        }
    }

    fn fresh_keep(&mut self, i: usize) {
        if self.kept[i].is_some() {
            match Object::new(ObjectType::Frame, 12) {
                Ok(page) => {
                    println!("init: {}'s kept page starts empty for its new program", self.services[i].name);
                    if let Some(old) = self.kept[i].replace(page) {
                        let stale = match &self.left[i] {
                            Some((_, false)) => Some(old),
                            _ => self.left[i].replace((old, false)).map(|(page, _)| page),
                        };
                        if let Some(stale) = stale {
                            #[allow(unsafe_code)]
                            unsafe {
                                stale.destroy()
                            };
                        }
                    }
                }
                Err(_) => println!("ERROR: init: no memory to give {} an empty page; it keeps the old one", self.services[i].name),
            }
        }
    }

    fn hash(&mut self, i: usize) -> [u8; 32] {
        if let Some(h) = self.running[i].hash {
            return h;
        }
        let image = match &self.running[i].program {
            Some(p) => p.as_slice(),
            None => ramdisk::find(self.root.archive, self.services[i].program).unwrap_or(&[]),
        };
        let h = silica_crypto::blake2s::Blake2s::new().update(image).finish();
        self.running[i].hash = Some(h);
        h
    }

    fn answer_list(
        &mut self,
        request: &[u8],
        caps: silica_idl_rt::CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut silica_idl_rt::CapList<Handle>,
    ) -> usize {
        use silica_idl_rt::{Status, status_reply};
        let req = match manager::ListRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(e) => {
                let status = if matches!(e, silica_idl_rt::DecodeError::UnknownField | silica_idl_rt::DecodeError::UnknownValue) {
                    Status::UnknownField
                } else {
                    Status::MalformedRequest
                };
                return status_reply(reply, reply_caps, manager::ListRequest::ORDINAL, manager::VERSION, status);
            }
        };
        let mut page: Vec<manager::Service<'_>> = Vec::new();
        let next = if self.may(scope::SYSTEM_OBSERVE).is_ok() {
            for i in 0..self.services.len() {
                let _ = self.hash(i);
            }
            let mut all: Vec<manager::Service<'_>> = Vec::with_capacity(self.services.len());
            for (s, r) in self.services.iter().zip(&self.running) {
                let state = if r.child.is_some() {
                    manager::State::Running
                } else if s.restart && r.restarts.due != 0 && !r.stopped {
                    manager::State::Failed
                } else {
                    manager::State::Stopped
                };
                all.push(manager::Service {
                    name: s.name,
                    state,
                    failures: r.restarts.total,
                    provides: s.provides.unwrap_or(""),
                    program: r.hash.as_ref().map_or(&[][..], |h| &h[..]),
                    updated: r.program.is_some(),
                });
            }
            silica_protocols::paging::part(
                all,
                req.from,
                |s| {
                    use silica_protocols::paging::{record, text};
                    record(text(s.name.len()) + 4 + 4 + text(s.provides.len()) + text(s.program.len()) + 1)
                },
                |s| page.push(s),
            )
        } else {
            0
        };
        let msg = manager::ListReply { services: silica_idl_rt::Array::new(&page), next };
        match msg.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, manager::ListRequest::ORDINAL, manager::VERSION, Status::ReplyTooLarge),
        }
    }

    fn find(&self, name: &str) -> Result<usize, manager::Error> {
        self.services.iter().position(|s| s.name == name).ok_or(manager::Error::NoSuchService)
    }

    #[cfg(feature = "harness")]
    fn wait_for(&mut self, listener: &mut Listener, i: usize, within: u64) -> Result<i64, &'static str> {
        let deadline = silica_rt::clock().now() + within;
        loop {
            match self.step(listener, Wait::Until(deadline), Some(i)) {
                Ok(Some((_, End::Status(status)))) => return Ok(status),
                Ok(Some((_, End::Fault))) => return Err("it faulted"),
                Ok(Some((_, End::Again))) => return Err("it ended asking to be started again"),
                Ok(None) => {}
                Err(()) => return Err("it did not finish in time"),
            }
        }
    }
}

impl Manager {
    fn may(&self, want: u64) -> Result<(), manager::Error> {
        if scope::has(self.caller, want) {
            return Ok(());
        }
        if let Some(owner) = self.owner() {
            println!("init: owner {} may not make that call (scopes {:#x})", owner.name, scope::of(self.caller));
        }
        Err(manager::Error::Refused)
    }

    fn go_down(&mut self, reboot: bool) {
        println!("init: shutting down{}", if reboot { " to reset" } else { "" });
        let log = self.log.as_ref().map(|l| l.service);
        let mut later = Vec::new();
        for &i in self.order.clone().iter().rev() {
            if Some(i) == log {
                continue;
            }
            if self.services[i].ends && self.running[i].child.is_some() {
                self.end_in_order(i);
            }
            if self.gave_logs(i) {
                later.push(i);
                continue;
            }
            if self.stop(i) {
                println!("init: {} stopped", self.services[i].name);
            }
        }
        if let Some(l) = log
            && self.services[l].ends
            && self.running[l].child.is_some()
        {
            self.end_in_order(l);
        }
        for i in later.into_iter().chain(log) {
            if self.stop(i) {
                println!("init: {} stopped", self.services[i].name);
            }
        }
        let power = sys::Cap(libsys::root::SLOT_POWER);
        let why = if reboot { sys::reboot(power, 0) } else { sys::power_off(power, 0) };
        println!("ERROR: init: the machine cannot be turned off: {why:?}");
    }

    fn reaches(&self, i: usize, update: bool) -> Result<(), manager::Error> {
        let caller = self.calling().ok_or(manager::Error::Refused)?;
        if !manifest::reaches(caller, &self.services[i], update) {
            return Err(manager::Error::Refused);
        }
        match scope::owner(self.caller) {
            None => Ok(()),
            Some(_) => {
                let owner = self.owner().ok_or(manager::Error::Refused)?;
                if silica_remote::controls(&owner.controls, self.services[i].name) {
                    Ok(())
                } else {
                    println!("init: owner {} may not control the service {}", owner.name, self.services[i].name);
                    Err(manager::Error::Refused)
                }
            }
        }
    }

    fn calling(&self) -> Option<&Service> {
        (self.caller & CONSUMERS != 0).then_some(self.caller & 0xFFFF_FFFF).and_then(|i| self.services.get(i as usize))
    }

    fn owner(&self) -> Option<&Owner> {
        let o = scope::owner(self.caller)?;
        self.calling().filter(|s| !s.owners.is_empty())?;
        self.owners.get(o as usize - 1)
    }

    fn owner_block(&self, i: usize) -> usize {
        let s = &self.services[i];
        usize::from(self.endpoints[i].is_some()) + s.needs.len() + self.running[i].files.len() + usize::from(s.key)
    }

    fn owner_cap(&self, i: usize, o: usize, p: usize) -> Option<(sys::Cap, u64)> {
        let s = &self.services[i];
        let owner = self.owners.get(o)?;
        let protocol = s.owners[p];
        let scopes = silica_remote::owner_scopes(protocol, owner.line, owner.policy, self.remote_frozen)?;
        let scopes = if scope::names(protocol).is_some() { Some(scopes & s.owner_scopes[p]).filter(|b| *b != 0)? } else { 0 };
        let gate = self.gates.iter().find(|(g, _)| *g == protocol)?.1.cap();
        Some((gate, CONSUMERS | scope::owner_bits(o as u64 + 1) | scopes << scope::SHIFT | i as u64))
    }

    fn check_not_frozen(&self) -> Result<(), manager::Error> {
        if self.remote_frozen && scope::owner(self.caller).is_some() {
            println!("init: refused a mutating call of an owner's (remote management is frozen)");
            return Err(manager::Error::Refused);
        }
        Ok(())
    }

    fn set_remote_frozen(&mut self, freeze: bool) {
        if self.remote_frozen == freeze {
            return;
        }
        self.remote_frozen = freeze;
        for (_, g) in &self.gates {
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_revoke(g.cap()) };
        }
        for i in 0..self.services.len() {
            let Some(child) = self.running[i].child.as_ref().filter(|_| !self.services[i].owners.is_empty()) else {
                continue;
            };
            let first = silica_rt::slots::FIRST_GRANT + self.owner_block(i) as u64;
            let width = self.services[i].owners.len();
            for o in 0..self.owners.len() {
                for p in 0..width {
                    if let Some((gate, badge)) = self.owner_cap(i, o, p) {
                        let slot = first + (o * width + p) as u64;
                        if let Err(e) = sys::cap_derive(child.space(), slot, gate, OWNER_RIGHTS, badge) {
                            println!("ERROR: init: cannot mint {}'s owner capability in slot {slot}: {e:?}", self.services[i].name);
                        }
                    }
                }
            }
        }
        if freeze {
            println!("init: remote management frozen (every owner capability kernel-revoked, minted again read-only)");
            println!("AUDIT: init policy freeze_remote");
        } else {
            println!("init: remote management unfrozen");
            println!("AUDIT: init policy unfreeze_remote");
        }
    }
}

impl manager::Server<Handle> for Manager {
    fn list<'a>(&'a mut self, _from: u32) -> manager::ListReply<'a> {
        unreachable!("list is answered directly by Manager::answer_list")
    }

    fn stop(&mut self, name: &str) -> Result<manager::StopReply, manager::Error> {
        self.may(scope::SYSTEM_CONTROL)?;
        self.check_not_frozen()?;
        let i = self.services.iter().position(|s| s.name == name).ok_or(manager::Error::NoSuchService)?;
        self.reaches(i, false)?;
        if self.services[i].machine || self.running[i].child.is_none() {
            return Err(manager::Error::Refused);
        }
        self.stop(i);
        println!("init: {name} stopped, as asked");
        println!("AUDIT: init stop service={name}");
        Ok(manager::StopReply {})
    }

    fn restart(&mut self, name: &str) -> Result<manager::RestartReply, manager::Error> {
        self.may(scope::SYSTEM_CONTROL)?;
        self.check_not_frozen()?;
        let i = self.services.iter().position(|s| s.name == name).ok_or(manager::Error::NoSuchService)?;
        self.reaches(i, false)?;
        let child = self.running[i].child.take().ok_or(manager::Error::Refused)?;
        self.end(i, child);
        Manager::start(self, i).map_err(|_| manager::Error::Refused)?;
        println!("init: {name} restarted, as asked");
        println!("AUDIT: init restart service={name}");
        Ok(manager::RestartReply {})
    }

    fn memory(&mut self) -> manager::MemoryReply {
        if self.may(scope::SYSTEM_OBSERVE).is_err() {
            return manager::MemoryReply { free: 0, held: 0 };
        }
        let held = self
            .services
            .iter()
            .zip(&self.running)
            .filter(|(_, r)| r.child.is_some())
            .map(|(s, r)| 1u64 << r.actual_memory.max(s.memory))
            .sum();
        manager::MemoryReply { free: silica_rt::mem::available(), held }
    }

    fn start(&mut self, name: &str) -> Result<manager::StartReply, manager::Error> {
        self.may(scope::SYSTEM_CONTROL)?;
        self.check_not_frozen()?;
        let i = self.services.iter().position(|s| s.name == name).ok_or(manager::Error::NoSuchService)?;
        self.reaches(i, false)?;
        if self.running[i].child.is_none() {
            self.running[i].stopped = false;
            Manager::start(self, i).map_err(|_| manager::Error::Refused)?;
            println!("init: {name} started, as asked");
            println!("AUDIT: init start service={name}");
        }
        Ok(manager::StartReply {})
    }

    fn describe<'a>(&'a mut self, name: &str, from: u32) -> Result<manager::DescribeReply<'a>, manager::Error> {
        self.may(scope::SYSTEM_OBSERVE)?;
        let i = self.services.iter().position(|s| s.name == name).ok_or(manager::Error::NoSuchService)?;
        if let Some(owner) = self.owner()
            && (self.services[i].secrets || self.services[i].key)
        {
            println!("init: owner {} may not describe {}, which holds secrets", owner.name, self.services[i].name);
            return Err(manager::Error::Refused);
        }
        let child = self.running[i].child.as_ref().ok_or(manager::Error::Refused)?;
        let mut all = String::new();
        silica_proc::report(&mut all, self.services[i].name, child.space()).map_err(|_| manager::Error::Refused)?;
        self.described.clear();
        let mut next = 0;
        for (n, line) in all.lines().enumerate().skip(from as usize) {
            if !self.described.is_empty() && self.described.len() + line.len() + 1 > 3000 {
                next = n as u32;
                break;
            }
            self.described.push_str(line);
            self.described.push('\n');
        }
        Ok(manager::DescribeReply { text: &self.described, next })
    }

    fn shutdown(&mut self, reboot: bool) -> Result<manager::ShutdownReply, manager::Error> {
        self.may(scope::SYSTEM_POWER)?;
        self.check_not_frozen()?;
        self.going_down = Some(reboot);
        Ok(manager::ShutdownReply {})
    }

    fn stage(&mut self, _at: u64, _data: &[u8]) -> Result<manager::StageReply, manager::Error> {
        self.may(scope::SYSTEM_UPDATE)?;
        Err(manager::Error::Refused)
    }

    fn program(&mut self, bytes: u64) -> Result<manager::ProgramReply<Handle>, manager::Error> {
        self.may(scope::SYSTEM_UPDATE)?;
        self.check_not_frozen()?;
        if bytes > MAX_PROGRAM {
            return Err(manager::Error::TooLarge);
        }
        let caller = self.borrower()?;
        self.take_lent(caller);
        let bits = (bytes.max(1 << 12).next_power_of_two().trailing_zeros()) as u8;
        let frame = Object::new(ObjectType::Frame, bits).map_err(|_| manager::Error::Refused)?;
        let lend = silica_rt::ipc::free_slot().ok_or(manager::Error::Refused).and_then(|slot| {
            sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), slot, frame.cap(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)
                .map(|()| Handle::new(sys::Cap(slot)))
                .map_err(|_| {
                    silica_rt::ipc::release_slot(slot);
                    manager::Error::Refused
                })
        });
        match lend {
            Ok(memory) => {
                self.lent.push((caller, bits, frame));
                Ok(manager::ProgramReply { memory })
            }
            Err(e) => {
                #[allow(unsafe_code)]
                unsafe {
                    frame.destroy()
                };
                Err(e)
            }
        }
    }

    fn update(&mut self, name: &str, length: u64) -> Result<manager::UpdateReply, manager::Error> {
        self.may(scope::SYSTEM_UPDATE)?;
        self.check_not_frozen()?;
        let caller = self.borrower()?;
        let k = self.lent.iter().position(|(c, _, _)| *c == caller).ok_or(manager::Error::TooLarge)?;
        let (_, bits, frame) = self.lent.swap_remove(k);
        let program = copy_out(&frame, bits, length);
        #[allow(unsafe_code)]
        unsafe {
            frame.destroy()
        };
        let i = self.find(name)?;
        self.reaches(i, true)?;
        let program = program?;
        if let Err(e) = silica_proc::check_image(&program) {
            println!("init: the program sent to update {name} is not one this machine runs: {e:?}");
            return Err(manager::Error::NotAProgram);
        }
        let before = self.running[i].program.take();
        self.running[i].program = Some(program);
        self.running[i].trial = Some(before);
        self.running[i].hash = None;
        self.fresh_keep(i);
        let hash = self.hash(i);
        println!(
            "init: {name} has a new program, {length} bytes, BLAKE2s {}, until the next reboot (an update is not kept on disk yet)",
            Hex(&hash[..8])
        );
        let Some(child) = self.running[i].child.take() else { return Ok(manager::UpdateReply {}) };
        self.end(i, child);
        if let Err(e) = Manager::start(self, i) {
            println!("init: {name}'s new program could not be started ({e}); it is started on the program before it");
            self.undo_update(i);
            if let Err(e) = Manager::start(self, i) {
                println!("ERROR: init: {name}: {e}");
            }
            return Err(manager::Error::Refused);
        }
        println!("init: {name} started on its new program");
        Ok(manager::UpdateReply {})
    }

    fn revert(&mut self, name: &str) -> Result<manager::RevertReply, manager::Error> {
        self.may(scope::SYSTEM_UPDATE)?;
        self.check_not_frozen()?;
        let i = self.find(name)?;
        self.reaches(i, true)?;
        if self.running[i].program.is_none() {
            return Ok(manager::RevertReply {});
        }
        self.running[i].program = None;
        self.running[i].trial = None;
        self.running[i].hash = None;
        self.fresh_keep(i);
        println!("init: {name} runs its program from the boot archive again, as asked");
        if let Some(child) = self.running[i].child.take() {
            self.end(i, child);
            Manager::start(self, i).map_err(|_| manager::Error::Refused)?;
        }
        Ok(manager::RevertReply {})
    }

    fn policy(&mut self, action: manager::PolicyAction) -> Result<manager::PolicyReply, manager::Error> {
        match action {
            manager::PolicyAction::Status => {
                self.may(scope::SYSTEM_OBSERVE)?;
                Ok(manager::PolicyReply { remote_frozen: self.remote_frozen })
            }
            manager::PolicyAction::FreezeRemote => {
                self.may(scope::SYSTEM_POWER)?;
                if scope::owner(self.caller).is_some() {
                    return Err(manager::Error::Refused);
                }
                self.set_remote_frozen(true);
                Ok(manager::PolicyReply { remote_frozen: self.remote_frozen })
            }
            manager::PolicyAction::UnfreezeRemote => {
                self.may(scope::SYSTEM_POWER)?;
                if scope::owner(self.caller).is_some() {
                    return Err(manager::Error::Refused);
                }
                self.set_remote_frozen(false);
                Ok(manager::PolicyReply { remote_frozen: self.remote_frozen })
            }
            _ => Err(manager::Error::Refused),
        }
    }

    fn last_crash<'a>(&'a mut self, name: &str) -> Result<manager::LastCrashReply<'a>, manager::Error> {
        self.may(scope::SYSTEM_OBSERVE)?;
        let i = self.services.iter().position(|s| s.name == name).ok_or(manager::Error::NoSuchService)?;
        let svc_name = self.services[i].name;
        let record = match &self.running[i].last_crash {
            Some(c) => manager::CrashRecord {
                name: svc_name,
                mono_ns: c.mono_ns,
                instance_gen: c.instance_gen,
                cause: c.cause,
                ip: c.ip,
                addr: c.addr,
                summary: &c.summary,
            },
            None => manager::CrashRecord { name: svc_name, mono_ns: 0, instance_gen: 0, cause: 0, ip: 0, addr: 0, summary: "" },
        };
        Ok(manager::LastCrashReply { record })
    }

    fn add_log(&mut self, name: &str, ring: Handle) -> Result<manager::AddLogReply<Handle>, manager::Error> {
        self.may(scope::SYSTEM_LOGS)?;
        let c = (self.caller & 0xFFFF_FFFF) as usize;
        let (caller, allowed): (&'static str, usize) = self.calling().map(|s| (s.name, s.logs as usize)).ok_or(manager::Error::Refused)?;
        let source = silica_rt::alloc::format!("{caller}/{name}");
        let notify = self.log.as_ref().map(|l| self.events[l.service].0.cap()).ok_or(manager::Error::Refused)?;
        let log = self.log.as_mut().ok_or(manager::Error::Refused)?;
        let mine = log.first[c]..log.first[c] + allowed;
        let again = mine.clone().find(|k| log.given[*k].as_ref().is_some_and(|(n, _)| *n == source));
        if again.is_some_and(|k| log.given[k].as_ref().is_some_and(|(_, r)| alive(r))) {
            return Err(manager::Error::Exists);
        }
        let fits = matches!(sys::inspect_slot(sys::Cap(libsys::root::SLOT_CAPSPACE), ring.cap().0),
            Ok(Some(i)) if i.ty == ObjectType::Frame && i.bits == silica_rt::log::BITS);
        if !fits || name.is_empty() || name.len() > 64 || source.len() > directory::NAME {
            return Err(manager::Error::Refused);
        }
        let free = |want_empty: bool| mine.clone().find(|k| log.given[*k].as_ref().map_or(want_empty, |(_, r)| !want_empty && !alive(r)));
        let Some(k) = again.or_else(|| free(true)).or_else(|| free(false)) else {
            println!("init: {caller} asked for another log; it has the {allowed} its declaration gives it (logs=)");
            return Err(manager::Error::Refused);
        };
        let to = silica_rt::ipc::free_slot().ok_or(manager::Error::Refused)?;
        if sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), to, notify, Rights::WRITE, 0).is_err() {
            silica_rt::ipc::release_slot(to);
            return Err(manager::Error::Refused);
        }
        log.given[k] = Some((source, ring));
        let entry = self.services.len() + k;
        let slot = self.log_slot(entry);
        let log = self.log.as_ref().ok_or(manager::Error::Refused)?;
        if let Some((source, ring)) = &log.given[k] {
            if let Some(child) = &self.running[log.service].child
                && let Err(e) = sys::cap_derive(child.space(), slot, ring.cap(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)
            {
                println!("init: cannot give the log service the ring of {source}: {e:?}");
            }
            directory::publish(&log.directory.shared(), entry, source.as_bytes());
        }
        let _ = sys::signal(log.added);
        Ok(manager::AddLogReply { wake: Handle::new(sys::Cap(to)) })
    }
}

#[unsafe(no_mangle)]
extern "C" fn silica_main(info: &'static RootInfo, s0: u64, s1: u64, s2: u64, s3: u64) -> ! {
    let secret = [s0, s1, s2, s3];
    let root = match root::start(info, secret) {
        Ok(r) => r,
        Err(e) => fail!("{e}"),
    };
    let time = silica_rt::mem::Memory::new(12).unwrap_or_else(|_| fail!("no memory for the time page"));
    let [wall_secs, wall_at] = info.wall_clock;
    if wall_secs != 0 {
        silica_rt::time::set(&time.shared(), wall_secs * 1_000_000_000, wall_at, silica_rt::time::Source::Firmware);
        println!("init: the wall clock is {} (the firmware's)", silica_rt::time::Civil::from_unix(wall_secs));
    } else {
        println!("init: the firmware gave no wall clock; it is unknown until a time server sets it");
    }
    let mut root = root;
    root.parent = silica_proc::Parent { fault: root.parent.exit, time: time.frame(), ..root.parent };
    say_last_panic(info);
    let cmdline: &'static [u8] = &info.cmdline[..(info.cmdline_len as usize).min(info.cmdline.len())];
    #[cfg(feature = "harness")]
    let checks: Vec<&[u8]> =
        option(cmdline, "checks").unwrap_or(b"programs,block").split(|b| *b == b',').filter(|c| !c.is_empty()).collect();
    #[cfg(feature = "harness")]
    {
        if checks.contains(&&b"programs"[..]) {
            program_checks(&root);
        }
        if checks.contains(&&b"spawn"[..]) {
            spawn_bench(&root);
        }
    }

    let Some(list) = ramdisk::find(root.archive, "services").and_then(|b| core::str::from_utf8(b).ok()) else {
        fail!("the boot archive has no services list")
    };
    let services = match manifest::parse(list) {
        Ok(s) => s,
        Err(e) => fail!("the services list: {e}"),
    };
    let order = match manifest::order(&services) {
        Ok(o) => o,
        Err(e) => fail!("the services list: {e}"),
    };
    let mut endpoints = Vec::new();
    for s in &services {
        endpoints.push(match s.provides {
            Some(_) => match Object::new(ObjectType::Endpoint, 0) {
                Ok(ep) => Some(ep),
                Err(_) => fail!("no memory for {}'s endpoint", s.name),
            },
            None => None,
        });
    }
    let mut secret = [0u8; 32];
    let has_secret = match ramdisk::find(root.archive, SECRET_ENTRY) {
        Some(b) if b.len() == secret.len() => {
            secret.copy_from_slice(b);
            true
        }
        _ => false,
    };
    #[cfg(feature = "harness")]
    let idle = |s: &Service| matches!(s.start, Start::Check(name) if !checks.contains(&name.as_bytes()));
    #[cfg(not(feature = "harness"))]
    let idle = |_: &Service| false;
    let running = services
        .iter()
        .map(|s| Running {
            child: None,
            given: Vec::new(),
            starts: 0,
            restarts: Restarts::default(),
            stopped: false,
            program: None,
            trial: None,
            hash: None,
            last_crash: None,
            actual_memory: 0,
            files: s.files.iter().map(|f| if idle(s) { None } else { file_frame(root.archive, s.name, f) }).collect(),
            key: if !s.key {
                None
            } else if has_secret {
                Some(service_key(&secret, s.name))
            } else {
                println!("init: the loader gave no machine secret: {} has no key", s.name);
                None
            },
        })
        .collect();
    let owners = if services.iter().any(|s| !s.owners.is_empty()) { owners_of(root.archive, &services) } else { Vec::new() };
    let wiped = services.iter().flat_map(|s| s.files.iter().map(move |f| (s.name, *f))).chain([("the loader", SECRET_ENTRY)]);
    for (owner, f) in wiped {
        if let Some(bytes) = ramdisk::find(root.archive, f)
            && let Err(why) = root.wipe(bytes)
        {
            fail!("cannot wipe {owner}'s {f} from the boot archive: {why}");
        }
        #[cfg(feature = "harness")]
        if ramdisk::find(root.archive, f).is_some_and(|b| {
            b.iter().any(|x| {
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::read_volatile(x) != 0
                }
            })
        }) {
            fail!("{owner}'s {f} is still in the boot archive after it was wiped");
        }
    }
    silica_crypto::wipe(&mut secret);
    let mut events = Vec::new();
    for s in &services {
        let note = Object::new(ObjectType::Notification, 0).unwrap_or_else(|_| fail!("no memory for {}'s events", s.name));
        let mut needs = Vec::new();
        for n in 0..s.needs.len().min(31) {
            let to = silica_rt::ipc::free_slot().unwrap_or_else(|| fail!("no slot for {}'s events", s.name));
            if sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), to, note.cap(), Rights::WRITE, 1 << n).is_err() {
                fail!("cannot make {}'s events", s.name);
            }
            needs.push(Handle::new(sys::Cap(to)));
        }
        events.push((note, needs));
    }
    let kept: Vec<Option<Object>> = services
        .iter()
        .map(|s| {
            s.keeps.then(|| {
                Object::new(ObjectType::Frame, silica_rt::slots::KEEP_BITS).unwrap_or_else(|_| fail!("no memory for {}'s page", s.name))
            })
        })
        .collect();
    let cpus = (root.parent.cpus as usize).min(info.cpu_llc.len());
    let placed = place(&services, info, cpus);
    let sched = services
        .iter()
        .zip(&placed)
        .map(|(s, &cpu)| {
            let bits = if s.cpu == Cpu::All { libsys::sched_bits(cpus) } else { 0 };
            let g = Object::new(ObjectType::SchedContext, bits).unwrap_or_else(|_| fail!("no memory for {}'s scheduling context", s.name));
            let sched_auth = sys::Cap(libsys::root::SLOT_SCHED);
            let configured = if s.cpu == Cpu::All {
                sys::sched_fair_mask(g.cap(), libsys::SCHED_DEFAULT_WEIGHT, 0, sched_auth)
            } else if let Some((time, period)) = s.deadline {
                let promised = cpus >= 3
                    && sys::sched_deadline(g.cap(), time, period, cpu, sched_auth)
                        .inspect_err(|e| println!("ERROR: init: processor {cpu} cannot promise {} its deadline: {e:?}", s.name))
                        .is_ok();
                if promised { Ok(()) } else { sys::sched_fair(g.cap(), 2 * libsys::SCHED_DEFAULT_WEIGHT, cpu, sched_auth) }
            } else {
                sys::sched_fair(g.cap(), libsys::SCHED_DEFAULT_WEIGHT, cpu, sched_auth)
            };
            if let Err(e) = configured {
                fail!("cannot give {} a share of processor {cpu}: {e:?}", s.name);
            }
            g
        })
        .collect();
    let mut order = order;
    let log = match services.iter().position(|s| s.provides == Some("silica.log.Reader")) {
        None => None,
        Some(l) => {
            let object = |ty, bits| Object::new(ty, bits).unwrap_or_else(|_| fail!("no memory for the log"));
            let rings = (0..services.len()).map(|i| (i != l).then(|| object(ObjectType::Frame, silica_rt::log::BITS))).collect();
            order.retain(|&i| i != l);
            order.insert(0, l);
            let mut first = Vec::new();
            let mut places = 0;
            for s in &services {
                first.push(places);
                places += s.logs as usize;
            }
            if services.len() + places > directory::ENTRIES {
                fail!(
                    "the services and the {places} logs their declarations give them (logs=) are more than the {} the log's directory names",
                    directory::ENTRIES
                );
            }
            let directory = silica_rt::mem::Memory::new(directory::BITS).unwrap_or_else(|_| fail!("no memory for the log"));
            for (i, s) in services.iter().enumerate() {
                if i != l {
                    directory::publish(&directory.shared(), i, s.name.as_bytes());
                }
            }
            let to = silica_rt::ipc::free_slot().unwrap_or_else(|| fail!("no slot for the log"));
            if sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), to, events[l].0.cap(), Rights::WRITE, ADDED).is_err() {
                fail!("cannot make the log's capability for added logs");
            }
            Some(LogSetup { service: l, rings, added: sys::Cap(to), given: (0..places).map(|_| None).collect(), first, directory })
        }
    };
    #[cfg(not(feature = "harness"))]
    let options: Vec<Vec<u8>> = {
        not_obeyed(cmdline, &services);
        services.iter().map(|_| Vec::new()).collect()
    };
    #[cfg(feature = "harness")]
    let options: Vec<Vec<u8>> = services
        .iter()
        .map(|s| {
            let prefix = silica_rt::alloc::format!("{}.", s.name);
            let words: Vec<&[u8]> = cmdline.split(|b| b.is_ascii_whitespace()).filter_map(|w| w.strip_prefix(prefix.as_bytes())).collect();
            let o = words.join(&b' ');
            if o.len() > silica_rt::OPTIONS_MAX {
                println!("ERROR: init: {}'s options are longer than {} bytes; it is given none", s.name, silica_rt::OPTIONS_MAX);
                return Vec::new();
            }
            o
        })
        .collect();
    let drivers = drivers_archive(root.archive);
    let mut gates: Vec<(&'static str, Handle)> = Vec::new();
    for protocol in services.iter().flat_map(|s| s.owners.iter().copied()) {
        if gates.iter().any(|(p, _)| *p == protocol) {
            continue;
        }
        let ep = if protocol == manifest::ROOT_PROTOCOL {
            Some(root.parent.exit)
        } else {
            services.iter().position(|s| s.provides == Some(protocol)).and_then(|p| endpoints[p].as_ref()).map(Object::cap)
        };
        let Some(ep) = ep else { fail!("no endpoint for the owners' {protocol}") };
        let slot = silica_rt::ipc::free_slot().unwrap_or_else(|| fail!("no slot for the owners' gate to {protocol}"));
        if sys::cap_derive(sys::Cap(libsys::root::SLOT_CAPSPACE), slot, ep, OWNER_RIGHTS, 0).is_err() {
            fail!("cannot make the owners' gate to {protocol}");
        }
        gates.push((protocol, Handle::new(sys::Cap(slot))));
    }
    let mut m = Manager {
        root,
        drivers,
        info,
        services,
        endpoints,
        running,
        events,
        left: kept.iter().map(|_| None).collect(),
        kept,
        sched,
        time,
        options,
        order: order.clone(),
        described: String::new(),
        caller: 0,
        going_down: None,
        lent: Vec::new(),
        log,
        dog: Watchdog { note: Object::new(ObjectType::Notification, 0).ok(), ..Watchdog::default() },
        remote_frozen: false,
        owners,
        gates,
        served: 0,
        up: false,
    };
    let mut listener = Listener::new(m.root.parent.exit);

    #[cfg(feature = "harness")]
    let off: Vec<&[u8]> = {
        let off: Vec<&[u8]> = option(cmdline, "off").unwrap_or(b"").split(|b| *b == b',').filter(|c| !c.is_empty()).collect();
        for o in &off {
            if !m.services.iter().any(|s| s.name.as_bytes() == *o) {
                fail!("off= names {}, which no service is declared for", core::str::from_utf8(o).unwrap_or("?"));
            }
        }
        off
    };
    #[cfg(feature = "harness")]
    let desktop_mode = option(cmdline, "desktop") == Some(b"1") || checks.iter().any(|c| *c == b"desktop" || c.starts_with(b"desktop_"));
    for &i in &order {
        #[cfg(feature = "harness")]
        let want = m.services[i].start == Start::Boot || (desktop_mode && m.services[i].start == Start::Desktop);
        #[cfg(not(feature = "harness"))]
        let want = m.services[i].start == Start::Boot;
        if !want {
            continue;
        }
        #[cfg(feature = "harness")]
        if off.contains(&m.services[i].name.as_bytes()) {
            m.running[i].stopped = true;
            println!("init: {} is off, as the command line asks", m.services[i].name);
            continue;
        }
        if let Err(e) = m.spawn(i) {
            fail_with!(m, "{}: {e}", m.services[i].name);
        }
    }
    m.watch_watchdog();
    m.check_up();
    #[cfg(feature = "harness")]
    run_checks(&mut m, &mut listener, &checks, &order, cmdline);
    println!("BOOT OK");
    let mut next = None;
    loop {
        let wait = next.map_or(Wait::Forever, Wait::Until);
        let _ = m.step(&mut listener, wait, None);
        next = m.restart_due();
    }
}

fn say_last_panic(info: &RootInfo) {
    let record = &info.last_panic[..(info.last_panic_len as usize).min(info.last_panic.len())];
    if record.is_empty() {
        return;
    }
    println!("init: the last boot ended in a kernel panic and the machine reset itself; the kernel's record of it:");
    for line in String::from_utf8_lossy(record).lines().filter(|l| !l.trim().is_empty()) {
        let mut rest = line;
        while !rest.is_empty() {
            let cut = (0..=rest.len().min(160)).rev().find(|n| rest.is_char_boundary(*n)).unwrap_or(rest.len());
            let (piece, more) = rest.split_at(cut.max(1).min(rest.len()));
            println!("init: | {}", silica_rt::text::printable(piece));
            rest = more;
        }
    }
    println!("init: end of the last boot's panic record");
}

#[cfg(feature = "harness")]
fn run_checks(m: &mut Manager, listener: &mut Listener, checks: &[&[u8]], order: &[usize], cmdline: &'static [u8]) {
    if checks.contains(&&b"watchdog"[..]) {
        let until = silica_rt::clock().now() + 60 * SECOND;
        while m.dog.driver.is_none() && silica_rt::clock().now() < until {
            let _ = m.step(listener, Wait::Until(until), None);
        }
        if m.dog.driver.is_none() {
            fail_with!(m, "checks=watchdog: no watchdog came within 60 s");
        }
        m.last_words();
        println!("init: no more pets and no more answers, as checks=watchdog asks: the watchdog must reset the machine");
        let Ok(never) = Object::new(ObjectType::Notification, 0) else { fail!("no memory") };
        loop {
            let _ = sys::recv(never.cap(), Wait::Forever);
        }
    }
    let mut checked = false;
    for c in checks.iter().filter(|c| **c != b"programs" && **c != b"spawn" && **c != b"watchdog") {
        let mut any = false;
        for &i in order {
            if !matches!(m.services[i].start, Start::Check(n) if n.as_bytes() == *c) {
                continue;
            }
            any = true;
            let name = m.services[i].name;
            if let Err(e) = m.start(i) {
                fail_with!(m, "{name}: {e}");
            }
            match m.wait_for(listener, i, 120 * SECOND) {
                Ok(0) => println!("init: {name} passed"),
                Ok(s) => fail_with!(m, "{name} ended with status {s}"),
                Err(e) => fail_with!(m, "{name}: {e}"),
            }
        }
        if !any {
            fail_with!(m, "checks= names {}, which no service is declared for", core::str::from_utf8(c).unwrap_or("?"));
        }
        checked = true;
    }
    if checked || checks.contains(&&b"programs"[..]) || checks.contains(&&b"spawn"[..]) {
        m.last_words();
        if option(cmdline, "bench").is_some() || cmdline.split(|b| b.is_ascii_whitespace()).any(|w| w == b"bench") {
            println!("BENCH DONE");
        }
        println!("BOOT OK");
        if cmdline.split(|b| b.is_ascii_whitespace()).any(|w| w == b"halt=reboot") {
            let why = sys::reboot(sys::Cap(libsys::root::SLOT_POWER), 0);
            fail!("the machine cannot be reset: {why:?}");
        }
        halt(true)
    }
}

#[cfg(feature = "harness")]
fn spawn_bench(root: &Root) {
    const SPAWNS: usize = 2000;
    const WARMUP: usize = 200;
    let parent = &root.parent;
    let Some(image) = ramdisk::find(root.archive, "hello") else { fail!("the ramdisk has no program named hello") };
    let clock = silica_rt::clock();
    let prepared = match silica_proc::Prepared::new(parent, image) {
        Ok(p) => p,
        Err(e) => fail!("cannot prepare hello: {e:?}"),
    };
    let mut took = Vec::with_capacity(SPAWNS);
    for n in 0..SPAWNS + WARMUP {
        let id = 100;
        let start = clock.now();
        let child = match spawn(
            parent,
            &Program {
                args: [0, 1, 0, 0, 0, 0, 0, 0],
                space_bits: 8,
                aspace_bits: 15,
                stack_bits: 14,
                prepared: Some(&prepared),
                ..Program::new(image, id)
            },
        ) {
            Ok(c) => c,
            Err(e) => fail!("cannot start hello: {e:?}"),
        };
        let Ok(m) = sys::recv(parent.exit, Wait::Until(clock.now() + 5 * SECOND)) else {
            fail!("hello did not report its exit within 5 s")
        };
        if m.info.label() != EXIT_LABEL || m.badge != id || m.words[0] < start {
            fail!("hello's exit message is not the time it started");
        }
        if n >= WARMUP {
            took.push(m.words[0] - start);
        }
        if child.destroy().is_err() {
            fail!("cannot take back hello's memory");
        }
    }
    took.sort_unstable();
    println!("BENCH spawn {} ns", took[SPAWNS / 2]);
    println!("BENCH spawn_p99 {} ns", took[SPAWNS - SPAWNS / 100 - 1]);
}

#[cfg(feature = "harness")]
fn program_checks(root: &Root) {
    let (parent, archive) = (&root.parent, root.archive);
    let Some(image) = ramdisk::find(archive, "hello") else { fail!("the ramdisk has no program named hello") };
    for round in 0..2u64 {
        let child = match spawn(parent, &Program { args: [7 + round, 0, 0, 0, 0, 0, 0, 0], ..Program::new(image, 100 + round) }) {
            Ok(c) => c,
            Err(e) => fail!("cannot start hello: {e:?}"),
        };
        let Ok(m) = sys::recv(parent.exit, Wait::Until(silica_rt::clock().now() + 5 * SECOND)) else {
            fail!("hello did not report its exit within 5 s")
        };
        if m.info.label() != EXIT_LABEL || m.badge != 100 + round || m.words[0] != 7 + round {
            fail!("hello's exit message is not what it was started to send");
        }
        if child.destroy().is_err() {
            fail!("cannot take back hello's memory");
        }
        println!("init: hello (id {}) exited with status {}; its memory is back", m.badge, m.words[0]);
    }
    let mut drawn = [silica_rt::random::u64(), 0, 0, 0];
    for (n, slot) in drawn.iter_mut().enumerate().skip(1) {
        let id = 110 + n as u64;
        let child = match spawn(parent, &Program { args: [0, 2, 0, 0, 0, 0, 0, 0], ..Program::new(image, id) }) {
            Ok(c) => c,
            Err(e) => fail!("cannot start hello: {e:?}"),
        };
        let Ok(m) = sys::recv(parent.exit, Wait::Until(silica_rt::clock().now() + 5 * SECOND)) else {
            fail!("hello did not report its exit within 5 s")
        };
        if m.info.label() != EXIT_LABEL || m.badge != id {
            fail!("hello's exit message is not its random number");
        }
        *slot = m.words[0];
        if child.destroy().is_err() {
            fail!("cannot take back hello's memory");
        }
    }
    if (0..4).any(|i| (i + 1..4).any(|j| drawn[i] == drawn[j])) {
        fail!("two programs' random number generators gave the same number: {drawn:x?}");
    }
    println!("init: three programs' random number generators and this one's gave four different numbers");
    for (n, (server_name, client_name)) in [("echo-server", "echo-client"), ("trial-server", "trial-client")].into_iter().enumerate() {
        let id = 200 + 2 * n as u64;
        let (Some(server_image), Some(client_image)) = (ramdisk::find(archive, server_name), ramdisk::find(archive, client_name)) else {
            fail!("the ramdisk lacks {server_name} or {client_name}")
        };
        let Ok(endpoint_object) = Object::new(ObjectType::Endpoint, 0) else { fail!("cannot create an endpoint for the echo programs") };
        let endpoint = endpoint_object.cap();
        let receive = Grant::lend(endpoint, Rights::READ);
        let send = Grant::badged(endpoint, Rights(Rights::WRITE.0 | Rights::GRANT.0), 7);
        let server = spawn(parent, &Program { grants: &[receive], ..Program::new(server_image, id) });
        let client = spawn(parent, &Program { grants: &[send], ..Program::new(client_image, id + 1) });
        let (Ok(server), Ok(client)) = (server, client) else { fail!("cannot start {server_name} and {client_name}") };
        let Ok(m) = sys::recv(parent.exit, Wait::Until(silica_rt::clock().now() + 10 * SECOND)) else {
            fail!("{client_name} did not finish within 10 s")
        };
        if m.badge != id + 1 || m.words[0] != 0 {
            fail!("program {} of the pair {server_name}, {client_name} exited with status {}", m.badge, m.words[0] as i64);
        }
        if client.destroy().is_err() || server.destroy().is_err() {
            fail!("cannot take back the echo programs' memory");
        }
        #[allow(unsafe_code)]
        unsafe {
            endpoint_object.destroy()
        };
        println!("init: {client_name} and {server_name} talked over sample.Echo; both are gone and their memory is back");
    }
}

const SECRET_ENTRY: &str = "machine.secret";

fn service_key(secret: &[u8; 32], name: &str) -> silica_rt::mem::Memory {
    let mut key = silica_crypto::blake2s::Blake2s::keyed(secret).update(b"silica service key").update(name.as_bytes()).finish();
    let m = silica_rt::mem::Memory::new(12).unwrap_or_else(|_| fail!("no memory for {name}'s key"));
    m.shared().write_bytes(0, &key);
    silica_crypto::wipe(&mut key);
    m
}

fn drivers_archive(archive: &'static [u8]) -> Option<silica_rt::mem::Memory> {
    let list = ramdisk::find(archive, "drivers")?;
    let mut entries: Vec<(&str, &[u8])> = Vec::new();
    entries.push(("drivers", list));
    let text = core::str::from_utf8(list).unwrap_or("");
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let Some(program) = line.split_ascii_whitespace().nth(2) else { continue };
        if entries.iter().any(|(n, _)| *n == program) {
            continue;
        }
        if let Some(image) = ramdisk::find(archive, program) {
            entries.push((program, image));
        }
    }
    match root::archive_of(&entries) {
        Ok(m) => Some(m),
        Err(why) => {
            println!("ERROR: init: the device manager's drivers cannot be copied for it: {why}");
            None
        }
    }
}

fn file_frame(archive: &'static [u8], service: &str, name: &str) -> Option<silica_rt::mem::Memory> {
    let Some(bytes) = ramdisk::find(archive, name) else {
        println!("init: {service} is to be given the file {name}, which the boot archive does not have");
        return None;
    };
    let bits = (bytes.len().max(1).next_power_of_two().trailing_zeros() as u8).max(12);
    let m = silica_rt::mem::Memory::new(bits).unwrap_or_else(|_| fail!("no memory for {service}'s file {name}"));
    m.shared().write_bytes(0, bytes);
    Some(m)
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

fn place(services: &[Service], info: &RootInfo, cpus: usize) -> Vec<usize> {
    let wanted: Vec<silica_proc::Placement> = services
        .iter()
        .map(|s| match s.cpu {
            Cpu::Fixed(n) => silica_proc::Placement::Fixed(n),
            Cpu::Any | Cpu::All => silica_proc::Placement::Any,
        })
        .collect();
    let processors = silica_proc::Processors {
        count: cpus,
        cache: &info.cpu_llc[..cpus],
        sibling: &info.cpu_smt_sibling[..cpus],
        node: &info.cpu_numa[..cpus],
        kind: &info.cpu_kind[..cpus],
    };
    let placed = silica_proc::place(&wanted, &processors);
    for (s, (_, missing)) in services.iter().zip(&placed) {
        if *missing {
            println!("init: {} is declared for a processor this machine does not have ({cpus}); it runs on processor 0", s.name);
        }
    }
    placed.into_iter().map(|(c, _)| c).collect()
}

fn copy_out(frame: &Object, bits: u8, length: u64) -> Result<Vec<u8>, manager::Error> {
    if length > 1 << bits {
        return Err(manager::Error::TooLarge);
    }
    let map = silica_rt::mem::Lent::map(frame.cap(), bits, Rights::READ).map_err(|_| manager::Error::Refused)?;
    let mut program = Vec::new();
    program.try_reserve_exact(length as usize).map_err(|_| manager::Error::Refused)?;
    program.resize(length as usize, 0);
    map.region().read_bytes(0, &mut program);
    Ok(program)
}
