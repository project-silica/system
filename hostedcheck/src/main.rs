#![no_std]
#![no_main]

extern crate alloc;

mod arch;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_proc::{FAULT_BADGE, Grant, Parent, Program, spawn};
use silica_protocols::fs::directory as dir;
use silica_protocols::fs::file;
use silica_protocols::net::tcp as net_tcp;
use silica_protocols::system::{manager, pressure};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, Lent, Object, UntypedLease};
use silica_rt::ring::Producer;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

const ROOT: Cap = Cap(slots::FIRST_GRANT);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 1);
const TCP: Cap = Cap(slots::FIRST_GRANT + 2);
const TCP_LOOPBACK: Cap = Cap(slots::FIRST_GRANT + 3);
const IMAGES: [(&str, u64); 3] = [("std", slots::FIRST_GRANT + 4), ("c", slots::FIRST_GRANT + 5), ("net", slots::FIRST_GRANT + 4)];
const SECOND: u64 = 1_000_000_000;
const LIMIT_NS: u64 = 60 * SECOND;
const READ: u32 = 1;
const WRITE: u32 = 2;

type Dir = dir::Client<Channel, Handle>;

fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

fn image(slot: u64) -> Result<Vec<u8>, String> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok().flatten().ok_or("the image is not there")?;
    if info.ty != ObjectType::Frame {
        return Err(String::from("the image is not a frame"));
    }
    let lent = Lent::map(Cap(slot), info.bits, Rights::READ).map_err(|e| format!("the image cannot be mapped: {e:?}"))?;
    let mut image = vec![0u8; lent.region().len()];
    lent.region().read_bytes(0, &mut image);
    Ok(image)
}

fn log(name: &str) -> Option<(Object, Handle)> {
    let ring = Object::new(ObjectType::Frame, silica_rt::log::BITS).ok()?;
    let lent = lend(ring.cap(), Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let mut system = manager::Client::<Channel, Handle>::from(Channel::new(SYSTEM));
    let wake = system.add_log(name, lent).ok()?.wake;
    Some((ring, wake))
}

fn drained(ring: Cap) {
    let Ok(region) = mem::peer(ring, silica_rt::log::BITS, Rights::READ) else { return };
    let Some(view) = Producer::<{ silica_rt::log::RECORD }>::new(region, silica_rt::log::RECORDS) else { return };
    let until = silica_rt::clock().now() + SECOND;
    while view.room() < silica_rt::log::RECORDS && silica_rt::clock().now() < until {
        sys::yield_now();
    }
}

fn directory(parent: &mut Dir, name: &str, file: &str, text: &[u8]) -> Result<(Dir, Handle), String> {
    let h = parent.create_dir(name).map_err(|e| format!("creating {name}: {e:?}"))?.dir;
    let mut d: Dir = dir::Client::from(Channel::new(h.cap()));
    write(&mut d, file, text)?;
    Ok((d, h))
}

fn write(dir: &mut Dir, name: &str, bytes: &[u8]) -> Result<(), String> {
    let h = dir.create_file(name).map_err(|e| format!("creating {name}: {e:?}"))?.file;
    let mut f: file::Client<Channel, Handle> = file::Client::from(Channel::new(h.cap()));
    for (n, some) in bytes.chunks(2048).enumerate() {
        f.write(n as u64 * 2048, some).map_err(|e| format!("writing {name}: {e:?}"))?;
    }
    f.sync().map_err(|e| format!("syncing {name}: {e:?}"))?;
    Ok(())
}

fn where_stuck(name: &str, child: &silica_proc::Child) {
    for slot in 0..1u64 << 10 {
        if let Ok(t) = sys::inspect_thread_in(child.space(), slot) {
            println!(
                "hostedcheck: hosted-{name}: thread in slot {slot}: state {} ip {:#x} sp {:#x} waits on {:#x}",
                t.state, t.ip, t.sp, t.waits_on
            );
        }
    }
    if let Ok(t) = sys::inspect_thread(child.thread()) {
        println!("hostedcheck: hosted-{name}: first thread: state {} ip {:#x} sp {:#x} waits on {:#x}", t.state, t.ip, t.sp, t.waits_on);
    }
}

fn lockable(work: &mut Dir, wait: bool) -> Result<bool, String> {
    let h = work.open_file("given.txt", READ | WRITE).map_err(|e| format!("opening given.txt: {e:?}"))?.file;
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let held = file::Client::<Channel, Handle>::from(Channel::new(h.cap()))
        .lock(false, lend(note.cap(), Rights::WRITE)?, wait)
        .map_err(|e| format!("lock: {e:?}"))?
        .held
        || wait && sys::recv(note.cap(), Wait::Until(silica_rt::clock().now() + SECOND)).is_ok();
    unsafe { note.destroy() };
    Ok(held)
}

fn run(parent: &Parent, root: &mut Dir, name: &str, slot: u64, id: u64, log: Option<&(Object, Handle)>) -> Result<(), String> {
    let image = image(slot)?;
    let (mut work, work_cap) = directory(root, &format!("hosted-{name}"), "given.txt", b"given by the parent\n")?;
    let (mut ro_full, _ro_cap) = directory(root, &format!("hosted-{name}-ro"), "readme.txt", b"read only\n")?;
    let ro = ro_full.restrict(READ).map_err(|e| format!("restrict: {e:?}"))?.dir;
    if name == "net" {
        write(&mut ro_full, "program", &image)?;
    }
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    work.watch(lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watch: {e:?}"))?;
    let theirs = lend(work_cap.cap(), Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0))?;
    let call = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let mut dns_handle: Option<Handle> = None;
    let grants = if name == "std" {
        [Grant::lend(theirs.cap(), call), Grant::lend(ro.cap(), call), Grant::lend(TCP, call), Grant::none()]
    } else if name == "net" {
        let mut net_cli = net_tcp::Client::<Channel, Handle>::from(Channel::new(TCP_LOOPBACK));
        let dns = net_cli.open_dns().map_err(|e| format!("open_dns: {e:?}"))?.resolver;
        let dns_cap = dns.cap();
        dns_handle = Some(dns);
        [Grant::lend(theirs.cap(), call), Grant::lend(ro.cap(), call), Grant::lend(TCP_LOOPBACK, call), Grant::lend(dns_cap, call)]
    } else {
        [Grant::lend(theirs.cap(), call), Grant::lend(ro.cap(), call), Grant::none(), Grant::none()]
    };
    let net_opts = if name == "std" {
        " tcp=2"
    } else if name == "net" {
        " tcp=2 dns=3"
    } else {
        ""
    };
    let options = format!("dirs=work:0,ro:1{net_opts} mode={name} arg=phase1-arg RUST_MIN_STACK=262144");
    let prog = Program {
        mem_bits: 24,
        grants: &grants,
        options: options.as_bytes(),
        aspace_bits: 17,
        log: log.map(|(ring, wake)| (ring.cap(), wake.cap())),
        ..Program::new(&image, id)
    };
    let mut child = spawn(parent, &prog).map_err(|e| format!("hosted-{name} did not start: {e:?}"))?;
    println!("hostedcheck: hosted-{name} started");
    let deadline = silica_rt::clock().now() + LIMIT_NS;
    let mut revoked = false;
    let result = loop {
        let m = match sys::recv_listening(parent.exit, note.cap(), Wait::Until(deadline)) {
            Ok(m) => m,
            Err(sys::Error::Timeout) => {
                where_stuck(name, &child);
                break Err(format!("hosted-{name} did not finish in {} s", LIMIT_NS / SECOND));
            }
            Err(e) => break Err(format!("waiting for hosted-{name}: {e:?}")),
        };
        if m.signals().is_some() {
            if !revoked && work.open_file("ready", READ).is_ok() {
                if name == "std" && lockable(&mut work, false)? {
                    break Err(String::from("a file hosted-std has locked was locked again"));
                }
                theirs.revoke().map_err(|e| format!("revoke: {e:?}"))?;
                revoked = true;
                println!("hostedcheck: hosted-{name} is ready: its work directory is taken away");
            }
            continue;
        }
        if m.badge == id | FAULT_BADGE {
            if child.answer_peer_fault(&m) {
                continue;
            }
            break Err(format!(
                "hosted-{name} faulted: {} at {:#x}, address {:#x}",
                m.info.label() - sys::FAULT_LABEL,
                m.words[0],
                m.words[1]
            ));
        }
        if m.badge == id && m.info.label() == EXIT_LABEL {
            let status = m.words[0] as i64;
            break if status != 0 {
                Err(format!("hosted-{name} exited with {status}"))
            } else if !revoked {
                Err(format!("hosted-{name} exited before it was ready"))
            } else {
                Ok(())
            };
        }
    };
    child.destroy().map_err(|e| format!("hosted-{name} cannot be destroyed: {e:?}"))?;
    drop(dns_handle);
    unsafe { note.destroy() };
    result?;
    if name == "std" && !lockable(&mut work, true)? {
        return Err(String::from("a file hosted-std had locked is locked after its end"));
    }
    Ok(())
}

const FAULTS: [(&str, sys::Fault, u64); 3] = [
    ("declined", sys::Fault::Page, 0x1_2340),
    ("inherited", sys::Fault::Page, 0x1_2340),
    ("breakpoint", sys::Fault::Exception, arch::BREAKPOINT),
];

fn faults(parent: &Parent, (name, kind, address): (&str, sys::Fault, u64), id: u64) -> Result<(), String> {
    let image = image(IMAGES[0].1)?;
    let options = format!("fault={name}");
    let prog = Program { mem_bits: 24, options: options.as_bytes(), aspace_bits: 17, ..Program::new(&image, id) };
    let child = spawn(parent, &prog).map_err(|e| format!("fault={name} did not start: {e:?}"))?;
    let told = sys::recv(parent.exit, Wait::Until(silica_rt::clock().now() + LIMIT_NS));
    let result = match told {
        Ok(m)
            if m.badge == id | FAULT_BADGE
                && m.info.label() == sys::FAULT_LABEL + kind as u64
                && m.words[1] == address
                && (kind != sys::Fault::Exception || arch::breakpoint_detail(m.words[2])) =>
        {
            Ok(())
        }
        Ok(m) => Err(format!("fault={name}: told {:#x} {:#x} of {:#x?}", m.badge, m.info.label(), m.words)),
        Err(e) => {
            where_stuck(name, &child);
            Err(format!("fault={name}: told nothing: {e:?}"))
        }
    };
    child.destroy().map_err(|e| format!("fault={name} cannot be destroyed: {e:?}"))?;
    result
}

#[derive(Default)]
struct Bank {
    lent: Vec<(u64, u64, UntypedLease)>,
    loans: u64,
    most: u64,
    emptied: u32,
}

impl pressure::Server<Handle> for Bank {
    fn level(&mut self) -> Result<pressure::LevelReply, pressure::Error> {
        Err(pressure::Error::Invalid)
    }
    fn subscribe(&mut self, _: Handle) -> Result<pressure::SubscribeReply, pressure::Error> {
        Err(pressure::Error::Invalid)
    }
    fn acquire_lease(&mut self, _: u8, _: Handle) -> Result<pressure::AcquireLeaseReply<Handle>, pressure::Error> {
        Err(pressure::Error::Invalid)
    }
    fn set_level(&mut self, _: pressure::Level) -> Result<pressure::SetLevelReply, pressure::Error> {
        Err(pressure::Error::Invalid)
    }
    fn grow(&mut self, bits: u8) -> Result<pressure::GrowReply<Handle>, pressure::Error> {
        let (root, [low, high]) = UntypedLease::halves(bits).map_err(|_| pressure::Error::NoMemory)?;
        self.loans += 1;
        self.lent.push((self.loans, 1 << bits, root));
        self.most = self.most.max(self.lent.iter().map(|l| l.1).sum());
        Ok(pressure::GrowReply { lease_id: self.loans, low, high })
    }
    fn release_lease(&mut self, id: u64) -> Result<pressure::ReleaseLeaseReply, pressure::Error> {
        let at = self.lent.iter().position(|l| l.0 == id).ok_or(pressure::Error::Invalid)?;
        self.lent.remove(at);
        self.emptied += u32::from(self.lent.is_empty());
        Ok(pressure::ReleaseLeaseReply {})
    }
}

fn growth(parent: &Parent, id: u64) -> Result<(), String> {
    const SESSION: u64 = 1 << 32;
    let image = image(IMAGES[0].1)?;
    let before = mem::available();
    let call = Rights(Rights::WRITE.0 | Rights::GRANT.0);
    let grants = [Grant::badged(parent.exit, call, SESSION)];
    let prog = Program { mem_bits: 24, grants: &grants, options: b"mode=growth pressure=0", aspace_bits: 17, ..Program::new(&image, id) };
    let child = spawn(parent, &prog).map_err(|e| format!("growth did not start: {e:?}"))?;
    let (mut bank, mut listener) = (Bank::default(), Listener::new(parent.exit));
    let ended = loop {
        let m = listener.recv(Wait::Until(silica_rt::clock().now() + LIMIT_NS)).map_err(|e| format!("growth: told nothing: {e:?}"))?;
        if m.badge != SESSION {
            break m.badge == id && m.info.label() == EXIT_LABEL && m.words[0] == 0;
        }
        listener.answer(&m, |req, caps, reply, reply_caps| pressure::dispatch(&mut bank, req, caps, reply, reply_caps));
    };
    child.destroy().map_err(|e| format!("growth cannot be destroyed: {e:?}"))?;
    let (most, emptied, held) = (bank.most >> 20, bank.emptied, bank.lent.len());
    drop(bank);
    let _ = mem::trim();
    let left = before.saturating_sub(mem::available());
    if !ended || most < 32 || emptied < 3 || held == 0 || left > 64 << 10 {
        return Err(format!(
            "growth: ended well {ended}, borrowed {most} MiB, all back {emptied} times, {held} loans at its end, {left} bytes lost"
        ));
    }
    Ok(())
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(scratch) = mem::reserve(1 << 21, 1 << 21) else {
        println!("ERROR: hostedcheck: no address space to start a program with");
        return 1;
    };
    let Ok(endpoint) = Object::new(ObjectType::Endpoint, 0) else {
        println!("ERROR: hostedcheck: no memory for an endpoint");
        return 1;
    };
    let parent = Parent { fault: endpoint.cap(), ..Parent::of(info, endpoint.cap(), scratch) };
    let mut root: Dir = dir::Client::from(Channel::new(ROOT));
    let mut failed = 0;
    let logs: Vec<_> = IMAGES.iter().map(|(name, _)| log(&format!("hosted-{name}"))).collect();
    for (id, (name, slot)) in IMAGES.into_iter().enumerate() {
        match run(&parent, &mut root, name, slot, id as u64 + 1, logs[id].as_ref()) {
            Ok(()) => println!("TEST hosted.{name} PASS"),
            Err(e) => {
                println!("ERROR: hostedcheck: {e}");
                failed += 1;
            }
        }
    }
    for (i, fault) in FAULTS.into_iter().enumerate() {
        match faults(&parent, fault, (IMAGES.len() + i) as u64 + 1) {
            Ok(()) => println!("TEST hosted.fault.{} PASS", fault.0),
            Err(e) => {
                println!("ERROR: hostedcheck: {e}");
                failed += 1;
            }
        }
    }
    match growth(&parent, (IMAGES.len() + FAULTS.len()) as u64 + 1) {
        Ok(()) => println!("TEST hosted.growth PASS"),
        Err(e) => {
            println!("ERROR: hostedcheck: {e}");
            failed += 1;
        }
    }
    for (ring, _) in logs.iter().flatten() {
        drained(ring.cap());
    }
    if failed == 0 {
        println!("HOSTEDCHECK OK");
    }
    println!("hostedcheck: done");
    failed
}
