//! Runs the hosted programs: `hosted-std`, an unmodified Rust program
//! built against Rust's own `std`, and `hosted-c`, a C program written
//! against `silica.h`, each linked with the hosted runtime
//! (`system/hosted`) and nothing else.
//!
//! Each runs in a sandbox of two directories of the data volume, made
//! for it here: `work`, which it may change and which holds a file it is
//! given, and `ro`, which it may only read. That is all it holds: no other
//! directory, no service, no name above either (each program checks what
//! it can and cannot reach, and exits with a failure if anything is
//! wrong). Once a program says it is done (it creates `ready` in `work`,
//! which the watch on `work` tells this service of), the capability to
//! `work` it was given is revoked while it runs: every later use of it
//! fails, as `EACCES`, which the program waits to see before it exits.
//!
//! `hosted-std` is also started to make a fault that no handler of its own
//! answers: this program must be told of it as of one in a program that has
//! none.
//!
//! `TEST hosted.<std|c> PASS` once a program exited with 0; `HOSTEDCHECK
//! OK` once both did.
//!
//! What the programs print is in the log as `hostedcheck/hosted-<name>`.
//!
//! `hosted-std` is also given the network stack, to listen on port 7 and
//! nothing more (this service's own capability, lent): it refuses another
//! port and connecting out itself, and serves the connection the test's
//! host makes.
//!
//! Grants: 0 a directory of the data volume, to make the sandboxes in;
//! 1 the service manager (`logs`: the programs' logs); 2 the network stack
//! (`listen=7`); 3 and 4 the programs' images.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_proc::{FAULT_BADGE, Grant, Parent, Program, spawn};
use silica_protocols::fs::directory as dir;
use silica_protocols::fs::file;
use silica_protocols::net::tcp as net_tcp;
use silica_protocols::system::manager;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{self, Lent, Object};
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
/// The longest a program may take: it is a test, judged against the
/// harness's own limit.
const LIMIT_NS: u64 = 60 * SECOND;
const READ: u32 = 1;
const WRITE: u32 = 2;

type Dir = dir::Client<Channel, Handle>;

/// A capability of this program's, derived into a new slot: revoking it
/// takes back whatever was derived from it, and only that.
fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

/// A program's image: the file in `slot`, copied (the frame is the service
/// manager's; zeros follow the image in it).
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

/// A log for the program `name`, from the service manager: the ring and
/// what wakes the log service. `None`: the program prints to the console.
fn log(name: &str) -> Option<(Object, Handle)> {
    let ring = Object::new(ObjectType::Frame, silica_rt::log::BITS).ok()?;
    let lent = lend(ring.cap(), Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let mut system = manager::Client::<Channel, Handle>::from(Channel::new(SYSTEM));
    let wake = system.add_log(name, lent).ok()?.wake;
    Some((ring, wake))
}

/// Wait, up to a second, until the log service has read what is in the
/// log `ring`: the rings are this program's memory and go when it ends,
/// with whatever a program wrote last and the log service had not yet
/// read (as a failing program's last words were).
fn drained(ring: Cap) {
    let Ok(region) = mem::peer(ring, silica_rt::log::BITS, Rights::READ) else { return };
    let Some(view) = Producer::<{ silica_rt::log::RECORD }>::new(region, silica_rt::log::RECORDS) else { return };
    let until = silica_rt::clock().now() + SECOND;
    while view.room() < silica_rt::log::RECORDS && silica_rt::clock().now() < until {
        sys::yield_now();
    }
}

/// A new directory `name` in `parent`, holding one file.
fn directory(parent: &mut Dir, name: &str, file: &str, text: &[u8]) -> Result<(Dir, Handle), String> {
    let h = parent.create_dir(name).map_err(|e| format!("creating {name}: {e:?}"))?.dir;
    let mut d: Dir = dir::Client::from(Channel::new(h.cap()));
    let fh = d.create_file(file).map_err(|e| format!("creating {name}/{file}: {e:?}"))?.file;
    let mut f: file::Client<Channel, Handle> = file::Client::from(Channel::new(fh.cap()));
    f.write(0, text).map_err(|e| format!("writing {name}/{file}: {e:?}"))?;
    f.sync().map_err(|e| format!("syncing {name}/{file}: {e:?}"))?;
    Ok((d, h))
}

/// Where each of a program's threads is: what a test that hangs says.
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

/// Whether this program can have `given.txt` of `work` to itself, waiting
/// for it up to a second if it is to.
fn lockable(work: &mut Dir, wait: bool) -> Result<bool, String> {
    let h = work.open_file("given.txt", READ | WRITE).map_err(|e| format!("opening given.txt: {e:?}"))?.file;
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let held = file::Client::<Channel, Handle>::from(Channel::new(h.cap()))
        .lock(false, lend(note.cap(), Rights::WRITE)?, wait)
        .map_err(|e| format!("lock: {e:?}"))?
        .held
        || wait && sys::recv(note.cap(), Wait::Until(silica_rt::clock().now() + SECOND)).is_ok();
    // SAFETY: nothing of this program's waits on it any longer.
    unsafe { note.destroy() };
    Ok(held)
}

fn run(parent: &Parent, root: &mut Dir, name: &str, slot: u64, id: u64, log: Option<&(Object, Handle)>) -> Result<(), String> {
    let image = image(slot)?;
    let (mut work, work_cap) = directory(root, &format!("hosted-{name}"), "given.txt", b"given by the parent\n")?;
    let (mut ro_full, _ro_cap) = directory(root, &format!("hosted-{name}-ro"), "readme.txt", b"read only\n")?;
    // Read-only by the file service's scopes: the program may lend it on,
    // and whatever it lends can only read.
    let ro = ro_full.restrict(READ).map_err(|e| format!("restrict: {e:?}"))?.dir;
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    work.watch(lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watch: {e:?}"))?;
    // What the program holds of `work`: derived from this, which is
    // revoked once it says it is ready.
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
    // Options are the environment: std reads its threads' stack size there.
    let options = format!("dirs=work:0,ro:1{net_opts} mode={name} arg=phase1-arg RUST_MIN_STACK=262144");
    let sched_extra: Vec<Cap> = (1..silica_rt::thread::sched_count()).filter_map(silica_rt::thread::sched_cap).collect();
    let prog = Program {
        mem_bits: 24,
        grants: &grants,
        options: options.as_bytes(),
        aspace_bits: 17,
        log: log.map(|(ring, wake)| (ring.cap(), wake.cap())),
        sched_extra: &sched_extra,
        ..Program::new(&image, id)
    };
    let mut child = spawn(parent, &prog).map_err(|e| format!("hosted-{name} did not start: {e:?}"))?;
    drop(dns_handle);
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
                // Its lock is on a file it can no longer reach, and is still
                // its own: only its end (below) lets go of it.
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
    // SAFETY: the notification's only other holder, the file service's
    // watch, signals a slot nobody waits on once it is gone.
    unsafe { note.destroy() };
    result?;
    if name == "std" && !lockable(&mut work, true)? {
        return Err(String::from("a file hosted-std had locked is locked after its end"));
    }
    Ok(())
}

/// Expected fault kind and word 1. On Arm the breakpoint's immediate
/// belongs to the syndrome in word 2, and word 1 must be clear.
#[cfg(target_arch = "x86_64")]
const BREAKPOINT: u64 = 13;
#[cfg(target_arch = "aarch64")]
const BREAKPOINT: u64 = 0;
const FAULTS: [(&str, sys::Fault, u64); 3] = [
    ("declined", sys::Fault::Page, 0x1_2340),
    ("inherited", sys::Fault::Page, 0x1_2340),
    ("breakpoint", sys::Fault::Exception, BREAKPOINT),
];

/// Start a child whose fault must reach its parent despite any handler.
fn faults(parent: &Parent, (name, kind, address): (&str, sys::Fault, u64), id: u64) -> Result<(), String> {
    let image = image(IMAGES[0].1)?;
    let options = format!("fault={name}");
    let prog = Program { mem_bits: 24, options: options.as_bytes(), aspace_bits: 17, ..Program::new(&image, id) };
    let child = spawn(parent, &prog).map_err(|e| format!("fault={name} did not start: {e:?}"))?;
    let told = sys::recv(parent.exit, Wait::Until(silica_rt::clock().now() + LIMIT_NS));
    let aarch64_bp = cfg!(target_arch = "aarch64") && name == "breakpoint";
    let result = match told {
        Ok(m)
            if m.badge == id | FAULT_BADGE
                && m.info.label() == sys::FAULT_LABEL + kind as u64
                && m.words[1] == address
                && (!aarch64_bp || m.words[2] == 0xf200_0051) =>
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
    // The logs outlive the programs: the log service reads what they
    // wrote after they are gone, from rings that must still be there.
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
    for (ring, _) in logs.iter().flatten() {
        drained(ring.cap());
    }
    if failed == 0 {
        println!("HOSTEDCHECK OK");
    }
    println!("hostedcheck: done");
    failed
}
