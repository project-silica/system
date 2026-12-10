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
//! `hosted-c` is also given a read-only `bin` directory holding `hosted-c`
//! itself and a `silica.proc.Launcher` capability carrying `scope::PROC_SPAWN`
//! to exercise capability-scoped spawning, shared-memory stdio pipes, zero
//! ambient inheritance, and O(1) kill reclamation; a separate unprivileged
//! check verifies that a launcher capability WITHOUT `scope::PROC_SPAWN` is
//! rejected with `PermissionDenied` (`-SILICA_EACCES`).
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

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_proc::launcher::{Launcher, LauncherConfig};
use silica_proc::{FAULT_BADGE, Grant, Parent, Program, spawn};
use silica_protocols::fs::directory as dir;
use silica_protocols::fs::file;
use silica_protocols::scope;
use silica_protocols::system::manager;
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, Lent, Memory, Object};
use silica_rt::ring::Producer;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

const ROOT: Cap = Cap(slots::FIRST_GRANT);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 1);
const TCP: Cap = Cap(slots::FIRST_GRANT + 2);
const IMAGES: [(&str, u64); 2] = [("std", slots::FIRST_GRANT + 3), ("c", slots::FIRST_GRANT + 4)];
const SECOND: u64 = 1_000_000_000;
/// The longest a program may take: it is a test, judged against the
/// harness's own limit.
const LIMIT_NS: u64 = 60 * SECOND;
const READ: u32 = 1;
const WRITE_CHUNK: usize = 4096;
const BULK_BITS: u8 = 16;

/// Badge bit separating `silica.proc.Launcher` client IPC calls from child
/// exit/fault badges on `hostedcheck`'s single endpoint.
const LAUNCHER_CLIENT_BIT: u64 = 1 << 32;
/// Privileged launcher badge given to `hosted-c` (carries `scope::PROC_SPAWN`).
const LAUNCHER_BADGE_PRIV: u64 = LAUNCHER_CLIENT_BIT | 1 | (scope::PROC_SPAWN << scope::SHIFT);
/// Unprivileged launcher badge (omits `scope::PROC_SPAWN`) for scope attack test.
const LAUNCHER_BADGE_UNPRIV: u64 = LAUNCHER_CLIENT_BIT | 2;
/// Child ID range reserved for children spawned through `Launcher`.
const LAUNCHER_CHILD_ID_BASE: u64 = 0x1000;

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

/// Write `bytes` to `f` in chunks (using 64 KiB `write_frame` when large,
/// falling back to 4 KiB IPC `write`).
fn write_all(f: &mut file::Client<Channel, Handle>, bytes: &[u8]) -> Result<(), String> {
    let bulk = if bytes.len() > WRITE_CHUNK { Memory::new(BULK_BITS).ok() } else { None };
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rem = bytes.len() - pos;
        if rem > WRITE_CHUNK
            && let Some(mem) = bulk.as_ref()
            && let Ok(frame) = lend(mem.frame(), Rights::READ)
        {
            let n = rem.min(mem.len());
            mem.shared().write_bytes(0, &bytes[pos..pos + n]);
            let w = f.write_frame(pos as u64, frame, 0, n as u32).map_err(|e| format!("write_frame: {e:?}"))?.written as usize;
            if w == 0 {
                return Err(String::from("short write_frame"));
            }
            pos += w;
            continue;
        }
        let end = (pos + WRITE_CHUNK).min(bytes.len());
        let w = f.write(pos as u64, &bytes[pos..end]).map_err(|e| format!("write: {e:?}"))?.written as usize;
        if w == 0 {
            return Err(String::from("short write"));
        }
        pos += w;
    }
    Ok(())
}

/// A new directory `name` in `parent`, holding one file.
fn directory(parent: &mut Dir, name: &str, file: &str, text: &[u8]) -> Result<(Dir, Handle), String> {
    let h = parent.create_dir(name).map_err(|e| format!("creating {name}: {e:?}"))?.dir;
    let mut d: Dir = dir::Client::from(Channel::new(h.cap()));
    let fh = d.create_file(file).map_err(|e| format!("creating {name}/{file}: {e:?}"))?.file;
    let mut f: file::Client<Channel, Handle> = file::Client::from(Channel::new(fh.cap()));
    write_all(&mut f, text).map_err(|e| format!("writing {name}/{file}: {e}"))?;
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

/// Attack test: spawn `hosted-c` with a `silica.proc.Launcher` capability
/// WITHOUT `scope::PROC_SPAWN` and verify `dispatch_scoped` denies spawning.
fn run_unpriv_launcher(parent: &Parent, image: &[u8], bin_ro: Cap, log: Option<&(Object, Handle)>) -> Result<(), String> {
    let call = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let grants = [Grant::lend(bin_ro, call), Grant::badged(parent.exit, call, LAUNCHER_BADGE_UNPRIV)];
    let options = "dirs=bin:0 launcher=1 child_mode=unpriv";
    let id = 3u64;
    let prog = Program {
        mem_bits: 22,
        grants: &grants,
        options: options.as_bytes(),
        aspace_bits: 16,
        log: log.map(|(ring, wake)| (ring.cap(), wake.cap())),
        ..Program::new(image, id)
    };
    let mut launcher =
        Launcher::new(*parent, LauncherConfig { max_memory_bits: 24, child_id_base: LAUNCHER_CHILD_ID_BASE, ..Default::default() });
    let mut listener = Box::new(Listener::new(parent.exit));
    let child = spawn(parent, &prog).map_err(|e| format!("hosted-c (unpriv launcher) did not start: {e:?}"))?;
    let deadline = silica_rt::clock().now() + LIMIT_NS;
    let result = loop {
        let m = match listener.recv(Wait::Until(deadline)) {
            Ok(m) => m,
            Err(sys::Error::Timeout) => {
                where_stuck("c-unpriv", &child);
                break Err(String::from("hosted-c (unpriv launcher) timed out"));
            }
            Err(e) => break Err(format!("waiting for hosted-c (unpriv launcher): {e:?}")),
        };
        if m.badge & FAULT_BADGE != 0 {
            if launcher.handle_message(&m) {
                continue;
            }
            if m.badge == id | FAULT_BADGE {
                break Err(String::from("hosted-c (unpriv launcher) faulted"));
            }
            continue;
        }
        if m.badge & LAUNCHER_CLIENT_BIT != 0 {
            listener.answer(&m, |req, caps, rep, rc| launcher.dispatch(m.badge, req, caps, rep, rc));
            continue;
        }
        if m.info.label() == EXIT_LABEL {
            if launcher.handle_message(&m) {
                continue;
            }
            if m.badge == id {
                let status = m.words[0] as i64;
                break if status == 0 { Ok(()) } else { Err(format!("hosted-c (unpriv launcher) exited with {status}")) };
            }
        }
    };
    child.destroy().map_err(|e| format!("hosted-c (unpriv launcher) cannot be destroyed: {e:?}"))?;
    launcher.destroy_all();
    result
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
    let net = name == "std";
    let with_launcher = name == "c";
    let bin_ro = if with_launcher {
        let (mut bin_full, _bin_cap) = directory(root, "hosted-c-bin", "hosted-c", &image)?;
        Some(bin_full.restrict(READ).map_err(|e| format!("restrict bin: {e:?}"))?.dir)
    } else {
        None
    };

    let grants = if with_launcher {
        vec![
            Grant::lend(theirs.cap(), call),
            Grant::lend(ro.cap(), call),
            Grant::lend(bin_ro.as_ref().map_or(Cap::NONE, Handle::cap), call),
            Grant::badged(parent.exit, call, LAUNCHER_BADGE_PRIV),
        ]
    } else {
        vec![Grant::lend(theirs.cap(), call), Grant::lend(ro.cap(), call), if net { Grant::lend(TCP, call) } else { Grant::none() }]
    };

    // Options are the environment: std reads its threads' stack size there.
    let options = if with_launcher {
        String::from("dirs=work:0,ro:1,bin:2 launcher=3 mode=c RUST_MIN_STACK=262144")
    } else {
        format!("dirs=work:0,ro:1{} mode={name} RUST_MIN_STACK=262144", if net { " tcp=2" } else { "" })
    };

    let mut launcher =
        Launcher::new(*parent, LauncherConfig { max_memory_bits: 24, child_id_base: LAUNCHER_CHILD_ID_BASE, ..Default::default() });
    let mut listener = Box::new(Listener::new(parent.exit));

    let prog = Program {
        mem_bits: 23,
        grants: &grants,
        options: options.as_bytes(),
        aspace_bits: 17,
        log: log.map(|(ring, wake)| (ring.cap(), wake.cap())),
        ..Program::new(&image, id)
    };
    let child = spawn(parent, &prog).map_err(|e| format!("hosted-{name} did not start: {e:?}"))?;
    println!("hostedcheck: hosted-{name} started");
    let deadline = silica_rt::clock().now() + LIMIT_NS;
    let mut revoked = false;
    let result = loop {
        let m = match listener.recv_listening(note.cap(), Wait::Until(deadline)) {
            Ok(m) => m,
            Err(sys::Error::Timeout) => {
                where_stuck(name, &child);
                break Err(format!("hosted-{name} did not finish in {} s", LIMIT_NS / SECOND));
            }
            Err(e) => break Err(format!("waiting for hosted-{name}: {e:?}")),
        };
        if m.signals().is_some() {
            if !revoked && work.open_file("ready", READ).is_ok() {
                theirs.revoke().map_err(|e| format!("revoke: {e:?}"))?;
                revoked = true;
                println!("hostedcheck: hosted-{name} is ready: its work directory is taken away");
            }
            continue;
        }
        if m.badge & FAULT_BADGE != 0 {
            if launcher.handle_message(&m) {
                continue;
            }
            if m.badge == id | FAULT_BADGE {
                break Err(format!("hosted-{name} faulted"));
            }
            continue;
        }
        if m.badge & LAUNCHER_CLIENT_BIT != 0 {
            listener.answer(&m, |req, caps, rep, rc| launcher.dispatch(m.badge, req, caps, rep, rc));
            continue;
        }
        if m.info.label() == EXIT_LABEL {
            if launcher.handle_message(&m) {
                continue;
            }
            if m.badge == id {
                let status = m.words[0] as i64;
                break if status != 0 {
                    Err(format!("hosted-{name} exited with {status}"))
                } else if !revoked {
                    Err(format!("hosted-{name} exited before it was ready"))
                } else {
                    Ok(())
                };
            }
        }
    };
    child.destroy().map_err(|e| format!("hosted-{name} cannot be destroyed: {e:?}"))?;
    launcher.destroy_all();
    // SAFETY: the notification's only other holder, the file service's
    // watch, signals a slot nobody waits on once it is gone.
    unsafe { note.destroy() };
    result?;
    if let Some(bin) = bin_ro.as_ref() {
        run_unpriv_launcher(parent, &image, bin.cap(), log)?;
    }
    Ok(())
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(scratch) = mem::reserve(1 << 20, 1 << 21) else {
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
    for (ring, _) in logs.iter().flatten() {
        drained(ring.cap());
    }
    if failed == 0 {
        println!("HOSTEDCHECK OK");
    }
    println!("hostedcheck: done");
    failed
}
