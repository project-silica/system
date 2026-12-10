//! Runs WebAssembly programs on the WASI host (`system/wasi`), each the
//! host's own program with the module and nothing but what this service
//! grants it:
//!
//! - `wasi-files` in a sandbox of two directories of the data volume made
//!   for it here, `work` (its own, holding a file it is given) and `ro`
//!   (read only). It checks it reaches them and nothing above or beside
//!   them; once it says it is ready (`work/ready`, which the watch on
//!   `work` tells this service of), the capability to `work` it was given
//!   is revoked while it runs, and it must see every later use fail
//!   (`access`) and exit with 0.
//! - `wasi-hog`, with 32 pages of memory at most and nothing else: it
//!   takes all the memory it may, which must stop at 32 pages, and then
//!   recurses without end: the host must end it with a trap (status 3),
//!   and nothing else may notice.
//! - `wasi-forge`, which names a handle it was never given: a trap
//!   (status 3), the handle reaching nothing.
//!
//! `TEST wasi.<name> PASS` for each that ended as it must; `WASICHECK OK`
//! once all did. What the programs print is in the log as
//! `wasicheck/wasi-<name>`.
//!
//! Grants: 0 a directory of the data volume, to make the sandbox in; 1 the
//! service manager (`logs`); 2 the WASI host's image; 3, 4, 5, 6 the modules.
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
use silica_protocols::system::manager;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{self, Lent, Object};
use silica_rt::ring::Producer;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

const ROOT: Cap = Cap(slots::FIRST_GRANT);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 1);
const HOST: u64 = slots::FIRST_GRANT + 2;
/// Each program: its name, its module's grant, the status it must end
/// with, and its options past the module's.
const PROGRAMS: [(&str, u64, i64, &str); 4] = [
    ("files", slots::FIRST_GRANT + 3, 0, "dirs=work:1,ro:2:r pages=16"),
    ("hog", slots::FIRST_GRANT + 4, 3, "pages=32"),
    ("forge", slots::FIRST_GRANT + 5, 3, "pages=4"),
    ("component", slots::FIRST_GRANT + 6, 0, "dirs=work:1,ro:2:r pages=16 env=APP_MODE=sandbox"),
];
const SECOND: u64 = 1_000_000_000;
/// The longest a program may take: it is a test, judged against the
/// harness's own limit.
const LIMIT_NS: u64 = 60 * SECOND;
const READ: u32 = 1;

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

/// The WASI host's image: the file in `slot`, copied.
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

/// A log for the program `name`: the ring and what wakes the log service.
fn log(name: &str) -> Option<(Object, Handle)> {
    let ring = Object::new(ObjectType::Frame, silica_rt::log::BITS).ok()?;
    let lent = lend(ring.cap(), Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let mut system = manager::Client::<Channel, Handle>::from(Channel::new(SYSTEM));
    let wake = system.add_log(name, lent).ok()?.wake;
    Some((ring, wake))
}

/// Wait, up to a second, until the log service has read the log `ring`.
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

fn run(
    parent: &Parent,
    root: &mut Dir,
    host: &[u8],
    program: (&str, u64, i64, &str),
    id: u64,
    log: Option<&(Object, Handle)>,
) -> Result<(), String> {
    let (name, module, want, extra) = program;
    let call = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let mut grants = vec![Grant::lend(Cap(module), Rights::READ)];
    // The sandbox, for the program that has one.
    let mut sandbox = None;
    if extra.contains("dirs=") {
        let (work, work_cap) = directory(root, &format!("wasi-{name}"), "given.txt", b"given by the parent\n")?;
        let (mut ro_full, _ro_cap) = directory(root, &format!("wasi-{name}-ro"), "readme.txt", b"read only\n")?;
        let ro = ro_full.restrict(READ).map_err(|e| format!("restrict: {e:?}"))?.dir;
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
        let mut work = work;
        work.watch(lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watch: {e:?}"))?;
        let theirs = lend(work_cap.cap(), call)?;
        grants.push(Grant::lend(theirs.cap(), call));
        grants.push(Grant::lend(ro.cap(), call));
        sandbox = Some((work, theirs, note, ro, work_cap));
    }
    let options = format!("module=0 name=wasi-{name} {extra}");
    let prog = Program {
        mem_bits: 23,
        grants: &grants,
        options: options.as_bytes(),
        aspace_bits: 17,
        log: log.map(|(ring, wake)| (ring.cap(), wake.cap())),
        ..Program::new(host, id)
    };
    let child = spawn(parent, &prog).map_err(|e| format!("wasi-{name} did not start: {e:?}"))?;
    println!("wasicheck: wasi-{name} started");
    let deadline = silica_rt::clock().now() + LIMIT_NS;
    let mut revoked = false;
    let note = sandbox.as_ref().map(|s| s.2.cap());
    let result = loop {
        let m = match note {
            Some(n) => sys::recv_listening(parent.exit, n, Wait::Until(deadline)),
            None => sys::recv(parent.exit, Wait::Until(deadline)),
        };
        let m = match m {
            Ok(m) => m,
            Err(sys::Error::Timeout) => break Err(format!("wasi-{name} did not finish in {} s", LIMIT_NS / SECOND)),
            Err(e) => break Err(format!("waiting for wasi-{name}: {e:?}")),
        };
        if m.signals().is_some() {
            if let Some((work, theirs, ..)) = sandbox.as_mut()
                && !revoked
                && work.open_file("ready", READ).is_ok()
            {
                theirs.revoke().map_err(|e| format!("revoke: {e:?}"))?;
                revoked = true;
                println!("wasicheck: wasi-{name} is ready: its work directory is taken away");
            }
            continue;
        }
        if m.badge == id | FAULT_BADGE {
            break Err(format!("the WASI host running wasi-{name} faulted"));
        }
        if m.badge == id && m.info.label() == EXIT_LABEL {
            let status = m.words[0] as i64;
            break if status != want {
                Err(format!("wasi-{name} ended with {status}, not {want}"))
            } else if sandbox.is_some() && !revoked {
                Err(format!("wasi-{name} exited before it was ready"))
            } else {
                println!("wasicheck: wasi-{name} ended with {status}, as it must");
                Ok(())
            };
        }
    };
    child.destroy().map_err(|e| format!("wasi-{name} cannot be destroyed: {e:?}"))?;
    if let Some((_, _, note, ..)) = sandbox {
        // SAFETY: the notification's only other holder, the file service's
        // watch, signals a slot nobody waits on once it is gone.
        unsafe { note.destroy() };
    }
    result
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(scratch) = mem::reserve(1 << 20, 1 << 21) else {
        println!("ERROR: wasicheck: no address space to start a program with");
        return 1;
    };
    let Ok(endpoint) = Object::new(ObjectType::Endpoint, 0) else {
        println!("ERROR: wasicheck: no memory for an endpoint");
        return 1;
    };
    let parent = Parent { fault: endpoint.cap(), ..Parent::of(info, endpoint.cap(), scratch) };
    let host = match image(HOST) {
        Ok(i) => i,
        Err(e) => {
            println!("ERROR: wasicheck: the WASI host: {e}");
            return 1;
        }
    };
    let mut root: Dir = dir::Client::from(Channel::new(ROOT));
    let mut failed = 0;
    // The logs outlive the programs: the log service reads what they
    // wrote after they are gone, from rings that must still be there.
    let logs: Vec<_> = PROGRAMS.iter().map(|p| log(&format!("wasi-{}", p.0))).collect();
    for (id, p) in PROGRAMS.into_iter().enumerate() {
        match run(&parent, &mut root, &host, p, id as u64 + 1, logs[id].as_ref()) {
            Ok(()) => println!("TEST wasi.{} PASS", p.0),
            Err(e) => {
                println!("ERROR: wasicheck: {e}");
                failed += 1;
            }
        }
    }
    for (ring, _) in logs.iter().flatten() {
        drained(ring.cap());
    }
    if failed == 0 {
        println!("WASICHECK OK");
    }
    println!("wasicheck: done");
    failed
}
