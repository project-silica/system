#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_proc::{FAULT_BADGE, Grant, Parent, Program, spawn};
use silica_protocols::fs::directory as dir;
use silica_protocols::pkg::store;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{self, Lent, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

const ROOT: Cap = Cap(slots::FIRST_GRANT);
const STORE: Cap = Cap(slots::FIRST_GRANT + 1);
const FIRST_IMAGE: u64 = slots::FIRST_GRANT + 2;
const BUNDLES: [&str; 3] = ["silica-sdk", "kernel-source", "cargo-source"];
const KEEP: u64 = 64 << 20;
const ID: u64 = 1;

type Store = store::Client<Channel, Handle>;
type Dir = dir::Client<Channel, Handle>;

fn bundle(store: &mut Store, name: &str) -> Result<Option<Handle>, String> {
    let mut from = 0;
    loop {
        let listed = store.list(from).map_err(|e| format!("list: {e:?}"))?;
        let id = listed.bundles.iter().find(|b| b.name == name).map(|b| b.id.to_vec());
        let next = listed.next;
        if let Some(id) = id {
            return store.open(&id).map(|o| Some(o.root)).map_err(|e| format!("opening {name}: {e:?}"));
        }
        if next == 0 {
            return Ok(None);
        }
        from = next;
    }
}

fn run(info: &ProcessInfo) -> Result<(), String> {
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let mut store = Store::from(Channel::new(STORE));
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, note.cap(), Rights::WRITE, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    store.watch(Handle::new(Cap(slot))).map_err(|e| format!("watch: {e:?}"))?;
    println!("sdkcheck: waiting for the bundles");
    let mut roots: Vec<Handle> = Vec::new();
    while roots.len() < BUNDLES.len() {
        match bundle(&mut store, BUNDLES[roots.len()])? {
            Some(root) => roots.push(root),
            None => drop(sys::recv(note.cap(), Wait::Forever)),
        }
    }
    let scratch = mem::reserve(1 << 21, 1 << 21).ok_or("no address space to start a program with")?;
    let mut result = Ok(());
    let mut n = 0;
    while let Some(frame) = sys::inspect_slot(slots::SPACE, FIRST_IMAGE + n).ok().flatten() {
        if let Err(e) = program(info, scratch, Cap(FIRST_IMAGE + n), frame.bits, &roots, &format!("sdk-work-{n}")) {
            println!("sdkcheck: program {n}: {e}");
            result = result.and(Err(format!("program {n}: {e}")));
        }
        n += 1;
    }
    if n == 0 { Err("no program to start".into()) } else { result }
}

fn program(info: &ProcessInfo, scratch: usize, image: Cap, bits: u8, roots: &[Handle], work: &str) -> Result<(), String> {
    let work = Dir::from(Channel::new(ROOT)).create_dir(work).map_err(|e| format!("creating {work}: {e:?}"))?.dir;
    let lent = Lent::map(image, bits, Rights::READ).map_err(|e| format!("its image cannot be mapped: {e:?}"))?;
    let mut image = vec![0u8; lent.region().len()];
    lent.region().read_bytes(0, &mut image);
    drop(lent);

    let endpoint = Object::new(ObjectType::Endpoint, 0).map_err(|_| "no memory for an endpoint")?;
    let parent = Parent { fault: endpoint.cap(), ..Parent::of(info, endpoint.cap(), scratch) };
    let call = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let given = [work.cap()].into_iter().chain(roots.iter().map(|root| root.cap()));
    let grants: Vec<Grant> = given.map(|cap| Grant::lend(cap, call)).collect();
    let program = Program { grants: &grants, options: b"dirs=work:0,sdk:1,src:2,cargo:3", ..Program::new(&image, ID) };
    let program = program.memory(mem::available().saturating_sub(KEEP)).ok_or("no memory for it")?;
    let mut child = spawn(&parent, &program).map_err(|e| format!("it did not start: {e:?}"))?;
    let result = loop {
        let m = sys::recv(endpoint.cap(), Wait::Forever).map_err(|e| format!("waiting for it: {e:?}"))?;
        if m.badge == ID | FAULT_BADGE {
            if child.answer_peer_fault(&m) {
                continue;
            }
            break Err(format!("it faulted: {} at {:#x}, address {:#x}", m.info.label() - sys::FAULT_LABEL, m.words[0], m.words[1]));
        }
        if m.badge == ID && m.info.label() == EXIT_LABEL {
            break if m.words[0] == 0 { Ok(()) } else { Err(format!("it exited with {}", m.words[0] as i64)) };
        }
    };
    child.destroy().map_err(|e| format!("it cannot be destroyed: {e:?}"))?;
    result
}

fn main(info: &'static ProcessInfo) -> i64 {
    match run(info) {
        Ok(()) => {
            println!("SDKCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: sdkcheck: {e}");
            1
        }
    }
}
