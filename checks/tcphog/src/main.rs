#![no_std]
#![no_main]

use silica_idl_rt::CallError;
use silica_protocols::net::tcp::{self as proto, Endpoint, Error};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Memory, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const COST: usize = 64 << 10;
const SHARE: usize = (1 << MEMORY_BITS) / COST;
const NOBODY: Endpoint = Endpoint { address: 0x0A00_0263, port: 9 };
const MEMORY_BITS: u8 = 20;
const BLOCK_BITS: u8 = 12;

fn lend(cap: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = silica_rt::ipc::free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, badge).is_err() {
        silica_rt::ipc::release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("tcphog: PASS");
            0
        }
        Err(why) => {
            println!("ERROR: tcphog: {why}");
            1
        }
    }
}

fn run() -> Result<(), silica_rt::alloc::string::String> {
    use silica_rt::alloc::format;
    let mut stack = proto::Client::<Channel, Handle>::from(Channel::new(Cap(slots::FIRST_GRANT)));
    let memory = Memory::new(MEMORY_BITS).map_err(|e| format!("no memory: {e:?}"))?;
    let note = Object::new(ObjectType::Notification, 0).map_err(|e| format!("no notification: {e:?}"))?;
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    stack.add_memory(lend(memory.frame(), rw, 0).ok_or("no slot")?).map_err(|e| format!("add_memory: {e:?}"))?;
    for (port, whose) in [(22, "the remote service's"), (80, "the web server's"), (8080, "nobody's")] {
        let ready = lend(note.cap(), Rights::WRITE, 2).ok_or("no slot")?;
        match stack.listen(port, 1, ready) {
            Err(CallError::Error(Error::NotGranted)) => {}
            r => return Err(format!("naming port {port}, {whose}, to listen on: {r:?}, not not_granted")),
        }
    }
    let ready = lend(note.cap(), Rights::WRITE, 2).ok_or("no slot")?;
    match stack.listen_granted(ready) {
        Err(CallError::Error(Error::NotGranted)) => {}
        r => return Err(format!("listening with a capability that carries no port: {r:?}, not not_granted")),
    }
    let ready = lend(note.cap(), Rights::WRITE, 2).ok_or("no slot")?;
    match stack.listen_given(1, ready) {
        Err(CallError::Error(Error::NotGranted)) => {}
        r => return Err(format!("the retired listen_given: {r:?}, not not_granted")),
    }
    let connect = |stack: &mut proto::Client<Channel, Handle>, offset: u64, bits: u8| {
        let wake = lend(note.cap(), Rights::WRITE, 1).ok_or(CallError::Error(Error::NoRoom))?;
        stack.connect(NOBODY, offset, bits, wake).map(|r| r.connection)
    };
    let clock = silica_rt::clock();
    let until = clock.now() + 20_000_000_000;
    let first = loop {
        match connect(&mut stack, 0, BLOCK_BITS) {
            Ok(c) => break c,
            Err(CallError::Error(Error::NoAddress)) if clock.now() < until => {
                let _ = sys::recv(note.cap(), sys::Wait::Until(clock.now() + 100_000_000));
            }
            Err(e) => return Err(format!("the first connection: {e:?}")),
        }
    };
    let wake = lend(note.cap(), Rights::WRITE, 1).ok_or("no slot")?;
    match stack.connect(Endpoint { port: 80, ..NOBODY }, 1 << BLOCK_BITS, BLOCK_BITS, wake) {
        Err(CallError::Error(Error::NotGranted)) => {}
        r => return Err(format!("connecting to port 80 with a capability for port 9: {:?}, not not_granted", r.map(|r| r.connection))),
    }
    let mut held = Vec::from([first]);
    let refusal = loop {
        let block = held.len() as u64;
        if block << BLOCK_BITS >= 1 << MEMORY_BITS {
            break None;
        }
        match connect(&mut stack, block << BLOCK_BITS, BLOCK_BITS) {
            Ok(c) => held.push(c),
            Err(e) => break Some(e),
        }
    };
    println!("tcphog: {} connections held, then {refusal:?}", held.len());
    if refusal != Some(CallError::Error(Error::NoRoom)) || held.len() != SHARE {
        return Err(format!(
            "a program that lent {} KiB held {} connections before it was refused ({refusal:?}); its memory pays for {SHARE}",
            (1 << MEMORY_BITS) >> 10,
            held.len()
        ));
    }
    let last = held.pop().ok_or("none held")?;
    stack.close(last).map_err(|e| format!("close: {e:?}"))?;
    let top = !((1u64 << BLOCK_BITS) - 1);
    for (what, offset, bits) in [
        ("at the top of the range, its end wrapping past zero", top, BLOCK_BITS),
        ("the largest block at the top", !((1u64 << 24) - 1), 24),
        ("just past the memory lent", 1 << MEMORY_BITS, BLOCK_BITS),
        ("larger than the memory lent", 0, 24),
        ("overlapping a connection's", 0, BLOCK_BITS),
    ] {
        match connect(&mut stack, offset, bits) {
            Err(CallError::Error(Error::BadMemory)) => {}
            r => return Err(format!("a block {what} ({offset:#x}, 2^{bits} bytes): {r:?}, not bad_memory")),
        }
    }
    let again = connect(&mut stack, (held.len() as u64) << BLOCK_BITS, BLOCK_BITS)
        .map_err(|e| format!("after the bad blocks, a good one: {e:?}"))?;
    held.push(again);
    for c in held {
        let _ = stack.close(c);
    }
    Ok(())
}
