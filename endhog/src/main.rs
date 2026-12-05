//! A hostile service of the service manager's: it does nothing until asked
//! to end ([`silica_rt::END`]), then reads a page a peer took back, a new
//! one each time, for ever. The service manager answers each such fault
//! with a page of zeros, as it must for a service whose peer went (the log
//! service reads rings whose writers ended); what it may not do is let a
//! service that keeps faulting hold its wait for that service's end past
//! its time, and with it the machine's shutdown (the device manager's
//! wait for its drivers had this fault first: `virtio-rogue`'s
//! `end_faults`).
#![no_std]
#![no_main]

use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, mem, println, slots};

silica_rt::main!(main);

fn main(_info: &'static ProcessInfo) -> i64 {
    println!("endhog: waiting to be asked to end");
    while sys::recv(slots::EVENTS, Wait::Forever).map_or(true, |m| m.badge & silica_rt::END == 0) {}
    println!("endhog: asked to end; reading pages a peer took back, a new one each time");
    let Ok(frame) = mem::Object::new(ObjectType::Frame, 12) else { return 1 };
    loop {
        // A copy of the frame mapped at a fresh address among lent memory,
        // then taken back (deleting the copy unmaps it): the read faults
        // there, as a read of a peer's memory after the peer went.
        let Some(slot) = silica_rt::ipc::free_slot() else { return 1 };
        if sys::cap_derive(slots::SPACE, slot, frame.cap(), Rights::READ, 0).is_err() {
            return 1;
        }
        let copy = silica_rt::ipc::Handle::new(Cap(slot));
        let Ok(page) = mem::peer(copy.cap(), 12, Rights::READ) else { return 1 };
        drop(copy);
        let _ = page.read32(0);
    }
}
