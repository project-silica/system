#![no_std]
#![no_main]

use silica_proc::ZERO_PAGES;
use silica_rt::alloc::vec::Vec;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, mem, println, slots};

silica_rt::main!(main);

fn main(_info: &'static ProcessInfo) -> i64 {
    println!("endhog: waiting to be asked to end");
    while sys::recv(slots::EVENTS, Wait::Forever).map_or(true, |m| m.badge & silica_rt::END == 0) {}
    let Ok(frame) = mem::Object::new(ObjectType::Frame, 12) else { return 1 };
    let mut pages = Vec::with_capacity(ZERO_PAGES + 1);
    for _ in 0..=ZERO_PAGES {
        let Some(slot) = silica_rt::ipc::free_slot() else { return 1 };
        if sys::cap_derive(slots::SPACE, slot, frame.cap(), Rights::READ, 0).is_err() {
            return 1;
        }
        let copy = silica_rt::ipc::Handle::new(Cap(slot));
        let Ok(page) = mem::peer(copy.cap(), 12, Rights::READ) else { return 1 };
        drop(copy);
        pages.push(page);
    }
    for page in &pages {
        if page.read32(0) != 0 {
            return 1;
        }
    }
    println!("endhog: asked to end; reading pages a peer took back, one fault per read");
    loop {
        for page in &pages {
            let _ = page.read32(0);
        }
    }
}
