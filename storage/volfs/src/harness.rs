use crate::PARTITION;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use silica_block::client::Disk;
use silica_block::{Op, Request, partitions};
use silica_fs::{ROOT, Volume};
use silica_protocols::fs::volumes;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::Memory;
use silica_rt::sys::{self, Rights};
use silica_rt::{println, slots};

#[derive(Default)]
pub struct Asked {
    fault: bool,
}

#[allow(unconditional_recursion)]
fn overrun(n: u64) -> u64 {
    let pad = core::hint::black_box([n; 64]);
    overrun(n + 1) + pad[0]
}

fn first_block(id: u32) -> Result<[u8; 512], String> {
    let opener = Box::new(partitions::Client::<Channel, Handle>::from(Channel::new(PARTITION)));
    let mut disk = Disk::open_with(opener, id).map_err(|e| format!("partition {id:#x} is not opened: {e:?}"))?;
    let memory = Memory::new(12).map_err(|_| "no memory")?;
    disk.add_memory(0, &memory, true).map_err(|e| format!("{e:?}"))?;
    let blocks = 4096 / disk.info().block_size.clamp(512, 4096);
    disk.run(&Request { op: Op::Read, memory: 0, block: 0, offset: 0, blocks, tag: 1 }, None).map_err(|e| format!("{e:?}"))?;
    let mut block = [0u8; 512];
    memory.shared().read_bytes(0, &mut block);
    Ok(block)
}

fn rogue() -> Result<(), String> {
    let own = first_block(0)?;
    for id in (0x1000..0x1007).chain([0x800, 0x1800, 0x10, u32::MAX]) {
        if first_block(id)? != own {
            return Err(format!("asked for partition {id:#x}, it was given blocks that are not its own partition's"));
        }
    }
    for slot in slots::FIRST_GRANT + 3..slots::FIRST_GRANT + 32 {
        if let Ok(Some(s)) = sys::inspect_slot(slots::SPACE, slot) {
            return Err(format!("it holds a {:?} in slot {slot} that it was not started with", s.ty));
        }
    }
    if let Some(slot) = free_slot() {
        let client = 1 << 32 | 0xF << silica_protocols::scope::SHIFT;
        let made = sys::cap_duplicate(slots::SPACE, slot, PARTITION, Rights::WRITE, client);
        let mut as_client = volumes::Client::<Channel, Handle>::from(Channel::new(sys::Cap(slot)));
        let reached = made.is_ok() && as_client.open(0x1000, false, 0x1f).is_ok();
        if !reached {
            release_slot(slot);
        }
        if reached {
            return Err("it badged its capability to its parent as a client's and opened another volume".into());
        }
    }
    let mut parent = volumes::Client::<Channel, Handle>::from(Channel::new(PARTITION));
    if parent.open(0x1000, false, 0x1f).is_ok() || parent.close(0x1000, false).is_ok() {
        return Err("its parent answered it as a client of the volumes service".into());
    }
    Ok(())
}

pub fn mounted(volume: &mut dyn Volume) -> Asked {
    if volume.lookup(ROOT, "harness.rogue").is_ok() {
        match rogue() {
            Ok(()) => println!("TEST volumes.reader_confined PASS"),
            Err(e) => println!("ERROR: volfs as a rogue: {e}"),
        }
    }
    Asked { fault: volume.lookup(ROOT, "harness.fault").is_ok() }
}

impl Asked {
    pub fn call(&self, request: &[u8]) {
        if self.fault && request.windows(13).any(|w| w == b"harness.fault") {
            println!("volfs: overrunning its stack, as the volume asks");
            overrun(0);
        }
    }
}
