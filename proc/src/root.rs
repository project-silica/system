use crate::Parent;
use libsys::root::{
    KIND_RAM, KIND_RAMDISK, ROOT_MAGIC, RootInfo, SLOT_ASPACE, SLOT_CAPSPACE, SLOT_CONSOLE, SLOT_FIRST_UNTYPED, SLOT_PORTS, SLOT_POWER,
};
use libsys::{self as sys, Cap, ObjectType, Rights};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::free_slot;
use silica_rt::mem;

const RAMDISK_VADDR: usize = 0x40_0000_0000;
const SCRATCH_VADDR: usize = 0x50_0000_0000;
const WIPE_VADDR: usize = 0x60_0000_0000;

pub struct Root {
    pub archive: &'static [u8],
    pub parent: Parent,
    pub ports: Cap,
    ramdisk: Vec<(Cap, u64, u8)>,
    pub secret: [u8; 32],
}

pub fn start(info: &'static RootInfo, secret: [u64; 4]) -> Result<Root, &'static str> {
    let secret = libsys::root::secret(secret);
    let (space, aspace, ports) = (Cap(SLOT_CAPSPACE), Cap(SLOT_ASPACE), Cap(SLOT_PORTS));
    silica_rt::start_root(Cap(SLOT_CONSOLE), info.clock, info.ipc_buffer, info.first_free_slot, info.capspace_slots, &secret);
    if info.magic != ROOT_MAGIC {
        return Err("the kernel's start-up record has the wrong magic");
    }
    #[allow(unsafe_code)]
    unsafe {
        silica_accel::init(&info.cpu_features);
    }
    if info.entropy_sources == 0 {
        silica_rt::println!("ERROR: the boot loader found no source of randomness it trusts: random numbers are predictable");
    }
    let descs = &info.untyped[..info.untyped_count as usize];
    let mut added = 0;
    for pass in 0..2 {
        for (i, d) in descs.iter().enumerate().filter(|(_, d)| d.kind == KIND_RAM) {
            if (d.numa_node == 0) == (pass == 0) {
                mem::add_source(Cap(SLOT_FIRST_UNTYPED + i as u64), d.bits);
                added += 1;
            }
        }
    }
    if added == 0 {
        return Err("the kernel handed over no memory");
    }

    let mut ramdisk = Vec::new();
    for (i, d) in descs.iter().enumerate().filter(|(_, d)| d.kind == KIND_RAMDISK) {
        let frame = free_slot().ok_or("the root CapSpace is full")?;
        ramdisk.push((Cap(frame), d.base, d.bits));
        sys::retype(Cap(SLOT_FIRST_UNTYPED + i as u64), ObjectType::Frame, d.bits, space, frame, 1)
            .and_then(|()| sys::map(aspace, Cap(frame), RAMDISK_VADDR + d.base as usize, Rights::READ))
            .map_err(|_| "cannot map the ramdisk")?;
    }
    #[allow(unsafe_code)]
    let archive = unsafe { core::slice::from_raw_parts((RAMDISK_VADDR + info.ramdisk[0] as usize) as *const u8, info.ramdisk[1] as usize) };

    let (debug, exit) = (free_slot().ok_or("the root CapSpace is full")?, free_slot().ok_or("the root CapSpace is full")?);
    sys::cap_derive(space, debug, Cap(SLOT_CONSOLE), Rights::WRITE, 0).map_err(|_| "cannot derive the console")?;
    let page = mem::alloc(12).map_err(|_| "no memory for the exit endpoint")?;
    sys::retype(page, ObjectType::Endpoint, 0, space, exit, 1).map_err(|_| "cannot create the exit endpoint")?;
    let parent = Parent {
        space,
        scratch: SCRATCH_VADDR,
        exit: Cap(exit),
        fault: Cap::NONE,
        debug: Cap(debug),
        cpus: info.cpus,
        clock: info.clock,
        time: Cap::NONE,
        sched: Cap(libsys::root::SLOT_CONTEXT),
        cpu_features: info.cpu_features,
    };
    Ok(Root { archive, parent, ports, ramdisk, secret })
}

impl Root {
    pub fn wipe(&self, data: &[u8]) -> Result<(), &'static str> {
        if data.is_empty() {
            return Ok(());
        }
        let (at, archive) = (data.as_ptr() as usize, self.archive.as_ptr() as usize);
        if at < archive || at + data.len() > archive + self.archive.len() {
            return Err("what is to be wiped is not part of the boot archive");
        }
        let (from, to) = ((at - RAMDISK_VADDR) as u64, (at - RAMDISK_VADDR + data.len()) as u64);
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        for &(frame, base, bits) in &self.ramdisk {
            let (lo, hi) = (from.max(base), to.min(base + (1u64 << bits)));
            if lo >= hi {
                continue;
            }
            let copy = free_slot().ok_or("the root CapSpace is full")?;
            sys::cap_derive(Cap(SLOT_CAPSPACE), copy, frame, rw, 0)
                .and_then(|()| sys::map(Cap(SLOT_ASPACE), Cap(copy), WIPE_VADDR + base as usize, rw))
                .map_err(|_| "cannot map the boot archive to wipe it")?;
            #[allow(unsafe_code)]
            unsafe {
                core::ptr::write_bytes((WIPE_VADDR + lo as usize) as *mut u8, 0, (hi - lo) as usize);
                let _ = sys::cap_delete(Cap(copy));
            }
            silica_rt::ipc::release_slot(copy);
        }
        Ok(())
    }
}

fn frames_of(len: usize) -> impl Iterator<Item = u8> {
    let bytes = len.max(1).next_multiple_of(1 << 12);
    (12..usize::BITS as u8).rev().filter(move |bits| bytes & 1 << bits != 0)
}

pub fn archive_of(entries: &[(&str, &[u8])]) -> Result<Vec<mem::Object>, &'static str> {
    use silica_formats::ramdisk as f;
    let len = f::archive_len(entries).ok_or("these entries make no archive")?;
    let frames: Result<Vec<_>, _> = frames_of(len).map(|bits| mem::Object::new(ObjectType::Frame, bits)).collect();
    let frames = frames.map_err(|_| "no memory for an archive")?;
    let (at, whole) = mem::map_in_a_row(frames.iter().map(|f| f.cap()), Rights(Rights::READ.0 | Rights::WRITE.0))
        .map_err(|_| "cannot map the memory for an archive")?;
    #[allow(unsafe_code)]
    let out = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len) };
    let made = match f::write(entries, out, f::crc32c_update) {
        Some(len) => f::check(&out[..len], f::crc32c_update).map_err(|_| "the archive made does not pass its format's check"),
        None => Err("these entries make no archive"),
    };
    #[allow(unsafe_code)]
    unsafe {
        if sys::unmap_range(Cap(SLOT_ASPACE), at, whole).is_ok() {
            mem::unreserve(at, whole);
        }
    }
    made.map(|()| frames)
}

#[test]
fn an_archive_takes_the_pages_it_fills() {
    for (len, frames) in [(0, &[12][..]), (4096, &[12]), (4097, &[13]), ((2 << 20) + 36764, &[21, 15, 12])] {
        assert_eq!(frames_of(len).collect::<Vec<_>>(), frames, "{len}");
    }
}

pub fn finish(ok: bool) -> ! {
    let why = sys::power_off(Cap(SLOT_POWER), if ok { 0 } else { 1 });
    silica_rt::println!("init: the machine cannot be turned off: {why:?}");
    loop {
        let _ = sys::thread_suspend(Cap(libsys::root::SLOT_THREAD));
    }
}
