#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_block::partitions;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::device::manager;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file;
use silica_protocols::fs::volumes::{self, Error as VolError, Format, State};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Memory, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

type Volumes = volumes::Client<Channel, Handle>;
type Dir = dir::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;

const ALL: u32 = 0x1f;
const READ: u32 = 1;
const PATTERN: usize = 300_000;
const WRITTEN: usize = 200_000;
const LONG: &str = "A long name for a file, with spaces.text";
const HELLO: &[u8] = b"what another system wrote\n";

fn grant(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

fn pass(name: &str) {
    println!("TEST volumes.{name} PASS");
}

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(31) ^ (i >> 8)) as u8
}

fn written(i: usize) -> u8 {
    (i.wrapping_mul(13) ^ (i >> 7)) as u8
}

fn dir_of(h: Handle) -> Dir {
    Dir::from(Channel::owned(h))
}

fn file_of(h: Handle) -> File {
    File::from(Channel::owned(h))
}

fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

fn read_all(d: &mut Dir, name: &str) -> Result<Vec<u8>, String> {
    let mut f = file_of(d.open_file(name, READ).map_err(|e| format!("opening {name}: {e:?}"))?.file);
    let size = f.stat().map_err(|e| format!("stat of {name}: {e:?}"))?.stat.size as usize;
    let mut all = Vec::with_capacity(size);
    while all.len() < size {
        let r = f.read(all.len() as u64, 3584).map_err(|e| format!("reading {name} at {}: {e:?}", all.len()))?;
        if r.data.is_empty() {
            return Err(format!("{name} ends at {} of {size}", all.len()));
        }
        all.extend_from_slice(r.data);
    }
    Ok(all)
}

fn names(d: &mut Dir) -> Result<Vec<String>, String> {
    let (mut all, mut cursor) = (Vec::new(), 0);
    loop {
        let page = d.entries(cursor).map_err(|e| format!("entries from {cursor:#x}: {e:?}"))?;
        all.extend(page.entries.iter().map(|e| String::from(e.name)));
        if page.next == 0 {
            all.sort();
            return Ok(all);
        }
        cursor = page.next;
    }
}

fn walk(d: &mut Dir, path: &str, rights: u32) -> Result<Dir, String> {
    let mut parts = path.split('/');
    let first = parts.next().unwrap_or("");
    let mut at = dir_of(d.open_dir(first, rights).map_err(|e| format!("opening {first}: {e:?}"))?.dir);
    for part in parts {
        at = dir_of(at.open_dir(part, rights).map_err(|e| format!("opening {part}: {e:?}"))?.dir);
    }
    Ok(at)
}

fn reads(root: &mut Dir, what: &str) -> Result<(), String> {
    if read_all(root, "hello.txt")? != HELLO {
        return Err(format!("{what}: hello.txt is not what was written"));
    }
    if read_all(root, LONG)? != b"long\n" {
        return Err(format!("{what}: the file with a long name is not what was written"));
    }
    let listed = names(root)?;
    for name in ["hello.txt", LONG, "dir"] {
        if !listed.iter().any(|n| n == name) {
            return Err(format!("{what}: the root lists {listed:?}, without {name}"));
        }
    }
    let mut inner = walk(root, "dir/inner", READ)?;
    let data = read_all(&mut inner, "pattern.bin")?;
    if data.len() != PATTERN || data.iter().enumerate().any(|(i, b)| *b != pattern(i)) {
        return Err(format!("{what}: dir/inner/pattern.bin ({} bytes) is not what was written", data.len()));
    }
    let memory = Memory::new(18).map_err(|_| "no memory for a frame")?;
    let mut f = file_of(inner.open_file("pattern.bin", READ).map_err(|e| format!("opening pattern.bin: {e:?}"))?.file);
    let frame = lend(memory.frame(), Rights(Rights::READ.0 | Rights::WRITE.0))?;
    let got = f.read_frame(100_001, frame, 4096, 150_000).map_err(|e| format!("{what}: read_frame: {e:?}"))?.read as usize;
    let mut back = vec![0u8; got];
    memory.shared().read_bytes(4096, &mut back);
    if got != 150_000 || back.iter().enumerate().any(|(i, b)| *b != pattern(100_001 + i)) {
        return Err(format!("{what}: read_frame returned {got} bytes that are not the file's"));
    }
    match root.open_file("no such file", READ) {
        Err(CallError::Error(DirError::NotFound)) => Ok(()),
        other => Err(format!("{what}: a name that is not there: {:?}", other.map(|_| ()))),
    }
}

fn seed(root: &mut Dir, what: &str) -> Result<(), String> {
    let put = |d: &mut Dir, name: &str, data: &[u8]| -> Result<(), String> {
        let mut f = file_of(d.create_file(name).map_err(|e| format!("{what}: creating {name}: {e:?}"))?.file);
        for (i, piece) in data.chunks(3000).enumerate() {
            f.write(i as u64 * 3000, piece).map_err(|e| format!("{what}: writing {name}: {e:?}"))?;
        }
        Ok(())
    };
    put(root, "hello.txt", HELLO)?;
    put(root, LONG, b"long\n")?;
    let mut outer = dir_of(root.create_dir("dir").map_err(|e| format!("{what}: create_dir: {e:?}"))?.dir);
    let mut inner = dir_of(outer.create_dir("inner").map_err(|e| format!("{what}: create_dir: {e:?}"))?.dir);
    let data: Vec<u8> = (0..PATTERN).map(pattern).collect();
    put(&mut inner, "pattern.bin", &data)
}

fn changes(root: &mut Dir, what: &str) -> Result<(), String> {
    let mut made = dir_of(root.create_dir("silica").map_err(|e| format!("{what}: create_dir: {e:?}"))?.dir);
    let mut f = file_of(made.create_file("written by silica.bin").map_err(|e| format!("{what}: create_file: {e:?}"))?.file);
    let data: Vec<u8> = (0..WRITTEN).map(written).collect();
    let half = WRITTEN / 2;
    let mut at = 0;
    while at < half {
        let n = 3000.min(half - at);
        f.write(at as u64, &data[at..at + n]).map_err(|e| format!("{what}: write at {at}: {e:?}"))?;
        at += n;
    }
    let memory = Memory::new(18).map_err(|_| "no memory for a frame")?;
    memory.shared().write_bytes(0, &data[half..]);
    let mut sent = 0;
    while sent < WRITTEN - half {
        let frame = lend(memory.frame(), Rights::READ)?;
        let w = f
            .write_frame((half + sent) as u64, frame, sent as u32, (WRITTEN - half - sent) as u32)
            .map_err(|e| format!("{what}: write_frame: {e:?}"))?;
        if w.written == 0 {
            return Err(format!("{what}: write_frame wrote nothing"));
        }
        sent += w.written as usize;
    }
    root.rename("hello.txt", "renamed.txt").map_err(|e| format!("{what}: rename: {e:?}"))?;
    root.unlink(LONG).map_err(|e| format!("{what}: unlink: {e:?}"))?;
    root.sync().map_err(|e| format!("{what}: sync: {e:?}"))?;
    if read_all(&mut made, "written by silica.bin")? != data {
        return Err(format!("{what}: what was written is not what is read"));
    }
    let listed = names(root)?;
    if listed.iter().any(|n| n == "hello.txt" || n == LONG) || !listed.iter().any(|n| n == "renamed.txt") {
        return Err(format!("{what}: after the rename and the removal the root lists {listed:?}"));
    }
    Ok(())
}

struct Found {
    parts: Vec<(String, u32)>,
    disc: Option<u32>,
}

impl Found {
    fn part(&self, name: &str) -> Result<u32, String> {
        self.parts.iter().find(|(n, _)| n == name).map(|(_, id)| *id).ok_or(format!("no partition is named {name}"))
    }
}

fn look() -> Found {
    let mut server = partitions::Client::<Channel, Handle>::from(Channel::new(grant(2)));
    let (mut parts, mut from) = (Vec::new(), 0);
    while let Ok(page) = server.list(from) {
        parts.extend(page.partitions.iter().map(|p| (String::from(p.name), p.id)));
        if page.next == 0 || page.next <= from {
            break;
        }
        from = page.next;
    }
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(grant(3)));
    let disc = devices.list(manager::Class::Block, 0).ok().and_then(|r| r.devices.iter().find(|d| d.driver == "nvme").map(|d| d.id));
    Found { parts, disc }
}

fn disks() -> Result<Found, String> {
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(grant(3)));
    devices.watch(manager::Class::Block, lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watching disks: {e:?}"))?;
    loop {
        let found = look();
        if found.disc.is_some() && found.part("rogue").is_ok() {
            return Ok(found);
        }
        let _ = sys::recv(note.cap(), Wait::Forever);
    }
}

fn open(v: &mut Volumes, device: u32, whole: bool, rights: u32) -> Result<Dir, String> {
    Ok(dir_of(v.open(device, whole, rights).map_err(|e| format!("opening {device:#x}: {e:?}"))?.root))
}

fn listed(v: &mut Volumes, device: u32, whole: bool) -> Result<Option<(State, Format)>, String> {
    let r = v.list().map_err(|e| format!("list: {e:?}"))?;
    Ok(r.volumes.iter().find(|x| x.device == device && x.whole == whole).map(|x| (x.state, x.format)))
}

fn gone<T, E: core::fmt::Debug>(what: &str, r: Result<T, CallError<E>>) -> Result<(), String> {
    match r {
        Err(CallError::Transport(_)) => Ok(()),
        Err(e) => Err(format!("{what} after the volume was closed: {e:?}")),
        Ok(_) => Err(format!("{what} was answered after the volume was closed")),
    }
}

fn run() -> Result<(), String> {
    let found = disks()?;
    let mut all = Volumes::from(Channel::new(grant(0)));
    let mut reader = Volumes::from(Channel::new(grant(1)));
    let (fat, exfat, ext) = (found.part("fat")?, found.part("exfat")?, found.part("ext")?);
    let disc = found.disc.ok_or("no disc")?;

    let mut fat_root = open(&mut all, fat, false, ALL)?;
    reads(&mut fat_root, "fat")?;
    if listed(&mut all, fat, false)? != Some((State::Mounted, Format::Fat)) {
        return Err(format!("the FAT volume is listed as {:?}", listed(&mut all, fat, false)?));
    }
    pass("fat_read");
    changes(&mut fat_root, "fat")?;
    pass("fat_write");
    let mut exfat_root = open(&mut all, exfat, false, ALL)?;
    seed(&mut exfat_root, "exfat")?;
    reads(&mut exfat_root, "exfat")?;
    pass("exfat_read");
    changes(&mut exfat_root, "exfat")?;
    pass("exfat_write");
    let mut ext_root = open(&mut all, ext, false, ALL)?;
    reads(&mut ext_root, "ext")?;
    match ext_root.create_file("made") {
        Err(CallError::Error(DirError::ReadOnly)) => {}
        other => return Err(format!("a file made on an ext4 volume: {:?}", other.map(|_| ()))),
    }
    if listed(&mut all, ext, false)? != Some((State::Mounted, Format::Ext)) {
        return Err(format!("the ext4 volume is listed as {:?}", listed(&mut all, ext, false)?));
    }
    pass("ext_read");

    match all.open(disc, true, READ) {
        Err(CallError::Error(VolError::NoRoom)) => {}
        other => return Err(format!("a fourth volume beside three: {:?}", other.map(|_| ()))),
    }
    reads(&mut ext_root, "ext, after a volume was refused for want of room")?;
    pass("no_room");

    let mut inner = walk(&mut ext_root, "dir/inner", READ)?;
    let mut held = file_of(inner.open_file("pattern.bin", READ).map_err(|e| format!("opening a file to hold: {e:?}"))?.file);
    all.close(ext, false).map_err(|e| format!("closing the ext4 volume: {e:?}"))?;
    gone("a root's stat", ext_root.stat())?;
    gone("a directory's stat", inner.stat())?;
    gone("a file's read", held.read(0, 16).map(|_| ()))?;
    if listed(&mut all, ext, false)?.is_some() {
        return Err("a closed volume is listed".into());
    }
    match all.close(ext, false) {
        Err(CallError::Error(VolError::NotOpen)) => {}
        other => return Err(format!("closing a volume twice: {other:?}")),
    }
    all.close(exfat, false).map_err(|e| format!("closing the exFAT volume: {e:?}"))?;
    gone("a root's stat", exfat_root.stat())?;
    let mut exfat_root = open(&mut all, exfat, false, ALL)?;
    let back = read_all(&mut walk(&mut exfat_root, "silica", READ)?, "written by silica.bin")?;
    if back.len() != WRITTEN || back.iter().enumerate().any(|(i, b)| *b != written(i)) {
        return Err("what was written to the exFAT volume and synced is not there after it was closed and opened".into());
    }
    pass("close_revokes");
    all.close(exfat, false).map_err(|e| format!("closing the exFAT volume: {e:?}"))?;

    let mut disc_root = open(&mut all, disc, true, ALL)?;
    reads(&mut disc_root, "iso")?;
    if listed(&mut all, disc, true)? != Some((State::Mounted, Format::Iso9660)) {
        return Err(format!("the disc is listed as {:?}", listed(&mut all, disc, true)?));
    }
    all.close(disc, true).map_err(|e| format!("closing the disc: {e:?}"))?;
    pass("iso_read");

    let mut ro = open(&mut reader, fat, false, ALL)?;
    if read_all(&mut ro, "renamed.txt")? != HELLO {
        return Err("a root opened with read does not read".into());
    }
    for (what, r) in [
        ("create_file", ro.create_file("x").map(|_| ())),
        ("unlink", ro.unlink("renamed.txt").map(|_| ())),
        ("rename", ro.rename("renamed.txt", "y").map(|_| ())),
        ("sync", ro.sync().map(|_| ())),
    ] {
        match r {
            Err(CallError::Transport(TransportError::PermissionDenied)) => {}
            other => return Err(format!("{what} through a root opened with the service's read scope: {other:?}")),
        }
    }
    let mut f = file_of(ro.open_file("renamed.txt", ALL).map_err(|e| format!("opening a file: {e:?}"))?.file);
    match f.write(0, b"x") {
        Err(CallError::Transport(TransportError::PermissionDenied)) => {}
        other => return Err(format!("a write through a root opened with read: {:?}", other.map(|_| ()))),
    }
    match (reader.list().map(|_| ()), reader.close(fat, false).map(|_| ())) {
        (Err(CallError::Transport(TransportError::PermissionDenied)), Err(CallError::Transport(TransportError::PermissionDenied))) => {}
        other => return Err(format!("list and close with the read scope alone: {other:?}")),
    }
    match all.open(0x00de_ad00, false, READ) {
        Err(CallError::Error(VolError::NoSuchDevice)) => {}
        other => return Err(format!("a partition that is not there: {:?}", other.map(|_| ()))),
    }
    pass("scopes");

    let mut torn = open(&mut all, found.part("torn")?, false, ALL)?;
    match torn.stat() {
        Err(CallError::Error(DirError::Corrupt)) => {}
        Ok(_) => {
            let _ = names(&mut torn).map(|n| n.len());
            let _ = read_all(&mut torn, "hello.txt");
        }
        Err(e) => return Err(format!("a FAT volume whose tables lie: {e:?}")),
    }
    let noise = found.part("noise")?;
    let mut none = open(&mut all, noise, false, ALL)?;
    match none.stat() {
        Err(CallError::Error(DirError::NoVolume)) => {}
        other => return Err(format!("a partition of noise: {:?}", other.map(|_| ()))),
    }
    if listed(&mut all, noise, false)? != Some((State::Failed, Format::None)) {
        return Err(format!("a partition of noise is listed as {:?}", listed(&mut all, noise, false)?));
    }
    let mut again = open(&mut all, noise, false, ALL)?;
    gone("the stat of a volume that failed and was opened again", none.stat())?;
    match again.stat() {
        Err(CallError::Error(DirError::NoVolume)) => {}
        other => return Err(format!("a partition of noise, again: {:?}", other.map(|_| ()))),
    }
    all.close(noise, false).map_err(|e| format!("closing a volume that failed: {e:?}"))?;
    if read_all(&mut fat_root, "renamed.txt")? != HELLO {
        return Err("the FAT volume is not served beside volumes that failed".into());
    }
    pass("hostile_media");
    all.close(found.part("torn")?, false).map_err(|e| format!("closing the torn volume: {e:?}"))?;

    let fault = found.part("fault")?;
    let mut faulty = open(&mut all, fault, false, ALL)?;
    if read_all(&mut faulty, "hello.txt")? != HELLO {
        return Err("the volume whose reader is to fault is not read before it does".into());
    }
    gone("the call a volume's process faulted under", faulty.open_file("harness.fault", READ).map(|_| ()))?;
    gone("a stat", faulty.stat())?;
    if listed(&mut all, fault, false)?.is_some() {
        return Err("a volume whose process faulted is listed".into());
    }
    if read_all(&mut fat_root, "renamed.txt")? != HELLO {
        return Err("the FAT volume is not served after another volume's process faulted".into());
    }
    let mut faulty = open(&mut all, fault, false, ALL)?;
    if read_all(&mut faulty, "hello.txt")? != HELLO {
        return Err("a volume whose process faulted is not read when opened again".into());
    }
    all.close(fault, false).map_err(|e| format!("closing: {e:?}"))?;
    pass("fault_contained");

    let rogue = found.part("rogue")?;
    let mut taken = open(&mut all, rogue, false, ALL)?;
    taken.stat().map_err(|e| format!("the rogue's volume: {e:?}"))?;
    all.close(rogue, false).map_err(|e| format!("closing: {e:?}"))?;
    all.close(fat, false).map_err(|e| format!("closing the FAT volume: {e:?}"))?;
    Ok(())
}

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("VOLCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: volcheck: {e}");
            1
        }
    }
}
