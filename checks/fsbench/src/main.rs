//! Measures the filesystem service (`silica.fs.Directory`, `silica.fs.File`)
//! on the machine's data volume, as a program sees it: every number is
//! what a client waits for, the calls included. The sequences are the
//! Linux baseline's (os/bench/linux/init.c, on ext4 on the same machine),
//! so the two systems are timed doing the same thing:
//!
//! - `fs_open_read_close`: a 4 KiB file of 64 opened by name in its
//!   directory, read whole, and closed (its capability dropped); the
//!   median of 2,000 after 200 not counted. The files were written and
//!   made durable before: both systems read them from memory.
//! - `fs_write4k_sync_p99`: 4 KiB written at one of 256 places of a 1 MiB
//!   file and made durable (`sync`; Linux: `fdatasync`); the 99th
//!   percentile of 500 after 50.
//! - `fs_metadata_ops`: a file created, renamed and removed, 3 operations,
//!   1,000 times: operations a second. Nothing is made durable meanwhile
//!   (Linux's metadata is in memory until its journal commits too).
//!
//! `BENCH <metric> <value> <unit>` for each; `ERROR: fsbench: ...` if the
//! volume cannot be measured. Grant 0: the volume's root.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use silica_idl_rt::CallError;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

type Dir = dir::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;

const SECOND: u64 = 1_000_000_000;
const READ: u32 = 1;
/// The measurements start once the system is up, as blkcheck's do (and
/// Linux's, whose benchmark is all there is once it runs).
const SETTLED: u64 = 500_000_000;
const FILES: usize = 64;
const PAGE: usize = 4096;
/// The most one call carries: what fsd answers a read with, and what fits
/// in a message beside a write's other words.
const CHUNK: usize = 4096;

fn now() -> u64 {
    silica_rt::clock().now()
}

fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

/// Until the data volume is there (fsd mounts it as the disk appears).
fn volume(root: &mut Dir) -> Result<(), String> {
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let deadline = now() + 30 * SECOND;
    loop {
        root.watch(lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watching the root: {e:?}"))?;
        match root.stat() {
            Ok(_) => return Ok(()),
            Err(CallError::Error(DirError::NoVolume)) => {}
            Err(e) => return Err(format!("the root: {e:?}")),
        }
        if sys::recv(note.cap(), Wait::Until(deadline)).is_err() {
            return Err(String::from("no volume after 30 s"));
        }
    }
}

fn settle() {
    let Ok(n) = Object::new(ObjectType::Notification, 0) else { return };
    while now() < SETTLED {
        let _ = sys::recv(n.cap(), Wait::Until(SETTLED));
    }
}

/// An open file: the client, and the capability it calls through (dropped
/// with it: the close).
struct Open(File, #[expect(dead_code, reason = "held for its drop: the close")] Handle);

fn file_at(h: Handle) -> Open {
    Open(file::Client::from(Channel::new(h.cap())), h)
}

/// A file's first `len` bytes, read as a program reads: as many calls as
/// it takes, [`CHUNK`] at most each.
fn read_all(f: &mut File, len: usize, into: &mut Vec<u8>) -> Result<(), String> {
    into.clear();
    while into.len() < len {
        let r = f.read(into.len() as u64, (len - into.len()).min(CHUNK) as u32).map_err(|e| format!("read: {e:?}"))?;
        if r.data.is_empty() {
            return Err(String::from("a file is shorter than was written"));
        }
        into.extend_from_slice(r.data);
    }
    Ok(())
}

fn write_all(f: &mut File, at: u64, data: &[u8]) -> Result<(), String> {
    let mut done = 0;
    while done < data.len() {
        let end = (done + CHUNK).min(data.len());
        let n = f.write(at + done as u64, &data[done..end]).map_err(|e| format!("write: {e:?}"))?.written as usize;
        if n == 0 {
            return Err(String::from("a write wrote nothing"));
        }
        done += n;
    }
    Ok(())
}

fn open_read_close(d: &mut Dir) -> Result<u64, String> {
    let page = [0x5au8; PAGE];
    let names: Vec<String> = (0..FILES).map(|i| format!("r{i}")).collect();
    for name in &names {
        if d.open_file(name, READ).is_ok() {
            continue;
        }
        let mut open = file_at(d.create_file(name).map_err(|e| format!("create_file: {e:?}"))?.file);
        let f = &mut open.0;
        write_all(f, 0, &page)?;
    }
    d.sync().map_err(|e| format!("sync: {e:?}"))?;
    let mut buf = Vec::with_capacity(PAGE);
    let mut took = Vec::with_capacity(2000);
    for i in 0..2200 {
        let t = now();
        let h = d.open_file(&names[i % FILES], READ).map_err(|e| format!("open_file: {e:?}"))?.file;
        let mut open = file_at(h);
        read_all(&mut open.0, PAGE, &mut buf)?;
        drop(open);
        if i >= 200 {
            took.push(now() - t);
        }
    }
    // Where the time goes, in a pass of its own (its clock reads would
    // be part of the measurement above).
    let mut parts = [Vec::with_capacity(1000), Vec::with_capacity(1000), Vec::with_capacity(1000)];
    for i in 0..1000 {
        let t = now();
        let h = d.open_file(&names[i % FILES], READ).map_err(|e| format!("open_file: {e:?}"))?.file;
        let t1 = now();
        let mut open = file_at(h);
        read_all(&mut open.0, PAGE, &mut buf)?;
        let t2 = now();
        drop(open);
        let t3 = now();
        parts[0].push(t1 - t);
        parts[1].push(t2 - t1);
        parts[2].push(t3 - t2);
    }
    for (name, p) in ["open", "read", "close"].iter().zip(parts.iter_mut()) {
        p.sort_unstable();
        println!("fsbench: {name} {} ns", p[p.len() / 2]);
    }
    if buf[PAGE - 1] != 0x5a {
        return Err(String::from("a file read back is not what was written"));
    }
    took.sort_unstable();
    Ok(took[took.len() / 2])
}

fn write_sync(d: &mut Dir) -> Result<u64, String> {
    let mut open = file_at(d.create_file("w").map_err(|e| format!("create_file: {e:?}"))?.file);
    let f = &mut open.0;
    let mut page = [0u8; PAGE];
    for i in 0..256u64 {
        page[0] = i as u8;
        write_all(f, i * PAGE as u64, &page)?;
    }
    f.sync().map_err(|e| format!("sync: {e:?}"))?;
    let mut took = Vec::with_capacity(500);
    for i in 0..550u64 {
        page[1] = i as u8;
        let at = (i * 2654435761 % 256) * PAGE as u64;
        let t = now();
        write_all(f, at, &page)?;
        f.sync().map_err(|e| format!("sync: {e:?}"))?;
        if i >= 50 {
            took.push(now() - t);
        }
    }
    took.sort_unstable();
    Ok(took[took.len() * 99 / 100])
}

fn metadata(d: &mut Dir) -> Result<u64, String> {
    const ROUNDS: u64 = 1000;
    let t = now();
    for i in 0..ROUNDS {
        let a = format!("m{i}");
        let b = format!("n{i}");
        drop(d.create_file(&a).map_err(|e| format!("create_file: {e:?}"))?.file);
        d.rename(&a, &b).map_err(|e| format!("rename: {e:?}"))?;
        d.unlink(&b).map_err(|e| format!("unlink: {e:?}"))?;
    }
    let took = (now() - t).max(1);
    Ok(3 * ROUNDS * SECOND / took)
}

fn run() -> Result<(), String> {
    let mut root: Dir = dir::Client::from(Channel::new(Cap(slots::FIRST_GRANT)));
    volume(&mut root)?;
    // A directory of its own, new on every boot (the disk is new too).
    let held = root.create_dir("fsbench").map_err(|e| format!("create_dir: {e:?}"))?.dir;
    let mut d: Dir = dir::Client::from(Channel::new(held.cap()));
    settle();
    if silica_rt::option("profile") == Some("meta") {
        println!("fsbench: profile start");
        for i in 0..1_000_000 {
            let (a, b) = (format!("m{i}"), format!("n{i}"));
            drop(d.create_file(&a).map_err(|e| format!("create_file: {e:?}"))?.file);
            d.rename(&a, &b).map_err(|e| format!("rename: {e:?}"))?;
            d.unlink(&b).map_err(|e| format!("unlink: {e:?}"))?;
        }
        println!("fsbench: profile end");
    } else if silica_rt::option("profile").is_some() {
        let names: Vec<String> = (0..FILES).map(|i| format!("r{i}")).collect();
        let _ = open_read_close(&mut d)?;
        println!("fsbench: profile start");
        let mut buf = Vec::with_capacity(PAGE);
        for i in 0..3_000_000 {
            let h = d.open_file(&names[i % FILES], READ).map_err(|e| format!("open_file: {e:?}"))?.file;
            let mut open = file_at(h);
            read_all(&mut open.0, PAGE, &mut buf)?;
        }
        println!("fsbench: profile end");
    }
    println!("BENCH fs_open_read_close {} ns", open_read_close(&mut d)?);
    println!("BENCH fs_write4k_sync_p99 {} ns", write_sync(&mut d)?);
    println!("BENCH fs_metadata_ops {} ops/s", metadata(&mut d)?);
    Ok(())
}

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            println!("ERROR: fsbench: {e}");
            1
        }
    }
}
