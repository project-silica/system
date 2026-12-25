//! The filesystem service: a `silica-fs` volume on the machine's data
//! partition, served as `silica.fs.Directory` and `silica.fs.File`.
//!
//! The server is `silica-fs-serve`'s, which every volume is served by: a
//! capability to a directory or a file is a capability to this service's
//! endpoint whose badge says which object and which rights.
//!
//! # The volume
//!
//! It lies on the partition whose GPT type is [`DATA`], opened through the
//! block server. Its key is wrapped under a key made from the machine's
//! secret (on no disk), so the partition read on another machine, or by a
//! program that reaches the disk's blocks, is noise. Neither key is ever
//! here: both are in `fskey`, whose address space is isolated (`secrets`),
//! which seals and opens the blocks this service writes and reads
//! (`keeper`). This address space, which every program's calls enter, is
//! not isolated, and a call answered from memory reaches no key. A partition of that
//! type whose first two blocks are zeros has never held a volume and is
//! given one. A partition that holds anything else is left alone: the
//! service says why and answers every call `no_volume`.
//!
//! # When the device fails
//!
//! The engine stops writing at the first write that fails and the service
//! ends; the service manager starts it again and the volume is mounted as
//! its last commit left it. Nothing that `sync` returned for is lost.
#![no_std]
#![no_main]

extern crate alloc;

mod keeper;
mod store;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use keeper::Remote;
use silica_block::client::Disk;
use silica_block::partitions;
use silica_formats::slots::Booted;
use silica_fs::{Config, Error as FsError, Fs, ROOT, Slot};
use silica_fs_serve::{Host, Server, dir_error};
use silica_idl_rt::CapList;
use silica_protocols::device::manager;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::seal::Error as SealError;
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{Lent, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use store::Store;

silica_rt::main!(main);

/// Grants: the service's endpoint, the block server, the device manager
/// (to hear of disks), the volume's key holder (`keeper::SEAL`), and
/// `boot.slot` (when booted from an installed disk).
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const PARTITIONS: Cap = Cap(slots::FIRST_GRANT + 1);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 2);
const BOOTED: u64 = slots::FIRST_GRANT + 4;

const NO_PARTITION: &str = "no disk has a Silica data partition";
const LOCKED: &str = "the volume on the data partition is sealed to another key; it is left as it is";
const NO_SECRET: &str = "the machine has no secret to seal a volume with (fskey clear=1 makes one anyone can read)";
/// The key slots of a volume: the machine's, and its recovery key's.
const MACHINE_SLOT: usize = 0;
const RECOVERY_SLOT: usize = 1;

/// The GPT type of a Silica data partition.
const DATA: &str = "53494c49-4341-4653-8000-646174615f31";

/// The machine's volume, when it is mounted.
struct Machine {
    fs: Option<Fs<Store>>,
    booted: Option<Booted>,
}

impl Host for Machine {
    type Volume = Fs<Store>;

    fn volume(&mut self) -> Result<&mut Fs<Store>, DirError> {
        self.fs.as_mut().ok_or(DirError::NoVolume)
    }

    fn check(&mut self, data: bool) -> Result<dir::CheckReply, DirError> {
        let a = self.volume()?.audit(data).map_err(dir_error)?;
        Ok(dir::CheckReply { files: a.files, directories: a.directories, data_blocks: a.data_blocks, tree_blocks: a.tree_blocks })
    }

    fn recovery_key(&mut self, out: &mut Vec<u8>) -> Result<(), DirError> {
        let fs = self.fs.as_mut().ok_or(DirError::NoVolume)?;
        // The key holder makes the key and the slot it opens; the key
        // passes through here on its way to the caller, and is wiped.
        let mut holder = keeper::client();
        let made = holder.slot(&fs.uuid(), true).map_err(|_| DirError::Io)?;
        let slot = Slot::decode(made.slot).ok_or(DirError::Io)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(made.key.get(..32).ok_or(DirError::Io)?);
        // Both superblocks carry the new slot before the key leaves: a
        // key returned always opens, and the one before it no longer does.
        let set = fs.put_slot(RECOVERY_SLOT, slot);
        out.extend_from_slice(&key);
        silica_crypto::wipe(&mut key);
        silica_rt::ipc::wipe_message_words();
        set.map_err(dir_error)?;
        println!("fsd: the volume has a new recovery key");
        Ok(())
    }

    fn recover(&mut self, key: &[u8]) -> Result<(), DirError> {
        if self.fs.is_some() {
            return Err(DirError::AlreadyExists);
        }
        let key: &[u8; 32] = key.try_into().map_err(|_| DirError::WrongKey)?;
        match volume(Some(key), self.booted) {
            Ok(fs) => {
                self.fs = Some(fs);
                Ok(())
            }
            Err(LOCKED) => Err(DirError::WrongKey),
            Err(why) => {
                println!("fsd: no volume to recover: {why}");
                Err(DirError::NoVolume)
            }
        }
    }
}

/// Read a fixed-length file lent read-only by `init` (`files = [...]`).
#[cold]
#[inline(never)]
fn boot_slot() -> Option<Booted> {
    let info = sys::inspect_slot(slots::SPACE, BOOTED).ok().flatten().filter(|s| s.ty == ObjectType::Frame)?;
    let lent = Lent::map(Cap(BOOTED), info.bits, Rights::READ).ok()?;
    let mut out = vec![0u8; Booted::LEN];
    (lent.region().len() >= Booted::LEN).then(|| lent.region().read_bytes(0, &mut out))?;
    Booted::decode(&out)
}

/// Format a 16-byte GPT GUID in the same lowercase text form as `partitions`.
#[cold]
#[inline(never)]
fn format_guid(g: &[u8; 16]) -> String {
    let le32 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let le16_1 = u16::from_le_bytes([g[4], g[5]]);
    let le16_2 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{le32:08x}-{le16_1:04x}-{le16_2:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

/// The data partition, if the machine has one.
///
/// When booted from an installed disk (`boot.slot` carries that disk's GPT
/// GUID), only the `DATA` partition on that disk is accepted; if two disks
/// carry the same GUID, neither is mounted (fail closed). When booted from a
/// live image without `boot.slot`, the first `DATA` partition is used.
#[cold]
#[inline(never)]
fn data_partition(booted: Option<Booted>) -> Result<u32, &'static str> {
    let mut server = partitions::Client::<Channel, Handle>::from(Channel::new(PARTITIONS));
    let want_guid = booted.map(|b| format_guid(&b.disk));
    let mut matched: Option<(u32, u32)> = None;
    let mut from = 0;
    loop {
        let page = server.list(from).map_err(|_| "the block server does not answer")?;
        for p in page.partitions.iter() {
            if !p.kind.eq_ignore_ascii_case(DATA) {
                continue;
            }
            match &want_guid {
                None => return Ok(p.id),
                Some(want) => {
                    if !p.disk_guid.eq_ignore_ascii_case(want) {
                        continue;
                    }
                    match matched {
                        None => matched = Some((p.disk, p.id)),
                        Some((disk, _)) if disk != p.disk => {
                            return Err("two disks carry the GUID of the disk the system booted from; neither is mounted");
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        if page.next == 0 || page.next <= from {
            return matched.map(|(_, id)| id).ok_or(NO_PARTITION);
        }
        from = page.next;
    }
}

/// Mount the machine's volume, making it first on a partition that never
/// held one. With `recovery`: the volume there, which the machine's key
/// does not open, opened with its recovery key and sealed to the
/// machine's key from now on (the key it was sealed to before no longer
/// opens it).
///
/// Which keys open it is the key holder's to say (`fskey`): the volume is
/// sealed to this machine's key, or, on an image that says so (`clear`),
/// to none; a sealed machine never takes a volume in the clear for its
/// own, or whoever can write the disk could give it one.
#[cold]
#[inline(never)]
fn volume(recovery: Option<&[u8; 32]>, booted: Option<Booted>) -> Result<Fs<Store>, &'static str> {
    let id = data_partition(booted)?;
    let disk = Disk::open_partition(PARTITIONS, id).map_err(|_| "the data partition cannot be opened")?;
    let mut store = Store::new(disk)?;
    // The engine's share of the memory the service was started with
    // (`memory` in its declaration, the one number to change): nine
    // sixteenths of half of what is left beside the device's buffers, which with
    // what the engine keeps around each block is some seven tenths. The
    // engine holds no more whatever its clients do (its
    // `tests/memory.rs`); the rest is the service's own.
    let sixteenth = (silica_rt::mem::available() / 2 / silica_fs::BLOCK as u64 / 16) as usize;
    if sixteenth < 32 {
        return Err("the service has too little memory for a volume");
    }
    let cfg = Config { nodes: 2 * sixteenth, pages: 4 * sixteenth, dirty_pages: sixteenth, dirty_nodes: 2 * sixteenth };
    let blank = store.blank().map_err(|_| "the data partition cannot be read")?;
    let mut holder = Remote::new(recovery)?;
    let locked = || if keeper::NO_KEY.load(Ordering::Relaxed) { NO_SECRET } else { LOCKED };
    let fs = if recovery.is_some() {
        if blank {
            return Err("the data partition holds no volume");
        }
        let mut fs = Fs::mount_with(store, Box::new(holder), cfg).map_err(|e| match e {
            FsError::Locked => LOCKED,
            FsError::Io => "the data partition cannot be read",
            _ => "the volume on the data partition is damaged; it is left as it is",
        })?;
        let mut holder = keeper::client();
        let made = holder.slot(&fs.uuid(), false).map_err(|_| NO_SECRET)?;
        let slot = Slot::decode(made.slot).ok_or("the volume's key holder made no slot")?;
        fs.put_slot(MACHINE_SLOT, slot).map_err(|_| "the volume cannot be sealed to this machine: the data partition cannot be written")?;
        println!("fsd: the volume was opened with its recovery key and is sealed to this machine now");
        fs
    } else if blank {
        let mut uuid = [0u8; 16];
        silica_rt::random::fill(&mut uuid);
        let slot =
            holder.create(&uuid).map_err(|e| if e == SealError::NoKey { NO_SECRET } else { "the volume's key holder made no key" })?;
        let fs = Fs::format_with(store, Box::new(holder), uuid, slot, cfg)
            .map_err(|_| "the data partition is too small or cannot be written")?;
        println!("fsd: new volume on partition {id:#x}");
        fs
    } else {
        Fs::mount_with(store, Box::new(holder), cfg).map_err(|e| match e {
            FsError::Locked => locked(),
            FsError::Io => "the data partition cannot be read",
            FsError::Corrupt => "the volume on the data partition is damaged; it is left as it is",
            _ => "the data partition holds no volume and is not empty; it is left as it is",
        })?
    };
    let usage = fs.usage();
    println!("fsd: volume mounted: {} of {} blocks free, commit {}", usage.free_blocks, usage.total_blocks, usage.generation);
    Ok(fs)
}

/// What the service's notification is signalled with: the device manager's
/// word that a disk gained or lost its driver, the kernel's that a lock's
/// holder is gone, and `silica_rt::mem::watch_low` for live cache trimming.
const DISKS: u64 = 1;
const UNLOCKED: u64 = 2;
const LOW_MEM: u64 = 4;

struct Service(Server<Machine>);

impl Events for Service {
    #[inline(never)]
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        let n = self.0.call(badge, request, caps, reply, reply_caps);
        if self.0.host.fs.as_ref().is_some_and(Fs::failed) {
            println!("ERROR: fsd: the device failed under a write; starting again from the last commit");
            silica_rt::exit(1);
        }
        n
    }

    fn signals(&mut self, signals: u64) {
        if signals & UNLOCKED != 0 {
            self.0.unlocked();
        }
        // Live elastic memory-pressure trimming (M5-09): shed clean cached
        // pages, tree nodes, and lent files without losing dirty data.
        if signals & LOW_MEM != 0 {
            if let Some(fs) = self.0.host.fs.as_mut() {
                fs.trim_clean(1);
            }
            self.0.shrink();
            let _ = silica_rt::mem::trim();
        }
        // The data partition may be there now.
        if signals & DISKS != 0 && self.0.host.fs.is_none() {
            self.mount(false);
        }
    }
}

impl Service {
    /// Mount the volume if its partition is there. A machine whose disks
    /// are still on their way has none yet, which is said only when
    /// `first`; whoever watches the root hears when it comes.
    #[cold]
    #[inline(never)]
    fn mount(&mut self, first: bool) {
        match volume(None, self.0.host.booted) {
            Ok(fs) => {
                self.0.host.fs = Some(fs);
                self.0.changed(ROOT);
            }
            Err(why) if first || why != NO_PARTITION => println!("fsd: no volume: {why}"),
            Err(_) => {}
        }
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    // Told of disks from before the first look for the partition, so none
    // arrives between the look and the wait.
    let Ok(changed) = Object::new(ObjectType::Notification, 0) else {
        println!("ERROR: fsd: no memory for a notification");
        return 1;
    };
    if let Some(slot) = free_slot() {
        if sys::cap_derive(slots::SPACE, slot, changed.cap(), Rights::WRITE, DISKS).is_ok() {
            let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
            let _ = devices.watch(manager::Class::Block, Handle::new(Cap(slot)));
        } else {
            release_slot(slot);
        }
    }
    let booted = boot_slot();
    // Half of the memory is for files lent to those who map them (`volume`
    // says what the other half is for).
    let windows = silica_rt::mem::available() / 2;
    let mut service = Service(Server::new(Machine { fs: None, booted }, ENDPOINT, changed.cap(), UNLOCKED, windows));
    service.mount(true);
    // Arm low-memory watch at 1/16 of remaining available memory so `fsd` trims
    // clean page/tree caches proactively under pressure instead of failing.
    if let Some(slot) = free_slot() {
        if sys::cap_derive(slots::SPACE, slot, changed.cap(), Rights::WRITE, LOW_MEM).is_ok() {
            let mark = (silica_rt::mem::available() / 16).max(512 * 1024);
            silica_rt::mem::watch_low(mark, Cap(slot));
        } else {
            release_slot(slot);
        }
    }
    serve_events(ENDPOINT, changed.cap(), &mut service)
}
