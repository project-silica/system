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
//! block server. Its key is wrapped under the service's own key (`key`:
//! made from the machine's secret, on no disk), so the partition read on
//! another machine, or by a program that reaches the disk's blocks, is
//! noise; the address space is isolated (`secrets`). A partition of that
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

mod store;

use alloc::vec::Vec;
use silica_block::client::Disk;
use silica_block::partitions;
use silica_fs::{Access, Config, Error as FsError, Fs, ROOT};
use silica_fs_serve::{Host, Server, dir_error};
use silica_idl_rt::CapList;
use silica_protocols::device::manager;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{Lent, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use store::Store;

silica_rt::main!(main);

/// Grants: the service's endpoint, the block server, the device manager
/// (to hear of disks), the service's key.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const PARTITIONS: Cap = Cap(slots::FIRST_GRANT + 1);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 2);
const KEY: u64 = slots::FIRST_GRANT + 3;

const NO_PARTITION: &str = "no disk has a Silica data partition";
const LOCKED: &str = "the volume on the data partition is sealed to another key; it is left as it is";
/// The key slots of a volume: the machine's, and its recovery key's.
const MACHINE_SLOT: usize = 0;
const RECOVERY_SLOT: usize = 1;

/// The GPT type of a Silica data partition.
const DATA: &str = "53494c49-4341-4653-8000-646174615f31";

/// The machine's volume, when it is mounted.
struct Machine {
    fs: Option<Fs<Store>>,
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
        let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
        silica_rt::random::fill(&mut key);
        silica_rt::random::fill(&mut nonce);
        // Both superblocks carry the new slot before the key leaves: a
        // key returned always opens, and the one before it no longer does.
        let set = fs.set_slot(RECOVERY_SLOT, Some(Access::Kek(&key, nonce)));
        out.extend_from_slice(&key);
        silica_crypto::wipe(&mut key);
        set.map_err(dir_error)?;
        println!("fsd: the volume has a new recovery key");
        Ok(())
    }

    fn recover(&mut self, key: &[u8]) -> Result<(), DirError> {
        if self.fs.is_some() {
            return Err(DirError::AlreadyExists);
        }
        let key: &[u8; 32] = key.try_into().map_err(|_| DirError::WrongKey)?;
        match volume(Some(key)) {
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

/// The service's own key, when the machine has a secret to make it from.
fn key() -> Option<[u8; 32]> {
    let info = sys::inspect_slot(slots::SPACE, KEY).ok()??;
    let lent = Lent::map(Cap(KEY), info.bits, Rights::READ).ok()?;
    let mut key = [0u8; 32];
    if lent.region().len() < key.len() {
        return None;
    }
    lent.region().read_bytes(0, &mut key);
    Some(key)
}

/// The data partition, if the machine has one.
fn data_partition() -> Result<u32, &'static str> {
    let mut server = partitions::Client::<Channel, Handle>::from(Channel::new(PARTITIONS));
    let mut from = 0;
    loop {
        let page = server.list(from).map_err(|_| "the block server does not answer")?;
        if let Some(p) = page.partitions.iter().find(|p| p.kind.eq_ignore_ascii_case(DATA)) {
            return Ok(p.id);
        }
        if page.next == 0 || page.next <= from {
            return Err(NO_PARTITION);
        }
        from = page.next;
    }
}

/// Mount the machine's volume, making it first on a partition that never
/// held one. With `recovery`: the volume there, which the machine's key
/// does not open, opened with its recovery key and sealed to the
/// machine's key from now on (the key it was sealed to before no longer
/// opens it).
fn volume(recovery: Option<&[u8; 32]>) -> Result<Fs<Store>, &'static str> {
    let id = data_partition()?;
    let disk = Disk::open_partition(PARTITIONS, id).map_err(|_| "the data partition cannot be opened")?;
    let mut store = Store::new(disk)?;
    let mut key = key();
    // The engine's share of the memory the service was started with
    // (`memory` in its declaration, the one number to change): nine
    // sixteenths of what is left beside the device's buffers, which with
    // what the engine keeps around each block is some seven tenths. The
    // engine holds no more whatever its clients do (its
    // `tests/memory.rs`); the rest is the service's own.
    let sixteenth = (silica_rt::mem::available() / silica_fs::BLOCK as u64 / 16) as usize;
    if sixteenth < 32 {
        return Err("the service has too little memory for a volume");
    }
    let cfg = Config { nodes: 2 * sixteenth, pages: 4 * sixteenth, dirty_pages: sixteenth, dirty_nodes: 2 * sixteenth };
    let blank = store.blank().map_err(|_| "the data partition cannot be read")?;
    // The volume is sealed to this machine's key. A machine whose image
    // says so (`clear`) has one anyone can read instead; a sealed machine
    // never takes a volume in the clear for its own, or whoever can write
    // the disk could give it one.
    let mut nonce = [0u8; 12];
    silica_rt::random::fill(&mut nonce);
    let access = match (&key, silica_rt::option("clear")) {
        (_, Some(_)) => Access::Clear,
        (Some(key), None) => Access::Kek(key, nonce),
        (None, None) => return Err("the machine has no secret to seal a volume with (clear=1 makes one anyone can read)"),
    };
    let fs = if let Some(recovery) = recovery {
        if blank {
            return Err("the data partition holds no volume");
        }
        let mut again = [0u8; 12];
        silica_rt::random::fill(&mut again);
        let mut fs = Fs::mount(store, Access::Kek(recovery, again), cfg).map_err(|e| match e {
            FsError::Locked => LOCKED,
            FsError::Io => "the data partition cannot be read",
            _ => "the volume on the data partition is damaged; it is left as it is",
        })?;
        fs.set_slot(MACHINE_SLOT, Some(access))
            .map_err(|_| "the volume cannot be sealed to this machine: the data partition cannot be written")?;
        println!("fsd: the volume was opened with its recovery key and is sealed to this machine now");
        fs
    } else if blank {
        let mut volume = [0u8; 32];
        let mut uuid = [0u8; 16];
        silica_rt::random::fill(&mut volume);
        silica_rt::random::fill(&mut uuid);
        let fs = Fs::format(store, uuid, volume, access, cfg);
        silica_crypto::wipe(&mut volume);
        let fs = fs.map_err(|_| "the data partition is too small or cannot be written")?;
        println!("fsd: new volume on partition {id:#x}");
        fs
    } else {
        Fs::mount(store, access, cfg).map_err(|e| match e {
            FsError::Locked => LOCKED,
            FsError::Io => "the data partition cannot be read",
            FsError::Corrupt => "the volume on the data partition is damaged; it is left as it is",
            _ => "the data partition holds no volume and is not empty; it is left as it is",
        })?
    };
    if let Some(key) = key.as_mut() {
        silica_crypto::wipe(key);
    }
    let usage = fs.usage();
    println!("fsd: volume mounted: {} of {} blocks free, commit {}", usage.free_blocks, usage.total_blocks, usage.generation);
    Ok(fs)
}

struct Service(Server<Machine>);

impl Events for Service {
    fn call(&mut self, badge: u64, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let n = self.0.call(badge, request, caps, reply, reply_caps);
        if self.0.host.fs.as_ref().is_some_and(Fs::failed) {
            println!("ERROR: fsd: the device failed under a write; starting again from the last commit");
            silica_rt::exit(1);
        }
        n
    }

    /// The device manager's word that a disk gained or lost its driver:
    /// the data partition may be there now.
    fn signals(&mut self, _signals: u64) {
        if self.0.host.fs.is_none() {
            self.mount(false);
        }
    }
}

impl Service {
    /// Mount the volume if its partition is there. A machine whose disks
    /// are still on their way has none yet, which is said only when
    /// `first`; whoever watches the root hears when it comes.
    fn mount(&mut self, first: bool) {
        match volume(None) {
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
        if sys::cap_derive(slots::SPACE, slot, changed.cap(), Rights::WRITE, 1).is_ok() {
            let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
            let _ = devices.watch(manager::Class::Block, Handle::new(Cap(slot)));
        } else {
            release_slot(slot);
        }
    }
    let mut service = Service(Server::new(Machine { fs: None }, ENDPOINT));
    service.mount(true);
    serve_events(ENDPOINT, changed.cap(), &mut service)
}
