//! The volumes service (`silica.fs.Volumes`): other systems' volumes on
//! the machine's partitions and disks, each read by a process of its own.
//!
//! # One process a volume
//!
//! What lies on a partition another system wrote is hostile input, and the
//! code that reads it (`silica-interop`, four formats) is the largest
//! parser of such input in the system. So this service reads none of it.
//! For each volume it starts `volfs`, from its own memory, with two
//! capabilities: a fresh endpoint, which is the volume, and one to this
//! service's endpoint badged for that process, through which it opens its
//! partition and no other (this service answers
//! `silica.block.Partitions`' `open` for it with the partition it was
//! started for, whatever it asks). A volume that breaks its reader has
//! that, and 2 MiB, and no more.
//!
//! # What this service knows
//!
//! Only what the kernel and the processes say: a process's end and its
//! faults arrive as messages on the endpoint the clients call, badged by
//! the kernel with the process's number, as does the process's word on
//! its volume ([`silica_fs_serve::MOUNT_LABEL`]). It never calls a
//! volume's process and never waits for one: `open` returns the root's
//! capability at once, and the volume's process answers through it when
//! it has mounted the volume, or says why it could not.
//!
//! # Closing is revocation
//!
//! Every capability to a volume, its files and its directories is a
//! capability to the volume's endpoint, which is this service's object.
//! `close`, the process's end and its fault all end the same way: the
//! process is destroyed, its memory comes back, and the endpoint with it
//! every capability to it, in one step, whoever holds them.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use silica_block::partitions;
use silica_fs_serve::{MOUNT_LABEL, Who};
use silica_idl_rt::{Array, CallError, Caller};
use silica_proc::{Child, FAULT_BADGE, Grant, Parent, Prepared, Program, spawn};
use silica_protocols::device::manager;
use silica_protocols::fs::volumes::{self, Error, Format, State};
use silica_protocols::scope;
use silica_rt::ipc::{Channel, Handle, Listener};
use silica_rt::mem::{self, Lent, OwnedObject};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

/// Grants: the service's endpoint, the block server, the device manager,
/// the volumes' program.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const PARTITIONS: Cap = Cap(slots::FIRST_GRANT + 1);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 2);
const PROGRAM: u64 = slots::FIRST_GRANT + 3;

/// Badges on this service's endpoint. A volume's process reports its end
/// with its number (below `OPENER`), opens its partition with its number
/// plus `OPENER`, and the kernel reports its faults with its number plus
/// `FAULT_BADGE`; the service manager's capabilities for clients are from
/// `CLIENTS` up and carry neither.
const OPENER: u64 = 1 << 31;
const CLIENTS: u64 = 1 << 32;

/// A volume's process is made from 4 MiB, all of which but its stack, its
/// tables and what of its program it writes it allocates from
/// (`silica_proc::spawn`): a quarter of a megabyte of the medium kept, the
/// formats' tables (the numbers of the objects used last, 320 KiB at most),
/// its buffers. The service's own memory holds three.
const MEM_BITS: u8 = 22;

struct Volume {
    device: u32,
    whole: bool,
    /// Its process's number, never used again.
    id: u64,
    child: Child,
    /// What its clients call: this service's object, so that ending the
    /// volume ends every capability to it.
    endpoint: OwnedObject,
    state: State,
    format: Format,
}

struct Service {
    volumes: Vec<Volume>,
    parent: Parent,
    /// The volumes' program: what it only reads is in memory once, mapped
    /// by every volume's process.
    image: Prepared,
    next_id: u64,
    partitions: partitions::Client<Channel, Handle>,
    devices: manager::Client<Channel, Handle>,
    /// The badge of the call being answered.
    caller: u64,
    /// What `list` last answered.
    listed: Vec<volumes::Volume>,
}

fn name(device: u32, whole: bool) -> (&'static str, u32) {
    (if whole { "disk" } else { "partition" }, device)
}

impl Service {
    /// A capability to the blocks of `device`, which signals `gone` when
    /// their driver ends.
    fn device(&mut self, device: u32, whole: bool, gone: Option<Handle>) -> Result<Handle, partitions::Error> {
        if whole {
            self.devices.open(device, gone).map(|r| r.driver).map_err(|e| match e {
                CallError::Error(manager::Error::NoSuchDevice) => partitions::Error::NoSuchPartition,
                _ => partitions::Error::Gone,
            })
        } else {
            self.partitions.open(device, gone).map(|r| r.device).map_err(|e| match e {
                CallError::Error(e) => e,
                _ => partitions::Error::Gone,
            })
        }
    }

    /// End volume `at`: its process, its memory, and every capability to
    /// it (the endpoint is destroyed as it is dropped).
    fn end(&mut self, at: usize) {
        let v = self.volumes.swap_remove(at);
        if v.child.destroy().is_err() {
            println!("ERROR: volumes: the memory of a volume's process did not come back");
        }
    }

    fn start(&mut self, device: u32, whole: bool) -> Result<usize, Error> {
        // Asked of the block server now, so that a partition that is not
        // there is the caller's answer, not the volume's.
        self.device(device, whole, None).map_err(|e| match e {
            partitions::Error::NoSuchPartition => Error::NoSuchDevice,
            _ => Error::Gone,
        })?;
        let endpoint = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|_| Error::NoRoom)?;
        self.next_id += 1;
        let id = self.next_id;
        let grants = [
            Grant::lend(endpoint.cap(), Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0)),
            // With GRANT: its calls carry a capability (what to signal when
            // the driver ends).
            Grant::badged(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), OPENER | id),
        ];
        let program = Program {
            mem_bits: MEM_BITS,
            grants: &grants,
            prepared: Some(&self.image),
            more: true,
            stack_bits: 17,
            ..Program::new(&[], id)
        };
        let child = spawn(&self.parent, &program).map_err(|e| {
            let (what, n) = name(device, whole);
            println!("volumes: {what} {n:#x}: its volume's process could not be started: {e:?}");
            Error::NoRoom
        })?;
        self.volumes.push(Volume { device, whole, id, child, endpoint, state: State::Mounting, format: Format::None });
        Ok(self.volumes.len() - 1)
    }

    /// A message from a volume's process or the kernel's word on one.
    fn report(&mut self, msg: &sys::Message) {
        let Some(at) = self.volumes.iter().position(|v| v.id == msg.badge & !FAULT_BADGE) else { return };
        let v = &mut self.volumes[at];
        let (what, n) = name(v.device, v.whole);
        if msg.badge & FAULT_BADGE != 0 {
            // Memory a client lent it and took back is zeros to it, as to
            // every program; any other fault is its own.
            if v.child.answer_peer_fault(msg) {
                return;
            }
            println!(
                "volumes: {what} {n:#x}: its volume's process faulted (address {:#x}, instruction {:#x}); the volume is closed",
                msg.words[1], msg.words[0]
            );
            self.end(at);
        } else if msg.info.label() == EXIT_LABEL {
            println!("volumes: {what} {n:#x}: its volume's process ended with status {}; the volume is closed", msg.words[0] as i64);
            self.end(at);
        } else if msg.info.label() == MOUNT_LABEL && v.state == State::Mounting {
            match Format::from_raw(msg.words[0] as u32) {
                f @ (Format::Fat | Format::Exfat | Format::Ext | Format::Iso9660) => {
                    (v.state, v.format) = (State::Mounted, f);
                    println!("volumes: {what} {n:#x}: {f:?} volume mounted");
                }
                _ => {
                    v.state = State::Failed;
                    let why = silica_protocols::fs::directory::Error::from_raw(msg.words[1] as u32);
                    println!("volumes: {what} {n:#x}: no volume is served: {why:?}");
                }
            }
        }
    }
}

impl volumes::Server<Handle> for Service {
    fn list<'a>(&'a mut self) -> volumes::ListReply<'a> {
        self.listed.clear();
        self.listed.extend(self.volumes.iter().map(|v| volumes::Volume {
            device: v.device,
            whole: v.whole,
            state: v.state,
            format: v.format,
        }));
        volumes::ListReply { volumes: Array::new(&self.listed) }
    }

    fn open(&mut self, device: u32, whole: bool, rights: u32) -> Result<volumes::OpenReply<Handle>, Error> {
        let allowed = if scope::has(self.caller, scope::VOLUMES_WRITE) {
            scope::FS_READ | scope::FS_WRITE | scope::FS_CREATE | scope::FS_DELETE
        } else {
            scope::FS_READ
        };
        let mut at = self.volumes.iter().position(|v| v.device == device && v.whole == whole);
        // One that could not be mounted is tried again: the medium may be
        // another now.
        if let Some(failed) = at.filter(|i| self.volumes[*i].state == State::Failed) {
            self.end(failed);
            at = None;
        }
        let at = match at {
            Some(at) => at,
            None => self.start(device, whole)?,
        };
        let root = Who::root(u64::from(rights) & allowed).mint(self.volumes[at].endpoint.cap()).ok_or(Error::NoRoom)?;
        Ok(volumes::OpenReply { root })
    }

    fn close(&mut self, device: u32, whole: bool) -> Result<volumes::CloseReply, Error> {
        let at = self.volumes.iter().position(|v| v.device == device && v.whole == whole).ok_or(Error::NotOpen)?;
        self.end(at);
        let (what, n) = name(device, whole);
        println!("volumes: {what} {n:#x}: closed");
        Ok(volumes::CloseReply {})
    }
}

/// What a volume's process is answered: `silica.block.Partitions`, of
/// which `open` gives the one partition it was started for.
struct Opener<'a> {
    service: &'a mut Service,
    id: u64,
}

impl partitions::Server<Handle> for Opener<'_> {
    fn list<'a>(&'a mut self, _from: u32) -> partitions::ListReply<'a> {
        partitions::ListReply { partitions: Array::new(&[]), next: 0 }
    }

    fn open(&mut self, _id: u32, gone: Option<Handle>) -> Result<partitions::OpenReply<Handle>, partitions::Error> {
        let v = self.service.volumes.iter().find(|v| v.id == self.id).ok_or(partitions::Error::Refused)?;
        let (device, whole) = (v.device, v.whole);
        Ok(partitions::OpenReply { device: self.service.device(device, whole, gone)? })
    }
}

/// The volumes' program: the file of the boot archive in `slot`, copied
/// (the frame is the service manager's; zeros follow the image in it).
fn program(slot: u64) -> Option<Vec<u8>> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok()??;
    if info.ty != ObjectType::Frame {
        return None;
    }
    let lent = Lent::map(Cap(slot), info.bits, Rights::READ).ok()?;
    let mut image = vec![0u8; lent.region().len()];
    lent.region().read_bytes(0, &mut image);
    Some(image)
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(image) = program(PROGRAM) else {
        println!("ERROR: volumes: the boot archive has no volfs: no volume can be opened");
        return 1;
    };
    let Some(scratch) = mem::reserve(1 << 21, 1 << 21) else {
        println!("ERROR: volumes: no address space to start a volume's process with");
        return 1;
    };
    // The processes report their end, and the kernel their faults, on
    // the endpoint the clients call.
    let parent = Parent { fault: ENDPOINT, ..Parent::of(info, ENDPOINT, scratch) };
    // `Prepared` owns its shared RX frames and writable data copies; drop the raw ELF immediately.
    let image = match Prepared::new(&parent, &image) {
        Ok(p) => p,
        Err(e) => {
            println!("ERROR: volumes: volfs is not a program this machine runs ({e:?}): no volume can be opened");
            return 1;
        }
    };
    let mut service = Service {
        volumes: Vec::new(),
        parent,
        image,
        next_id: 0,
        partitions: partitions::Client::from(Channel::new(PARTITIONS)),
        devices: manager::Client::from(Channel::new(DEVICES)),
        caller: 0,
        listed: Vec::new(),
    };
    let mut listener = Listener::new(ENDPOINT);
    loop {
        let Ok(msg) = listener.recv(Wait::Forever) else {
            println!("ERROR: volumes: its endpoint was taken away");
            return 1;
        };
        let badge = msg.badge;
        if badge & FAULT_BADGE != 0 || badge < OPENER {
            service.report(&msg);
        } else if badge < CLIENTS {
            let mut opener = Opener { service: &mut service, id: badge & !OPENER };
            listener.answer(&msg, |request, caps, reply, reply_caps| partitions::dispatch(&mut opener, request, caps, reply, reply_caps));
        } else {
            service.caller = badge;
            let caller = Caller(scope::of(badge));
            listener.answer(&msg, |request, caps, reply, reply_caps| {
                volumes::dispatch_scoped(&mut service, caller, request, caps, reply, reply_caps)
            });
        }
    }
}
