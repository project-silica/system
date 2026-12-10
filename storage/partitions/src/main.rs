//! The block server (component F01): it provides `silica.block.Partitions`,
//! the partitions of every disk the device manager has a driver for, as
//! each disk's GPT describes them.
//!
//! It reads each disk's table through an ordinary connection to the disk
//! (checking both of the table's checksums: a table that does not add up
//! is reported and its disk offered whole only), and reads them all again
//! whenever the device manager says a disk gained or lost its driver
//! (`watch`), before it next answers: a disk added later gets its
//! partitions, and a disk swapped for another under the same identity is
//! never narrowed with the old disk's ranges (one whose table cannot be
//! read then is offered no partitions until it can). It answers `open`
//! by asking the disk's driver for a capability that reaches the partition
//! alone (`silica.block.Device`'s `narrow`): requests then go from the
//! client to the driver directly. The client's death notice goes to the
//! device manager with its `open`, so a client hears of its driver's end
//! as one of a whole disk does.
//!
//! Grants: 0 its endpoint, 1 the device manager.
#![no_std]
#![no_main]

use ::partitions as gpt;
use silica_block::client::Disk;
use silica_block::device;
use silica_block::partitions::{self, Error, ListReply, OpenReply, Partition};
use silica_block::{Op, Request};
use silica_idl_rt::{Array, CapList};
use silica_protocols::device::manager;
use silica_protocols::{paging, scope};
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle, serve};
use silica_rt::mem::{Memory, OwnedObject};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const SECOND: u64 = 1_000_000_000;
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 1);

/// A partition. Its strings are made when its table is read and kept as
/// long as the service runs (a table read again makes new ones).
struct Part {
    id: u32,
    disk: u32,
    first: u64,
    blocks: u64,
    kind: String,
    name: String,
    disk_guid: String,
}

struct Server {
    devices: manager::Client<Channel, Handle>,
    parts: Vec<Part>,
    /// Signalled when a disk gains or loses its driver (`None`: the device
    /// manager could not be asked to): changed or new disks are refreshed.
    changed: Option<silica_rt::mem::Object>,
    /// Per-disk `gone` notifications registered when each cached disk's GPT
    /// was read: signalled by the device manager when that disk's driver ends,
    /// restarts, or is swapped under the same ID.
    gone: Vec<(u32, OwnedObject)>,
    /// Disks whose table could not be read.
    unread: Vec<u32>,
    /// The badge of the call being answered: its scopes
    /// (`silica_protocols::scope`).
    caller: u64,
}

/// The partitions of disk `id`, from its GPT, together with a fresh `gone`
/// notification registered on the disk's current driver instance.
fn table(devices: &mut manager::Client<Channel, Handle>, id: u32) -> Result<(Vec<Part>, OwnedObject), &'static str> {
    if id >> 24 != 0 {
        return Err("its PCI segment exceeds 255 and cannot be uniquely numbered in u32");
    }
    let gone = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| "no memory")?;
    let slot = silica_rt::ipc::free_slot().ok_or("no capability slot")?;
    if sys::cap_derive(slots::SPACE, slot, gone.cap(), Rights::WRITE, 0).is_err() {
        silica_rt::ipc::release_slot(slot);
        return Err("cannot derive notification capability");
    }
    let _driver = devices.open(id, Some(Handle::new(Cap(slot)))).map_err(|_| "it cannot be opened")?;
    drop(_driver);
    let mut disk = Disk::open(DEVICES, id).map_err(|_| "it cannot be opened")?;
    let bs = disk.info().block_size as usize;
    let disk_blocks = disk.info().blocks;
    let memory = Memory::new(16).map_err(|_| "no memory")?;
    let max_blocks = memory.len().checked_div(bs).unwrap_or(0).min(disk.info().max_blocks as usize);
    if max_blocks == 0 {
        return Err("its transfer limits do not allow a block to be read");
    }
    disk.add_memory(0, &memory, true).map_err(|_| "its driver takes no memory")?;
    let m = memory.shared();
    let read = |disk: &mut Disk, mut block: u64, bytes: usize| -> Result<Vec<u8>, &'static str> {
        if block.checked_add(bytes.div_ceil(bs) as u64).is_none_or(|end| end > disk_blocks) {
            return Err("its GPT read would extend beyond the disk");
        }
        let mut data = Vec::new();
        data.try_reserve_exact(bytes).map_err(|_| "no memory for its GPT")?;
        while data.len() < bytes {
            let left = bytes - data.len();
            let blocks = left.div_ceil(bs).min(max_blocks);
            let r = Request { op: Op::Read, memory: 0, block, offset: 0, blocks: blocks as u32, tag: block };
            disk.run(&r, Some(silica_rt::clock().now() + 5 * SECOND)).map_err(|_| "a read failed")?;
            data.extend((0..left.min(blocks * bs)).map(|i| m.read8(i)));
            block += blocks as u64;
        }
        Ok(data)
    };
    // The table from one copy of the header: `Ok(None)` when that copy is
    // not there at all.
    let copy = |disk: &mut Disk, at: u64| -> Result<Option<(String, Vec<gpt::Entry>)>, &'static str> {
        let Some(header) = gpt::header_at(&read(disk, at, bs)?, disk_blocks, at)? else { return Ok(None) };
        let entries = read(disk, header.entries_at, header.entries_len())?;
        let parts = gpt::entries(&header, &entries, |i, why| println!("partitions: disk {id:#x}: entry {i} left out: {why}"))?;
        Ok(Some((gpt::guid(&header.disk_guid), parts)))
    };
    // The primary copy, else the backup at the disk's last block (a torn
    // write or a damaged first block leaves the backup whole: the table is
    // there twice for this).
    let (disk_guid, parts) = match copy(&mut disk, 1) {
        Ok(Some(p)) => p,
        primary => match copy(&mut disk, disk_blocks.saturating_sub(1).max(1)) {
            Ok(Some(p)) => {
                let why = primary.err().unwrap_or("it has no primary GPT header");
                println!("partitions: disk {id:#x}: {why}; its backup GPT is used");
                p
            }
            Ok(None) => return primary.map(|_| (Vec::new(), gone)),
            Err(_) => return primary.map(|_| (Vec::new(), gone)),
        },
    };
    // A partition is named by its disk (segments 0..=255) and its index in a byte.
    for e in parts.iter().filter(|e| e.index > 0xFF) {
        println!("partitions: disk {id:#x}: entry {} left out: only the first 256 entries are numbered", e.index);
    }
    Ok((
        parts
            .into_iter()
            .filter(|e| e.index <= 0xFF)
            .map(|e| Part {
                id: id << 8 | e.index as u32,
                disk: id,
                first: e.first,
                blocks: e.blocks,
                kind: e.kind,
                name: e.name,
                disk_guid: disk_guid.clone(),
            })
            .collect(),
        gone,
    ))
}

impl Server {
    /// Update cached tables when a disk gained or lost its driver: evict any
    /// disk whose `gone` notification fired or that disappeared, and read GPTs
    /// only for new or restarted disks while keeping live unchanged disks.
    fn refresh(&mut self) {
        let Some(n) = &self.changed else { return };
        if sys::recv(n.cap(), Wait::Poll).is_err() {
            return;
        }
        let disks: Vec<u32> = block_disks(&mut self.devices);
        let mut dead = Vec::new();
        self.gone.retain(|(d, note)| {
            let alive = disks.contains(d) && sys::recv(note.cap(), Wait::Poll).is_err();
            if !alive {
                dead.push(*d);
            }
            alive
        });
        if !dead.is_empty() {
            self.parts.retain(|p| !dead.contains(&p.disk));
        }
        let to_read: Vec<u32> = disks.iter().copied().filter(|d| !self.gone.iter().any(|(id, _)| id == d)).collect();
        self.unread.retain(|d| disks.contains(d) && !dead.contains(d) && !to_read.contains(d));
        let (parts, unread, gone) = read_tables(&mut self.devices, &to_read);
        self.parts.extend(parts);
        self.unread.extend(unread);
        self.gone.extend(gone);
    }

    fn answer_list(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        use silica_idl_rt::{Status, status_reply};
        let req = match partitions::ListRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(e) => {
                let status = if matches!(e, silica_idl_rt::DecodeError::UnknownField | silica_idl_rt::DecodeError::UnknownValue) {
                    Status::UnknownField
                } else {
                    Status::MalformedRequest
                };
                return status_reply(reply, reply_caps, partitions::ListRequest::ORDINAL, partitions::VERSION, status);
            }
        };
        self.refresh();
        let mut page: Vec<Partition<'_>> = Vec::new();
        let next = if scope::has(self.caller, scope::PARTITIONS_LIST) {
            paging::part(
                &self.parts,
                req.from,
                |p| {
                    paging::record(
                        4 + 4 + 8 + 8 + paging::text(p.kind.len()) + paging::text(p.name.len()) + paging::text(p.disk_guid.len()),
                    )
                },
                |p| {
                    page.push(Partition {
                        id: p.id,
                        disk: p.disk,
                        first: p.first,
                        blocks: p.blocks,
                        kind: &p.kind,
                        name: &p.name,
                        disk_guid: &p.disk_guid,
                    })
                },
            )
        } else {
            0
        };
        let msg = ListReply { partitions: Array::new(&page), next };
        match msg.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, partitions::ListRequest::ORDINAL, partitions::VERSION, Status::ReplyTooLarge),
        }
    }
}

/// Every block device that has a driver, part after part (`from` and
/// `next`); none when the device manager does not answer.
fn block_disks(devices: &mut manager::Client<Channel, Handle>) -> Vec<u32> {
    let (mut disks, mut from) = (Vec::new(), 0);
    while let Ok(r) = devices.list(manager::Class::Block, from) {
        disks.extend(r.devices.iter().map(|d| d.id));
        if r.next == 0 || r.next <= from {
            break;
        }
        from = r.next;
    }
    disks
}

/// The partitions of disks `disks`, each disk's table read now, the disks
/// whose table could not be read, and the per-disk `gone` notifications for
/// every successfully read disk.
fn read_tables(devices: &mut manager::Client<Channel, Handle>, disks: &[u32]) -> (Vec<Part>, Vec<u32>, Vec<(u32, OwnedObject)>) {
    let mut parts = Vec::new();
    let mut unread = Vec::new();
    let mut gone = Vec::new();
    for &id in disks {
        match table(devices, id) {
            Ok((t, g)) => {
                println!("partitions: disk {id:#x}: {} partitions", t.len());
                parts.extend(t);
                gone.push((id, g));
            }
            Err(e) => {
                println!("partitions: disk {id:#x}: {e}; offered whole only");
                unread.push(id);
            }
        }
    }
    (parts, unread, gone)
}

impl partitions::Server<Handle> for Server {
    fn list<'a>(&'a mut self, _from: u32) -> ListReply<'a> {
        unreachable!("list is answered directly by Server::answer_list")
    }

    fn open(&mut self, id: u32, gone: Option<Handle>) -> Result<OpenReply<Handle>, Error> {
        if !scope::has(self.caller, scope::PARTITIONS_OPEN) {
            return Err(Error::Refused);
        }
        self.refresh();
        // A disk whose table could not be read when it was last asked (its
        // driver starting again, say) is read now: until it can be, its
        // partitions are on their way, not missing.
        let disk = id >> 8;
        if !self.parts.iter().any(|p| p.id == id) && self.unread.contains(&disk) {
            let (t, g) = table(&mut self.devices, disk).map_err(|_| Error::Gone)?;
            self.unread.retain(|d| *d != disk);
            self.parts.extend(t);
            self.gone.push((disk, g));
        }
        let p = self.parts.iter().find(|p| p.id == id).ok_or(Error::NoSuchPartition)?;
        // Charged to the client at the driver, not to this service: what each
        // client holds of a disk (its windows, its connections) is its own
        // share, and no client of this service fills what another needs
        // (`silica.device.Manager`'s `open_for`).
        let client = silica_protocols::driver_badge::consumer_of_caller(self.caller).ok_or(Error::Refused)? as u32;
        let driver = self.devices.open_for(p.disk, client, gone).map_err(|_| Error::Gone)?.driver;
        let mut control = device::Client::<Channel, Handle>::from(Channel::owned_within(driver, silica_rt::ipc::DRIVER_CALL_LIMIT));
        let narrowed = control.narrow(p.first, p.blocks).map_err(|_| Error::Gone)?.device;
        Ok(OpenReply { device: narrowed })
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
    // Served at once with the disks that have drivers now: one still on its
    // way is read when the device manager says it gained its driver
    // (`watch`, looked at before each call: `refresh`). This service
    // watches from its start, before any client can, and the device manager
    // signals watchers in the order they asked, so a client woken by its own
    // watch finds the new disk's table here.
    let changed = silica_rt::mem::Object::new(silica_rt::sys::ObjectType::Notification, 0).ok();
    if let Some(n) = &changed
        && let Some(slot) = silica_rt::ipc::free_slot()
    {
        if silica_rt::sys::cap_derive(slots::SPACE, slot, n.cap(), silica_rt::sys::Rights::WRITE, 0).is_ok() {
            let _ = devices.watch(manager::Class::Block, Handle::new(Cap(slot)));
        } else {
            silica_rt::ipc::release_slot(slot);
        }
    }
    let disks: Vec<u32> = block_disks(&mut devices);
    let (parts, unread, gone) = read_tables(&mut devices, &disks);
    #[cfg(feature = "harness")]
    if silica_rt::option("hostile_delegate").is_some() {
        hostile_delegate(&disks);
    }
    let mut server = Server { devices, parts, changed, gone, unread, caller: 0 };
    serve(ENDPOINT, |badge, request, caps: CapList<Handle>, reply, reply_caps| {
        server.caller = badge;
        if silica_idl_rt::Header::decode(request).is_ok_and(|h| !h.reply && h.ordinal == partitions::ListRequest::ORDINAL) {
            server.answer_list(request, caps, reply, reply_caps)
        } else {
            partitions::dispatch(&mut server, request, caps, reply, reply_caps)
        }
    })
}

/// A test image's hostile block server (`partitions.hostile_delegate=1`):
/// for clients it makes up, opens the first disk (`open_for`), connects and
/// registers memory as long as it is let, and keeps it all, so the test can
/// see that a holder of `delegate` divides its own share and takes nothing
/// of another program's (once, each made-up client was a share of its own,
/// and 40 of them filled the driver's capability space for everyone).
#[cfg(feature = "harness")]
fn hostile_delegate(disks: &[u32]) {
    use silica_block::client::Disk;
    struct MadeUp(manager::Client<Channel, Handle>, u32);
    impl silica_queue::client::Opener for MadeUp {
        fn open(&mut self, id: u32, gone: Handle) -> Result<Handle, silica_queue::client::Error> {
            let r = self.0.open_for(id, self.1, Some(gone)).map_err(|_| silica_queue::client::Error::Gone)?;
            Ok(r.driver)
        }
    }
    let Some(&disk) = disks.first() else { return };
    let Ok(memory) = Memory::new(12) else { return };
    let (mut held, mut frames) = (Vec::new(), 0);
    for client in 0..40u32 {
        let opener = MadeUp(manager::Client::<Channel, Handle>::from(Channel::new(DEVICES)), 40_000 + client);
        let Ok(mut d) = Disk::open_with(silica_rt::alloc::boxed::Box::new(opener), disk) else { continue };
        for id in 0..64 {
            if d.add_memory(id, &memory, true).is_err() {
                break;
            }
            frames += 1;
        }
        held.push(d);
    }
    println!("partitions: a hostile delegator holds {} connections and {frames} frames for clients it made up", held.len());
    core::mem::forget(held);
    core::mem::forget(memory);
}
