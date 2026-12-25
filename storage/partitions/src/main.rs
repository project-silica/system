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
    changed: Option<silica_rt::mem::Object>,
    gone: Vec<(u32, OwnedObject)>,
    unread: Vec<u32>,
    caller: u64,
}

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
    let copy = |disk: &mut Disk, at: u64| -> Result<Option<(String, Vec<gpt::Entry>)>, &'static str> {
        let Some(header) = gpt::header_at(&read(disk, at, bs)?, disk_blocks, at)? else { return Ok(None) };
        let entries = read(disk, header.entries_at, header.entries_len())?;
        let parts = gpt::entries(&header, &entries, |i, why| println!("partitions: disk {id:#x}: entry {i} left out: {why}"))?;
        Ok(Some((gpt::guid(&header.disk), parts)))
    };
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
        let disk = id >> 8;
        if !self.parts.iter().any(|p| p.id == id) && self.unread.contains(&disk) {
            let (t, g) = table(&mut self.devices, disk).map_err(|_| Error::Gone)?;
            self.unread.retain(|d| *d != disk);
            self.parts.extend(t);
            self.gone.push((disk, g));
        }
        let p = self.parts.iter().find(|p| p.id == id).ok_or(Error::NoSuchPartition)?;
        let client = silica_protocols::driver_badge::consumer_of_caller(self.caller).ok_or(Error::Refused)? as u32;
        let driver = self.devices.open_for(p.disk, client, gone).map_err(|_| Error::Gone)?.driver;
        let mut control = device::Client::<Channel, Handle>::from(Channel::owned_within(driver, silica_rt::ipc::DRIVER_CALL_LIMIT));
        let narrowed = control.narrow(p.first, p.blocks).map_err(|_| Error::Gone)?.device;
        Ok(OpenReply { device: narrowed })
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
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
