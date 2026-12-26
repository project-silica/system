#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use silica_block::{Op, Request, client};
use silica_formats::bootsig;
use silica_formats::slots::Booted;
use silica_idl_rt::{Array, Caller, CapList};
use silica_protocols::device::manager;
use silica_protocols::scope;
use silica_protocols::system::slots::{self as proto, Error};
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{Lent, Memory};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots as grants};
use slots::{Disk, MOVE, Machine, Slots};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(grants::FIRST_GRANT);
const DEVICES: Cap = Cap(grants::FIRST_GRANT + 1);
const BOOTED: u64 = grants::FIRST_GRANT + 2;
const KEYS: u64 = grants::FIRST_GRANT + 3;

const SECOND: u64 = 1_000_000_000;
const REQUEST_NS: u64 = 30 * SECOND;
const CHANGED: u64 = 1 << 16;
const PAGE: u64 = 4096;

struct Io {
    disk: client::Disk,
    id: u32,
    block: u64,
    blocks: u64,
    most: u64,
    tag: u64,
}

impl Io {
    fn open(id: u32, buf: &Memory) -> Option<Io> {
        let mut disk = client::Disk::open(DEVICES, id).ok()?;
        let (block, blocks) = (u64::from(disk.info().block_size), disk.info().blocks);
        if !(512..=PAGE).contains(&block) || !block.is_power_of_two() {
            return None;
        }
        let most = (MOVE / block).min(u64::from(disk.info().max_blocks));
        if most == 0 {
            return None;
        }
        disk.add_memory(0, buf, true).ok()?;
        Some(Io { disk, id, block, blocks, most, tag: 0 })
    }

    fn go(&mut self, op: Op, lba: u64, n: u64) -> Result<(), Error> {
        if n * self.block > MOVE || lba.checked_add(n).is_none_or(|end| end > self.blocks) {
            return Err(Error::Io);
        }
        let mut done = 0;
        while done < n {
            let k = (n - done).min(self.most);
            self.tag += 1;
            let r = Request { op, memory: 0, block: lba + done, offset: (done * self.block) as u32, blocks: k as u32, tag: self.tag };
            self.disk.run(&r, Some(silica_rt::clock().now() + REQUEST_NS)).map_err(|_| Error::Io)?;
            done += k;
        }
        Ok(())
    }
}

impl Disk for Io {
    fn id(&self) -> u32 {
        self.id
    }

    fn block(&self) -> u64 {
        self.block
    }

    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, lba: u64, n: u64) -> Result<(), Error> {
        self.go(Op::Read, lba, n)
    }

    fn write(&mut self, lba: u64, n: u64) -> Result<(), Error> {
        self.go(Op::Write, lba, n)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.tag += 1;
        let r = Request { op: Op::Flush, memory: 0, block: 0, offset: 0, blocks: 0, tag: self.tag };
        self.disk.run(&r, Some(silica_rt::clock().now() + REQUEST_NS)).map_err(|_| Error::Io)
    }
}

struct Real {
    buf: Memory,
}

impl Machine for Real {
    type Disk = Io;

    fn disks(&self) -> Vec<u32> {
        let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
        let (mut out, mut from) = (Vec::new(), 0);
        while let Ok(r) = devices.list(manager::Class::Block, from) {
            out.extend(r.devices.iter().map(|d| d.id));
            if r.next == 0 || r.next <= from {
                break;
            }
            from = r.next;
        }
        out
    }

    fn open(&self, id: u32) -> Option<Io> {
        Io::open(id, &self.buf)
    }

    fn get(&self, at: u64, out: &mut [u8]) {
        self.buf.shared().read_bytes(at as usize, out);
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        self.buf.shared().write_bytes(at as usize, bytes);
    }

    fn random(&self, out: &mut [u8]) {
        silica_rt::random::fill(out);
    }

    fn say(&self, line: core::fmt::Arguments<'_>) {
        println!("{line}");
    }
}

struct Service {
    slots: Slots<Real>,
    up: bool,
    page: Vec<proto::Slot>,
}

fn file(slot: u64, len: usize) -> Option<Vec<u8>> {
    let info = sys::inspect_slot(grants::SPACE, slot).ok().flatten().filter(|s| s.ty == ObjectType::Frame)?;
    let lent = Lent::map(Cap(slot), info.bits, Rights::READ).ok()?;
    let mut out = vec![0u8; len];
    (lent.region().len() >= len).then(|| lent.region().read_bytes(0, &mut out))?;
    Some(out)
}

impl proto::Server<Handle> for Service {
    fn status<'a>(&'a mut self) -> Result<proto::StatusReply<'a>, Error> {
        let s = self.slots.status()?;
        self.page = s.slots.into();
        Ok(proto::StatusReply {
            running: s.running,
            active: s.state.active,
            trial: s.state.trial.is_some(),
            tries: s.state.tries,
            slots: Array::new(&self.page),
        })
    }

    fn begin(&mut self, bytes: u64) -> Result<proto::BeginReply, Error> {
        self.slots.begin(bytes).map(|()| proto::BeginReply {})
    }

    fn write(&mut self, at: u64, frame: Handle, len: u32) -> Result<proto::WriteReply, Error> {
        let source = || {
            let info = sys::inspect_slot(grants::SPACE, frame.cap().0).ok().flatten();
            let info = info.filter(|s| s.ty == ObjectType::Frame).ok_or(Error::Invalid)?;
            let lent = Lent::map(frame.cap(), info.bits, Rights::READ).map_err(|_| Error::Invalid)?;
            if lent.region().len() < len as usize {
                return Err(Error::Invalid);
            }
            Ok(move |at: u64, out: &mut [u8]| lent.region().read_bytes(at as usize, out))
        };
        self.slots.write(at, u64::from(len), source).map(|()| proto::WriteReply {})
    }

    fn commit(&mut self) -> Result<proto::CommitReply, Error> {
        self.slots.commit().map(|epoch| proto::CommitReply { epoch })
    }

    fn revert(&mut self) -> Result<proto::RevertReply, Error> {
        self.slots.revert().map(|()| proto::RevertReply {})
    }

    fn install(&mut self, disk: u32, erase: bool) -> Result<proto::InstallReply, Error> {
        self.slots.install(disk, erase).map(|()| proto::InstallReply {})
    }
}

impl Events for Service {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        proto::dispatch_scoped(self, Caller(scope::of(badge)), request, caps, reply, reply_caps)
    }

    fn signals(&mut self, signals: u64) {
        if signals & silica_rt::UP != 0 {
            self.up = true;
        }
        if self.up {
            self.slots.settle();
        }
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let Ok(buf) = Memory::new(MOVE.ilog2() as u8) else {
        println!("ERROR: slots: no memory to move blocks through");
        return 1;
    };
    let booted = file(BOOTED, Booted::LEN).and_then(|b| Booted::decode(&b));
    let keys =
        file(KEYS, bootsig::KEYS).and_then(|k| <[u8; bootsig::KEYS]>::try_from(k.as_slice()).ok()).filter(|k| k.iter().any(|b| *b != 0));
    match booted {
        Some(b) => println!("slots: the loader booted slot {}{}", b.slot, if b.trial { ", on trial" } else { "" }),
        None => println!("slots: the system was not booted from an installed disk"),
    }
    if let Some(slot) = free_slot() {
        if sys::cap_derive(grants::SPACE, slot, grants::EVENTS, Rights::WRITE, CHANGED).is_ok() {
            let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
            let _ = devices.watch(manager::Class::Block, Handle::new(Cap(slot)));
        } else {
            release_slot(slot);
        }
    }
    let slots = Slots::new(Real { buf }, booted, keys);
    #[cfg(feature = "harness")]
    let mut slots = slots;
    #[cfg(feature = "harness")]
    {
        slots.never_up = silica_rt::option("never_up").is_some();
    }
    let mut service = Service { slots, up: false, page: Vec::new() };
    serve_events(ENDPOINT, grants::EVENTS, &mut service)
}
