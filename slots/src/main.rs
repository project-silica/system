//! The slots service (M5-05): `silica.system.Slots`, the system as it is
//! installed on a disk (`silica_formats::slots`).
//!
//! The loader says which slot it booted, whether on trial, and from which
//! disk (the boot archive's `boot.slot`, by the disk's GPT GUID), and the
//! keys it boots by (`boot.keys`). This service finds that disk among the
//! block devices the device manager has drivers for (two disks that carry
//! its GUID are none: nothing is written), and reads the disk's partition
//! table itself, as the loader does: the boot state and the two slots.
//!
//! - **A trial's end.** When the system comes up (init's `silica_rt::UP`:
//!   every service started at boot that provides a protocol served), a slot
//!   booted on trial becomes the active one: written over the older copy
//!   of the state, and flushed. Nothing else ends a trial but the loader
//!   giving up on it, boots later; no clock is read.
//! - **An update** is written into the slot that does not run (`begin`,
//!   `write`, in order), then read back from the disk and checked as the
//!   loader will check it (`commit`): its boot signature by the loader's
//!   keys, of what the slot holds byte for byte, at an epoch no lower than
//!   the running system's. Only then is it put on trial. The running slot is
//!   never written, and neither is the slot before a running trial.
//! - **Installing** another disk copies this disk's firmware partition (the
//!   loader) and the running slot to it as they are, writes a boot state
//!   that boots that slot and a data partition with nothing on it (the
//!   machine's volume is made there at the disk's first boot), then the
//!   partition table last: an install that is cut leaves a disk with no
//!   table, never one whose table names what was not written.
//!
//! Grants: 0 its endpoint, 1 the device manager (block), 2 `boot.slot`,
//! 3 `boot.keys`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use silica_block::client::Disk;
use silica_block::{Op, Request};
use silica_crypto::blake2s::Blake2s;
use silica_formats::slots::{self, Booted, Layout, Plan, State};
use silica_formats::{bootsig, gpt};
use silica_idl_rt::{Array, Caller, CapList};
use silica_protocols::device::manager;
use silica_protocols::scope;
use silica_protocols::system::slots::{self as proto, Error};
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{Lent, Memory};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots as grants};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(grants::FIRST_GRANT);
const DEVICES: Cap = Cap(grants::FIRST_GRANT + 1);
const BOOTED: u64 = grants::FIRST_GRANT + 2;
const KEYS: u64 = grants::FIRST_GRANT + 3;

const SECOND: u64 = 1_000_000_000;
/// How long the disk has for one request: a device that takes longer has
/// failed (the hardware's time, not the machine's).
const REQUEST_NS: u64 = 30 * SECOND;
/// The memory blocks move through: 1 MiB.
const BITS: u8 = 20;
const MOVE: u64 = 1 << BITS;
/// What passes through the program's own memory at a time on its way into
/// or out of that block (hashed, or copied from a peer's frame): the
/// service runs in 4 MiB, a quarter of what a block needs.
const PIECE: u64 = 64 << 10;
/// The bit of the events notification the device manager signals when a
/// block device gains or loses its driver (below the need bits'
/// `silica_rt::UP` and `silica_rt::END`).
const CHANGED: u64 = 1 << 16;
/// A disk is written by `install` without `erase` only when its first
/// bytes, this many, are zeros.
const LOOKED_AT: u64 = 64 << 10;
/// Updates are written in pieces of whole pages.
const PAGE: u64 = 4096;

/// A disk, whole, with the service's memory registered as memory 0.
struct Io {
    disk: Disk,
    id: u32,
    block: u64,
    blocks: u64,
    /// The most blocks one request moves.
    most: u64,
    tag: u64,
}

impl Io {
    fn open(id: u32, buf: &Memory) -> Option<Io> {
        let mut disk = Disk::open(DEVICES, id).ok()?;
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

    /// `n` blocks at `lba`, to (`Op::Read`) or from (`Op::Write`) the
    /// memory's start; `n` blocks fit it.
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

/// The disk the system booted from, as its table says.
struct Installed {
    io: Io,
    esp: (u64, u64),
    state: (u64, u64),
    slots: [(u64, u64); 2],
    /// The epoch of the running slot's signature.
    epoch: u64,
}

/// An update being written.
struct Update {
    bytes: u64,
    written: u64,
}

struct Slots {
    booted: Option<Booted>,
    keys: Option<[u8; bootsig::KEYS]>,
    buf: Memory,
    disk: Option<Installed>,
    update: Option<Update>,
    /// The system came up (`silica_rt::UP`), and whether what follows from
    /// it was done.
    up: bool,
    settled: bool,
    /// The slots `status` answers with.
    page: Vec<proto::Slot>,
}

/// A file of the boot archive the service was given (`files=`): its bytes,
/// as many as `len`, or none.
fn file(slot: u64, len: usize) -> Option<Vec<u8>> {
    let info = sys::inspect_slot(grants::SPACE, slot).ok().flatten().filter(|s| s.ty == ObjectType::Frame)?;
    let lent = Lent::map(Cap(slot), info.bits, Rights::READ).ok()?;
    let mut out = vec![0u8; len];
    (lent.region().len() >= len).then(|| lent.region().read_bytes(0, &mut out))?;
    Some(out)
}

/// The block devices that have a driver.
fn disks() -> Vec<u32> {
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

/// A random GUID (version 4).
fn guid() -> [u8; 16] {
    let mut g = [0u8; 16];
    silica_rt::random::fill(&mut g);
    g[7] = g[7] & 0x0f | 0x40;
    g[8] = g[8] & 0x3f | 0x80;
    g
}

impl Slots {
    fn bytes(&self, at: u64, out: &mut [u8]) {
        self.buf.shared().read_bytes(at as usize, out);
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        self.buf.shared().write_bytes(at as usize, bytes);
    }

    fn zero(&self, n: u64) {
        let z = [0u8; 512];
        for at in (0..n).step_by(z.len()) {
            self.put(at, &z[..(n - at).min(512) as usize]);
        }
    }

    /// The disk the system booted from, taken out to be used and put back
    /// (`self.disk`): found the first time, `not_installed` when the machine
    /// did not boot from an installed disk or it is not here.
    fn take_disk(&mut self) -> Result<Installed, Error> {
        match self.disk.take() {
            Some(d) => Ok(d),
            None => self.find(),
        }
    }

    fn find(&mut self) -> Result<Installed, Error> {
        let booted = self.booted.ok_or(Error::NotInstalled)?;
        let mut found = None;
        for id in disks() {
            let Some(mut io) = Io::open(id, &self.buf) else { continue };
            if io.read(1, 1).is_err() {
                continue;
            }
            let mut b = vec![0u8; io.block as usize];
            self.bytes(0, &mut b);
            if !matches!(gpt::header_at(&b, io.blocks, 1, gpt::crc32_update), Ok(Some(h)) if h.disk == booted.disk) {
                continue;
            }
            if found.is_some() {
                println!("ERROR: slots: two disks carry the GUID of the disk the system booted from; neither is written");
                return Err(Error::NotInstalled);
            }
            found = Some(io);
        }
        let mut io = found.ok_or(Error::NotInstalled)?;
        io.read(1, 1)?;
        let mut b = vec![0u8; io.block as usize];
        self.bytes(0, &mut b);
        let h = gpt::header_at(&b, io.blocks, 1, gpt::crc32_update).ok().flatten().ok_or(Error::Io)?;
        let len = h.entries_len() as u64;
        if len > MOVE {
            return Err(Error::Io);
        }
        io.read(h.entries_at, len.div_ceil(io.block))?;
        let mut table = vec![0u8; len as usize];
        self.bytes(0, &mut table);
        let (mut esp, mut state, mut slot, mut n) = (None, None, [(0, 0); 2], 0);
        for e in gpt::entries(&h, &table, gpt::crc32_update).map_err(|_| Error::Io)? {
            let Some(blocks) = e.blocks(&h) else { continue };
            let range = (e.first, e.first + blocks - 1);
            if *e.kind == gpt::ESP && esp.is_none() {
                esp = Some(range);
            } else if *e.kind == slots::STATE_GUID && state.is_none() {
                state = Some(range);
            } else if *e.kind == slots::SLOT_GUID && n < 2 {
                slot[n] = range;
                n += 1;
            }
        }
        let (Some(esp), Some(state), 2) = (esp, state, n) else {
            println!("ERROR: slots: the disk the system booted from has no boot state and two slots");
            return Err(Error::NotInstalled);
        };
        let mut disk = Installed { io, esp, state, slots: slot, epoch: 0 };
        disk.epoch = self.epoch_of(&mut disk, booted.slot).ok_or(Error::Io)?;
        println!("slots: slot {} of disk {:#x} runs, of epoch {}", booted.slot, disk.io.id, disk.epoch);
        Ok(disk)
    }

    /// The layout in slot `slot`'s header, if it holds one.
    fn layout(&self, d: &mut Installed, slot: u8) -> Result<Option<Layout>, Error> {
        d.io.read(d.slots[slot as usize].0, 1)?;
        let mut h = [0u8; slots::HEADER];
        self.bytes(0, &mut h);
        Ok(Layout::parse(&h))
    }

    /// What slot `slot`'s signature states, when it is by the keys.
    fn statement(&self, d: &mut Installed, slot: u8, l: &Layout) -> Result<bootsig::Statement, Error> {
        let keys = self.keys.as_ref().ok_or(Error::Unsigned)?;
        let (at, n) = l.signature;
        let first = d.slots[slot as usize].0 + at / d.io.block;
        d.io.read(first, n.div_ceil(d.io.block))?;
        let mut sig = vec![0u8; n as usize];
        self.bytes(0, &mut sig);
        bootsig::statement(keys, &sig).map_err(|_| Error::Unsigned)
    }

    fn epoch_of(&self, d: &mut Installed, slot: u8) -> Option<u64> {
        let l = self.layout(d, slot).ok()??;
        self.statement(d, slot, &l).ok().map(|s| s.epoch)
    }

    /// The state, and the copy a change is written over.
    fn state(&self, d: &mut Installed) -> Result<(State, usize), Error> {
        let mut copies = [None; 2];
        for (i, at) in slots::COPIES.iter().enumerate() {
            d.io.read(d.state.0 + at / d.io.block, 1)?;
            let mut c = [0u8; slots::STATE];
            self.bytes(at % d.io.block, &mut c);
            copies[i] = State::decode(&c);
        }
        let (s, copy) = State::pick(copies);
        Ok((s.unwrap_or(State::FIRST), copy))
    }

    /// Write `s` over copy `copy` of the state, durably.
    fn write_state(&self, d: &mut Installed, copy: usize, s: State) -> Result<(), Error> {
        let at = slots::COPIES[copy];
        let lba = d.state.0 + at / d.io.block;
        d.io.read(lba, 1)?;
        self.put(at % d.io.block, &s.encode());
        d.io.write(lba, 1)?;
        d.io.flush()
    }

    /// The state, when the slot that does not run may be written: the
    /// running slot is the active one and not on trial.
    fn writable(&mut self) -> Result<(State, usize), Error> {
        let running = self.booted.ok_or(Error::NotInstalled)?.slot;
        let mut d = self.take_disk()?;
        let r = self.state(&mut d);
        self.disk = Some(d);
        let (s, copy) = r?;
        if s.active != running || s.trial == Some(running) {
            return Err(Error::NotReady);
        }
        Ok((s, copy))
    }

    /// With the system up: a slot booted on trial is the system from now on.
    fn settle(&mut self) {
        if !self.up || self.settled {
            return;
        }
        let Some(booted) = self.booted else {
            self.settled = true;
            return;
        };
        // The disk is found now if it was not before: a disk it cannot be
        // found on is said once it is here, when a driver comes.
        let Some(mut d) = self.take_disk().ok() else { return };
        if !booted.trial {
            self.disk = Some(d);
            println!("slots: the system came up on slot {}", booted.slot);
            self.settled = true;
            return;
        }
        #[cfg(feature = "harness")]
        if silica_rt::option("never_up").is_some() {
            self.disk = Some(d);
            println!("slots: the system came up; its trial is not ended (never_up)");
            self.settled = true;
            return;
        }
        let done = self.state(&mut d).and_then(|(s, copy)| match s.healthy() {
            Some(h) if s.trial == Some(booted.slot) => self.write_state(&mut d, copy, h).map(|()| true),
            _ => Ok(false),
        });
        self.disk = Some(d);
        match done {
            Ok(true) => println!("slots: the system came up: slot {} is the system from now on", booted.slot),
            Ok(false) => println!("slots: the system came up; the boot state no longer has slot {} on trial", booted.slot),
            Err(_) => {
                println!("ERROR: slots: the boot state cannot be written: the trial goes on");
                return;
            }
        }
        self.settled = true;
    }

    /// Verify slot `slot`'s signature, epoch (at least the running slot's),
    /// and the hashes of its kernel, archive and command line.
    fn verify_slot(&self, d: &mut Installed, slot: u8, l: &Layout) -> Result<u64, Error> {
        let size = (d.slots[slot as usize].1 - d.slots[slot as usize].0 + 1) * d.io.block;
        if l.total > size || l.cmdline.0 + l.cmdline.1 > size {
            return Err(Error::Invalid);
        }
        let st = self.statement(d, slot, l)?;
        if st.epoch < d.epoch {
            return Err(Error::TooOld);
        }
        let first = d.slots[slot as usize].0;
        for (piece, (at, n)) in [(st.kernel, l.kernel), (st.archive, l.archive), (st.cmdline, l.cmdline)] {
            let lba = first + at / d.io.block;
            if piece.len != n || piece.hash != self.hash(d, lba, n)? {
                return Err(Error::Unsigned);
            }
        }
        Ok(st.epoch)
    }

    /// Hash `n` bytes of `d` from block `first`.
    fn hash(&self, d: &mut Installed, first: u64, n: u64) -> Result<[u8; 32], Error> {
        let mut h = Blake2s::new();
        let mut piece = vec![0u8; PIECE as usize];
        let mut done = 0;
        while done < n {
            let k = (n - done).min(MOVE);
            d.io.read(first + done / d.io.block, k.div_ceil(d.io.block))?;
            let mut at = 0;
            while at < k {
                let m = (k - at).min(PIECE);
                self.bytes(at, &mut piece[..m as usize]);
                h.update(&piece[..m as usize]);
                at += m;
            }
            done += k;
        }
        Ok(h.finish())
    }

    /// Copy `n` blocks from `from` on the boot disk to `to` on `target`.
    fn copy(&self, d: &mut Installed, from: u64, target: &mut Io, to: u64, n: u64) -> Result<(), Error> {
        let step = MOVE / d.io.block;
        let mut done = 0;
        while done < n {
            let k = (n - done).min(step);
            d.io.read(from + done, k)?;
            target.write(to + done, k)?;
            done += k;
        }
        Ok(())
    }

    fn do_install(&mut self, d: &mut Installed, disk: u32, erase: bool) -> Result<(), Error> {
        let running = self.booted.ok_or(Error::NotInstalled)?.slot;
        if disk == d.io.id {
            return Err(Error::NotBlank);
        }
        let mut t = Io::open(disk, &self.buf).ok_or(Error::NotBlank)?;
        if t.block != d.io.block {
            return Err(Error::Unlike);
        }
        let b = t.block;
        let look = (LOOKED_AT / b).min(t.blocks);
        t.read(0, look)?;
        let mut first = vec![0u8; (look * b) as usize];
        self.bytes(0, &mut first);
        if !erase && first.iter().any(|x| *x != 0) {
            return Err(Error::NotBlank);
        }
        let size = |r: (u64, u64)| r.1 - r.0 + 1;
        let layout = self.layout(d, running)?.ok_or(Error::Io)?;
        let plan = Plan::new(b, t.blocks, size(d.esp), size(d.slots[running as usize]) * b).ok_or(Error::TooSmall)?;
        if layout.total.div_ceil(b) > size(plan.slots[0]) {
            return Err(Error::TooSmall);
        }
        println!("slots: installing this system on disk {disk:#x}");
        // Whatever table it had goes first: a cut install leaves no table.
        self.zero(MOVE);
        t.write(0, (gpt::table_blocks(b as usize) + 2).min(t.blocks))?;
        let backup = gpt::table_blocks(b as usize) + 1;
        t.write(t.blocks - backup, backup)?;
        t.flush()?;
        self.copy(d, d.esp.0, &mut t, plan.esp.0, size(d.esp))?;
        self.copy(d, d.slots[running as usize].0, &mut t, plan.slots[0].0, layout.total.div_ceil(b))?;
        // An empty second slot, a state that boots the first, a data
        // partition that never held a volume.
        self.zero(MOVE);
        t.write(plan.slots[1].0, 1)?;
        t.write(plan.state.0, size(plan.state).min(MOVE / b))?;
        t.write(plan.data.0, size(plan.data).min(MOVE / b))?;
        t.read(plan.state.0, 1)?;
        self.put(slots::COPIES[0] % b, &State::FIRST.encode());
        t.write(plan.state.0 + slots::COPIES[0] / b, 1)?;
        t.flush()?;
        // The table last.
        let part = |kind: [u8; 16], (first, last): (u64, u64), name| gpt::Part { kind, id: guid(), first, last, name };
        let parts = [
            part(gpt::ESP, plan.esp, "EFI System"),
            part(slots::STATE_GUID, plan.state, "Silica boot state"),
            part(slots::SLOT_GUID, plan.slots[0], "Silica system A"),
            part(slots::SLOT_GUID, plan.slots[1], "Silica system B"),
            part(slots::DATA_GUID, plan.data, "Silica data"),
        ];
        let mut entries = vec![0u8; gpt::TABLE];
        let table: &mut [u8; gpt::TABLE] = entries.as_mut_slice().try_into().map_err(|_| Error::Io)?;
        gpt::write_entries(&parts, table);
        let id = guid();
        let tb = gpt::table_blocks(b as usize);
        let mut block = vec![0u8; b as usize];
        self.zero(MOVE);
        gpt::write_protective_mbr(&mut block, t.blocks);
        self.put(0, &block);
        gpt::write_header(&mut block, t.blocks, &id, table, false);
        self.put(b, &block);
        self.put(2 * b, table);
        t.write(0, 2 + tb)?;
        self.zero(MOVE);
        self.put(0, table);
        gpt::write_header(&mut block, t.blocks, &id, table, true);
        self.put(tb * b, &block);
        t.write(t.blocks - 1 - tb, tb + 1)?;
        t.flush()?;
        println!("slots: disk {disk:#x} is an installed disk of this system: slot 0 of epoch {} boots", d.epoch);
        Ok(())
    }
}

impl proto::Server<Handle> for Slots {
    fn status<'a>(&'a mut self) -> Result<proto::StatusReply<'a>, Error> {
        let running = self.booted.ok_or(Error::NotInstalled)?.slot;
        let mut d = self.take_disk()?;
        let mut page = Vec::new();
        let r = self.state(&mut d).map(|(s, _)| {
            for slot in 0..2u8 {
                let size = (d.slots[slot as usize].1 - d.slots[slot as usize].0 + 1) * d.io.block;
                let l = self.layout(&mut d, slot).ok().flatten();
                let epoch = l.and_then(|l| self.statement(&mut d, slot, &l).ok()).map_or(0, |s| s.epoch);
                page.push(proto::Slot { system: l.is_some(), epoch, bytes: l.map_or(0, |l| l.total), size });
            }
            s
        });
        self.disk = Some(d);
        let s = r?;
        self.page = page;
        Ok(proto::StatusReply { running, active: s.active, trial: s.trial.is_some(), tries: s.tries, slots: Array::new(&self.page) })
    }

    fn begin(&mut self, bytes: u64) -> Result<proto::BeginReply, Error> {
        self.update = None;
        let (s, copy) = self.writable()?;
        let other = self.booted.ok_or(Error::NotInstalled)?.slot ^ 1;
        let mut d = self.disk.take().ok_or(Error::NotInstalled)?;
        let size = (d.slots[other as usize].1 - d.slots[other as usize].0 + 1) * d.io.block;
        let r = if bytes > size {
            Err(Error::TooLarge)
        } else if bytes < PAGE {
            Err(Error::Invalid)
        } else {
            // An update of it on trial is taken off first; then its header
            // goes, so that it holds no system until it is committed.
            let off = State { generation: s.generation.wrapping_add(1), active: s.active, trial: None, tries: 0 };
            (if s.trial == Some(other) { self.write_state(&mut d, copy, off) } else { Ok(()) })
                .and_then(|()| {
                    self.zero(d.io.block);
                    d.io.write(d.slots[other as usize].0, 1)
                })
                .and_then(|()| d.io.flush())
        };
        self.disk = Some(d);
        r?;
        self.update = Some(Update { bytes, written: 0 });
        Ok(proto::BeginReply {})
    }

    fn write(&mut self, at: u64, frame: Handle, len: u32) -> Result<proto::WriteReply, Error> {
        let other = self.booted.ok_or(Error::NotInstalled)?.slot ^ 1;
        let u = self.update.as_ref().ok_or(Error::NotReady)?;
        let (bytes, len) = (u.bytes, u64::from(len));
        let end = at.checked_add(len).ok_or(Error::Invalid)?;
        if at != u.written || len == 0 || end > bytes || (!len.is_multiple_of(PAGE) && end != bytes) {
            return Err(Error::Invalid);
        }
        let info =
            sys::inspect_slot(grants::SPACE, frame.cap().0).ok().flatten().filter(|s| s.ty == ObjectType::Frame).ok_or(Error::Invalid)?;
        let lent = Lent::map(frame.cap(), info.bits, Rights::READ).map_err(|_| Error::Invalid)?;
        if (lent.region().len() as u64) < len {
            return Err(Error::Invalid);
        }
        let mut d = self.disk.take().ok_or(Error::NotReady)?;
        let mut piece = vec![0u8; PIECE as usize];
        let mut r = Ok(());
        let mut done = 0;
        while done < len && r.is_ok() {
            let k = (len - done).min(MOVE);
            let n = k.div_ceil(d.io.block);
            self.zero(n * d.io.block);
            let mut off = 0;
            while off < k {
                let m = (k - off).min(PIECE);
                lent.region().read_bytes((done + off) as usize, &mut piece[..m as usize]);
                self.put(off, &piece[..m as usize]);
                off += m;
            }
            r = d.io.write(d.slots[other as usize].0 + (at + done) / d.io.block, n);
            done += k;
        }
        self.disk = Some(d);
        if let Err(e) = r {
            self.update = None;
            return Err(e);
        }
        if let Some(u) = self.update.as_mut() {
            u.written = end;
        }
        Ok(proto::WriteReply {})
    }

    fn commit(&mut self) -> Result<proto::CommitReply, Error> {
        let u = self.update.take().ok_or(Error::NotReady)?;
        if u.written != u.bytes {
            self.update = Some(u);
            return Err(Error::NotReady);
        }
        let other = self.booted.ok_or(Error::NotInstalled)?.slot ^ 1;
        let (s, copy) = self.writable()?;
        let mut d = self.disk.take().ok_or(Error::NotInstalled)?;
        let r = (|| {
            d.io.flush()?;
            let l = self.layout(&mut d, other)?.ok_or(Error::Invalid)?;
            if l.cmdline.0 + l.cmdline.1 > u.bytes {
                return Err(Error::Invalid);
            }
            let epoch = self.verify_slot(&mut d, other, &l)?;
            self.write_state(&mut d, copy, s.try_other())?;
            Ok(epoch)
        })();
        if matches!(r, Err(Error::Unsigned | Error::TooOld | Error::Invalid)) {
            self.zero(d.io.block);
            let _ = d.io.write(d.slots[other as usize].0, 1).and_then(|()| d.io.flush());
        }
        self.disk = Some(d);
        let epoch = r?;
        println!("slots: an update of epoch {epoch} is in slot {other}: on trial from the next boot");
        Ok(proto::CommitReply { epoch })
    }

    fn revert(&mut self) -> Result<proto::RevertReply, Error> {
        self.update = None;
        let (s, copy) = self.writable()?;
        let other = self.booted.ok_or(Error::NotInstalled)?.slot ^ 1;
        let mut d = self.disk.take().ok_or(Error::NotInstalled)?;
        let r = (|| {
            let l = self.layout(&mut d, other)?.ok_or(Error::NotReady)?;
            let _ = self.verify_slot(&mut d, other, &l)?;
            self.write_state(&mut d, copy, s.try_other())
        })();
        self.disk = Some(d);
        r?;
        println!("slots: slot {other} is on trial from the next boot");
        Ok(proto::RevertReply {})
    }

    fn install(&mut self, disk: u32, erase: bool) -> Result<proto::InstallReply, Error> {
        self.update = None;
        let mut d = self.take_disk()?;
        let r = self.do_install(&mut d, disk, erase);
        self.disk = Some(d);
        if let Err(e) = r {
            println!("slots: disk {disk:#x} was not installed: {e:?}");
        }
        r.map(|()| proto::InstallReply {})
    }
}

impl Events for Slots {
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

    /// The system came up, or a disk gained or lost its driver (the disk
    /// booted from may be here now: `CHANGED`).
    fn signals(&mut self, signals: u64) {
        if signals & silica_rt::UP != 0 {
            self.up = true;
        }
        self.settle();
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let Ok(buf) = Memory::new(BITS) else {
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
    // Told when a disk gains or loses its driver, on the events
    // notification, so the disk booted from is found when it comes.
    if let Some(slot) = free_slot() {
        if sys::cap_derive(grants::SPACE, slot, grants::EVENTS, Rights::WRITE, CHANGED).is_ok() {
            let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
            let _ = devices.watch(manager::Class::Block, Handle::new(Cap(slot)));
        } else {
            release_slot(slot);
        }
    }
    let mut service = Slots { booted, keys, buf, disk: None, update: None, up: false, settled: false, page: Vec::new() };
    serve_events(ENDPOINT, grants::EVENTS, &mut service)
}
