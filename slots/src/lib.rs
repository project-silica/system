#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use silica_crypto::blake2s::Blake2s;
use silica_formats::slots::{self, Booted, Layout, Plan, State};
use silica_formats::{bootsig, gpt};
use silica_protocols::system::slots::{self as proto, Error};

pub const MOVE: u64 = 1 << 20;
const PIECE: u64 = 64 << 10;
const LOOKED_AT: u64 = 64 << 10;
const PAGE: u64 = 4096;

pub trait Disk {
    fn id(&self) -> u32;
    fn block(&self) -> u64;
    fn blocks(&self) -> u64;
    fn read(&mut self, lba: u64, n: u64) -> Result<(), Error>;
    fn write(&mut self, lba: u64, n: u64) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
}

pub trait Machine {
    type Disk: Disk;
    fn disks(&self) -> Vec<u32>;
    fn open(&self, id: u32) -> Option<Self::Disk>;
    fn get(&self, at: u64, out: &mut [u8]);
    fn put(&self, at: u64, bytes: &[u8]);
    fn random(&self, out: &mut [u8]);
    fn say(&self, line: core::fmt::Arguments<'_>);
}

struct Installed<D> {
    io: D,
    esp: (u64, u64),
    state: (u64, u64),
    slots: [(u64, u64); 2],
    epoch: u64,
}

struct Update {
    bytes: u64,
    written: u64,
}

pub struct Status {
    pub running: u8,
    pub state: State,
    pub slots: [proto::Slot; 2],
}

pub struct Slots<M: Machine> {
    machine: M,
    booted: Option<Booted>,
    keys: Option<[u8; bootsig::KEYS]>,
    disk: Option<Installed<M::Disk>>,
    update: Option<Update>,
    settled: bool,
    #[cfg(feature = "harness")]
    pub never_up: bool,
}

impl<M: Machine> Slots<M> {
    pub fn new(machine: M, booted: Option<Booted>, keys: Option<[u8; bootsig::KEYS]>) -> Self {
        Self {
            machine,
            booted,
            keys,
            disk: None,
            update: None,
            settled: false,
            #[cfg(feature = "harness")]
            never_up: false,
        }
    }

    fn guid(&self) -> [u8; 16] {
        let mut g = [0u8; 16];
        self.machine.random(&mut g);
        g[7] = g[7] & 0x0f | 0x40;
        g[8] = g[8] & 0x3f | 0x80;
        g
    }

    fn bytes(&self, at: u64, out: &mut [u8]) {
        self.machine.get(at, out);
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        self.machine.put(at, bytes);
    }

    fn zero(&self, n: u64) {
        let z = [0u8; 512];
        for at in (0..n).step_by(z.len()) {
            self.put(at, &z[..(n - at).min(512) as usize]);
        }
    }

    fn take_disk(&mut self) -> Result<Installed<M::Disk>, Error> {
        match self.disk.take() {
            Some(d) => Ok(d),
            None => self.find(),
        }
    }

    fn find(&mut self) -> Result<Installed<M::Disk>, Error> {
        let booted = self.booted.ok_or(Error::NotInstalled)?;
        let mut found = None;
        for id in self.machine.disks() {
            let Some(mut io) = self.machine.open(id) else { continue };
            if io.read(1, 1).is_err() {
                continue;
            }
            let mut b = vec![0u8; io.block() as usize];
            self.bytes(0, &mut b);
            if !matches!(gpt::header_at(&b, io.blocks(), 1, gpt::crc32_update), Ok(Some(h)) if h.disk == booted.disk) {
                continue;
            }
            if found.is_some() {
                self.machine
                    .say(format_args!("ERROR: slots: two disks carry the GUID of the disk the system booted from; neither is written"));
                return Err(Error::NotInstalled);
            }
            found = Some(io);
        }
        let mut io = found.ok_or(Error::NotInstalled)?;
        io.read(1, 1)?;
        let mut b = vec![0u8; io.block() as usize];
        self.bytes(0, &mut b);
        let h = gpt::header_at(&b, io.blocks(), 1, gpt::crc32_update).ok().flatten().ok_or(Error::Io)?;
        let len = h.entries_len() as u64;
        if len > MOVE {
            return Err(Error::Io);
        }
        io.read(h.entries_at, len.div_ceil(io.block()))?;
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
            self.machine.say(format_args!("ERROR: slots: the disk the system booted from has no boot state and two slots"));
            return Err(Error::NotInstalled);
        };
        let mut disk = Installed { io, esp, state, slots: slot, epoch: 0 };
        disk.epoch = self.epoch_of(&mut disk, booted.slot).ok_or(Error::Io)?;
        self.machine.say(format_args!("slots: slot {} of disk {:#x} runs, of epoch {}", booted.slot, disk.io.id(), disk.epoch));
        Ok(disk)
    }

    fn layout(&self, d: &mut Installed<M::Disk>, slot: u8) -> Result<Option<Layout>, Error> {
        d.io.read(d.slots[slot as usize].0, 1)?;
        let mut h = [0u8; slots::HEADER];
        self.bytes(0, &mut h);
        Ok(Layout::parse(&h))
    }

    fn statement(&self, d: &mut Installed<M::Disk>, slot: u8, l: &Layout) -> Result<bootsig::Statement, Error> {
        let keys = self.keys.as_ref().ok_or(Error::Unsigned)?;
        let (at, n) = l.signature;
        let first = d.slots[slot as usize].0 + at / d.io.block();
        d.io.read(first, n.div_ceil(d.io.block()))?;
        let mut sig = vec![0u8; n as usize];
        self.bytes(0, &mut sig);
        bootsig::statement(keys, &sig).map_err(|_| Error::Unsigned)
    }

    fn epoch_of(&self, d: &mut Installed<M::Disk>, slot: u8) -> Option<u64> {
        let l = self.layout(d, slot).ok()??;
        self.statement(d, slot, &l).ok().map(|s| s.epoch)
    }

    fn state(&self, d: &mut Installed<M::Disk>) -> Result<(State, usize), Error> {
        let mut copies = [None; 2];
        for (i, at) in slots::COPIES.iter().enumerate() {
            d.io.read(d.state.0 + at / d.io.block(), 1)?;
            let mut c = [0u8; slots::STATE];
            self.bytes(at % d.io.block(), &mut c);
            copies[i] = State::decode(&c);
        }
        let (s, copy) = State::pick(copies);
        Ok((s.unwrap_or(State::FIRST), copy))
    }

    fn write_state(&self, d: &mut Installed<M::Disk>, copy: usize, s: State) -> Result<(), Error> {
        let at = slots::COPIES[copy];
        let lba = d.state.0 + at / d.io.block();
        d.io.read(lba, 1)?;
        self.put(at % d.io.block(), &s.encode());
        d.io.write(lba, 1)?;
        d.io.flush()
    }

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

    pub fn settle(&mut self) {
        if self.settled {
            return;
        }
        let Some(booted) = self.booted else {
            self.settled = true;
            return;
        };
        let Some(mut d) = self.take_disk().ok() else { return };
        if !booted.trial {
            self.disk = Some(d);
            self.machine.say(format_args!("slots: the system came up on slot {}", booted.slot));
            self.settled = true;
            return;
        }
        #[cfg(feature = "harness")]
        if self.never_up {
            self.disk = Some(d);
            self.machine.say(format_args!("slots: the system came up; its trial is not ended (never_up)"));
            self.settled = true;
            return;
        }
        let done = self.state(&mut d).and_then(|(s, copy)| match s.healthy() {
            Some(h) if s.trial == Some(booted.slot) => self.write_state(&mut d, copy, h).map(|()| true),
            _ => Ok(false),
        });
        self.disk = Some(d);
        match done {
            Ok(true) => self.machine.say(format_args!("slots: the system came up: slot {} is the system from now on", booted.slot)),
            Ok(false) => {
                self.machine.say(format_args!("slots: the system came up; the boot state no longer has slot {} on trial", booted.slot))
            }
            Err(_) => {
                self.machine.say(format_args!("ERROR: slots: the boot state cannot be written: the trial goes on"));
                return;
            }
        }
        self.settled = true;
    }

    fn verify_slot(&self, d: &mut Installed<M::Disk>, slot: u8, l: &Layout) -> Result<u64, Error> {
        let size = (d.slots[slot as usize].1 - d.slots[slot as usize].0 + 1) * d.io.block();
        if l.total > size || l.cmdline.0 + l.cmdline.1 > size {
            return Err(Error::Invalid);
        }
        let st = self.statement(d, slot, l)?;
        if st.epoch < d.epoch {
            return Err(Error::TooOld);
        }
        let first = d.slots[slot as usize].0;
        for (piece, (at, n)) in [(st.kernel, l.kernel), (st.archive, l.archive), (st.cmdline, l.cmdline)] {
            let lba = first + at / d.io.block();
            if piece.len != n || piece.hash != self.hash(d, lba, n)? {
                return Err(Error::Unsigned);
            }
        }
        Ok(st.epoch)
    }

    fn hash(&self, d: &mut Installed<M::Disk>, first: u64, n: u64) -> Result<[u8; 32], Error> {
        let mut h = Blake2s::new();
        let mut piece = vec![0u8; PIECE as usize];
        let mut done = 0;
        while done < n {
            let k = (n - done).min(MOVE);
            d.io.read(first + done / d.io.block(), k.div_ceil(d.io.block()))?;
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

    fn copy(&self, d: &mut Installed<M::Disk>, from: u64, target: &mut M::Disk, to: u64, n: u64) -> Result<(), Error> {
        let step = MOVE / d.io.block();
        let mut done = 0;
        while done < n {
            let k = (n - done).min(step);
            d.io.read(from + done, k)?;
            target.write(to + done, k)?;
            done += k;
        }
        Ok(())
    }

    fn do_install(&mut self, d: &mut Installed<M::Disk>, disk: u32, erase: bool) -> Result<(), Error> {
        let running = self.booted.ok_or(Error::NotInstalled)?.slot;
        if disk == d.io.id() {
            return Err(Error::NotBlank);
        }
        let mut t = self.machine.open(disk).ok_or(Error::NotBlank)?;
        if t.block() != d.io.block() {
            return Err(Error::Unlike);
        }
        let b = t.block();
        let look = (LOOKED_AT / b).min(t.blocks());
        t.read(0, look)?;
        let mut first = vec![0u8; (look * b) as usize];
        self.bytes(0, &mut first);
        if !erase && first.iter().any(|x| *x != 0) {
            return Err(Error::NotBlank);
        }
        let size = |r: (u64, u64)| r.1 - r.0 + 1;
        let layout = self.layout(d, running)?.ok_or(Error::Io)?;
        let plan = Plan::new(b, t.blocks(), size(d.esp), size(d.slots[running as usize]) * b).ok_or(Error::TooSmall)?;
        if layout.total.div_ceil(b) > size(plan.slots[0]) {
            return Err(Error::TooSmall);
        }
        self.machine.say(format_args!("slots: installing this system on disk {disk:#x}"));
        self.zero(MOVE);
        t.write(0, (gpt::table_blocks(b as usize) + 2).min(t.blocks()))?;
        let backup = gpt::table_blocks(b as usize) + 1;
        t.write(t.blocks() - backup, backup)?;
        t.flush()?;
        self.copy(d, d.esp.0, &mut t, plan.esp.0, size(d.esp))?;
        self.copy(d, d.slots[running as usize].0, &mut t, plan.slots[0].0, layout.total.div_ceil(b))?;
        self.zero(MOVE);
        t.write(plan.slots[1].0, 1)?;
        t.write(plan.state.0, size(plan.state).min(MOVE / b))?;
        t.write(plan.data.0, size(plan.data).min(MOVE / b))?;
        t.read(plan.state.0, 1)?;
        self.put(slots::COPIES[0] % b, &State::FIRST.encode());
        t.write(plan.state.0 + slots::COPIES[0] / b, 1)?;
        t.flush()?;
        let part = |kind: [u8; 16], (first, last): (u64, u64), name| gpt::Part { kind, id: self.guid(), first, last, name };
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
        let id = self.guid();
        let tb = gpt::table_blocks(b as usize);
        let mut block = vec![0u8; b as usize];
        self.zero(MOVE);
        gpt::write_protective_mbr(&mut block, t.blocks());
        self.put(0, &block);
        gpt::write_header(&mut block, t.blocks(), &id, table, false);
        self.put(b, &block);
        self.put(2 * b, table);
        t.write(0, 2 + tb)?;
        self.zero(MOVE);
        self.put(0, table);
        gpt::write_header(&mut block, t.blocks(), &id, table, true);
        self.put(tb * b, &block);
        t.write(t.blocks() - 1 - tb, tb + 1)?;
        t.flush()?;
        self.machine.say(format_args!("slots: disk {disk:#x} is an installed disk of this system: slot 0 of epoch {} boots", d.epoch));
        Ok(())
    }

    pub fn status(&mut self) -> Result<Status, Error> {
        let running = self.booted.ok_or(Error::NotInstalled)?.slot;
        let mut d = self.take_disk()?;
        let r = self.state(&mut d).map(|(state, _)| {
            let slots = [0u8, 1].map(|slot| {
                let size = (d.slots[slot as usize].1 - d.slots[slot as usize].0 + 1) * d.io.block();
                let l = self.layout(&mut d, slot).ok().flatten();
                let epoch = l.and_then(|l| self.statement(&mut d, slot, &l).ok()).map_or(0, |s| s.epoch);
                proto::Slot { system: l.is_some(), epoch, bytes: l.map_or(0, |l| l.total), size }
            });
            Status { running, state, slots }
        });
        self.disk = Some(d);
        r
    }

    pub fn begin(&mut self, bytes: u64) -> Result<(), Error> {
        self.update = None;
        let (s, copy) = self.writable()?;
        let other = self.booted.ok_or(Error::NotInstalled)?.slot ^ 1;
        let mut d = self.disk.take().ok_or(Error::NotInstalled)?;
        let size = (d.slots[other as usize].1 - d.slots[other as usize].0 + 1) * d.io.block();
        let r = if bytes > size {
            Err(Error::TooLarge)
        } else if bytes < PAGE {
            Err(Error::Invalid)
        } else {
            let off = State { generation: s.generation.wrapping_add(1), active: s.active, trial: None, tries: 0 };
            (if s.trial == Some(other) { self.write_state(&mut d, copy, off) } else { Ok(()) })
                .and_then(|()| {
                    self.zero(d.io.block());
                    d.io.write(d.slots[other as usize].0, 1)
                })
                .and_then(|()| d.io.flush())
        };
        self.disk = Some(d);
        r?;
        self.update = Some(Update { bytes, written: 0 });
        Ok(())
    }

    pub fn write<F: Fn(u64, &mut [u8])>(&mut self, at: u64, len: u64, source: impl FnOnce() -> Result<F, Error>) -> Result<(), Error> {
        let other = self.booted.ok_or(Error::NotInstalled)?.slot ^ 1;
        let u = self.update.as_ref().ok_or(Error::NotReady)?;
        let bytes = u.bytes;
        let end = at.checked_add(len).ok_or(Error::Invalid)?;
        if at != u.written || len == 0 || end > bytes || (!len.is_multiple_of(PAGE) && end != bytes) {
            return Err(Error::Invalid);
        }
        let source = source()?;
        let mut d = self.disk.take().ok_or(Error::NotReady)?;
        let mut piece = vec![0u8; PIECE as usize];
        let mut r = Ok(());
        let mut done = 0;
        while done < len && r.is_ok() {
            let k = (len - done).min(MOVE);
            let n = k.div_ceil(d.io.block());
            self.zero(n * d.io.block());
            let mut off = 0;
            while off < k {
                let m = (k - off).min(PIECE);
                source(done + off, &mut piece[..m as usize]);
                self.put(off, &piece[..m as usize]);
                off += m;
            }
            r = d.io.write(d.slots[other as usize].0 + (at + done) / d.io.block(), n);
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
        Ok(())
    }

    pub fn commit(&mut self) -> Result<u64, Error> {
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
            self.zero(d.io.block());
            let _ = d.io.write(d.slots[other as usize].0, 1).and_then(|()| d.io.flush());
        }
        self.disk = Some(d);
        let epoch = r?;
        self.machine.say(format_args!("slots: an update of epoch {epoch} is in slot {other}: on trial from the next boot"));
        Ok(epoch)
    }

    pub fn revert(&mut self) -> Result<(), Error> {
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
        self.machine.say(format_args!("slots: slot {other} is on trial from the next boot"));
        Ok(())
    }

    pub fn install(&mut self, disk: u32, erase: bool) -> Result<(), Error> {
        self.update = None;
        let mut d = self.take_disk()?;
        let r = self.do_install(&mut d, disk, erase);
        self.disk = Some(d);
        if let Err(e) = r {
            self.machine.say(format_args!("slots: disk {disk:#x} was not installed: {e:?}"));
        }
        r
    }
}

#[cfg(test)]
mod tests;
