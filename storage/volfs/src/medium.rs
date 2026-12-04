//! The volume's medium: a partition's bytes, through the block driver's
//! rings.
//!
//! The formats read and write bytes anywhere; the device takes whole
//! blocks. Between them lie a few chunks of 64 KiB kept in memory, read
//! whole (a directory or a table is read once, and what follows it with
//! it) and written through: a write goes to the device before it returns,
//! so the order the formats write in, which is what keeps a volume whole
//! when the medium is pulled, is the order on the device.

use silica_block::client::Disk;
use silica_block::{Op, Request};
use silica_fs::Error;
use silica_interop::Media;
use silica_rt::alloc::boxed::Box;
use silica_rt::alloc::vec;
use silica_rt::alloc::vec::Vec;
use silica_rt::mem::Memory;

const CHUNK: usize = 1 << 16;
/// The memory the driver moves data through: one chunk.
const BITS: u8 = 16;
/// Chunks kept: a quarter of a megabyte.
const KEPT: usize = 4;

pub struct Medium {
    disk: Disk,
    memory: Memory,
    /// Bytes in a block of the device, and the most blocks in a request.
    block: usize,
    most: usize,
    len: u64,
    read_only: bool,
    /// Chunks kept: which, its bytes, and when it was last used.
    chunks: Vec<(u64, Box<[u8]>, u64)>,
    used: u64,
    tag: u64,
}

impl Medium {
    pub fn new(mut disk: Disk) -> Result<Medium, Error> {
        let info = disk.info().clone();
        let block = info.block_size as usize;
        if block == 0 || !block.is_power_of_two() || block > CHUNK || info.max_blocks == 0 {
            return Err(Error::Invalid);
        }
        let len = info.blocks.checked_mul(block as u64).ok_or(Error::Invalid)?;
        let memory = Memory::new(BITS).map_err(|_| Error::NoRoom)?;
        disk.add_memory(0, &memory, true).map_err(|_| Error::Io)?;
        let most = (info.max_blocks as usize).min(CHUNK / block);
        Ok(Medium { disk, memory, block, most, len, read_only: info.read_only, chunks: Vec::new(), used: 0, tag: 0 })
    }

    /// Whether the device takes no writes.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Move `bytes` bytes (whole blocks) at byte `at` of the device from
    /// or to the driver's memory, as many requests as the driver's limit
    /// makes of it. The driver is inside the machine: when it ends the
    /// kernel says so and the disk finds its successor; nothing is timed.
    fn transfer(&mut self, op: Op, at: u64, bytes: usize) -> Result<(), Error> {
        let mut done = 0;
        while done < bytes {
            let n = (self.most * self.block).min(bytes - done);
            self.tag += 1;
            let request = Request {
                op,
                memory: 0,
                block: (at + done as u64) / self.block as u64,
                offset: done as u32,
                blocks: (n / self.block) as u32,
                tag: self.tag,
            };
            self.disk.run(&request, None).map_err(|_| Error::Io)?;
            done += n;
        }
        Ok(())
    }

    /// How much of chunk `c` lies on the device, in whole blocks.
    fn extent(&self, c: u64) -> usize {
        (self.len - c * CHUNK as u64).min(CHUNK as u64) as usize
    }

    /// The index of chunk `c` among those kept, read from the device if it
    /// was not.
    fn chunk(&mut self, c: u64) -> Result<usize, Error> {
        self.used += 1;
        if let Some(i) = self.chunks.iter().position(|(n, ..)| *n == c) {
            self.chunks[i].2 = self.used;
            return Ok(i);
        }
        let extent = self.extent(c);
        self.transfer(Op::Read, c * CHUNK as u64, extent)?;
        let i = if self.chunks.len() < KEPT {
            self.chunks.push((c, vec![0u8; CHUNK].into_boxed_slice(), 0));
            self.chunks.len() - 1
        } else {
            // The one used longest ago makes room: nothing is kept that
            // the device does not hold.
            self.chunks.iter().enumerate().min_by_key(|(_, k)| k.2).map_or(0, |(i, _)| i)
        };
        let kept = &mut self.chunks[i];
        self.memory.shared().read_bytes(0, &mut kept.1[..extent]);
        (kept.0, kept.2) = (c, self.used);
        Ok(i)
    }
}

impl Media for Medium {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&mut self, mut at: u64, out: &mut [u8]) -> Result<(), Error> {
        if at.checked_add(out.len() as u64).is_none_or(|end| end > self.len) {
            return Err(Error::Io);
        }
        let mut done = 0;
        while done < out.len() {
            let (c, from) = (at / CHUNK as u64, (at % CHUNK as u64) as usize);
            let n = (CHUNK - from).min(out.len() - done);
            let i = self.chunk(c)?;
            out[done..done + n].copy_from_slice(&self.chunks[i].1[from..from + n]);
            done += n;
            at += n as u64;
        }
        Ok(())
    }

    fn write(&mut self, mut at: u64, data: &[u8]) -> Result<(), Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if at.checked_add(data.len() as u64).is_none_or(|end| end > self.len) {
            return Err(Error::Io);
        }
        let mut done = 0;
        while done < data.len() {
            let (c, from) = (at / CHUNK as u64, (at % CHUNK as u64) as usize);
            let n = (CHUNK - from).min(data.len() - done);
            // The blocks the bytes lie in go to the device whole: what of
            // them is not being written is what the device held.
            let i = self.chunk(c)?;
            self.chunks[i].1[from..from + n].copy_from_slice(&data[done..done + n]);
            let first = from / self.block * self.block;
            let end = (from + n).div_ceil(self.block) * self.block;
            self.memory.shared().write_bytes(0, &self.chunks[i].1[first..end]);
            if let Err(e) = self.transfer(Op::Write, c * CHUNK as u64 + first as u64, end - first) {
                // What the device holds of it is not known: read again
                // when it is next asked for.
                self.chunks.swap_remove(i);
                return Err(e);
            }
            done += n;
            at += n as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.read_only {
            return Ok(());
        }
        self.tag += 1;
        // A driver that ended since the last flush may have lost writes
        // from its device's cache (`Lost`): the volume is failed, and
        // mounted again from what the device holds.
        self.disk.run(&Request { op: Op::Flush, memory: 0, block: 0, offset: 0, blocks: 0, tag: self.tag }, None).map_err(|_| Error::Io)
    }
}
