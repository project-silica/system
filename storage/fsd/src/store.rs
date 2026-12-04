//! The volume's device: a partition, through the block driver's rings.
//!
//! Writes are queued, not waited for: each is copied into the next of the
//! buffers the driver was lent and submitted, runs of blocks that follow
//! one another as one request, and the engine carries on. `flush` waits
//! for all of them and then for the device's own flush. So a commit costs
//! the time of its slowest write and one flush, not the sum of its writes.

use silica_block::client::Disk;
use silica_block::{Op, Request, Status};
use silica_fs::{BLOCK, Disk as Device, Error};
use silica_rt::alloc::vec::Vec;
use silica_rt::mem::Memory;

/// The buffers' memory: 2 MiB, one frame the driver maps once.
const BITS: u8 = 21;
/// Buffers: one is kept for reads.
const BUFFERS: usize = (1 << BITS) / BLOCK;

pub struct Store {
    disk: Disk,
    memory: Memory,
    /// Device blocks in one of the volume's.
    ratio: u32,
    blocks: u64,
    /// Most device blocks in a request.
    most: u32,
    /// Writes since the last flush that succeeded: where each went, in
    /// the order of their buffers. Kept so that they can be sent again if
    /// the driver ends before a flush (the device's cache may then have
    /// lost them).
    written: Vec<u64>,
    /// The request being built: its first buffer, and how many.
    open: Option<(usize, u32)>,
    in_flight: u32,
    /// A write failed since the last wait for all of them.
    bad: bool,
    tag: u64,
}

impl Store {
    pub fn new(mut disk: Disk) -> Result<Store, &'static str> {
        let info = disk.info().clone();
        let size = info.block_size as usize;
        if size == 0 || !BLOCK.is_multiple_of(size) {
            return Err("the disk's blocks do not divide 4096 bytes");
        }
        let ratio = (BLOCK / size) as u32;
        if info.max_blocks < ratio {
            return Err("the disk's driver takes less than 4096 bytes a request");
        }
        let memory = Memory::new(BITS).map_err(|_| "no memory for the volume's buffers")?;
        disk.add_memory(0, &memory, true).map_err(|_| "the disk's driver takes no memory")?;
        Ok(Store {
            disk,
            memory,
            ratio,
            blocks: info.blocks / u64::from(ratio),
            most: info.max_blocks / ratio,
            written: Vec::new(),
            open: None,
            in_flight: 0,
            bad: false,
            tag: 0,
        })
    }

    /// Whether the first two blocks are zeros: a partition that never held
    /// a volume.
    pub fn blank(&mut self) -> Result<bool, Error> {
        let mut block = [0u8; BLOCK];
        for at in 0..2 {
            self.read(at, &mut block)?;
            if block.iter().any(|b| *b != 0) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn submit(&mut self, op: Op, block: u64, buffer: usize, count: u32) -> Result<(), Error> {
        // A full ring has room again when a completion is taken.
        while self.disk.in_progress() >= Disk::QUEUE {
            self.bad |= self.reap()?.is_err();
        }
        self.tag += 1;
        let request = Request {
            op,
            memory: 0,
            block: block * u64::from(self.ratio),
            offset: (buffer * BLOCK) as u32,
            blocks: count * self.ratio,
            tag: self.tag,
        };
        self.disk.submit(&request).map_err(|_| Error::Io)?;
        self.in_flight += 1;
        Ok(())
    }

    /// Wait for one completion. The driver is inside the machine: when it
    /// ends, the kernel says so and the disk finds its successor; there is
    /// nothing to time.
    fn reap(&mut self) -> Result<Result<(), Status>, Error> {
        let done = self.disk.kick_wait(None).map_err(|_| Error::Io)?;
        self.in_flight -= 1;
        Ok(done.status)
    }

    /// Wait for everything submitted; `Io` when any of it failed.
    fn drain(&mut self) -> Result<(), Error> {
        self.close()?;
        let mut failed = core::mem::take(&mut self.bad);
        while self.in_flight > 0 {
            failed |= self.reap()?.is_err();
        }
        if failed { Err(Error::Io) } else { Ok(()) }
    }

    /// Submit the request being built.
    fn close(&mut self) -> Result<(), Error> {
        if let Some((first, count)) = self.open.take() {
            self.submit(Op::Write, self.written[first], first, count)?;
        }
        Ok(())
    }

    fn flush_device(&mut self) -> Result<Result<(), Status>, Error> {
        self.submit(Op::Flush, 0, 0, 0)?;
        self.reap()
    }
}

impl Device for Store {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        // A read is not ordered against writes still under way: wait for
        // them, so it sees every write before it.
        self.drain()?;
        self.submit(Op::Read, block, BUFFERS - 1, 1)?;
        self.reap()?.map_err(|_| Error::Io)?;
        self.memory.shared().read_bytes((BUFFERS - 1) * BLOCK, out);
        Ok(())
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        if self.written.len() == BUFFERS - 1 {
            // No buffer left: a flush gives them all back, and is never
            // wrong to do early.
            self.flush()?;
        }
        let buffer = self.written.len();
        self.memory.shared().write_bytes(buffer * BLOCK, data);
        self.written.push(block);
        match self.open {
            Some((first, count)) if self.written[first] + u64::from(count) == block && count < self.most => {
                self.open = Some((first, count + 1))
            }
            _ => {
                self.close()?;
                self.open = Some((buffer, 1));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.drain()?;
        for _ in 0..3 {
            match self.flush_device()? {
                Ok(()) => {
                    self.written.clear();
                    return Ok(());
                }
                // The driver ended and the device was reset under writes
                // this flush was to make durable: they are still in their
                // buffers, and go again.
                Err(Status::Lost) => {
                    for buffer in 0..self.written.len() {
                        self.submit(Op::Write, self.written[buffer], buffer, 1)?;
                    }
                    self.drain()?;
                }
                Err(_) => return Err(Error::Io),
            }
        }
        Err(Error::Io)
    }
}
