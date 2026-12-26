use fsd::store::{BUFFERS, Drive, READ, READS, WRITTEN};
use silica_block::client::Disk;
use silica_block::{Completion, Request};
use silica_fs::{BLOCK, Error};
use silica_rt::mem::Memory;

const BITS: u8 = (BUFFERS * BLOCK).trailing_zeros() as u8;
const READ_BITS: u8 = (READS * BLOCK).trailing_zeros() as u8;

pub struct Real {
    disk: Disk,
    memory: Memory,
    reads: Memory,
}

impl Real {
    pub fn new(mut disk: Disk) -> Result<Real, &'static str> {
        let memory = Memory::new(BITS).map_err(|_| "no memory for the volume's buffers")?;
        let reads = Memory::new(READ_BITS).map_err(|_| "no memory for what is read from the volume")?;
        disk.add_memory(READ, &reads, true).map_err(|_| "the disk's driver takes no memory")?;
        disk.add_memory(WRITTEN, &memory, true).map_err(|_| "the disk's driver takes no memory")?;
        Ok(Real { disk, memory, reads })
    }
}

impl Drive for Real {
    const QUEUE: u32 = Disk::QUEUE;

    fn block_size(&self) -> u32 {
        self.disk.info().block_size
    }

    fn blocks(&self) -> u64 {
        self.disk.info().blocks
    }

    fn max_blocks(&self) -> u32 {
        self.disk.info().max_blocks
    }

    fn put(&mut self, buffer: usize, data: &[u8; BLOCK]) {
        self.memory.shared().write_bytes(buffer * BLOCK, data);
    }

    fn get(&self, buffer: usize, out: &mut [u8; BLOCK]) {
        self.reads.shared().read_bytes(buffer * BLOCK, out);
    }

    fn in_progress(&self) -> u32 {
        self.disk.in_progress()
    }

    fn submit(&mut self, request: &Request) -> Result<(), Error> {
        self.disk.submit(request).map_err(|_| Error::Io)
    }

    fn wait(&mut self) -> Result<Completion, Error> {
        self.disk.kick_wait(None).map_err(|_| Error::Io)
    }
}
