use silica_block::client::Disk;
use silica_block::{Op, Request, Status};
use silica_fs::{BLOCK, Disk as Device, Error, FETCH_MOST};
use silica_rt::alloc::boxed::Box;
use silica_rt::alloc::vec::Vec;
use silica_rt::mem::Memory;

const BITS: u8 = 21;
const BUFFERS: usize = (1 << BITS) / BLOCK;
const READS: usize = FETCH_MOST as usize;
const READ_BITS: u8 = (READS * BLOCK).trailing_zeros() as u8;
const WRITTEN: u32 = 0;
const READ: u32 = 1;

pub struct Store {
    disk: Disk,
    memory: Memory,
    reads: Memory,
    ratio: u32,
    blocks: u64,
    most: u32,
    written: Vec<u64>,
    open: Option<(usize, u32)>,
    in_flight: u32,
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
        let reads = Memory::new(READ_BITS).map_err(|_| "no memory for what is read from the volume")?;
        disk.add_memory(READ, &reads, true).map_err(|_| "the disk's driver takes no memory")?;
        disk.add_memory(WRITTEN, &memory, true).map_err(|_| "the disk's driver takes no memory")?;
        Ok(Store {
            disk,
            memory,
            reads,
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
        while self.disk.in_progress() >= Disk::QUEUE {
            self.bad |= self.reap()?.is_err();
        }
        self.tag += 1;
        let request = Request {
            op,
            memory: if op == Op::Read { READ } else { WRITTEN },
            block: block * u64::from(self.ratio),
            offset: (buffer * BLOCK) as u32,
            blocks: count * self.ratio,
            tag: self.tag,
        };
        self.disk.submit(&request).map_err(|_| Error::Io)?;
        self.in_flight += 1;
        Ok(())
    }

    fn reap(&mut self) -> Result<Result<(), Status>, Error> {
        let done = self.disk.kick_wait(None).map_err(|_| Error::Io)?;
        self.in_flight -= 1;
        Ok(done.status)
    }

    fn drain(&mut self) -> Result<(), Error> {
        self.close()?;
        let mut failed = core::mem::take(&mut self.bad);
        while self.in_flight > 0 {
            failed |= self.reap()?.is_err();
        }
        if failed { Err(Error::Io) } else { Ok(()) }
    }

    fn fetch(&mut self, blocks: &[u64]) -> Result<(), Error> {
        self.drain()?;
        let mut at = 0;
        while at < blocks.len() {
            let rest = blocks[at..].iter().zip(blocks[at]..);
            let count = rest.take(self.most as usize).take_while(|(b, next)| *b == next).count();
            self.submit(Op::Read, blocks[at], at, count as u32)?;
            at += count;
        }
        self.drain()
    }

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
        self.fetch(&[block])?;
        self.reads.shared().read_bytes(0, out);
        Ok(())
    }

    fn read_many(&mut self, blocks: &[u64], out: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        for (blocks, out) in blocks.chunks(READS).zip(out.chunks_mut(READS)) {
            self.fetch(blocks)?;
            for (i, out) in out.iter_mut().enumerate() {
                self.reads.shared().read_bytes(i * BLOCK, &mut out[..]);
            }
        }
        Ok(())
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        if self.written.len() == BUFFERS {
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
