use alloc::boxed::Box;
use alloc::vec::Vec;
use silica_block::{Completion, Op, Request, Status};
use silica_fs::{BLOCK, Disk, Error, FETCH_MOST};

pub const BUFFERS: usize = 512;
pub const READS: usize = FETCH_MOST as usize;
pub const WRITTEN: u32 = 0;
pub const READ: u32 = 1;

pub trait Drive {
    const QUEUE: u32;
    fn block_size(&self) -> u32;
    fn blocks(&self) -> u64;
    fn max_blocks(&self) -> u32;
    fn put(&mut self, buffer: usize, data: &[u8; BLOCK]);
    fn get(&self, buffer: usize, out: &mut [u8; BLOCK]);
    fn in_progress(&self) -> u32;
    fn submit(&mut self, request: &Request) -> Result<(), Error>;
    fn wait(&mut self) -> Result<Completion, Error>;
}

pub struct Store<D> {
    disk: D,
    ratio: u32,
    blocks: u64,
    most: u32,
    written: Vec<u64>,
    open: Option<(usize, u32)>,
    in_flight: u32,
    refused: bool,
    lost_a_write: bool,
    tag: u64,
}

impl<D: Drive> Store<D> {
    pub fn new(disk: D) -> Result<Self, &'static str> {
        let size = disk.block_size() as usize;
        if size == 0 || !BLOCK.is_multiple_of(size) {
            return Err("the disk's blocks do not divide 4096 bytes");
        }
        let ratio = (BLOCK / size) as u32;
        if disk.max_blocks() < ratio {
            return Err("the disk's driver takes less than 4096 bytes a request");
        }
        Ok(Store {
            blocks: disk.blocks() / u64::from(ratio),
            most: disk.max_blocks() / ratio,
            disk,
            ratio,
            written: Vec::new(),
            open: None,
            in_flight: 0,
            refused: false,
            lost_a_write: false,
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
        while self.disk.in_progress() >= D::QUEUE {
            self.refused |= self.reap()?.is_err();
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
        self.disk.submit(&request)?;
        self.in_flight += 1;
        Ok(())
    }

    fn reap(&mut self) -> Result<Result<(), Status>, Error> {
        let done = self.disk.wait()?;
        self.in_flight -= 1;
        Ok(done.status)
    }

    fn settle(&mut self) -> Result<(), Error> {
        while self.in_flight > 0 {
            self.refused |= self.reap()?.is_err();
        }
        if core::mem::take(&mut self.refused) { Err(Error::Io) } else { Ok(()) }
    }

    fn finish_writes(&mut self) {
        self.lost_a_write |= self.close().and_then(|()| self.settle()).is_err();
    }

    fn fetch(&mut self, blocks: &[u64]) -> Result<(), Error> {
        self.finish_writes();
        let mut at = 0;
        while at < blocks.len() {
            let rest = blocks[at..].iter().zip(blocks[at]..);
            let count = rest.take(self.most as usize).take_while(|(b, next)| *b == next).count();
            self.submit(Op::Read, blocks[at], at, count as u32)?;
            at += count;
        }
        self.settle()
    }

    fn close(&mut self) -> Result<(), Error> {
        if let Some((first, count)) = self.open.take() {
            let r = self.submit(Op::Write, self.written[first], first, count);
            self.lost_a_write |= r.is_err();
            return r;
        }
        Ok(())
    }

    fn keep(&mut self) -> Result<(), Error> {
        for _ in 0..3 {
            self.finish_writes();
            if self.lost_a_write {
                return Err(Error::Io);
            }
            match self.flush_device()? {
                Ok(()) => {
                    self.written.clear();
                    return Ok(());
                }
                Err(Status::Lost) => {
                    for buffer in 0..self.written.len() {
                        self.submit(Op::Write, self.written[buffer], buffer, 1)?;
                    }
                }
                Err(_) => return Err(Error::Io),
            }
        }
        Err(Error::Io)
    }

    fn flush_device(&mut self) -> Result<Result<(), Status>, Error> {
        self.submit(Op::Flush, 0, 0, 0)?;
        self.reap()
    }
}

impl<D: Drive> Disk for Store<D> {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        self.fetch(&[block])?;
        self.disk.get(0, out);
        Ok(())
    }

    fn read_many(&mut self, blocks: &[u64], out: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        for (blocks, out) in blocks.chunks(READS).zip(out.chunks_mut(READS)) {
            self.fetch(blocks)?;
            for (i, out) in out.iter_mut().enumerate() {
                self.disk.get(i, out);
            }
        }
        Ok(())
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        if self.written.len() == BUFFERS {
            self.flush()?;
        }
        let buffer = self.written.len();
        self.disk.put(buffer, data);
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
        let r = self.keep();
        self.lost_a_write |= r.is_err();
        r
    }
}

#[cfg(test)]
mod tests;
