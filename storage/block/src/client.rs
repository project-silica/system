use crate::device::{self, Info};
use crate::partitions;
use crate::{Completion, Op, QUEUE, Request, Status};
use silica_queue::Refused;
use silica_queue::client::{self, Control, Opener, Queue};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Memory;
use silica_rt::sys::Cap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused(device::Error),
    Gone,
    Protocol,
    NoMemory,
    Full,
    Timeout,
    Request(Status),
}

impl From<client::Error> for Error {
    fn from(e: client::Error) -> Error {
        match e {
            client::Error::Refused(r) => Error::Refused(match r {
                Refused::Busy => device::Error::Busy,
                Refused::NotConnected => device::Error::NotConnected,
                Refused::BadMemory => device::Error::BadMemory,
                Refused::NoRoom => device::Error::NoRoom,
                Refused::InUse => device::Error::InUse,
                Refused::Outside => device::Error::Outside,
            }),
            client::Error::Gone => Error::Gone,
            client::Error::Protocol => Error::Protocol,
            client::Error::NoMemory => Error::NoMemory,
            client::Error::Full => Error::Full,
            client::Error::Timeout => Error::Timeout,
            client::Error::BadArgument => Error::Protocol,
        }
    }
}

impl From<device::Error> for client::Error {
    fn from(e: device::Error) -> client::Error {
        client::Error::Refused(match e {
            device::Error::Busy => Refused::Busy,
            device::Error::NotConnected => Refused::NotConnected,
            device::Error::BadMemory => Refused::BadMemory,
            device::Error::NoRoom => Refused::NoRoom,
            device::Error::InUse => Refused::InUse,
            device::Error::Outside => Refused::Outside,
            device::Error::NoSuchRequest | device::Error::NoSuchNamespace | device::Error::Unknown(_) => return client::Error::Protocol,
        })
    }
}

pub struct Block {
    _endpoint: Handle,
    control: device::Client<Channel, Handle>,
    info: Info,
}

impl Control for Block {
    fn open(driver: Handle) -> Result<Block, client::Error> {
        let mut control = device::Client::<Channel, Handle>::from(Channel::within(driver.cap(), silica_rt::ipc::DRIVER_CALL_LIMIT));
        let info = control.info()?.info;
        Ok(Block { _endpoint: driver, control, info })
    }

    fn connect(&mut self, rings: Handle, completions: Handle) -> Result<Handle, client::Error> {
        Ok(self.control.connect(rings, completions)?.requests)
    }

    fn add_memory(&mut self, id: u32, frame: Handle, writable: bool) -> Result<(), client::Error> {
        self.control.add_memory(id, frame, writable)?;
        Ok(())
    }

    fn remove_memory(&mut self, id: u32) -> Result<(), client::Error> {
        self.control.remove_memory(id)?;
        Ok(())
    }
}

impl Opener for partitions::Client<Channel, Handle> {
    fn open(&mut self, id: u32, gone: Handle) -> Result<Handle, client::Error> {
        match partitions::Client::open(self, id, Some(gone)) {
            Ok(r) => Ok(r.device),
            Err(silica_idl_rt::CallError::Error(partitions::Error::Gone)) => Err(client::Error::Gone),
            Err(silica_idl_rt::CallError::Error(_)) => Err(client::Error::Refused(Refused::BadMemory)),
            Err(silica_idl_rt::CallError::Transport(_)) => Err(client::Error::Gone),
        }
    }
}

pub struct Disk {
    queue: Queue<Block>,
    info: Info,
    writes: u64,
    completed: u64,
    writing: silica_rt::alloc::vec::Vec<u64>,
    durable: u64,
    flushes: silica_rt::alloc::vec::Vec<(u64, u64)>,
    connections: u32,
    lost: bool,
}

impl Disk {
    pub const QUEUE: u32 = QUEUE;
    pub const RECONNECT_NS: u64 = Queue::<Block>::RECONNECT_NS;

    pub fn open(devices: Cap, id: u32) -> Result<Disk, Error> {
        let mut queue = Queue::<Block>::open(devices, id)?;
        let info = queue.control()?.info.clone();
        Ok(Disk::over(queue, info))
    }

    pub fn open_partition(partitions: Cap, id: u32) -> Result<Disk, Error> {
        Disk::open_with(silica_rt::alloc::boxed::Box::new(partitions::Client::<Channel, Handle>::from(Channel::new(partitions))), id)
    }

    pub fn open_with(opener: silica_rt::alloc::boxed::Box<dyn silica_queue::client::Opener>, id: u32) -> Result<Disk, Error> {
        let mut queue = Queue::<Block>::open_with(opener, id)?;
        let info = queue.control()?.info.clone();
        Ok(Disk::over(queue, info))
    }

    fn over(queue: Queue<Block>, info: Info) -> Disk {
        let connections = queue.connections();
        Disk {
            queue,
            info,
            writes: 0,
            completed: 0,
            writing: silica_rt::alloc::vec::Vec::new(),
            durable: 0,
            flushes: silica_rt::alloc::vec::Vec::new(),
            connections,
            lost: false,
        }
    }

    fn seen(&mut self, mut c: Completion) -> Completion {
        let now = self.queue.connections();
        if now != self.connections {
            self.connections = now;
            self.lost |= self.info.write_cache && self.writes > self.durable;
        }
        if let Some(k) = self.writing.iter().position(|tag| *tag == c.tag) {
            self.writing.swap_remove(k);
            self.completed += 1;
        }
        if let Some(k) = self.flushes.iter().position(|(tag, _)| *tag == c.tag) {
            let (_, at) = self.flushes.swap_remove(k);
            if c.status.is_ok() {
                if self.lost {
                    self.lost = false;
                    c.status = Err(Status::Lost);
                }
                self.durable = self.durable.max(at);
            }
        }
        c
    }

    pub fn info(&self) -> &Info {
        &self.info
    }

    pub fn take_recovery(&mut self) -> Option<silica_queue::client::Recovery> {
        self.queue.take_recovery()
    }

    pub fn add_memory(&mut self, id: u32, memory: &Memory, writable: bool) -> Result<(), Error> {
        Ok(self.queue.add_memory(id, memory, writable)?)
    }

    pub fn remove_memory(&mut self, id: u32) -> Result<(), Error> {
        Ok(self.queue.remove_memory(id)?)
    }

    pub fn in_progress(&self) -> u32 {
        self.queue.in_progress()
    }

    pub fn submit(&mut self, request: &Request) -> Result<(), Error> {
        self.queue.submit(&request.encode())?;
        match request.op {
            Op::Write => {
                self.writes += 1;
                self.writing.push(request.tag);
            }
            Op::Flush => self.flushes.push((request.tag, self.completed)),
            Op::Read => {}
        }
        Ok(())
    }

    pub fn kick(&mut self) {
        self.queue.kick()
    }

    pub fn kick_wait(&mut self, deadline: Option<u64>) -> Result<Completion, Error> {
        let c = self.queue.kick_wait(deadline)?.into();
        Ok(self.seen(c))
    }

    pub fn take_ready(&mut self) -> Result<Option<Completion>, Error> {
        Ok(self.queue.take_ready()?.map(Completion::from).map(|c| self.seen(c)))
    }

    pub fn poll(&mut self) -> Result<Option<Completion>, Error> {
        Ok(self.queue.poll()?.map(Completion::from).map(|c| self.seen(c)))
    }

    pub fn wait(&mut self, deadline: Option<u64>) -> Result<Completion, Error> {
        let c = self.queue.wait(deadline)?.into();
        Ok(self.seen(c))
    }

    pub fn trace(&mut self, tag: u64) -> Result<(u64, u64, u64), Error> {
        let r = self.queue.control()?.control.trace(tag).map_err(client::Error::from)?;
        Ok((r.taken, r.started, r.done))
    }

    pub fn run(&mut self, request: &Request, deadline: Option<u64>) -> Result<(), Error> {
        self.submit(request)?;
        let c: Completion = self.queue.kick_wait(deadline)?.into();
        let c = self.seen(c);
        if c.tag != request.tag {
            return Err(Error::Protocol);
        }
        c.status.map_err(Error::Request)
    }
}
