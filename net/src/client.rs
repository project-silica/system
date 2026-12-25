use crate::device::{self, Info};
use crate::{Completion, QUEUE, Request};
use silica_queue::Refused;
use silica_queue::client::{self, Control, Queue};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Memory;
use silica_rt::sys::Cap;

pub use silica_queue::client::Error;

impl From<device::Error> for client::Error {
    fn from(e: device::Error) -> client::Error {
        client::Error::Refused(match e {
            device::Error::Busy => Refused::Busy,
            device::Error::NotConnected => Refused::NotConnected,
            device::Error::BadMemory => Refused::BadMemory,
            device::Error::NoRoom => Refused::NoRoom,
            device::Error::InUse => Refused::InUse,
            device::Error::Unknown(_) => return client::Error::Protocol,
        })
    }
}

pub struct Net {
    _endpoint: Handle,
    control: device::Client<Channel, Handle>,
}

impl Control for Net {
    fn open(driver: Handle) -> Result<Net, client::Error> {
        let control = device::Client::<Channel, Handle>::from(Channel::within(driver.cap(), silica_rt::ipc::DRIVER_CALL_LIMIT));
        Ok(Net { _endpoint: driver, control })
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

pub struct Interface {
    queue: Queue<Net>,
}

impl Interface {
    pub const QUEUE: u32 = QUEUE;

    pub fn open(devices: Cap, id: u32) -> Result<Interface, Error> {
        Ok(Interface { queue: Queue::<Net>::open(devices, id)? })
    }

    pub fn open_on(devices: Cap, id: u32, note: Cap, first: u32) -> Result<Interface, Error> {
        Ok(Interface { queue: Queue::<Net>::open_on(devices, id, note, first)? })
    }

    pub fn retry_at(&self) -> Option<u64> {
        self.queue.retry_at()
    }

    pub fn provider_changed(&mut self) {
        self.queue.provider_changed()
    }

    pub fn signalled(&mut self, bits: u64) {
        self.queue.signalled(bits)
    }

    pub fn sleep(&mut self) -> bool {
        self.queue.sleep()
    }

    pub fn info(&mut self) -> Result<Info, Error> {
        Ok(self.queue.control()?.control.info()?.info)
    }

    pub fn add_memory(&mut self, id: u32, memory: &Memory, writable: bool) -> Result<(), Error> {
        self.queue.add_memory(id, memory, writable)
    }

    pub fn remove_memory(&mut self, id: u32) -> Result<(), Error> {
        self.queue.remove_memory(id)
    }

    pub fn away(&self) -> bool {
        self.queue.away()
    }

    pub fn in_progress(&self) -> u32 {
        self.queue.in_progress()
    }

    pub fn submit(&mut self, request: &Request) -> Result<(), Error> {
        self.queue.submit(&request.encode())
    }

    pub fn kick(&mut self) {
        self.queue.kick()
    }

    pub fn kick_wait(&mut self, deadline: Option<u64>) -> Result<Completion, Error> {
        Ok(self.queue.kick_wait(deadline)?.into())
    }

    pub fn take_ready(&mut self) -> Result<Option<Completion>, Error> {
        Ok(self.queue.take_ready()?.map(Completion::from))
    }

    pub fn poll(&mut self) -> Result<Option<Completion>, Error> {
        Ok(self.queue.poll()?.map(Completion::from))
    }

    pub fn wait(&mut self, deadline: Option<u64>) -> Result<Completion, Error> {
        Ok(self.queue.wait(deadline)?.into())
    }

    pub fn take_recovery(&mut self) -> Option<silica_queue::client::Recovery> {
        self.queue.take_recovery()
    }
}
