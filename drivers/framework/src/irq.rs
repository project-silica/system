use crate::{Device, DeviceError, grant, granted};
use silica_rt::ipc::{free_slot, release_slot};
use silica_rt::mem::Object;
use silica_rt::mmio::Mmio;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

#[derive(Debug)]
pub struct Interrupt {
    notification: Cap,
    entry: Mmio,
    line: u32,
}

#[derive(Debug)]
pub struct Signals {
    notification: Cap,
}

impl Signals {
    pub fn new() -> Result<Signals, DeviceError> {
        if matches!(sys::inspect_slot(slots::SPACE, slots::EVENTS.0), Ok(Some(_))) {
            return Ok(Signals { notification: slots::EVENTS });
        }
        Ok(Signals { notification: Object::new(ObjectType::Notification, 0)?.cap() })
    }

    pub fn listen(&self) -> Cap {
        self.notification
    }

    pub fn wait(&self, deadline: Option<u64>) -> Option<u64> {
        sys::recv(self.listen(), deadline.map_or(Wait::Forever, Wait::Until)).ok().map(|m| m.badge)
    }

    pub fn sender(&self, bits: u64) -> Result<Cap, DeviceError> {
        let slot = free_slot().ok_or(sys::Error::NoMemory)?;
        sys::cap_derive(slots::SPACE, slot, self.notification, Rights::WRITE, bits).inspect_err(|_| release_slot(slot))?;
        Ok(Cap(slot))
    }
}

impl Interrupt {
    pub fn bind(device: &Device, index: u16) -> Result<Interrupt, DeviceError> {
        let notification = Object::new(ObjectType::Notification, 0)?;
        Interrupt::bind_to(device, index, notification.cap())
    }

    pub fn bind_to(device: &Device, index: u16, notification: Cap) -> Result<Interrupt, DeviceError> {
        let (line, entry) = device.msix_entry(index)?;
        let (address, data) = sys::irq_bind_msi(granted(grant::INTERRUPTS), line, notification, granted(grant::IDENTITY), device.id)?;
        entry.write32(12, 1);
        entry.write32(0, address as u32);
        entry.write32(4, (address >> 32) as u32);
        entry.write32(8, data as u32);
        entry.write32(12, 0);
        Ok(Interrupt { notification, entry, line })
    }

    pub fn watch(&self, frame: Cap, offset: u64, mask: u32) -> Result<(), DeviceError> {
        Ok(sys::irq_watch(granted(grant::INTERRUPTS), self.line, frame, offset, mask)?)
    }

    pub fn quiet(&self, frame: Cap, offset: u64, bits: u32) -> Result<(), DeviceError> {
        Ok(sys::irq_quiet(granted(grant::INTERRUPTS), self.line, frame, offset, bits)?)
    }

    pub fn notification(&self) -> Cap {
        self.notification
    }

    pub fn wait(&self, deadline: Option<u64>) -> bool {
        sys::recv(self.notification, deadline.map_or(Wait::Forever, Wait::Until)).is_ok()
    }

    pub fn mask(&self, masked: bool) {
        self.entry.write32(12, masked as u32);
    }
}
