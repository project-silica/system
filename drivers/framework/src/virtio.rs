use crate::dma::{self, Dma};
#[cfg(feature = "harness")]
use crate::inject::{self, Fault};
use crate::pci::CAP_VENDOR;
use crate::{Device, DeviceError};
use silica_rt::alloc::vec::Vec;
use silica_rt::mmio::Mmio;
use silica_rt::sys::Cap;

pub const F_VERSION_1: u64 = 1 << 32;
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;
pub const F_RING_EVENT_IDX: u64 = 1 << 29;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_NEEDS_RESET: u8 = 64;
const STATUS_FAILED: u8 = 128;

const DEVICE_FEATURE_SELECT: usize = 0x00;
const DEVICE_FEATURE: usize = 0x04;
const DRIVER_FEATURE_SELECT: usize = 0x08;
const DRIVER_FEATURE: usize = 0x0C;
const CONFIG_VECTOR: usize = 0x10;
const NUM_QUEUES: usize = 0x12;
const DEVICE_STATUS: usize = 0x14;
const CONFIG_GENERATION: usize = 0x15;
pub const CONFIG_READS: u32 = 64;
#[cfg(feature = "harness")]
static CHURN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "harness")]
static TURNS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(1);
const QUEUE_SELECT: usize = 0x16;
const QUEUE_SIZE: usize = 0x18;
const QUEUE_VECTOR: usize = 0x1A;
const QUEUE_ENABLE: usize = 0x1C;
const QUEUE_NOTIFY_OFF: usize = 0x1E;
const QUEUE_DESC: usize = 0x20;
const QUEUE_DRIVER: usize = 0x28;
const QUEUE_DEVICE: usize = 0x30;
const NO_VECTOR: u16 = 0xFFFF;

const RESET_NS: u64 = 1_000_000_000;

#[derive(Debug)]
pub struct Transport {
    common: Mmio,
    notify: Mmio,
    notify_multiplier: u32,
    device: Option<Mmio>,
    event_idx: core::cell::Cell<bool>,
}

impl Transport {
    pub fn new(device: &Device) -> Result<Transport, DeviceError> {
        let config = device.config();
        let reg = config.registers();
        let (mut common, mut notify, mut specific, mut multiplier) = (None, None, None, 0);
        for (id, at) in config.capabilities() {
            if id != CAP_VENDOR || reg.read8(at + 2) < 16 || at + 16 > reg.len() {
                continue;
            }
            let (kind, bar) = (reg.read8(at + 3), reg.read8(at + 4) as usize);
            let (offset, length) = (reg.read32(at + 8) as usize, reg.read32(at + 12) as usize);
            if offset % if kind == 2 { 2 } else { 4 } != 0 {
                continue;
            }
            let Some(part) = device.bar(bar).and_then(|b| b.part(offset, length)) else { continue };
            match kind {
                1 if common.is_none() && length >= 0x38 => common = Some(part),
                2 if notify.is_none() && reg.read8(at + 2) >= 20 && at + 20 <= reg.len() => {
                    multiplier = reg.read32(at + 16);
                    notify = Some(part);
                }
                4 if specific.is_none() => specific = Some(part),
                _ => {}
            }
        }
        Ok(Transport {
            common: common.ok_or(DeviceError::Missing("the virtio common configuration (a virtio 1.0 device)"))?,
            notify: notify.ok_or(DeviceError::Missing("the virtio notification structure"))?,
            notify_multiplier: multiplier,
            device: specific,
            event_idx: core::cell::Cell::new(false),
        })
    }

    pub fn device_config(&self) -> Option<Mmio> {
        self.device
    }

    pub fn read_config<T>(&self, mut read: impl FnMut() -> T) -> Result<T, DeviceError> {
        for _ in 0..CONFIG_READS {
            let before = self.config_generation();
            let fields = read();
            if self.config_generation() == before {
                return Ok(fields);
            }
        }
        Err(DeviceError::Protocol("the configuration changes on every read"))
    }

    pub fn config_generation(&self) -> u8 {
        let generation = self.common.read8(CONFIG_GENERATION);
        #[cfg(feature = "harness")]
        if CHURN.load(core::sync::atomic::Ordering::Relaxed)
            || (inject::planned() == Some(Fault::Generation)
                && inject::due() == Some(Fault::Generation)
                && inject::pending(Fault::Generation))
        {
            CHURN.store(true, core::sync::atomic::Ordering::Relaxed);
            return generation.wrapping_add(TURNS.fetch_add(1, core::sync::atomic::Ordering::Relaxed));
        }
        generation
    }

    pub fn needs_reset(&self) -> bool {
        self.status() & STATUS_NEEDS_RESET != 0
    }

    pub fn config_vector(device: &Device, queues: u16) -> u16 {
        let vectors = device.config().msix().map_or(0, |m| m.vectors);
        let granted = device.lines.end.saturating_sub(device.lines.start);
        config_vector_for(vectors, granted, queues)
    }

    pub fn status(&self) -> u8 {
        self.common.read8(DEVICE_STATUS)
    }

    pub fn reset(&self) -> Result<(), DeviceError> {
        self.common.write8(DEVICE_STATUS, 0);
        crate::settle(RESET_NS, "the device did not finish its reset", || Ok(self.status() == 0))
    }

    pub fn negotiate(&self, dma: &Dma, wanted: u64, required: u64) -> Result<u64, DeviceError> {
        self.reset()?;
        self.common.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE);
        self.common.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        let mut offered = 0u64;
        for half in 0..2 {
            self.common.write32(DEVICE_FEATURE_SELECT, half);
            offered |= (self.common.read32(DEVICE_FEATURE) as u64) << (32 * half);
        }
        let required = required | F_VERSION_1 | if dma.confined() { F_ACCESS_PLATFORM } else { 0 };
        if offered & required != required {
            self.fail();
            return Err(DeviceError::Missing(if offered & F_VERSION_1 == 0 {
                "virtio 1.0"
            } else if offered & F_ACCESS_PLATFORM == 0 && dma.confined() {
                "VIRTIO_F_ACCESS_PLATFORM: this device would bypass the IOMMU"
            } else {
                "a feature the driver requires"
            }));
        }
        let agreed = offered & (wanted | required | F_ACCESS_PLATFORM);
        self.event_idx.set(agreed & F_RING_EVENT_IDX != 0);
        for half in 0..2 {
            self.common.write32(DRIVER_FEATURE_SELECT, half);
            self.common.write32(DRIVER_FEATURE, (agreed >> (32 * half)) as u32);
        }
        self.common.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK);
        if self.status() & STATUS_FEATURES_OK == 0 {
            self.fail();
            return Err(DeviceError::Protocol("the device refused the features it offered"));
        }
        Ok(agreed)
    }

    pub fn queues(&self) -> u16 {
        self.common.read16(NUM_QUEUES)
    }

    pub fn queue(&self, dma: &Dma, index: u16, max_size: u16, per_request: u16, vector: Option<u16>) -> Result<Queue, DeviceError> {
        self.common.write16(QUEUE_SELECT, index);
        let offered = self.common.read16(QUEUE_SIZE);
        #[cfg(feature = "harness")]
        let offered = if inject::planned() == Some(Fault::Tiny) && inject::due() == Some(Fault::Tiny) && inject::pending(Fault::Tiny) {
            2
        } else {
            offered
        };
        if offered == 0 {
            return Err(DeviceError::Missing("the queue"));
        }
        let size = offered.min(max_size).min(1 << 15);
        let size = if size == 0 { 0 } else { 1u16 << (15 - size.leading_zeros()) };
        if size == 0 {
            return Err(DeviceError::Protocol("a queue of no descriptors"));
        }
        if size < per_request.max(1) {
            return Err(DeviceError::Protocol("a queue too small for one request"));
        }
        self.common.write16(QUEUE_SIZE, size);
        let (q, addresses) = Queue::new(dma, size)?;
        for (reg, address) in [QUEUE_DESC, QUEUE_DRIVER, QUEUE_DEVICE].into_iter().zip(addresses) {
            self.common.write32(reg, address as u32);
            self.common.write32(reg + 4, (address >> 32) as u32);
        }
        if let Some(v) = vector {
            self.common.write16(QUEUE_VECTOR, v);
            if self.common.read16(QUEUE_VECTOR) != v {
                return Err(DeviceError::Protocol("the device has no MSI-X vector for the queue"));
            }
        } else {
            self.common.write16(QUEUE_VECTOR, NO_VECTOR);
        }
        let at = self.common.read16(QUEUE_NOTIFY_OFF) as usize * self.notify_multiplier as usize;
        let notify = self
            .notify
            .part(at, 2)
            .filter(|n| n.addr() % 2 == 0)
            .ok_or(DeviceError::Protocol("the queue's notification register lies outside its structure or is misaligned"))?;
        self.common.write16(QUEUE_ENABLE, 1);
        Ok(Queue {
            notify,
            index,
            #[cfg(feature = "harness")]
            common: self.common,
            event_idx: self.event_idx.get(),
            ..q
        })
    }

    pub fn config_interrupt(&self, vector: u16) -> Result<(), DeviceError> {
        self.common.write16(CONFIG_VECTOR, vector);
        if self.common.read16(CONFIG_VECTOR) != vector {
            return Err(DeviceError::Protocol("the device has no MSI-X vector for configuration changes"));
        }
        Ok(())
    }

    pub fn start(&self) {
        self.common.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
    }

    pub fn fail(&self) {
        self.common.write8(DEVICE_STATUS, self.status() | STATUS_FAILED);
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Buffer {
    pub address: u64,
    pub len: u32,
    pub device_writes: bool,
}

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
const NONE: u16 = 0xFFFF;

#[derive(Debug)]
pub struct Queue {
    size: u16,
    index: u16,
    driver_area: Mmio,
    device_area: Mmio,
    device_frame: Cap,
    driver_frame: Cap,
    kernel_quiet: bool,
    notify: Mmio,
    free: u16,
    free_count: u16,
    next: Vec<u16>,
    offered: Vec<Option<Offered>>,
    avail: u16,
    pending: u16,
    used: u16,
    #[cfg(feature = "harness")]
    common: Mmio,
    event_idx: bool,
    _areas: Option<(crate::dma::DmaMemory, crate::dma::DmaMemory)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueFull;

#[derive(Clone, Copy, Debug)]
struct Offered {
    token: u64,
    count: u16,
    writable: u64,
}

pub const fn queue_areas(size: u16) -> (usize, usize) {
    let n = size as usize;
    (16 * n + 6 + 2 * n, 6 + 8 * n)
}

impl Queue {
    fn new(dma: &Dma, size: u16) -> Result<(Queue, [u64; 3]), DeviceError> {
        let bits_for = |bytes: usize| (usize::BITS - (bytes.max(4096) - 1).leading_zeros()) as u8;
        let (driver, device) = queue_areas(size);
        let driver_area = dma.memory(bits_for(driver), false)?;
        let device_area = dma.memory(bits_for(device), true)?;
        let at = driver_area.device_address();
        let dev_at = device_area.device_address();
        let mut q = Queue::over(size, driver_area.shared(), device_area.shared())?;
        q.device_frame = device_area.frame();
        q.driver_frame = driver_area.frame();
        q._areas = Some((driver_area, device_area));
        Ok((q, [at, at + 16 * size as u64, dev_at]))
    }

    pub fn over(size: u16, driver_area: Mmio, device_area: Mmio) -> Result<Queue, DeviceError> {
        let (driver, device) = queue_areas(size);
        if !size.is_power_of_two() || size > 1 << 15 || driver_area.len() < driver || device_area.len() < device {
            return Err(DeviceError::Kernel(silica_rt::sys::Error::BadArg));
        }
        let n = size as usize;
        let mut next = Vec::new();
        let mut offered = Vec::new();
        next.try_reserve_exact(n).map_err(|_| silica_rt::sys::Error::NoMemory)?;
        offered.try_reserve_exact(n).map_err(|_| silica_rt::sys::Error::NoMemory)?;
        for i in 0..size {
            next.push(if i + 1 < size { i + 1 } else { NONE });
            offered.push(None);
        }
        #[allow(unsafe_code)]
        let notify = unsafe { Mmio::new(0, 0) };
        Ok(Queue {
            size,
            index: 0,
            driver_area,
            device_area,
            device_frame: Cap::NONE,
            driver_frame: Cap::NONE,
            kernel_quiet: false,
            notify,
            #[cfg(feature = "harness")]
            common: notify,
            event_idx: false,
            _areas: None,
            free: 0,
            free_count: size,
            next,
            offered,
            avail: 0,
            pending: 0,
            used: 0,
        })
    }

    pub fn with_notify(self, register: Mmio, event_idx: bool) -> Queue {
        Queue { notify: register, event_idx, ..self }
    }

    pub fn size(&self) -> u16 {
        self.size
    }

    pub fn room(&self) -> u16 {
        self.free_count
    }

    pub fn pending(&self) -> u16 {
        self.pending
    }

    pub fn add(&mut self, buffers: &[Buffer], token: u64) -> Result<(), QueueFull> {
        if buffers.is_empty() || buffers.len() > self.free_count as usize {
            return Err(QueueFull);
        }
        let d = self.driver_area;
        let head = self.free;
        let mut at = head;
        for (i, b) in buffers.iter().enumerate() {
            let last = i + 1 == buffers.len();
            let o = at as usize * 16;
            d.write32(o, b.address as u32);
            d.write32(o + 4, (b.address >> 32) as u32);
            d.write32(o + 8, b.len);
            d.write16(o + 12, if b.device_writes { DESC_WRITE } else { 0 } | if last { 0 } else { DESC_NEXT });
            d.write16(o + 14, if last { 0 } else { self.next[at as usize] });
            if !last {
                at = self.next[at as usize];
            }
        }
        self.free = self.next[at as usize];
        self.free_count -= buffers.len() as u16;
        let writable = buffers.iter().filter(|b| b.device_writes).map(|b| b.len as u64).sum();
        self.offered[head as usize] = Some(Offered { token, count: buffers.len() as u16, writable });
        #[cfg(feature = "harness")]
        {
            let due = inject::due();
            if due == Some(Fault::Broken) && inject::pending(Fault::Broken) {
                let o = at as usize * 16;
                d.write16(o + 12, d.read16(o + 12) | DESC_NEXT);
                d.write16(o + 14, self.size);
            }
            if due == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
                return Ok(());
            }
        }
        let ring = 16 * self.size as usize + 4;
        d.write16(ring + 2 * (self.avail & (self.size - 1)) as usize, head);
        self.avail = self.avail.wrapping_add(1);
        dma::write_barrier();
        d.write16(16 * self.size as usize + 2, self.avail);
        self.pending = self.pending.wrapping_add(1);
        Ok(())
    }

    pub fn notify(&mut self) {
        if self.pending == 0 {
            return;
        }
        let added = self.pending;
        self.pending = 0;
        #[cfg(feature = "harness")]
        if inject::pending(Fault::Reset) {
            self.common.write8(DEVICE_STATUS, 0);
            return;
        }
        dma::full_barrier();
        let wanted = if self.event_idx {
            let event = self.device_area.read16(4 + 8 * self.size as usize);
            let (new, old) = (self.avail, self.avail.wrapping_sub(added));
            new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
        } else {
            self.device_area.read16(0) & 1 == 0
        };
        if wanted {
            self.notify.write16(0, self.index);
        }
    }

    #[inline]
    pub fn has_completion(&self) -> bool {
        self.device_area.read16(2) != self.used
    }

    pub fn pop(&mut self) -> Result<Option<(u64, u32)>, DeviceError> {
        let u = self.device_area;
        if !self.has_completion() {
            if !self.event_idx {
                return Ok(None);
            }
            self.driver_area.write16(16 * self.size as usize + 4 + 2 * self.size as usize, self.used);
            dma::full_barrier();
            if !self.has_completion() {
                return Ok(None);
            }
        }
        dma::read_barrier();
        let o = 4 + 8 * (self.used & (self.size - 1)) as usize;
        #[cfg(feature = "harness")]
        {
            if inject::pending(Fault::Missed) {
                return Ok(None);
            }
            if inject::pending(Fault::Garbage) {
                u.write32(o, 0xFFFF_FF00);
            }
        }
        let (id, written) = (u.read32(o), u.read32(o + 4));
        let Some(slot) = self.offered.get_mut(id as usize) else {
            return Err(DeviceError::Protocol("the device completed a request the driver never offered"));
        };
        let Some(Offered { token, count, writable }) = *slot else {
            return Err(DeviceError::Protocol("the device completed a request the driver never offered"));
        };
        #[cfg(feature = "harness")]
        let written = if writable > 1 && inject::pending(Fault::Short) { 1 } else { written };
        if written as u64 > writable {
            return Err(DeviceError::Protocol("the device says it wrote more than the request's buffers hold"));
        }
        *slot = None;
        self.used = self.used.wrapping_add(1);
        let mut last = id as u16;
        for _ in 1..count {
            last = self.next[last as usize];
        }
        self.next[last as usize] = self.free;
        self.free = id as u16;
        self.free_count += count;
        Ok(Some((token, written)))
    }

    pub fn watch(&mut self, interrupt: &crate::irq::Interrupt) -> Result<(), DeviceError> {
        if self.device_frame == Cap::NONE {
            return Err(DeviceError::Kernel(silica_rt::sys::Error::BadArg));
        }
        interrupt.watch(self.device_frame, 0, 0xFFFF_0000)?;
        if !self.event_idx {
            interrupt.quiet(self.driver_frame, 16 * self.size as u64, 1)?;
            self.kernel_quiet = true;
        }
        Ok(())
    }

    pub fn suppress_interrupts(&mut self, suppress: bool) {
        if !self.kernel_quiet {
            self.driver_area.write16(16 * self.size as usize, suppress as u16);
        }
        if self.event_idx {
            let at = if suppress { self.used.wrapping_sub(0x8000) } else { self.used };
            self.driver_area.write16(16 * self.size as usize + 4 + 2 * self.size as usize, at);
        }
        dma::full_barrier();
    }
}

fn config_vector_for(vectors: u16, granted_lines: u32, queues: u16) -> u16 {
    let avail = u32::from(vectors).min(granted_lines);
    if avail > u32::from(queues) { queues } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::config_vector_for;

    #[test]
    fn config_vector_clamps_to_granted_lines() {
        assert_eq!(config_vector_for(16, 8, 8), 0);
        assert_eq!(config_vector_for(16, 8, 7), 7);
        assert_eq!(config_vector_for(16, 8, 1), 1);

        assert_eq!(config_vector_for(4, 8, 4), 0);
        assert_eq!(config_vector_for(4, 8, 3), 3);

        assert_eq!(config_vector_for(0, 8, 1), 0);
        assert_eq!(config_vector_for(16, 0, 1), 0);
        assert_eq!(config_vector_for(16, 1, 1), 0);

        assert_eq!(config_vector_for(u16::MAX, u32::MAX, u16::MAX), 0);
        assert_eq!(config_vector_for(u16::MAX, u32::MAX, u16::MAX - 1), u16::MAX - 1);
    }
}
