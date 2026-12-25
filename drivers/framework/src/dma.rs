#[inline(always)]
pub fn write_barrier() {
    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags))
    };
    #[cfg(target_arch = "riscv64")]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!("fence ow, ow", options(nostack, preserves_flags))
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(always)]
pub fn read_barrier() {
    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!("dmb oshld", options(nostack, preserves_flags))
    };
    #[cfg(target_arch = "riscv64")]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!("fence ir, ir", options(nostack, preserves_flags))
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(always)]
pub fn full_barrier() {
    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags))
    };
    #[cfg(target_arch = "riscv64")]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags))
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

use crate::{Device, DeviceError, grant, granted};
use silica_rt::ipc::{free_slot, release_slot};
use silica_rt::mem::{self, Memory};
use silica_rt::mmio::Mmio;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};

const TABLE_BITS: u8 = 16;

#[derive(Debug)]
pub struct Dma {
    space: Option<Cap>,
    top: u64,
    free: core::cell::RefCell<silica_rt::alloc::vec::Vec<(u64, u8)>>,
}

#[derive(Debug)]
pub struct Shared {
    pub address: u64,
    bits: u8,
    copy: u64,
}

#[derive(Debug)]
pub struct DmaMemory {
    memory: Memory,
    device_address: u64,
    copy: u64,
}

impl Drop for DmaMemory {
    fn drop(&mut self) {
        if self.copy != 0 {
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_delete(Cap(self.copy)) };
            release_slot(self.copy);
        }
    }
}

impl DmaMemory {
    pub fn device_address(&self) -> u64 {
        self.device_address
    }
    pub fn addr(&self) -> usize {
        self.memory.addr()
    }
    pub fn frame(&self) -> Cap {
        self.memory.frame()
    }
    pub fn len(&self) -> usize {
        self.memory.len()
    }
    pub fn is_empty(&self) -> bool {
        false
    }
    pub fn shared(&self) -> Mmio {
        #[allow(unsafe_code)]
        unsafe {
            Mmio::new(self.memory.addr(), self.memory.len())
        }
    }
}

impl Dma {
    pub fn new(device: &Device) -> Result<Dma, DeviceError> {
        if device.dma_top == 0 {
            return Ok(Dma { space: None, top: 0, free: Default::default() });
        }
        let block = mem::alloc(TABLE_BITS)?;
        let slot = free_slot().ok_or(sys::Error::NoMemory)?;
        sys::retype_io_space(block, TABLE_BITS, slots::SPACE, slot).inspect_err(|_| release_slot(slot))?;
        let devmgr_faults = sys::inspect_slot(slots::SPACE, slots::FIRST_GRANT + grant::DMA_FAULTS)
            .ok()
            .flatten()
            .is_some_and(|s| s.ty == sys::ObjectType::Notification);
        if devmgr_faults {
            sys::device_attach_noting(granted(grant::IDENTITY), device.id, Cap(slot), granted(grant::DMA_FAULTS))?;
        } else {
            sys::device_attach(granted(grant::IDENTITY), device.id, Cap(slot))?;
        }
        Ok(Dma { space: Some(Cap(slot)), top: device.dma_top, free: Default::default() })
    }

    pub fn confined(&self) -> bool {
        self.space.is_some()
    }

    pub fn watch_faults(&self, device: &Device, faults: Cap) -> Result<(), DeviceError> {
        let space = self.space.ok_or(sys::Error::Unsupported)?;
        sys::device_attach_noting(granted(grant::IDENTITY), device.id, space, faults)?;
        Ok(())
    }

    pub fn refused(&self) -> u64 {
        self.space.and_then(|s| sys::inspect_io_space(s).ok()).map_or(0, |(_, n)| n)
    }

    pub fn memory(&self, bits: u8, device_writes: bool) -> Result<DmaMemory, DeviceError> {
        let memory = Memory::new(bits)?;
        let shared = self.map_copy(memory.frame(), memory.addr() as u64, bits, device_writes)?;
        Ok(DmaMemory { memory, device_address: shared.address, copy: shared.copy })
    }

    pub fn share(&self, frame: Cap, bits: u8, device_writes: bool) -> Result<Shared, DeviceError> {
        let size = 1usize.checked_shl(bits as u32).ok_or(sys::Error::BadArg)?;
        if self.space.is_none() {
            return self.map_copy(frame, 0, bits, device_writes);
        }
        let reused = {
            let mut free = self.free.borrow_mut();
            free.iter().position(|(_, b)| *b == bits).map(|k| free.swap_remove(k).0)
        };
        let at = match reused {
            Some(at) => at,
            None => mem::reserve(size, size.min(1 << sys::LARGE_BITS)).ok_or(sys::Error::NoMemory)? as u64,
        };
        if !fits_dma_top(at, bits, self.top) {
            return Err(DeviceError::Missing("device addresses as high as this driver's memory"));
        }
        self.map_copy(frame, at, bits, device_writes).inspect_err(|_| self.free.borrow_mut().push((at, bits)))
    }

    pub fn unshare(&self, shared: Shared) {
        if shared.copy != 0 {
            #[allow(unsafe_code)]
            let gone = unsafe { sys::cap_delete(Cap(shared.copy)) };
            release_slot(shared.copy);
            if gone.is_ok() {
                self.free.borrow_mut().push((shared.address, shared.bits));
            }
        }
    }

    fn map_copy(&self, frame: Cap, at: u64, bits: u8, device_writes: bool) -> Result<Shared, DeviceError> {
        let Some(space) = self.space else {
            return Ok(Shared { address: sys::frame_address(granted(grant::IDENTITY), frame)?, bits, copy: 0 });
        };
        if !fits_dma_top(at, bits, self.top) {
            return Err(DeviceError::Missing("device addresses as high as this driver's memory"));
        }
        let copy = free_slot().ok_or(sys::Error::NoMemory)?;
        let rights = Rights(Rights::READ.0 | if device_writes { Rights::WRITE.0 } else { 0 });
        sys::cap_derive(slots::SPACE, copy, frame, rights, 0).inspect_err(|_| release_slot(copy))?;
        if let Err(e) = sys::map(space, Cap(copy), at as usize, rights) {
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_delete(Cap(copy)) };
            release_slot(copy);
            return Err(e.into());
        }
        Ok(Shared { address: at, bits, copy })
    }
}

fn fits_dma_top(at: u64, bits: u8, top: u64) -> bool {
    let Some(size) = 1u64.checked_shl(bits as u32) else {
        return false;
    };
    at.checked_add(size).is_some_and(|end| end <= top)
}

#[cfg(test)]
mod tests {
    use super::{DeviceError, Dma, fits_dma_top};
    use silica_rt::sys::Cap;

    #[test]
    fn dma_top_rejects_straddling_and_overflow() {
        let top = 1u64 << 39;
        assert!(fits_dma_top(top - 4096, 12, top));
        assert!(fits_dma_top(top - (1 << 21), 21, top));

        assert!(!fits_dma_top(top - 4096, 13, top));
        assert!(!fits_dma_top(top - 4096, 21, top));

        assert!(!fits_dma_top(top, 12, top));
        assert!(!fits_dma_top(top + 4096, 12, top));

        assert!(!fits_dma_top(u64::MAX - 4095, 12, u64::MAX));
        assert!(!fits_dma_top(0, 64, u64::MAX));
        assert!(!fits_dma_top(0, 12, 0));
    }

    #[test]
    fn share_does_not_cache_address_above_dma_top() {
        let dma = Dma { space: Some(Cap(1)), top: 1u64 << 30, free: Default::default() };
        let err = dma.share(Cap::NONE, 12, false).unwrap_err();
        assert!(matches!(err, DeviceError::Missing(_)));
        assert!(dma.free.borrow().is_empty(), "addresses >= dma_top must never poison self.free");
    }
}
