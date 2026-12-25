#![allow(unsafe_code)]

#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    base: usize,
    len: usize,
}

macro_rules! access {
    ($read:ident, $write:ident, $t:ty) => {
        pub fn $read(&self, offset: usize) -> $t {
            let p = self.at(offset, core::mem::size_of::<$t>());
            unsafe { core::ptr::read_volatile(p as *const $t) }
        }
        pub fn $write(&self, offset: usize, value: $t) {
            let p = self.at(offset, core::mem::size_of::<$t>());
            unsafe { core::ptr::write_volatile(p as *mut $t, value) }
        }
    };
}

impl Mmio {
    pub const unsafe fn new(base: usize, len: usize) -> Mmio {
        Mmio { base, len }
    }

    #[cfg(not(target_os = "silica"))]
    #[doc(hidden)]
    pub fn test_region(len: usize) -> Mmio {
        let words = crate::alloc::vec![0u64; len.div_ceil(8)].into_boxed_slice();
        let ptr = crate::alloc::boxed::Box::leak(words).as_mut_ptr() as usize;
        unsafe { Mmio::new(ptr, len) }
    }

    pub const fn addr(&self) -> usize {
        self.base
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn part(&self, offset: usize, len: usize) -> Option<Mmio> {
        (offset.checked_add(len)? <= self.len).then(|| Mmio { base: self.base + offset, len })
    }

    fn at(&self, offset: usize, width: usize) -> usize {
        assert!(
            offset.checked_add(width).is_some_and(|end| end <= self.len) && (self.base + offset).is_multiple_of(width),
            "device register access outside its range or misaligned"
        );
        self.base + offset
    }

    access!(read8, write8, u8);
    access!(read16, write16, u16);
    access!(read32, write32, u32);
    access!(read64, write64, u64);

    pub fn load_acquire32(&self, offset: usize) -> u32 {
        self.word32(offset).load(core::sync::atomic::Ordering::Acquire)
    }

    pub fn store_release32(&self, offset: usize, value: u32) {
        self.word32(offset).store(value, core::sync::atomic::Ordering::Release);
    }

    fn word32(&self, offset: usize) -> &core::sync::atomic::AtomicU32 {
        let p = self.at(offset, 4);
        unsafe { core::sync::atomic::AtomicU32::from_ptr(p as *mut u32) }
    }

    pub fn read_bytes(&self, offset: usize, out: &mut [u8]) {
        assert!(offset.checked_add(out.len()).is_some_and(|end| end <= self.len), "device memory copy outside its range");
        if out.is_empty() {
            return;
        }
        unsafe { crate::arch::mmio_copy::read_bytes(self.base.wrapping_add(offset), out.as_mut_ptr(), out.len()) };
    }

    pub fn write_bytes(&self, offset: usize, bytes: &[u8]) {
        assert!(offset.checked_add(bytes.len()).is_some_and(|end| end <= self.len), "device memory copy outside its range");
        if bytes.is_empty() {
            return;
        }
        unsafe { crate::arch::mmio_copy::write_bytes(self.base.wrapping_add(offset), bytes.as_ptr(), bytes.len()) };
    }

    pub fn copy_from_wc(&self, dst: usize, src: &Mmio, src_off: usize, len: usize) {
        assert!(dst.checked_add(len).is_some_and(|e| e <= self.len), "WC destination copy outside its range");
        assert!(src_off.checked_add(len).is_some_and(|e| e <= src.len), "WC source copy outside its range");
        if len == 0 {
            return;
        }
        unsafe { crate::arch::wc_copy::copy_wc(self.base + dst, src.base + src_off, len) };
    }
}
