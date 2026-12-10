//! Device registers: memory a device answers, read and written exactly as
//! the program says.
//!
//! An [`Mmio`] is a range of mapped device memory. Every access is one
//! volatile read or write of the stated width at the stated offset, in the
//! machine's byte order (little-endian on every machine Silica runs on, as
//! PCI and virtio registers are), and is checked against the range: an
//! offset a device supplied is never trusted to lie inside it.
#![allow(unsafe_code)]

/// A range of mapped device memory.
#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    base: usize,
    len: usize,
}

macro_rules! access {
    ($read:ident, $write:ident, $t:ty) => {
        /// Read the register at byte `offset`. Panics when it does not lie
        /// in the range or its address is not a multiple of its width (take
        /// offsets from a device through [`Mmio::part`], and check their
        /// alignment where the device chose them).
        pub fn $read(&self, offset: usize) -> $t {
            let p = self.at(offset, core::mem::size_of::<$t>());
            // SAFETY: `at` checked that the access lies inside the range,
            // which `new`'s caller promised is mapped device memory.
            unsafe { core::ptr::read_volatile(p as *const $t) }
        }
        /// Write the register at byte `offset`. Panics as the read does.
        pub fn $write(&self, offset: usize, value: $t) {
            let p = self.at(offset, core::mem::size_of::<$t>());
            // SAFETY: as for the read.
            unsafe { core::ptr::write_volatile(p as *mut $t, value) }
        }
    };
}

impl Mmio {
    /// The `len` bytes of device memory mapped at `base`.
    ///
    /// # Safety
    /// The range must be mapped readable and writable for as long as the
    /// value (and every [`Mmio::part`] of it) is used, and must be memory
    /// whose reads and writes cannot break the program's own state: a
    /// device's registers, not the program's stack or data.
    pub const unsafe fn new(base: usize, len: usize) -> Mmio {
        Mmio { base, len }
    }

    /// Host-only zeroed, 8-byte-aligned backing memory for unit tests in
    /// crates that forbid `unsafe`.
    #[cfg(not(target_os = "silica"))]
    #[doc(hidden)]
    pub fn test_region(len: usize) -> Mmio {
        let words = crate::alloc::vec![0u64; len.div_ceil(8)].into_boxed_slice();
        let ptr = crate::alloc::boxed::Box::leak(words).as_mut_ptr() as usize;
        // SAFETY: leaked 8-byte-aligned zeroed host memory of at least `len`
        // bytes, valid for the remainder of the test process.
        unsafe { Mmio::new(ptr, len) }
    }

    /// The address the range is mapped at.
    pub const fn addr(&self) -> usize {
        self.base
    }

    /// The length of the range in bytes.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the range is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `len` bytes from `offset`, or `None` when they do not lie in
    /// this range: how an offset read from a device is taken.
    pub fn part(&self, offset: usize, len: usize) -> Option<Mmio> {
        (offset.checked_add(len)? <= self.len).then_some(Mmio { base: self.base + offset, len })
    }

    fn at(&self, offset: usize, width: usize) -> usize {
        // Aligned as an address, not only as an offset: a range taken at an
        // offset a device chose ([`Mmio::part`]) may itself be misaligned.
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

    /// The 32-bit word at `offset` of memory another program shares, read
    /// as an atomic with acquire ordering: everything its writer wrote
    /// before the [`Mmio::store_release32`] of the value read is seen
    /// after. Panics as [`Mmio::read32`] does.
    pub fn load_acquire32(&self, offset: usize) -> u32 {
        self.word32(offset).load(core::sync::atomic::Ordering::Acquire)
    }

    /// Write the 32-bit word at `offset` as an atomic with release
    /// ordering, after everything written before it (see
    /// [`Mmio::load_acquire32`]). Panics as [`Mmio::write32`] does.
    pub fn store_release32(&self, offset: usize, value: u32) {
        self.word32(offset).store(value, core::sync::atomic::Ordering::Release);
    }

    fn word32(&self, offset: usize) -> &core::sync::atomic::AtomicU32 {
        let p = self.at(offset, 4);
        // SAFETY: `at` checked that the word lies inside the range, which
        // `new`'s caller promised is mapped, and is aligned for a u32; an
        // atomic is how memory another program writes concurrently may be
        // accessed. The reference lives no longer than `self`.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(p as *mut u32) }
    }

    /// Copy `out.len()` bytes from `offset` into `out`, each byte read once:
    /// what memory a device or another program may be writing holds is
    /// taken as one copy, and then parsed from there (reading it in place
    /// twice could see two different things). Reads 16 bytes at a time where
    /// the address allows. Panics when the range does not lie inside.
    pub fn read_bytes(&self, offset: usize, out: &mut [u8]) {
        assert!(offset.checked_add(out.len()).is_some_and(|end| end <= self.len), "device memory copy outside its range");
        let len = out.len();
        if len == 0 {
            return;
        }
        let base = self.base + offset;
        let dst = out.as_mut_ptr();
        let mut i = 0;
        // Peel to 16-byte alignment of the source once, then copy 64-byte
        // cache-line chunks via volatile u128 loads without per-step branches.
        let align = core::mem::align_of::<u128>();
        let lead = ((align - (base & (align - 1))) & (align - 1)).min(len);
        while i < lead {
            // SAFETY: `i < len`, inside the checked range.
            unsafe { *dst.add(i) = core::ptr::read_volatile((base + i) as *const u8) };
            i += 1;
        }
        while len - i >= 64 {
            // SAFETY: `base + i` is aligned to `u128` and `i + 64 <= len`.
            unsafe {
                let src = (base + i) as *const u128;
                let d = dst.add(i) as *mut u128;
                let a = core::ptr::read_volatile(src);
                let b = core::ptr::read_volatile(src.add(1));
                let c = core::ptr::read_volatile(src.add(2));
                let e = core::ptr::read_volatile(src.add(3));
                core::ptr::write_unaligned(d, a);
                core::ptr::write_unaligned(d.add(1), b);
                core::ptr::write_unaligned(d.add(2), c);
                core::ptr::write_unaligned(d.add(3), e);
            }
            i += 64;
        }
        while len - i >= 16 {
            // SAFETY: `base + i` is aligned to `u128` and `i + 16 <= len`.
            unsafe {
                let v = core::ptr::read_volatile((base + i) as *const u128);
                core::ptr::write_unaligned(dst.add(i) as *mut u128, v);
            }
            i += 16;
        }
        while i < len {
            // SAFETY: `i < len`, inside the checked range.
            unsafe { *dst.add(i) = core::ptr::read_volatile((base + i) as *const u8) };
            i += 1;
        }
    }

    /// Copy `bytes` to `offset`, each byte written once, 16 bytes at a time
    /// where the address allows. Panics when the range does not lie inside.
    pub fn write_bytes(&self, offset: usize, bytes: &[u8]) {
        assert!(offset.checked_add(bytes.len()).is_some_and(|end| end <= self.len), "device memory copy outside its range");
        let len = bytes.len();
        if len == 0 {
            return;
        }
        let base = self.base + offset;
        let src = bytes.as_ptr();
        let mut i = 0;
        let align = core::mem::align_of::<u128>();
        let lead = ((align - (base & (align - 1))) & (align - 1)).min(len);
        while i < lead {
            // SAFETY: `i < len`, inside the checked range.
            unsafe { core::ptr::write_volatile((base + i) as *mut u8, *src.add(i)) };
            i += 1;
        }
        while len - i >= 64 {
            // SAFETY: `base + i` is aligned to `u128` and `i + 64 <= len`.
            unsafe {
                let s = src.add(i) as *const u128;
                let dst = (base + i) as *mut u128;
                let a = core::ptr::read_unaligned(s);
                let b = core::ptr::read_unaligned(s.add(1));
                let c = core::ptr::read_unaligned(s.add(2));
                let e = core::ptr::read_unaligned(s.add(3));
                core::ptr::write_volatile(dst, a);
                core::ptr::write_volatile(dst.add(1), b);
                core::ptr::write_volatile(dst.add(2), c);
                core::ptr::write_volatile(dst.add(3), e);
            }
            i += 64;
        }
        while len - i >= 16 {
            // SAFETY: `base + i` is aligned to `u128` and `i + 16 <= len`.
            unsafe {
                let v = core::ptr::read_unaligned(src.add(i) as *const u128);
                core::ptr::write_volatile((base + i) as *mut u128, v);
            }
            i += 16;
        }
        while i < len {
            // SAFETY: `i < len`, inside the checked range.
            unsafe { core::ptr::write_volatile((base + i) as *mut u8, *src.add(i)) };
            i += 1;
        }
    }

    /// Stream `len` bytes from `src[src_off..]` into write-combining device
    /// memory `self[dst..]` (such as a linear GOP framebuffer).
    ///
    /// On `x86_64` with AVX2 (Silica's mandatory `x86-64-v3` baseline), aligns
    /// the destination to 32 bytes and streams 64 bytes/iteration with
    /// non-temporal stores (`vmovntdq`) followed by `sfence`, saturating
    /// PCIe/iGPU write-combining bandwidth without polluting CPU L1/L2 caches.
    /// Falls back to aligned 64-bit streaming bursts on other targets.
    /// Panics if either range lies out of bounds.
    pub fn copy_from_wc(&self, dst: usize, src: &Mmio, src_off: usize, len: usize) {
        assert!(dst.checked_add(len).is_some_and(|e| e <= self.len), "WC destination copy outside its range");
        assert!(src_off.checked_add(len).is_some_and(|e| e <= src.len), "WC source copy outside its range");
        if len == 0 {
            return;
        }
        // SAFETY: Both ranges were bounds-checked against `self.len` and `src.len`,
        // which `Mmio::new`'s callers guaranteed are valid mapped memory.
        unsafe { crate::arch::wc_copy::copy_wc(self.base + dst, src.base + src_off, len) };
    }
}
