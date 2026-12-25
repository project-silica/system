use silica_idl_rt::{Capability, Transport};
use silica_shm::mmio::Mmio;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    Call,
    Signal,
}

pub trait Platform {
    type Handle: Capability;
    type Cap: Copy;
    type Chan: Transport<Self::Handle>;
    type Shared;
    type Pixels;

    fn channel(cap: Self::Cap) -> Self::Chan;
    fn channel_owned(handle: Self::Handle) -> Self::Chan;
    fn cap(handle: &Self::Handle) -> Self::Cap;
    fn derive(src: Self::Cap, grant: Grant, badge: u64) -> Option<Self::Handle>;
    fn revoke(handle: &Self::Handle);
    fn events() -> Self::Cap;
    fn signal_events(badge: u64) -> bool;
    fn shared(bits: u8) -> Option<Self::Shared>;
    fn region(mem: &Self::Shared) -> Mmio;
    fn lend_shared(mem: &Self::Shared) -> Option<Self::Handle>;
    fn lend_shared_ro(mem: &Self::Shared) -> Option<Self::Handle> {
        Self::lend_shared(mem)
    }
    fn pixels(bits: u8) -> Option<Self::Pixels>;
    fn lend_pixels(mem: &Self::Pixels) -> Option<Self::Handle>;
    fn pixel_words(mem: &mut Self::Pixels) -> &mut [u32];
    fn trim() {}
    fn log(_what: core::fmt::Arguments<'_>) {}
}

#[cfg(feature = "rt")]
pub mod rt {
    use super::{Grant, Platform};
    use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
    use silica_rt::mem::{self, ReadLentMemory, SharedMemory};
    use silica_rt::slots;
    use silica_rt::sys::{self, Cap, Rights};
    use silica_shm::mmio::Mmio;

    #[derive(Clone, Copy, Debug)]
    pub enum Rt {}

    pub(crate) const fn call_rights() -> Rights {
        Rights(Rights::WRITE.0 | Rights::GRANT.0)
    }

    pub(crate) fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
        let slot = free_slot()?;
        if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
            release_slot(slot);
            return None;
        }
        Some(Handle::new(Cap(slot)))
    }

    impl Platform for Rt {
        type Handle = Handle;
        type Cap = Cap;
        type Chan = Channel;
        type Shared = SharedMemory;
        type Pixels = ReadLentMemory;

        fn channel(cap: Cap) -> Channel {
            Channel::new(cap)
        }
        fn channel_owned(handle: Handle) -> Channel {
            Channel::owned(handle)
        }
        fn cap(handle: &Handle) -> Cap {
            handle.cap()
        }
        fn derive(src: Cap, grant: Grant, badge: u64) -> Option<Handle> {
            let rights = match grant {
                Grant::Call => call_rights(),
                Grant::Signal => Rights::WRITE,
            };
            derive_handle(src, rights, badge)
        }
        fn revoke(handle: &Handle) {
            let _ = handle.revoke();
        }
        fn events() -> Cap {
            slots::EVENTS
        }
        fn signal_events(badge: u64) -> bool {
            Self::derive(Self::events(), Grant::Signal, badge).is_some_and(|note| sys::signal(note.cap()).is_ok())
        }
        fn shared(bits: u8) -> Option<SharedMemory> {
            SharedMemory::new(bits).ok()
        }
        fn region(mem: &SharedMemory) -> Mmio {
            mem.shared()
        }
        fn lend_shared(mem: &SharedMemory) -> Option<Handle> {
            derive_handle(mem.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)
        }
        fn lend_shared_ro(mem: &SharedMemory) -> Option<Handle> {
            derive_handle(mem.frame(), Rights::READ, 0)
        }
        fn pixels(bits: u8) -> Option<ReadLentMemory> {
            ReadLentMemory::new(bits).ok()
        }
        fn lend_pixels(mem: &ReadLentMemory) -> Option<Handle> {
            mem.lend().ok()
        }
        fn pixel_words(mem: &mut ReadLentMemory) -> &mut [u32] {
            mem.words_mut()
        }
        fn trim() {
            let _ = mem::trim();
        }
        fn log(what: core::fmt::Arguments<'_>) {
            silica_rt::println!("{what}");
        }
    }
}

#[cfg(feature = "native")]
pub mod native {
    extern crate std;
    use super::{Grant, Platform};
    use silica_native::{CapHandle, NativeChannel, OwnedMem, ReadLentMem, rights, slots};
    use silica_shm::mmio::Mmio;

    #[derive(Clone, Copy, Debug)]
    pub enum Native {}

    impl Platform for Native {
        type Handle = CapHandle;
        type Cap = u64;
        type Chan = NativeChannel;
        type Shared = OwnedMem;
        type Pixels = ReadLentMem;

        fn channel(cap: u64) -> NativeChannel {
            NativeChannel::new(cap)
        }
        fn channel_owned(handle: CapHandle) -> NativeChannel {
            NativeChannel::owned(handle)
        }
        fn cap(handle: &CapHandle) -> u64 {
            handle.slot()
        }
        fn derive(src: u64, grant: Grant, badge: u64) -> Option<CapHandle> {
            let r = match grant {
                Grant::Call => rights::WRITE | rights::GRANT,
                Grant::Signal => rights::WRITE,
            };
            CapHandle::derive(src, r, badge)
        }
        fn revoke(handle: &CapHandle) {
            let _ = handle.revoke();
        }
        fn events() -> u64 {
            slots::EVENTS
        }
        fn signal_events(badge: u64) -> bool {
            Self::derive(Self::events(), Grant::Signal, badge).is_some_and(|note| silica_native::signal_notification(note.slot()))
        }
        fn shared(bits: u8) -> Option<OwnedMem> {
            let mem = OwnedMem::new(bits)?;
            let region = mem.region();
            for off in (0..region.len()).step_by(8) {
                region.write64(off, 0);
            }
            Some(mem)
        }
        fn region(mem: &OwnedMem) -> Mmio {
            mem.region()
        }
        fn lend_shared(mem: &OwnedMem) -> Option<CapHandle> {
            mem.derive_frame(true)
        }
        fn lend_shared_ro(mem: &OwnedMem) -> Option<CapHandle> {
            mem.derive_frame(false)
        }
        fn pixels(bits: u8) -> Option<ReadLentMem> {
            ReadLentMem::new(bits)
        }
        fn lend_pixels(mem: &ReadLentMem) -> Option<CapHandle> {
            mem.lend()
        }
        fn pixel_words(mem: &mut ReadLentMem) -> &mut [u32] {
            mem.words_mut()
        }
        fn log(what: core::fmt::Arguments<'_>) {
            std::println!("{what}");
        }
    }
}
