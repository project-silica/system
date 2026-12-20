//! What the SDK needs from the runtime a program is built on.
//!
//! A Silica program reaches the kernel through one of two runtimes: the
//! native one (`silica_rt`, `no_std`) or, for Rust `std` programs linked
//! against Silica's libc, the `std` bridge (`silica_native`), which goes
//! through the single copy of the runtime inside libc so that both share
//! one capability-slot allocator. [`Platform`] is the handful of operations
//! [`crate::surface::Surface`] takes from either: calls over a channel,
//! deriving and revoking capabilities, the program's own notification, and
//! memory it shares. Everything else (the protocol state machine, the
//! rings, damage, accessibility) is written once above it.

use silica_idl_rt::{Capability, Transport};
use silica_shm::mmio::Mmio;

/// Rights a derived capability carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// Call an endpoint and pass capabilities through it.
    Call,
    /// Signal a notification.
    Signal,
}

/// The operations the SDK's protocol code needs from a runtime.
pub trait Platform {
    /// A capability in a slot this program owns, released when dropped.
    type Handle: Capability;
    /// A capability slot the program holds elsewhere (a grant, an endpoint it serves).
    type Cap: Copy;
    /// A channel to call an endpoint over.
    type Chan: Transport<Self::Handle>;
    /// Memory both this program and the one it is lent to read and write.
    type Shared;
    /// Memory this program writes and lends only read-only.
    type Pixels;

    /// A channel over a capability the program holds elsewhere (not released).
    fn channel(cap: Self::Cap) -> Self::Chan;
    /// A channel over a capability it owns (released with the channel).
    fn channel_owned(handle: Self::Handle) -> Self::Chan;
    /// The slot a handle owns.
    fn cap(handle: &Self::Handle) -> Self::Cap;
    /// Derive `src` into a fresh slot with `grant`'s rights and `badge`.
    fn derive(src: Self::Cap, grant: Grant, badge: u64) -> Option<Self::Handle>;
    /// Revoke everything derived from `handle`.
    fn revoke(handle: &Self::Handle);
    /// The program's own notification (`slots::EVENTS`): bit 0 says the
    /// compositor restarted, bit 16 that surface events are queued.
    fn events() -> Self::Cap;
    /// Set these bits on the program's own event notification. A newly
    /// connected surface uses the same badge that it gave the compositor.
    fn signal_events(badge: u64) -> bool;
    /// `2^bits` bytes of zeroed read-write shared memory.
    fn shared(bits: u8) -> Option<Self::Shared>;
    /// The shared memory as a checked range.
    fn region(mem: &Self::Shared) -> Mmio;
    /// A read-write capability to the shared memory, to lend.
    fn lend_shared(mem: &Self::Shared) -> Option<Self::Handle>;
    /// A read-only capability to the shared memory, to lend (e.g., pushed `set_a11y_tree`).
    fn lend_shared_ro(mem: &Self::Shared) -> Option<Self::Handle> {
        Self::lend_shared(mem)
    }
    /// `2^bits` bytes of pixel memory.
    fn pixels(bits: u8) -> Option<Self::Pixels>;
    /// A read-only capability to pixel memory, to lend.
    fn lend_pixels(mem: &Self::Pixels) -> Option<Self::Handle>;
    /// Pixel memory as words to draw into.
    fn pixel_words(mem: &mut Self::Pixels) -> &mut [u32];
    /// Give memory freed since the last call back to the program's Untyped,
    /// so a larger allocation can follow (release before grow).
    fn trim() {}
    /// Say something in the program's log (a surface lost, and why).
    fn log(_what: core::fmt::Arguments<'_>) {}
}

/// The native runtime (`silica_rt`).
#[cfg(feature = "rt")]
pub mod rt {
    use super::{Grant, Platform};
    use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
    use silica_rt::mem::{self, ReadLentMemory, SharedMemory};
    use silica_rt::slots;
    use silica_rt::sys::{self, Cap, Rights};
    use silica_shm::mmio::Mmio;

    /// Programs built on `silica_rt`.
    #[derive(Clone, Copy, Debug)]
    pub enum Rt {}

    /// Rights a client needs to call an endpoint and pass capabilities through it.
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

/// The `std` bridge (`silica_native`), for Rust `std` programs.
#[cfg(feature = "native")]
pub mod native {
    extern crate std;
    use super::{Grant, Platform};
    use silica_native::{CapHandle, NativeChannel, OwnedMem, ReadLentMem, rights, slots};
    use silica_shm::mmio::Mmio;

    /// Programs built on Rust `std` and Silica's libc.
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
