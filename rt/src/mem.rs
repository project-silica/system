//! The program's memory: Untyped capabilities handed out in blocks and
//! taken back.
//!
//! The kernel gives memory out of an Untyped from the front and takes it
//! back only when everything made from that Untyped is gone. So memory that
//! comes and goes is managed here, in blocks: a block is an Untyped of its
//! own, made from one of the program's sources; whoever is done with a block
//! revokes it, which destroys everything made from it, and the empty block
//! goes back to a buddy tree over the sources (`blocks`): split to serve
//! a smaller request, merged with its buddy when both are free, so memory
//! given back at one size serves any other.
//!
//! A program's source is its own Untyped ([`crate::slots::UNTYPED`]); the
//! root task's are all the memory of the machine.

use crate::ipc::{free_slot, release_slot};
use crate::lock::Lock;
use crate::mmio::Mmio;
use crate::slots;
use crate::sys::{self, Cap, Error, ObjectType};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

mod blocks;
mod va;

/// The program's blocks (`blocks`), under a lock: a program's threads
/// allocate at once, and the heap asks for chunks holding its own lock.
pub(crate) static TREE: Lock<blocks::Blocks> = Lock::new(blocks::Blocks::new());

fn with<R>(f: impl FnOnce(&mut blocks::Blocks) -> R) -> R {
    TREE.with(f)
}

/// The kernel's side of the tree: the program's own CapSpace.
struct Kernel;

impl blocks::Ops for Kernel {
    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
        let slot = crate::ipc::take_free_slot().ok_or(Error::NoMemory)?;
        sys::retype(Cap(parent), ObjectType::Untyped, bits, slots::SPACE, slot, 1).inspect_err(|_| release_slot(slot))?;
        Ok(slot)
    }

    fn delete(&mut self, slot: u64) {
        // SAFETY: an empty block of the tree's, which nothing names.
        #[allow(unsafe_code)]
        let _ = unsafe { sys::cap_delete(Cap(slot)) };
        release_slot(slot);
    }

    fn table(&mut self, block: u64, bits: u8) -> Option<blocks::Table> {
        let bytes = 1usize << bits;
        let frame = crate::ipc::take_free_slot()?;
        let mapped = sys::retype(Cap(block), ObjectType::Frame, bits, slots::SPACE, frame, 1)
            .ok()
            .and_then(|()| reserve(bytes, bytes.min(1 << sys::LARGE_BITS)))
            .and_then(|at| {
                let rw = sys::Rights(sys::Rights::READ.0 | sys::Rights::WRITE.0);
                // SAFETY: nothing was mapped at `at`, which nothing names.
                #[allow(unsafe_code)]
                sys::map(slots::ASPACE, Cap(frame), at, rw).inspect_err(|_| unsafe { unreserve(at, bytes) }).ok()?;
                Some(at)
            });
        let Some(at) = mapped else {
            // SAFETY: the block holds at most the frame above, mapped nowhere.
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_revoke(Cap(block)) };
            release_slot(frame);
            return None;
        };
        // SAFETY: `bytes` of zeroed memory, aligned to a page, mapped for
        // this table alone until `drop_table`; all zeros is a `Record`.
        #[allow(unsafe_code)]
        let records = unsafe {
            core::slice::from_raw_parts_mut(
                core::ptr::with_exposed_provenance_mut::<blocks::Record>(at),
                bytes / size_of::<blocks::Record>(),
            )
        };
        Some(blocks::Table { records, block, frame })
    }

    fn drop_table(&mut self, table: blocks::Table) -> u64 {
        let blocks::Table { records, block, frame } = table;
        let (at, bytes) = (records.as_ptr().expose_provenance(), size_of_val(records));
        // SAFETY: the table was the only use of this memory, and is gone.
        #[allow(unsafe_code)]
        unsafe {
            let _ = sys::cap_revoke(Cap(block));
            unreserve(at, bytes);
        }
        release_slot(frame);
        block
    }
}

/// Bytes [`alloc()`] can still give out: the free blocks, which a block
/// given back with [`free`] joins at once, and what the heap keeps for its next
/// large requests, which goes back before anything is refused.
pub fn available() -> u64 {
    unused() + KEPT.load(Ordering::Relaxed)
}

/// Bytes in free blocks.
pub(crate) fn unused() -> u64 {
    with(|b| b.available())
}

/// Bytes the heap keeps for its next large requests.
static KEPT: AtomicU64 = AtomicU64::new(0);

/// The heap now keeps `bytes`.
pub(crate) fn kept(bytes: u64) {
    KEPT.store(bytes, Ordering::Relaxed);
    watch();
}

/// Add `untyped`, of `2^bits` bytes, to what [`alloc()`] makes blocks from.
/// A request is served from the smallest free block that holds it, so
/// large ones stay whole for large requests. A source the table has no
/// room for is not used. Call it while the program has one thread.
pub fn add_source(untyped: Cap, bits: u8) {
    with(|b| b.add_source(&mut Kernel, untyped.0, bits));
}

/// An empty Untyped of `2^bits` bytes, or `NoMemory`.
#[inline(never)]
pub fn alloc(bits: u8) -> Result<Cap, Error> {
    if crate::ipc::slots_low() {
        crate::ipc::try_grow_cspace(true);
    }
    let mut r = take(bits);
    if matches!(r, Err(Error::NoMemory)) && crate::ipc::try_grow_cspace(true) {
        r = take(bits);
    }
    if matches!(r, Err(Error::NoMemory)) && SPARE.with(|spare| *spare).is_some_and(|give_way| give_way()) {
        r = take(bits);
    }
    watch();
    r
}

/// Gives back what the program's heap keeps for its next requests, and says
/// whether that was anything. Set by the heap when it is first used: most
/// drivers have none, and naming it here put its code in every program.
pub(crate) static SPARE: Lock<Option<fn() -> bool>> = Lock::new(None);

#[inline(never)]
fn take(bits: u8) -> Result<Cap, Error> {
    with(|b| b.alloc(&mut Kernel, bits)).map(Cap)
}

/// The low-memory watch ([`watch_low`]): the mark, the capability to signal
/// (0: none) and whether it may be signalled (armed until it is, again once
/// memory is back above the mark).
static LOW_MARK: AtomicU64 = AtomicU64::new(0);
static LOW_NOTE: AtomicU64 = AtomicU64::new(0);
static LOW_ARMED: AtomicBool = AtomicBool::new(false);

/// Be told before memory runs out: `note` (a notification capability,
/// badged with the bits to set) is signalled once when what [`alloc()`] can
/// still give falls below `mark` bytes, and once more each time it falls
/// below again after rising to the mark or above. A program with caches or
/// buffers it can do without lets them go then (and calls [`trim`]), so a
/// request that needs memory finds it instead of failing half done. It is
/// looked at when memory is taken or given back, never on a timer: a program
/// that does neither is not woken. One watch per program; a later call
/// replaces it, and `Cap::NONE` ends it.
pub fn watch_low(mark: u64, note: Cap) {
    LOW_MARK.store(mark, Ordering::Relaxed);
    LOW_ARMED.store(true, Ordering::Relaxed);
    LOW_NOTE.store(note.0, Ordering::Release);
    watch();
}

/// After memory was taken or given back: signal the watch on a fall below
/// its mark, re-arm it on a rise to the mark. Nothing for a program without
/// one.
fn watch() {
    let note = LOW_NOTE.load(Ordering::Acquire);
    if note == 0 {
        return;
    }
    if available() < LOW_MARK.load(Ordering::Relaxed) {
        if LOW_ARMED.swap(false, Ordering::Relaxed) {
            let _ = sys::signal(Cap(note));
        }
    } else {
        LOW_ARMED.store(true, Ordering::Relaxed);
    }
}

/// Give back what the program's heap keeps for its next request (a wholly
/// free chunk and the large requests freed last, kept so that taking and
/// giving back in turn costs nothing). [`alloc()`] does it before it refuses
/// anything; a program that is to be small, or one with little to do for now,
/// does it at once. The bytes given back.
pub fn trim() -> u64 {
    // The program's heap is the global allocator only on Silica itself.
    #[cfg(target_os = "silica")]
    let n = crate::HEAP.trim();
    #[cfg(not(target_os = "silica"))]
    let n = 0;
    watch();
    n
}

/// What a C library's `malloc` and `free` are made of: the program's heap,
/// each call for the thread whose [`Cache`](crate::heap::Cache) it names. A
/// program built for anything but Silica has no such heap: nothing is served.
#[cfg_attr(not(target_os = "silica"), allow(unused_variables))]
pub mod heap {
    use crate::heap::Cache;
    use core::alloc::Layout;

    /// As [`core::alloc::GlobalAlloc::alloc`]: null when there is no memory.
    #[inline]
    pub fn alloc(cache: &mut Cache, layout: Layout) -> *mut u8 {
        #[cfg(target_os = "silica")]
        return crate::HEAP.alloc_from(cache, layout);
        #[cfg(not(target_os = "silica"))]
        core::ptr::null_mut()
    }

    /// As [`core::alloc::GlobalAlloc::alloc_zeroed`]: memory that is new is
    /// not written again to make it zero.
    pub fn alloc_zeroed(cache: &mut Cache, layout: Layout) -> *mut u8 {
        #[cfg(target_os = "silica")]
        return crate::HEAP.alloc_zeroed_from(cache, layout);
        #[cfg(not(target_os = "silica"))]
        core::ptr::null_mut()
    }

    /// What is at `p`, in `layout`'s size at least, there or elsewhere: null,
    /// and `p` is as it was, when there is no memory or `p` is not the heap's.
    ///
    /// # Safety
    /// `p` came from the program's heap. If the answer is another address,
    /// nothing uses `p` any more.
    #[allow(unsafe_code)]
    pub unsafe fn realloc(cache: &mut Cache, p: *mut u8, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on.
        #[cfg(target_os = "silica")]
        return unsafe { crate::HEAP.realloc_from(cache, p, layout) };
        #[cfg(not(target_os = "silica"))]
        core::ptr::null_mut()
    }

    /// Free what the heap gave out, to any thread and by any means.
    ///
    /// # Safety
    /// `p` is null or came from the program's heap and nothing uses it any
    /// more.
    #[allow(unsafe_code)]
    #[inline]
    pub unsafe fn free(cache: &mut Cache, p: *mut u8) {
        // SAFETY: the caller's promise, passed on.
        #[cfg(target_os = "silica")]
        unsafe {
            crate::HEAP.free_to(cache, p)
        }
    }

    /// The bytes there are at `p`, or `0` if it is null or not the heap's.
    #[inline]
    pub fn usable_size(p: *const u8) -> usize {
        #[cfg(target_os = "silica")]
        return crate::HEAP.usable_size(p);
        #[cfg(not(target_os = "silica"))]
        0
    }

    /// Give back all that `cache` keeps: its thread is ending.
    pub fn flush(cache: &mut Cache) {
        #[cfg(target_os = "silica")]
        crate::HEAP.flush(cache);
    }
}

/// Give back the block `block` of `2^bits` bytes from [`alloc()`]: everything
/// made from it is destroyed, in whatever CapSpace its capabilities are,
/// and its memory serves the next request of any size.
///
/// # Safety
/// Nothing the program still uses may be made from the block: no memory it
/// has mapped and references, no object it will name again.
#[allow(unsafe_code)]
pub unsafe fn free(block: Cap, bits: u8) {
    let _ = bits;
    // Emptied before the lock is taken: destroying what was made from it
    // can take long (a CapSpace's slots, a large frame's mappings).
    // SAFETY: the caller's promise is this function's.
    if unsafe { sys::cap_revoke(block) }.is_err() {
        return; // not a block: nothing to keep
    }
    if !with(|b| b.free(&mut Kernel, block.0)) {
        // Not one the tree handed out: let it go.
        // SAFETY: the block is empty and is the caller's to give up.
        let _ = unsafe { sys::cap_delete(block) };
        release_slot(block.0);
    }
    watch();
}

/// A kernel object with a block of memory to itself, so that freeing it
/// gives its memory back. For objects that come and go; one that lives as
/// long as the program can be retyped from [`slots::UNTYPED`] directly.
#[derive(Debug)]
pub struct Object {
    cap: Cap,
    block: Cap,
    bits: u8,
}

impl Object {
    /// A new object of type `ty` and size `2^bits` bytes (`bits` is 0 for
    /// the types that have one size), in a slot of the program's CapSpace.
    pub fn new(ty: ObjectType, bits: u8) -> Result<Object, Error> {
        let block_bits = ty.storage_bits(bits.into())?;
        let block = alloc(block_bits)?;
        // The allocator already returned an Untyped of exactly this size.
        if ty == ObjectType::Untyped {
            return Ok(Object { cap: block, block, bits: block_bits });
        }
        let made = free_slot()
            .ok_or(Error::NoMemory)
            .and_then(|slot| sys::retype(block, ty, bits, slots::SPACE, slot, 1).map(|()| slot).inspect_err(|_| release_slot(slot)));
        match made {
            Ok(slot) => Ok(Object { cap: Cap(slot), block, bits: block_bits }),
            Err(e) => {
                // SAFETY: nothing was made from the block.
                #[allow(unsafe_code)]
                unsafe {
                    free(block, block_bits)
                };
                Err(e)
            }
        }
    }

    /// The capability to the object: the original, from which the ones
    /// given to others are derived.
    pub fn cap(&self) -> Cap {
        self.cap
    }

    /// Destroy the object, with every capability to it anywhere, and take
    /// its memory back.
    ///
    /// # Safety
    /// As for [`free`]: the program must not still be using the object
    /// (a mapped frame it holds references into, most of all).
    #[allow(unsafe_code)]
    pub unsafe fn destroy(self) {
        // SAFETY: the caller's promise is this function's.
        unsafe { free(self.block, self.bits) };
        if self.cap != self.block {
            release_slot(self.cap.0);
        }
    }
}

/// Grow this process's `AddressSpace` page-table pool on demand by donating
/// a 64 KiB RAM `Frame` (`+15` page-table pages) via `Syscall::Grow`.
pub fn grow_aspace() -> Result<(), Error> {
    const CHUNK_BITS: u8 = 16; // 64 KiB = 1 header page + 15 page-table pages
    let obj = Object::new(ObjectType::Frame, CHUNK_BITS)?;
    let slot = obj.cap();
    match sys::grow(slots::ASPACE, slot) {
        Ok(()) => {
            // `Grow` consumed `slot` into the AddressSpace; keep the backing
            // Untyped block alive for the lifetime of this process.
            release_slot(slot.0);
            let _ = obj;
            Ok(())
        }
        Err(e) => {
            // SAFETY: `Grow` failed, so `obj` was not attached anywhere.
            #[allow(unsafe_code)]
            unsafe {
                obj.destroy()
            };
            Err(e)
        }
    }
}

/// Map `frame` at `at` in `slots::ASPACE`, automatically growing the
/// address space's page-table pool via [`grow_aspace`] on `Error::NoMemory`.
pub fn map_growing(frame: Cap, at: usize, rights: sys::Rights) -> Result<(), Error> {
    growing(|| sys::map(slots::ASPACE, frame, at, rights))
}

/// `change` to this program's address space, made again with more page
/// tables when it has too few.
fn growing(change: impl Fn() -> Result<(), Error>) -> Result<(), Error> {
    match change() {
        Err(Error::NoMemory) => {
            grow_aspace()?;
            change()
        }
        r => r,
    }
}

/// Atomically update PTE permissions for `[at, at + len)` in `slots::ASPACE`,
/// automatically growing the page-table pool if splitting a large leaf needs
/// a new table page (`Error::NoMemory`).
///
/// # Safety
/// Same as [`sys::protect`].
#[allow(unsafe_code)]
pub unsafe fn protect_growing(at: usize, len: usize, rights: sys::Rights) -> Result<(), Error> {
    // SAFETY: caller's contract matches `sys::protect`.
    growing(|| unsafe { sys::protect(slots::ASPACE, at, len, rights) })
}

/// Where this program's own mappings go: 64 GiB to 512 GiB (448 GiB, below
/// the lowest 2^39 IOMMU address limit so drivers can hand the same addresses
/// to devices). Backed by a coalescing free-list interval allocator so callers
/// that explicitly unmap and call [`unreserve`] recycle VA space without leaks.
const RESERVE_BASE: u64 = 0x10_0000_0000;
const RESERVE_END: u64 = 0x80_0000_0000;
pub(crate) static RESERVE_POOL: Lock<va::VaPool> = Lock::new(va::VaPool::new());

/// `bytes` of this program's address space that nothing else will be mapped
/// in, at a multiple of `align` (a power of two, at least a page): where to
/// map a frame.
pub fn reserve(bytes: usize, align: usize) -> Option<usize> {
    RESERVE_POOL.with(|p| p.alloc(RESERVE_BASE, RESERVE_END, bytes as u64, align.max(4096) as u64)).map(|a| a as usize)
}

/// Return a previously [`reserve`]d virtual address range `[addr, addr + bytes)`
/// back to the free-list pool with automatic coalescing.
///
/// # Safety
/// Nothing may be mapped in `[addr, addr + bytes)`, and no live pointer or
/// [`Mmio`] handle may ever access this range again.
#[allow(unsafe_code)]
pub unsafe fn unreserve(addr: usize, bytes: usize) {
    RESERVE_POOL.with(|p| p.free(RESERVE_BASE, addr as u64, bytes as u64));
}

/// Where memory lent by other programs is mapped ([`map_peer`], [`Lent`]):
/// 512 GiB to 16 TiB (15.5 TiB). A peer can take its memory back at any moment
/// (it revokes the frame, or ends), which unmaps it here. A program's supervisor
/// answers a fault in this range by mapping a page of zeros in its place, so
/// reading or writing lent memory never stops the program.
pub const PEER_BASE: u64 = 0x80_0000_0000;
/// One past the end of that range (16 TiB).
pub const PEER_END: u64 = 0x1000_0000_0000;
pub(crate) static PEER_POOL: Lock<va::VaPool> = Lock::new(va::VaPool::new());

/// Map `frame`, of `2^bits` bytes, lent by another program, with `rights`,
/// and say where. See [`PEER_BASE`] for what happens when the lender takes
/// it back.
pub fn map_peer(frame: Cap, bits: u8, rights: sys::Rights) -> Result<usize, Error> {
    let size = 1u64.checked_shl(bits as u32).ok_or(Error::BadArg)?;
    let align = size.min(1 << sys::LARGE_BITS);
    let start = PEER_POOL.with(|p| p.alloc(PEER_BASE, PEER_END, size, align)).ok_or(Error::NoMemory)?;
    if let Err(e) = map_growing(frame, start as usize, rights) {
        PEER_POOL.with(|p| p.free(PEER_BASE, start, size));
        return Err(e);
    }
    Ok(start as usize)
}

/// [`map_peer`], as shared memory: the frame read and written one access
/// at a time, because its lender may be writing it too. Safe to use for as
/// long as the program likes: when the lender takes it back the range reads
/// as zeros, and its addresses are never given to anything else.
pub fn peer(frame: Cap, bits: u8, rights: sys::Rights) -> Result<Mmio, Error> {
    let at = map_peer(frame, bits, rights)?;
    // SAFETY: just mapped among lent memory (see above), whose addresses no
    // other mapping ever takes: accesses there reach this frame, or zeros.
    #[allow(unsafe_code)]
    Ok(unsafe { Mmio::new(at, 1 << bits) })
}

/// Lent memory a provider maps for one client at a time and lets go of when
/// that client goes: the network stack's programs' memory, a queue's
/// rings, a display's pixels. [`peer`] never gives its addresses to
/// anything else, which costs a fresh range for every client a provider
/// ever had (512 GiB of them, so a client lending 256 MiB and ending in a
/// loop ran a provider out after about two thousand); a `Lent` gives its
/// addresses back when it is dropped, emptied first of whatever is mapped
/// there (the frame, if its lender has not taken it back, and any page of
/// zeros the supervisor put in its place), and the next `Lent` of the same
/// size takes them.
///
/// What its region reads before the drop is the lender's memory, or zeros
/// once the lender takes it back, as with [`peer`]. A copy of the region
/// (`Mmio` is `Copy`) kept past the drop reaches whatever is lent next at
/// the same addresses: keep the region, and every part of it, in the same
/// structure as the `Lent`, so that they go together.
#[derive(Debug)]
pub struct Lent {
    region: Mmio,
}

impl Lent {
    /// Map `frame`, of `2^bits` bytes, lent by another program, with
    /// `rights`.
    pub fn map(frame: Cap, bits: u8, rights: sys::Rights) -> Result<Lent, Error> {
        let size = 1usize.checked_shl(bits as u32).ok_or(Error::BadArg)?;
        let align = (size as u64).min(1 << sys::LARGE_BITS);
        let at = PEER_POOL.with(|p| p.alloc(PEER_BASE, PEER_END, size as u64, align)).ok_or(Error::NoMemory)? as usize;
        if let Err(e) = map_growing(frame, at, rights) {
            PEER_POOL.with(|p| p.free(PEER_BASE, at as u64, size as u64));
            return Err(e);
        }
        // SAFETY: just mapped among lent memory, whose range no other
        // mapping takes until this value is dropped (see above).
        #[allow(unsafe_code)]
        Ok(Lent { region: unsafe { Mmio::new(at, size) } })
    }

    /// The memory, read and written one access at a time (its lender may be
    /// writing it too); see [`Lent`] for how long it may be used.
    pub fn region(&self) -> Mmio {
        self.region
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        let (at, len) = (self.region.addr(), self.region.len());
        // SAFETY: the range is this value's alone, and it is going.
        #[allow(unsafe_code)]
        let cleared = unsafe { sys::unmap_range(slots::ASPACE, at, len) };
        // A range that could not be emptied is not used again.
        if cleared.is_ok() {
            PEER_POOL.with(|p| p.free(PEER_BASE, at as u64, len as u64));
        }
    }
}

/// Map `frame`, of `2^bits` bytes, somewhere in this program with `rights`,
/// and say where. The mapping lasts until the capability is deleted or
/// unmapped.
pub fn map(frame: Cap, bits: u8, rights: sys::Rights) -> Result<usize, Error> {
    map_somewhere(bits, |at| sys::map(slots::ASPACE, frame, at, rights))
}

/// Map a device `frame`, of `2^bits` bytes, write-combining (`MAP_WRITE_COMBINE`)
/// with `rights`, for linear framebuffers.
pub fn map_wc(frame: Cap, bits: u8, rights: sys::Rights) -> Result<usize, Error> {
    map_somewhere(bits, |at| sys::map_wc(slots::ASPACE, frame, at, rights))
}

/// The `2^bits` bytes of address space `map` maps a frame at.
fn map_somewhere(bits: u8, map: impl Fn(usize) -> Result<(), Error>) -> Result<usize, Error> {
    let size = 1usize.checked_shl(bits as u32).ok_or(Error::BadArg)?;
    let at = reserve(size, size.min(1 << sys::LARGE_BITS)).ok_or(Error::NoMemory)?;
    if let Err(e) = growing(|| map(at)) {
        // SAFETY: mapping failed so nothing is mapped at `at`.
        #[allow(unsafe_code)]
        unsafe {
            unreserve(at, size)
        };
        return Err(e);
    }
    Ok(at)
}

/// Memory of this program's own: a frame of `2^bits` bytes from its
/// Untyped, mapped readable and writable, zeroed. Unmapped and returned to
/// the program's Untyped when dropped.
#[derive(Debug)]
pub struct Memory {
    frame: Option<Object>,
    addr: usize,
    bits: u8,
}

impl Memory {
    /// New memory of `2^bits` bytes (at least a page: `bits` from 12).
    pub fn new(bits: u8) -> Result<Memory, Error> {
        let frame = Object::new(ObjectType::Frame, bits)?;
        match map(frame.cap(), bits, sys::Rights(sys::Rights::READ.0 | sys::Rights::WRITE.0)) {
            Ok(addr) => Ok(Memory { frame: Some(frame), addr, bits }),
            Err(e) => {
                // SAFETY: the frame was never mapped; nothing uses it.
                #[allow(unsafe_code)]
                unsafe {
                    frame.destroy()
                };
                Err(e)
            }
        }
    }

    /// Where it is mapped.
    pub fn addr(&self) -> usize {
        self.addr
    }

    /// Its size in bytes.
    pub fn len(&self) -> usize {
        1 << self.bits
    }

    /// Whether it is empty (never: the smallest is a page).
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Its size in bits.
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// The memory as shared memory: read and written one access at a time
    /// (as device registers are), because another program or a device may
    /// be writing it too. Accesses after the memory is freed fault: its
    /// addresses are never given to anything else.
    pub fn shared(&self) -> Mmio {
        // SAFETY: this frame's own mapping, for as long as it lives; after
        // that the range is mapped to nothing, ever (`reserve`).
        #[allow(unsafe_code)]
        unsafe {
            Mmio::new(self.addr, self.len())
        }
    }

    /// The frame capability: the original, to derive what others are given
    /// from (a device address space maps a copy, a peer gets a derived one).
    pub fn frame(&self) -> Cap {
        self.frame.as_ref().map_or(Cap::NONE, Object::cap)
    }

    /// Take the memory back from everyone it was lent to: every capability
    /// derived from its frame is deleted, and what was mapped through one is
    /// unmapped. This program's own mapping stays.
    pub fn take_back(&self) -> Result<(), Error> {
        // SAFETY: what goes are mappings made from derived capabilities,
        // other programs' and `Lent` ones, and both are only ever reached
        // one access at a time, which faults; `addr` is mapped from the
        // original.
        #[allow(unsafe_code)]
        unsafe {
            sys::cap_revoke(self.frame())
        }
    }

    /// Unmap it and give the memory back.
    ///
    /// # Safety
    /// Nothing may still refer to the memory: no reference into it, and no
    /// device still told to write there.
    #[allow(unsafe_code)]
    pub unsafe fn free(self) {
        drop(self);
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        if let Some(frame) = self.frame.take() {
            // SAFETY: safe code only reaches this mapping via `Mmio`, which
            // faults once unmapped because `reserve` never reuses VA ranges;
            // revoking the frame drops all derived peer/device mappings too.
            #[allow(unsafe_code)]
            unsafe {
                frame.destroy()
            };
        }
    }
}

/// Memory of the program's own that is only ever read and written through
/// [`SharedMemory::shared`] (one access at a time), given back when it is
/// dropped: rings a program shares with a driver or a service.
#[derive(Debug)]
pub struct SharedMemory(Memory);

impl SharedMemory {
    /// New memory of `2^bits` bytes (at least a page), zeroed.
    pub fn new(bits: u8) -> Result<SharedMemory, Error> {
        Memory::new(bits).map(SharedMemory)
    }

    /// The memory, read and written one access at a time.
    pub fn shared(&self) -> Mmio {
        self.0.shared()
    }

    /// The frame capability, to derive what others are given from.
    pub fn frame(&self) -> Cap {
        self.0.frame()
    }
}

/// Memory of the program's own that only it ever writes: other programs
/// are given read-only capabilities to it ([`ReadLentMemory::lend`]) and
/// nothing else, so the program holds it as an ordinary mutable slice and
/// draws into it at memory speed. Pixel buffers lent to a compositor.
///
/// Others reading while the program writes may see a mix of old and new
/// words; a protocol that cares says when the program may write (a
/// compositor's buffer swap). Given back when dropped: a reader's mapping
/// then reads zeros.
#[derive(Debug)]
pub struct ReadLentMemory(Memory);

impl ReadLentMemory {
    /// New memory of `2^bits` bytes (at least a page), zeroed.
    pub fn new(bits: u8) -> Result<ReadLentMemory, Error> {
        Memory::new(bits).map(ReadLentMemory)
    }

    /// Its size in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty (never: the smallest is a page).
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Its size in bits.
    pub fn bits(&self) -> u8 {
        self.0.bits()
    }

    /// A read-only capability to it, in a fresh slot, to lend to another
    /// program. The only capability to it the type ever hands out.
    pub fn lend(&self) -> Result<crate::ipc::Handle, Error> {
        let slot = free_slot().ok_or(Error::NoMemory)?;
        if let Err(e) = sys::cap_derive(slots::SPACE, slot, self.0.frame(), sys::Rights::READ, 0) {
            crate::ipc::release_slot(slot);
            return Err(e);
        }
        Ok(crate::ipc::Handle::new(Cap(slot)))
    }

    /// The memory as 32-bit words, to write.
    pub fn words_mut(&mut self) -> &mut [u32] {
        // SAFETY: the program's own read-write mapping, aligned to its size
        // (at least a page), alive as long as `self`, which the borrow ties
        // the slice to. No other writer exists: the frame capability never
        // leaves this type except as read-only derivations (`lend`), and
        // rights only shrink when derived, so no program, this one
        // included, can map it writable elsewhere. Readers in other address
        // spaces do not alias this slice in this program's memory model.
        #[allow(unsafe_code)]
        unsafe {
            core::slice::from_raw_parts_mut(self.0.addr() as *mut u32, self.0.len() / 4)
        }
    }
}

/// The provider's private revocation root for a single outgoing Untyped.
/// No access to the root is exported. The child is moved, never minted.
#[derive(Debug)]
pub struct UntypedLease(Option<Object>);

impl UntypedLease {
    /// Prepare a transferable child and a separately owned parent. The kernel
    /// requires a strictly smaller child, so independent revocation costs one
    /// extra order. Drop the parent to revoke even a child sent through IPC.
    pub fn prepare(bits: u8) -> Result<(Self, crate::ipc::Handle), Error> {
        let parent_bits = bits.checked_add(1).ok_or(Error::BadArg)?;
        let root = Self(Some(Object::new(ObjectType::Untyped, parent_bits)?));
        let slot = free_slot().ok_or(Error::NoMemory)?;
        let parent = root.0.as_ref().ok_or(Error::BadCap)?.cap();
        sys::retype(parent, ObjectType::Untyped, bits, slots::SPACE, slot, 1).inspect_err(|_| release_slot(slot))?;
        Ok((root, crate::ipc::Handle::new(Cap(slot))))
    }

    /// After IPC has disposed of unsent handles, only a delivered child
    /// or its descendants can keep this root populated.
    pub fn outstanding(&self) -> Result<bool, Error> {
        let parent = self.0.as_ref().ok_or(Error::BadCap)?;
        Ok(sys::inspect_slot(slots::SPACE, parent.cap().0)?.ok_or(Error::BadCap)?.derived)
    }
}

impl Drop for UntypedLease {
    fn drop(&mut self) {
        if let Some(parent) = self.0.take() {
            // SAFETY: the private root is never mapped or used as a heap
            // source. Its only child is an outgoing, revocable capability.
            #[allow(unsafe_code)]
            unsafe {
                parent.destroy()
            }
        }
    }
}

/// A kernel object that is never mapped (a notification, an endpoint, a
/// scheduling context), destroyed with every capability to it when it is
/// dropped. Safe where [`Object::destroy`] is not: nothing in the program
/// can refer into an object that is not memory, and a capability to one
/// that is gone is simply empty.
#[derive(Debug)]
pub struct OwnedObject(Option<Object>);

impl OwnedObject {
    /// A new object of type `ty` (not a frame or an Untyped: memory is
    /// [`Memory`] or [`SharedMemory`]) and size `2^bits` bytes.
    pub fn new(ty: ObjectType, bits: u8) -> Result<OwnedObject, Error> {
        if matches!(ty, ObjectType::Frame | ObjectType::Untyped | ObjectType::AddressSpace) {
            return Err(Error::BadArg);
        }
        Object::new(ty, bits).map(|o| OwnedObject(Some(o)))
    }

    /// The capability to the object.
    pub fn cap(&self) -> Cap {
        self.0.as_ref().map_or(Cap::NONE, Object::cap)
    }
}

impl Drop for OwnedObject {
    fn drop(&mut self) {
        if let Some(o) = self.0.take() {
            // SAFETY: not memory (`new` refuses the types that are), so
            // nothing of the program refers into it.
            #[allow(unsafe_code)]
            unsafe {
                o.destroy()
            };
        }
    }
}
