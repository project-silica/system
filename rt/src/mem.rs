use crate::ipc::{free_slot, release_slot};
use crate::lock::Lock;
use crate::mmio::Mmio;
use crate::slots;
use crate::sys::{self, Cap, Error, ObjectType};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

mod blocks;
mod borrowed;
mod va;

pub use borrowed::{Borrowed, Lender};

pub(crate) static TREE: Lock<blocks::Blocks> = Lock::new(blocks::Blocks::new());

fn with<R>(f: impl FnOnce(&mut blocks::Blocks) -> R) -> R {
    TREE.with(f)
}

struct Kernel;

impl blocks::Ops for Kernel {
    fn carve(&mut self, parent: u64, bits: u8) -> Result<u64, Error> {
        let slot = crate::ipc::take_free_slot().ok_or(Error::NoMemory)?;
        sys::retype(Cap(parent), ObjectType::Untyped, bits, slots::SPACE, slot, 1).inspect_err(|_| release_slot(slot))?;
        Ok(slot)
    }

    fn delete(&mut self, slot: u64) {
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
                #[allow(unsafe_code)]
                sys::map(slots::ASPACE, Cap(frame), at, rw).inspect_err(|_| unsafe { unreserve(at, bytes) }).ok()?;
                Some(at)
            });
        let Some(at) = mapped else {
            #[allow(unsafe_code)]
            let _ = unsafe { sys::cap_revoke(Cap(block)) };
            release_slot(frame);
            return None;
        };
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
        #[allow(unsafe_code)]
        unsafe {
            let _ = sys::cap_revoke(Cap(block));
            unreserve(at, bytes);
        }
        release_slot(frame);
        block
    }
}

pub fn available() -> u64 {
    unused() + KEPT.load(Ordering::Relaxed)
}

static ELASTIC: Lock<Option<&'static dyn borrowed::Elastic>> = Lock::new(None);

fn elastic() -> Option<&'static dyn borrowed::Elastic> {
    ELASTIC.with(|e| *e)
}

fn lent() -> u64 {
    elastic().map_or(0, |e| e.room())
}

pub fn obtainable() -> u64 {
    available() + lent()
}

pub(crate) fn unused_or_lent() -> u64 {
    unused() + lent()
}

pub(crate) fn unused() -> u64 {
    with(|b| b.available())
}

static KEPT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn kept(bytes: u64) {
    KEPT.store(bytes, Ordering::Relaxed);
    watch();
}

pub fn add_source(untyped: Cap, bits: u8) {
    with(|b| b.add_source(&mut Kernel, untyped.0, bits));
}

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

pub(crate) static SPARE: Lock<Option<fn() -> bool>> = Lock::new(None);

#[inline(never)]
fn take(bits: u8) -> Result<Cap, Error> {
    with(|b| b.alloc(&mut Kernel, bits)).map(Cap)
}

static LOW_MARK: AtomicU64 = AtomicU64::new(0);
static LOW_NOTE: AtomicU64 = AtomicU64::new(0);
static LOW_ARMED: AtomicBool = AtomicBool::new(false);

pub fn watch_low(mark: u64, note: Cap) {
    LOW_MARK.store(mark, Ordering::Relaxed);
    LOW_ARMED.store(true, Ordering::Relaxed);
    LOW_NOTE.store(note.0, Ordering::Release);
    watch();
}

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

pub fn trim() -> u64 {
    #[cfg(target_os = "silica")]
    let n = crate::HEAP.trim();
    #[cfg(not(target_os = "silica"))]
    let n = 0;
    watch();
    n
}

#[cfg_attr(not(target_os = "silica"), allow(unused_variables))]
pub mod heap {
    use crate::heap::Cache;
    use core::alloc::Layout;

    #[inline]
    pub fn alloc(cache: &mut Cache, layout: Layout) -> *mut u8 {
        #[cfg(target_os = "silica")]
        return crate::HEAP.alloc_from(cache, layout);
        #[cfg(not(target_os = "silica"))]
        core::ptr::null_mut()
    }

    pub fn alloc_zeroed(cache: &mut Cache, layout: Layout) -> *mut u8 {
        #[cfg(target_os = "silica")]
        return crate::HEAP.alloc_zeroed_from(cache, layout);
        #[cfg(not(target_os = "silica"))]
        core::ptr::null_mut()
    }

    #[allow(unsafe_code)]
    pub unsafe fn realloc(cache: &mut Cache, p: *mut u8, layout: Layout) -> *mut u8 {
        #[cfg(target_os = "silica")]
        return unsafe { crate::HEAP.realloc_from(cache, p, layout) };
        #[cfg(not(target_os = "silica"))]
        core::ptr::null_mut()
    }

    #[allow(unsafe_code)]
    #[inline]
    pub unsafe fn free(cache: &mut Cache, p: *mut u8) {
        #[cfg(target_os = "silica")]
        unsafe {
            crate::HEAP.free_to(cache, p)
        }
    }

    #[inline]
    pub fn usable_size(p: *const u8) -> usize {
        #[cfg(target_os = "silica")]
        return crate::HEAP.usable_size(p);
        #[cfg(not(target_os = "silica"))]
        0
    }

    pub fn flush(cache: &mut Cache) {
        #[cfg(target_os = "silica")]
        crate::HEAP.flush(cache);
    }
}

#[allow(unsafe_code)]
pub unsafe fn free(block: Cap, bits: u8) {
    let _ = bits;
    if unsafe { sys::cap_revoke(block) }.is_err() {
        return;
    }
    if !with(|b| b.free(block.0)) {
        let _ = unsafe { sys::cap_delete(block) };
        release_slot(block.0);
    }
    watch();
}

#[derive(Debug)]
pub struct Object {
    cap: Cap,
    block: Cap,
    bits: u8,
    borrowed: bool,
}

impl Object {
    pub fn new(ty: ObjectType, bits: u8) -> Result<Object, Error> {
        let block_bits = ty.storage_bits(bits.into())?;
        let block = alloc(block_bits)?;
        if ty == ObjectType::Untyped {
            return Ok(Object { cap: block, block, bits: block_bits, borrowed: false });
        }
        let made = free_slot()
            .ok_or(Error::NoMemory)
            .and_then(|slot| sys::retype(block, ty, bits, slots::SPACE, slot, 1).map(|()| slot).inspect_err(|_| release_slot(slot)));
        match made {
            Ok(slot) => Ok(Object { cap: Cap(slot), block, bits: block_bits, borrowed: false }),
            Err(e) => {
                #[allow(unsafe_code)]
                unsafe {
                    free(block, block_bits)
                };
                Err(e)
            }
        }
    }

    pub fn frame(bits: u8) -> Result<Object, Error> {
        const OWN: u64 = 512 << 10;
        let Some(lender) = elastic() else { return Object::new(ObjectType::Frame, bits) };
        if unused() >= (1 << bits) + OWN
            && let Ok(own) = Object::new(ObjectType::Frame, bits)
        {
            return Ok(own);
        }
        lender.frame(bits).or_else(|_| Object::new(ObjectType::Frame, bits))
    }

    pub fn cap(&self) -> Cap {
        self.cap
    }

    pub(crate) fn borrowed(&self) -> bool {
        self.borrowed
    }

    #[allow(unsafe_code)]
    pub unsafe fn destroy(self) {
        if self.borrowed {
            let _ = unsafe { sys::cap_revoke(self.block) };
            if let Some(e) = elastic() {
                e.give_back(self.block);
            }
        } else {
            unsafe { free(self.block, self.bits) };
        }
        if self.cap != self.block {
            release_slot(self.cap.0);
        }
    }
}

pub fn grow_aspace() -> Result<(), Error> {
    const CHUNK_BITS: u8 = 16;
    let obj = Object::new(ObjectType::Frame, CHUNK_BITS)?;
    let slot = obj.cap();
    match sys::grow(slots::ASPACE, slot) {
        Ok(()) => {
            release_slot(slot.0);
            let _ = obj;
            Ok(())
        }
        Err(e) => {
            #[allow(unsafe_code)]
            unsafe {
                obj.destroy()
            };
            Err(e)
        }
    }
}

pub fn map_growing(frame: Cap, at: usize, rights: sys::Rights) -> Result<(), Error> {
    growing(|| sys::map(slots::ASPACE, frame, at, rights))
}

fn growing(change: impl Fn() -> Result<(), Error>) -> Result<(), Error> {
    match change() {
        Err(Error::NoMemory) => {
            grow_aspace()?;
            change()
        }
        r => r,
    }
}

#[allow(unsafe_code)]
pub unsafe fn protect_growing(at: usize, len: usize, rights: sys::Rights) -> Result<(), Error> {
    growing(|| unsafe { sys::protect(slots::ASPACE, at, len, rights) })
}

const RESERVE_BASE: u64 = 0x10_0000_0000;
const RESERVE_END: u64 = 0x80_0000_0000;
pub(crate) static RESERVE_POOL: Lock<va::VaPool> = Lock::new(va::VaPool::new());

pub fn reserve(bytes: usize, align: usize) -> Option<usize> {
    RESERVE_POOL.with(|p| p.alloc(RESERVE_BASE, RESERVE_END, bytes as u64, align.max(4096) as u64)).map(|a| a as usize)
}

#[allow(unsafe_code)]
pub unsafe fn unreserve(addr: usize, bytes: usize) {
    RESERVE_POOL.with(|p| p.free(RESERVE_BASE, addr as u64, bytes as u64));
}

pub const PEER_BASE: u64 = 0x80_0000_0000;
pub const PEER_END: u64 = 0x1000_0000_0000;
pub(crate) static PEER_POOL: Lock<va::VaPool> = Lock::new(va::VaPool::new());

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

pub fn peer(frame: Cap, bits: u8, rights: sys::Rights) -> Result<Mmio, Error> {
    let at = map_peer(frame, bits, rights)?;
    #[allow(unsafe_code)]
    Ok(unsafe { Mmio::new(at, 1 << bits) })
}

#[derive(Debug)]
pub struct Lent {
    region: Mmio,
}

impl Lent {
    pub fn map(frame: Cap, bits: u8, rights: sys::Rights) -> Result<Lent, Error> {
        let size = 1usize.checked_shl(bits as u32).ok_or(Error::BadArg)?;
        let align = (size as u64).min(1 << sys::LARGE_BITS);
        let at = PEER_POOL.with(|p| p.alloc(PEER_BASE, PEER_END, size as u64, align)).ok_or(Error::NoMemory)? as usize;
        if let Err(e) = map_growing(frame, at, rights) {
            PEER_POOL.with(|p| p.free(PEER_BASE, at as u64, size as u64));
            return Err(e);
        }
        #[allow(unsafe_code)]
        Ok(Lent { region: unsafe { Mmio::new(at, size) } })
    }

    pub fn region(&self) -> Mmio {
        self.region
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        let (at, len) = (self.region.addr(), self.region.len());
        #[allow(unsafe_code)]
        let cleared = unsafe { sys::unmap_range(slots::ASPACE, at, len) };
        if cleared.is_ok() {
            PEER_POOL.with(|p| p.free(PEER_BASE, at as u64, len as u64));
        }
    }
}

pub fn map(frame: Cap, bits: u8, rights: sys::Rights) -> Result<usize, Error> {
    map_somewhere(bits, |at| sys::map(slots::ASPACE, frame, at, rights))
}

pub fn map_wc(frame: Cap, bits: u8, rights: sys::Rights) -> Result<usize, Error> {
    map_somewhere(bits, |at| sys::map_wc(slots::ASPACE, frame, at, rights))
}

fn map_somewhere(bits: u8, map: impl Fn(usize) -> Result<(), Error>) -> Result<usize, Error> {
    let size = 1usize.checked_shl(bits as u32).ok_or(Error::BadArg)?;
    let at = reserve(size, size.min(1 << sys::LARGE_BITS)).ok_or(Error::NoMemory)?;
    if let Err(e) = growing(|| map(at)) {
        #[allow(unsafe_code)]
        unsafe {
            unreserve(at, size)
        };
        return Err(e);
    }
    Ok(at)
}

pub fn map_in_a_row(frames: impl Iterator<Item = Cap> + Clone, rights: sys::Rights) -> Result<(usize, usize), Error> {
    let size = |frame: Cap| match sys::inspect_slot(slots::SPACE, frame.0) {
        Ok(Some(s)) if s.ty == ObjectType::Frame => Ok(1usize << s.bits),
        Ok(_) => Err(Error::BadCap),
        Err(e) => Err(e),
    };
    let whole = frames.clone().map(size).sum::<Result<usize, Error>>()?;
    let at = reserve(whole, 1 << sys::LARGE_BITS).ok_or(Error::NoMemory)?;
    let mut end = at;
    for frame in frames {
        let mapped = growing(|| sys::map(slots::ASPACE, frame, end, rights)).and_then(|()| size(frame));
        match mapped {
            Ok(size) => end += size,
            Err(e) => {
                #[allow(unsafe_code)]
                unsafe {
                    if end == at || sys::unmap_range(slots::ASPACE, at, end - at).is_ok() {
                        unreserve(at, whole);
                    }
                }
                return Err(e);
            }
        }
    }
    Ok((at, whole))
}

#[derive(Debug)]
pub struct Memory {
    frame: Option<Object>,
    addr: usize,
    bits: u8,
}

impl Memory {
    pub fn new(bits: u8) -> Result<Memory, Error> {
        let frame = Object::new(ObjectType::Frame, bits)?;
        match map(frame.cap(), bits, sys::Rights(sys::Rights::READ.0 | sys::Rights::WRITE.0)) {
            Ok(addr) => Ok(Memory { frame: Some(frame), addr, bits }),
            Err(e) => {
                #[allow(unsafe_code)]
                unsafe {
                    frame.destroy()
                };
                Err(e)
            }
        }
    }

    pub fn addr(&self) -> usize {
        self.addr
    }

    pub fn len(&self) -> usize {
        1 << self.bits
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn shared(&self) -> Mmio {
        #[allow(unsafe_code)]
        unsafe {
            Mmio::new(self.addr, self.len())
        }
    }

    pub fn frame(&self) -> Cap {
        self.frame.as_ref().map_or(Cap::NONE, Object::cap)
    }

    pub fn take_back(&self) -> Result<(), Error> {
        #[allow(unsafe_code)]
        unsafe {
            sys::cap_revoke(self.frame())
        }
    }

    #[allow(unsafe_code)]
    pub unsafe fn free(self) {
        drop(self);
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        if let Some(frame) = self.frame.take() {
            #[allow(unsafe_code)]
            unsafe {
                frame.destroy()
            };
        }
    }
}

#[derive(Debug)]
pub struct SharedMemory(Memory);

impl SharedMemory {
    pub fn new(bits: u8) -> Result<SharedMemory, Error> {
        Memory::new(bits).map(SharedMemory)
    }

    pub fn shared(&self) -> Mmio {
        self.0.shared()
    }

    pub fn frame(&self) -> Cap {
        self.0.frame()
    }
}

#[derive(Debug)]
pub struct ReadLentMemory(Memory);

impl ReadLentMemory {
    pub fn new(bits: u8) -> Result<ReadLentMemory, Error> {
        Memory::new(bits).map(ReadLentMemory)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn bits(&self) -> u8 {
        self.0.bits()
    }

    pub fn lend(&self) -> Result<crate::ipc::Handle, Error> {
        let slot = free_slot().ok_or(Error::NoMemory)?;
        if let Err(e) = sys::cap_derive(slots::SPACE, slot, self.0.frame(), sys::Rights::READ, 0) {
            crate::ipc::release_slot(slot);
            return Err(e);
        }
        Ok(crate::ipc::Handle::new(Cap(slot)))
    }

    pub fn words_mut(&mut self) -> &mut [u32] {
        #[allow(unsafe_code)]
        unsafe {
            core::slice::from_raw_parts_mut(self.0.addr() as *mut u32, self.0.len() / 4)
        }
    }
}

#[derive(Debug)]
pub struct UntypedLease(Option<Object>);

impl UntypedLease {
    pub fn prepare(bits: u8) -> Result<(Self, crate::ipc::Handle), Error> {
        let (root, [child]) = Self::with_children(bits)?;
        Ok((root, child))
    }

    pub fn halves(bits: u8) -> Result<(Self, [crate::ipc::Handle; 2]), Error> {
        Self::with_children(bits.checked_sub(1).ok_or(Error::BadArg)?)
    }

    fn with_children<const N: usize>(bits: u8) -> Result<(Self, [crate::ipc::Handle; N]), Error> {
        const { assert!(N == 1 || N == 2) };
        let parent_bits = bits.checked_add(1).ok_or(Error::BadArg)?;
        let root = Self(Some(Object::new(ObjectType::Untyped, parent_bits)?));
        let parent = root.0.as_ref().ok_or(Error::BadCap)?.cap();
        let mut children = [const { None }; N];
        for child in &mut children {
            let slot = free_slot().ok_or(Error::NoMemory)?;
            sys::retype(parent, ObjectType::Untyped, bits, slots::SPACE, slot, 1).inspect_err(|_| release_slot(slot))?;
            *child = Some(crate::ipc::Handle::new(Cap(slot)));
        }
        Ok((root, children.map(|c| c.unwrap_or_else(|| unreachable!("every child was made")))))
    }

    pub fn outstanding(&self) -> Result<bool, Error> {
        let parent = self.0.as_ref().ok_or(Error::BadCap)?;
        Ok(sys::inspect_slot(slots::SPACE, parent.cap().0)?.ok_or(Error::BadCap)?.derived)
    }
}

impl Drop for UntypedLease {
    fn drop(&mut self) {
        if let Some(parent) = self.0.take() {
            #[allow(unsafe_code)]
            unsafe {
                parent.destroy()
            }
        }
    }
}

#[derive(Debug)]
pub struct OwnedObject(Option<Object>);

impl OwnedObject {
    pub fn new(ty: ObjectType, bits: u8) -> Result<OwnedObject, Error> {
        if matches!(ty, ObjectType::Frame | ObjectType::Untyped | ObjectType::AddressSpace) {
            return Err(Error::BadArg);
        }
        Object::new(ty, bits).map(|o| OwnedObject(Some(o)))
    }

    pub fn cap(&self) -> Cap {
        self.0.as_ref().map_or(Cap::NONE, Object::cap)
    }
}

impl Drop for OwnedObject {
    fn drop(&mut self) {
        if let Some(o) = self.0.take() {
            #[allow(unsafe_code)]
            unsafe {
                o.destroy()
            };
        }
    }
}
