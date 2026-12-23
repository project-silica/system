//! IDL calls over kernel IPC: the transport generated clients use, and the
//! loop a provider runs.
//!
//! One IDL message is one kernel message. Its bytes travel as message words
//! (the first 32 bytes in registers, the rest in the IPC buffer) and the
//! message label is its length in bytes. Its capabilities move with it: the
//! sender gives them away, and they arrive in fresh slots of the receiver's
//! CapSpace, owned by a [`Handle`] each.

use crate::lock::Lock;
use crate::slots;
use crate::sys::{self, Cap, Error, IpcBuffer, MsgInfo, Pass, Wait};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use silica_idl_rt::{CapList, Capability, MAX_CAPS, MAX_MESSAGE, ReplyBuf, Transport, TransportError};

/// Slots the allocator manages: one bit each, set while the slot is free.
/// Zero-initialized so the bitmap sits in `.bss` (0 bytes in the ELF image).
/// Raised to 32768 slots (4 KiB `.bss`) so `CapSpace` growth via `Syscall::Grow`
/// supports multi-process browser workloads with thousands of FDs and buffers.
const MANAGED: usize = 32768;
static FREE: [AtomicU64; MANAGED / 64] = [const { AtomicU64::new(0) }; MANAGED / 64];
/// Where [`take_free_slot`] looks first.
static NEXT: AtomicUsize = AtomicUsize::new(0);
/// Current upper bound of valid CapSpace indices (grows on demand via `Syscall::Grow`).
static CAPSPACE_LIMIT: AtomicU64 = AtomicU64::new(0);
static GROWING: AtomicBool = AtomicBool::new(false);
/// Two scratch slots reserved at init so `grow_cspace()` always has slots to
/// carve a new chunk even when every normal slot is exhausted.
static GROW_SCRATCH_UT: AtomicU64 = AtomicU64::new(0);
static GROW_SCRATCH_FR: AtomicU64 = AtomicU64::new(0);
/// Count of IPC receive-slot entries across all threads that are currently `0`
/// because `free_slot()` returned `None` during transient CapSpace exhaustion.
/// Fast path checks this single atomic and skips scanning `IpcBuffer` when `0`.
static MISSING_RECV_SLOTS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn note_missing_recv_slot() {
    MISSING_RECV_SLOTS.fetch_add(1, Ordering::Release);
}

pub(crate) fn clear_missing_recv_slot() {
    let mut cur = MISSING_RECV_SLOTS.load(Ordering::Acquire);
    while cur > 0 {
        match MISSING_RECV_SLOTS.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

/// Refill any `0` capability receive slots in `buf` if any thread previously
/// encountered CapSpace exhaustion.
fn refill_accept(buf: &IpcBuffer) {
    if MISSING_RECV_SLOTS.load(Ordering::Acquire) == 0 {
        return;
    }
    for i in 0..MAX_CAPS {
        if buf.accepted(i) == 0 {
            let Some(s) = free_slot() else { return };
            buf.accept(i, s);
            clear_missing_recv_slot();
        }
    }
}
/// Tell the transport where the first thread's IPC buffer is mapped and
/// which slots of the CapSpace are free. Called by the runtime's start-up.
/// Each thread registers slots for arriving capabilities in its own buffer
/// (`thread`).
pub(crate) fn init(buffer: u64, first_free: u64, slots: u64) {
    crate::thread::start_main(buffer);
    CAPSPACE_LIMIT.store(slots, Ordering::Relaxed);
    let mut start = first_free;
    if start + 2 < slots {
        GROW_SCRATCH_UT.store(start, Ordering::Relaxed);
        GROW_SCRATCH_FR.store(start + 1, Ordering::Relaxed);
        start += 2;
    }
    let end = slots.min(MANAGED as u64);
    let mut s = start;
    while s < end {
        let word = (s / 64) as usize;
        let lo = s % 64;
        let hi = (end - (word as u64 * 64)).min(64);
        let mask = if hi - lo == 64 { u64::MAX } else { ((1u64 << (hi - lo)) - 1) << lo };
        FREE[word].store(mask, Ordering::Relaxed);
        s = (word as u64 + 1) * 64;
    }
    crate::thread::accept_all(&self::buffer());
}

/// The free slot that has been so the longest, roughly: they are taken in
/// turn, from the one after the last taken. The kernel fills a slot emptied
/// a moment ago only after stopping every processor (another may be reading
/// it), and does that once for all the slots emptied before.
pub(crate) fn take_free_slot() -> Option<u64> {
    let from = NEXT.load(Ordering::Relaxed);
    let (first, below) = (from / 64, (1u64 << (from % 64)) - 1);
    // The first word twice: from `from` on, and at last the rest of it.
    for i in 0..=FREE.len() {
        let at = (first + i) % FREE.len();
        let word = &FREE[at];
        let mut w = word.load(Ordering::Relaxed);
        loop {
            let left = if i == 0 { w & !below } else { w };
            if left == 0 {
                break;
            }
            let bit = left.trailing_zeros() as usize;
            match word.compare_exchange_weak(w, w & !(1 << bit), Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    let slot = at * 64 + bit;
                    NEXT.store((slot + 1) % MANAGED, Ordering::Relaxed);
                    return Some(slot as u64);
                }
                Err(now) => w = now,
            }
        }
    }
    None
}

/// True when fewer than 32 free CapSpace slots remain and `slots::SPACE` can
/// still grow. Checked by `mem::alloc` BEFORE locking `mem::TREE` so `carve()`
/// never re-enters `TREE` via `try_grow_cspace()`.
pub(crate) fn slots_low() -> bool {
    let cur = CAPSPACE_LIMIT.load(Ordering::Relaxed);
    if cur == 0 || cur >= MANAGED as u64 {
        return false;
    }
    let mut n = 0u32;
    for word in FREE.iter() {
        n += word.load(Ordering::Relaxed).count_ones();
        if n >= 32 {
            return false;
        }
    }
    true
}

/// Expand `slots::SPACE` on demand via `Syscall::Grow`.
/// MUST NOT be called while holding `mem::TREE`.
pub(crate) fn try_grow_cspace(proactive: bool) -> bool {
    if GROWING.swap(true, Ordering::Acquire) {
        return false;
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            GROWING.store(false, Ordering::Release);
        }
    }
    let _reset = Reset;
    let cur = CAPSPACE_LIMIT.load(Ordering::Acquire);
    if cur == 0 || cur >= MANAGED as u64 {
        return false;
    }
    // Check if another thread already freed/grew slots before we took the lock.
    if !proactive && FREE.iter().any(|w| w.load(Ordering::Relaxed) != 0) {
        return true;
    }
    let s_ut = GROW_SCRATCH_UT.swap(0, Ordering::AcqRel);
    let s_fr = GROW_SCRATCH_FR.swap(0, Ordering::AcqRel);
    if s_ut != 0 {
        release_slot(s_ut);
    }
    if s_fr != 0 {
        release_slot(s_fr);
    }
    // Prefer a 64 KiB chunk (1023 slots); fall back to 4 KiB (63 slots) under
    // tight memory budgets so small sandboxes can still expand cleanly.
    let mut grown = false;
    for bits in [16u8, 12u8] {
        let chunk_slots = (1u64 << (bits - 6)) - 1;
        match crate::mem::Object::new(sys::ObjectType::Frame, bits) {
            Ok(obj) => {
                let fslot = obj.cap();
                match sys::grow(slots::SPACE, fslot) {
                    Ok(()) => {
                        release_slot(fslot.0);
                        let _ = obj;
                        let end = (cur + chunk_slots).min(MANAGED as u64);
                        CAPSPACE_LIMIT.store(end, Ordering::Release);
                        for s in cur..end {
                            release_slot(s);
                        }
                        grown = true;
                        break;
                    }
                    Err(_) => {
                        // SAFETY: `Grow` failed so `obj` is unused.
                        #[allow(unsafe_code)]
                        unsafe {
                            obj.destroy()
                        };
                        break;
                    }
                }
            }
            Err(Error::NoMemory) => continue,
            Err(_) => break,
        }
    }
    // Replenish the 2 scratch slots for the next growth cycle.
    if let Some(a) = take_free_slot() {
        GROW_SCRATCH_UT.store(a, Ordering::Release);
    }
    if let Some(b) = take_free_slot() {
        GROW_SCRATCH_FR.store(b, Ordering::Release);
    }
    grown
}

/// A slot of this program's CapSpace that nothing uses, now reserved for
/// the caller, or `None` when the CapSpace is full. Give it back with
/// [`release_slot`], or by dropping the [`Handle`] of the capability put in it.
pub fn free_slot() -> Option<u64> {
    if let Some(s) = take_free_slot() {
        return Some(s);
    }
    if try_grow_cspace(false) {
        return take_free_slot();
    }
    None
}

/// Return the empty slot `slot` to the allocator.
pub fn release_slot(slot: u64) {
    if let Some(word) = FREE.get(slot as usize / 64) {
        word.fetch_or(1 << (slot % 64), Ordering::Relaxed);
    }
}

/// A client's message buffer (`Transport::Message` of [`Channel`]):
/// [`MAX_MESSAGE`] bytes from a pool the program keeps, given back to it
/// when the client goes. A client is a few words, then, and making one
/// clears nothing: a buffer is written before it is read (the request,
/// then the reply over it), and what an earlier client left in it is the
/// program's own. A client that held a secret wipes it (`wipe`) before it
/// goes, as it would have to anyway.
pub struct Message(Option<alloc::boxed::Box<[u8; MAX_MESSAGE]>>);

/// Buffers kept for the next clients: two, so a program that makes a
/// client per call (one per file opened) reuses one, and one that had
/// many at once does not keep their memory: a buffer kept holds its heap
/// chunk, which the program's other allocations then cannot have whole
/// (with sixteen, a package check's 150 kB allocation and a 32 MiB
/// service failed for want of an unbroken block).
const POOLED: usize = 2;

pub(crate) static POOL: Lock<[Option<alloc::boxed::Box<[u8; MAX_MESSAGE]>>; POOLED]> = Lock::new([const { None }; POOLED]);

impl Message {
    fn take() -> Message {
        let kept = POOL.with(|free| free.iter_mut().find_map(Option::take));
        Message(Some(kept.unwrap_or_else(|| {
            alloc::vec![0u8; MAX_MESSAGE].into_boxed_slice().try_into().unwrap_or_else(|_| unreachable!("MAX_MESSAGE bytes"))
        })))
    }
}

impl AsMut<[u8]> for Message {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_deref_mut().map_or(&mut [], |b| &mut b[..])
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        let Some(b) = self.0.take() else { return };
        // Not kept when the pool is full: freed here, outside the lock.
        let _spare = POOL.with(|free| match free.iter_mut().find(|s| s.is_none()) {
            Some(slot) => {
                *slot = Some(b);
                None
            }
            None => Some(b),
        });
    }
}
fn buffer() -> IpcBuffer {
    crate::thread::ipc_buffer()
}

/// A capability that arrived in, or is to be sent in, an IDL message: the
/// program's own, in a slot of its CapSpace. Dropping it deletes the
/// capability and returns the slot to the allocator. Or one to be made as
/// the message carrying it is delivered ([`Handle::mint`]), which has no
/// slot.
#[derive(Debug)]
pub struct Handle(Cap, Option<sys::ObjectType>, Option<(sys::Rights, u64)>);

impl Handle {
    /// Take ownership of the capability in `cap`'s slot.
    pub fn new(cap: Cap) -> Handle {
        Handle(cap, None, None)
    }
    /// Take ownership of a capability whose kernel object type is already known
    /// (from the IPC buffer's `received_types` word).
    fn with_type(cap: Cap, ty: Option<sys::ObjectType>) -> Handle {
        Handle(cap, ty, None)
    }
    /// A capability beside `from` with only `rights` and `badge`, made by
    /// the kernel as the message carrying it is delivered (`Pass::Mint`):
    /// what `sys::cap_duplicate` into a slot and sending that would pass,
    /// without the slot or the two system calls. A server hands out its
    /// badged capabilities so. It has no slot of its own: [`Handle::cap`]
    /// is `from`, which stays the program's, and dropping it unsent (or
    /// sending it to someone who takes nothing) deletes nothing. A message
    /// that cannot carry it (a badge on a capability that has one) arrives
    /// without it.
    pub fn mint(from: Cap, rights: sys::Rights, badge: u64) -> Handle {
        Handle(from, None, Some((rights, badge)))
    }
    /// The slot, to use the capability with `sys` calls while the handle lives.
    pub fn cap(&self) -> Cap {
        self.0
    }
    /// Take back what was handed on: every capability derived from this
    /// one (`sys::cap_derive`) is deleted, in whatever program holds it,
    /// at once; this one stays. For capabilities to endpoints and
    /// notifications, where nothing a program runs on can go with them
    /// (`WrongType` for any other: revoking memory is `unsafe`,
    /// `sys::cap_revoke`).
    pub fn revoke(&self) -> Result<(), Error> {
        if self.2.is_some() {
            return Err(Error::BadCap);
        }
        let ty = sys::inspect_slot(crate::slots::SPACE, self.0.0)?.ok_or(Error::BadCap)?.ty;
        if !matches!(ty, sys::ObjectType::Endpoint | sys::ObjectType::Notification) {
            return Err(Error::WrongType);
        }
        // SAFETY: a capability derived from an endpoint or notification
        // capability is one to that object: no memory, address space or
        // thread is removed from under running code.
        #[allow(unsafe_code)]
        unsafe {
            sys::cap_revoke(self.0)
        }
    }
    /// Give up ownership without deleting: the capability stays in its slot.
    pub fn into_cap(self) -> Cap {
        let cap = self.0;
        core::mem::forget(self);
        cap
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.2.is_some() {
            return;
        }
        // SAFETY: the handle owns the capability and nothing else names its slot.
        #[allow(unsafe_code)]
        unsafe {
            let _ = sys::cap_delete(self.0);
        }
        release_slot(self.0.0);
    }
}

impl Capability for Handle {
    /// What the kernel says the capability is, so generated decoding
    /// refuses a `cap<Frame>` that is not a frame. Uses the kernel-written
    /// `IPC_RECV_TYPES` byte when the capability arrived via IPC (zero
    /// syscalls), falling back to `inspect_slot` otherwise.
    fn object_type(&self) -> Option<&str> {
        let ty = self.1.or_else(|| sys::inspect_slot(crate::slots::SPACE, self.0.0).ok()?.map(|s| s.ty))?;
        Some(match ty {
            sys::ObjectType::Untyped => "Untyped",
            sys::ObjectType::CapSpace => "CapSpace",
            sys::ObjectType::Thread => "Thread",
            sys::ObjectType::AddressSpace => "AddressSpace",
            sys::ObjectType::Frame => "Frame",
            sys::ObjectType::Endpoint => "Endpoint",
            sys::ObjectType::Notification => "Notification",
            sys::ObjectType::SchedContext => "SchedContext",
            sys::ObjectType::Hw => "Hw",
            sys::ObjectType::Vcpu => "Vcpu",
        })
    }
}

/// A reply written in the IPC buffer itself, where the kernel takes it
/// from: the copy [`pack`] makes from a buffer of the program's own is not
/// made. The buffer is handed out only when the reply is written, after
/// the handler's own calls (which use the IPC buffer) are over.
struct InPlace(IpcBuffer);

impl ReplyBuf for InPlace {
    fn buf(&mut self) -> &mut [u8] {
        // SAFETY: the slice lives while the reply is encoded into it, and
        // encoding makes no system call and touches the buffer no other
        // way; it is dead before [`in_place`] reads the words back.
        #[allow(unsafe_code)]
        unsafe {
            &mut self.0.message_bytes()[..MAX_MESSAGE]
        }
    }
}

/// The register words of an `n`-byte reply written in place ([`InPlace`]),
/// its last word padded with zeros as the transport contract says.
fn in_place(buf: &IpcBuffer, n: usize) -> [u64; 4] {
    let n = n.min(MAX_MESSAGE);
    if !n.is_multiple_of(8) {
        let last = n / 8;
        let keep = (n % 8) * 8;
        buf.set_word(last, buf.word(last) & ((1u64 << keep) - 1));
    }
    core::array::from_fn(|i| if i * 8 < n { buf.word(i) } else { 0 })
}

/// The message words in registers for `bytes`; the rest goes to the buffer.
fn pack(buf: &IpcBuffer, bytes: &[u8]) -> [u64; 4] {
    let mut head = [0u8; 32];
    let n = bytes.len().min(32);
    head[..n].copy_from_slice(&bytes[..n]);
    if bytes.len() > 32 {
        if !bytes.len().is_multiple_of(8) {
            buf.set_word(bytes.len() / 8, 0);
        }
        buf.copy_in(32, &bytes[32..]);
    }
    core::array::from_fn(|i| u64::from_le_bytes(head[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8])))
}

/// Copy only a complete IDL envelope whose declared extent agrees with the
/// number of words delivered by the kernel.
fn unpack(buf: &IpcBuffer, m: &sys::Message, out: &mut [u8]) -> Option<usize> {
    let len = usize::try_from(m.info.label()).ok()?;
    if len > MAX_MESSAGE || len > out.len() || len.div_ceil(8) != m.info.words() {
        return None;
    }
    let mut head = [0u8; 32];
    for (i, w) in m.words.iter().enumerate() {
        head[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let n = len.min(32);
    out[..n].copy_from_slice(&head[..n]);
    if len > 32 {
        buf.copy_out(32, &mut out[32..len]);
    }
    Some(len)
}

/// List the capabilities of `caps` for sending (they move, or are minted).
/// Returns the slots of those that move.
fn give(buf: &IpcBuffer, caps: &mut CapList<Handle>) -> ([u64; MAX_CAPS], usize) {
    let n = caps.len();
    let mut slots = [0; MAX_CAPS];
    for (i, slot) in slots.iter_mut().enumerate().take(n) {
        match caps.take(i) {
            Some(Handle(from, _, Some((rights, badge)))) => buf.pass(i, from, Pass::Mint(rights, badge)),
            Some(h) => {
                *slot = h.into_cap().0;
                buf.pass(i, Cap(*slot), Pass::Give);
            }
            None => {}
        }
    }
    (slots, n)
}

/// The message that listed `given` has been sent, or could not be: the
/// slots are the allocator's again. A capability still there (the message
/// did not reach anyone, or its receiver had no slot for it) was the
/// transport's to release; the kernel cleared the entry of each that went,
/// so those cost no system call.
fn given(buf: &IpcBuffer, slots: [u64; MAX_CAPS], n: usize) {
    for (i, s) in slots.iter().enumerate().take(n).filter(|(_, s)| **s != 0) {
        if buf.kept(i) {
            drop(Handle::new(Cap(*s)));
        } else {
            release_slot(*s);
        }
    }
}

/// The first `arrived` incoming slots now hold capabilities: hand them
/// over and register fresh slots in their place.
fn collect(buf: &IpcBuffer, arrived: usize, into: &mut CapList<Handle>) {
    let types = if arrived > 0 { buf.received_types() } else { 0 };
    for i in 0..arrived.min(MAX_CAPS) {
        let s = buf.accepted(i);
        if s != 0 {
            let ty = sys::ObjectType::from_u64((types >> (i * 8)) & 0xFF);
            let _ = into.push(Handle::with_type(Cap(s), ty));
            match free_slot() {
                Some(fresh) => buf.accept(i, fresh),
                None => {
                    buf.accept(i, 0);
                    note_missing_recv_slot();
                }
            }
        }
    }
    refill_accept(buf);
}

fn info(bytes: usize, caps: usize) -> MsgInfo {
    MsgInfo::with_caps(bytes as u64, bytes.div_ceil(8), caps)
}

fn dispatch<R: ReplyBuf + ?Sized>(
    buf: &IpcBuffer,
    m: &sys::Message,
    request: &mut [u8],
    reply: &mut R,
    reply_caps: &mut CapList<Handle>,
    handle: impl FnOnce(&[u8], CapList<Handle>, &mut R, &mut CapList<Handle>) -> usize,
) -> usize {
    let mut caps = CapList::new();
    collect(buf, m.info.caps(), &mut caps);
    match unpack(buf, m, request) {
        Some(len) => handle(&request[..len], caps, reply, reply_caps).min(MAX_MESSAGE),
        None => {
            let ordinal = if m.info.words() >= 1 && m.info.label() >= 4 { m.words[0] as u32 } else { 0 };
            silica_idl_rt::status_reply(reply.buf(), reply_caps, ordinal, 0, silica_idl_rt::Status::MalformedRequest)
        }
    }
}

/// How long a service waits for a driver's answer to a call ([`Channel::within`]):
/// a driver answers in microseconds, and one that has not answered in a
/// second has hung (the device manager restarts a driver that ends; one
/// that hangs without ending must not take the services that call it, and
/// their clients, with it).
pub const DRIVER_CALL_LIMIT: u64 = 1_000_000_000;

enum Endpoint {
    Borrowed(Cap),
    Owned(Handle),
}

impl Endpoint {
    fn cap(&self) -> Cap {
        match self {
            Endpoint::Borrowed(c) => *c,
            Endpoint::Owned(h) => h.cap(),
        }
    }
}

/// The client side of a connection: an endpoint capability to a provider.
/// Generated clients wrap one (`Client::from(Channel::new(endpoint))`).
pub struct Channel {
    endpoint: Endpoint,
    /// The longest a call may take, in nanoseconds (0: no limit).
    limit: u64,
}

impl Channel {
    /// A channel through the borrowed endpoint capability `endpoint`, which
    /// must allow sending (and passing capabilities, if the protocol does).
    pub fn new(endpoint: Cap) -> Channel {
        Channel { endpoint: Endpoint::Borrowed(endpoint), limit: 0 }
    }

    /// As [`Channel::new`], each call ending with `cancelled` if its answer
    /// has not come within `limit_ns` nanoseconds, whether the provider has
    /// received it or not (`libsys::call_within`); an answer sent after
    /// that goes nowhere. A program calls one it trusts less than itself
    /// (a service calling a driver) this way, so a provider that hangs
    /// without ending holds it, and its own clients, for no longer.
    pub fn within(endpoint: Cap, limit_ns: u64) -> Channel {
        Channel { endpoint: Endpoint::Borrowed(endpoint), limit: limit_ns }
    }

    /// A channel owning `endpoint`: dropping the channel deletes the
    /// capability and returns its slot to the allocator.
    pub fn owned(endpoint: Handle) -> Channel {
        Channel { endpoint: Endpoint::Owned(endpoint), limit: 0 }
    }

    /// As [`Channel::within`], owning `endpoint` (deleted on drop).
    pub fn owned_within(endpoint: Handle, limit_ns: u64) -> Channel {
        Channel { endpoint: Endpoint::Owned(endpoint), limit: limit_ns }
    }
}

impl Transport<Handle> for Channel {
    type Message = Message;

    fn message() -> Message {
        Message::take()
    }

    fn call(
        &mut self,
        message: &mut [u8],
        len: usize,
        mut caps: CapList<Handle>,
        reply_caps: &mut CapList<Handle>,
    ) -> Result<usize, TransportError> {
        let request = message.get(..len).filter(|s| s.len() <= MAX_MESSAGE).ok_or(TransportError::TooLarge)?;
        let buf = buffer();
        refill_accept(&buf);
        let (slots, sent) = give(&buf, &mut caps);
        let words = pack(&buf, request);
        let ep = self.endpoint.cap();
        let result =
            if self.limit == 0 { sys::call(ep, info(len, sent), words) } else { sys::call_within(ep, info(len, sent), words, self.limit) };
        given(&buf, slots, sent);
        let m = result.map_err(|e| match e {
            // The endpoint, or the provider holding the call, went away:
            // the provider, unless this capability is gone from its slot
            // (revoked while the call was held, which the kernel reports
            // as the call's end, Gone).
            Error::Gone if matches!(sys::inspect_slot(slots::SPACE, ep.0), Ok(None)) => TransportError::Revoked,
            Error::Gone => TransportError::PeerGone,
            // Its time limit passed: the call is given up.
            Error::Timeout => TransportError::Cancelled,
            // BadCap, NoRights, WrongType: this capability does not reach a provider.
            _ => TransportError::Revoked,
        })?;
        collect(&buf, m.info.caps(), reply_caps);
        unpack(&buf, &m, message).ok_or_else(|| {
            reply_caps.clear();
            TransportError::MalformedReply
        })
    }
}

/// Provide a protocol on `endpoint` for ever: receive each request, hand it
/// to `handle` with the badge of the capability the caller used, and send
/// back the reply it wrote. `handle` is normally a call to a generated
/// `dispatch`:
///
/// ```text
/// serve(endpoint, |_badge, request, caps, reply, reply_caps| {
///     my_protocol::dispatch(&mut server, request, caps, reply, reply_caps)
/// })
/// ```
///
/// A caller that has gone by the time its reply is ready is not an error
/// here: the reply is dropped and the loop takes the next request. The loop
/// ends (the program exits with status -3) only when the endpoint itself is
/// gone. Capabilities of a reply nobody received are deleted.
///
/// The request's capabilities are `handle`'s: what it does not move out of
/// the list is deleted when the list is dropped.
pub fn serve(endpoint: Cap, handle: impl FnMut(u64, &[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize) -> ! {
    serve_loop::<false>(endpoint, handle)
}

/// [`serve`], for a provider whose replies are secrets (random bytes a
/// client makes keys from): once each reply is sent, what of it the loop
/// held is wiped — its copy on this stack, in registers, and in the IPC
/// buffer — before blocking to receive the next request, so plaintext
/// secrets never sit in memory while idle. The provider wipes its own copies.
pub fn serve_secret(endpoint: Cap, handle: impl FnMut(u64, &[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize) -> ! {
    serve_loop::<true>(endpoint, handle)
}

fn serve_loop<const WIPE: bool>(
    endpoint: Cap,
    mut handle: impl FnMut(u64, &[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize,
) -> ! {
    let buf = buffer();
    let mut request = [0u8; MAX_MESSAGE];
    let mut reply = [0u8; MAX_MESSAGE];
    crate::serving();
    refill_accept(&buf);
    let mut next = sys::recv(endpoint, Wait::Forever);
    loop {
        let m = match next {
            Ok(m) => m,
            // The endpoint is gone: there is nobody left to provide for.
            Err(_) => crate::exit(-3),
        };
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, &m, &mut request, &mut reply, &mut reply_caps, |req, caps, out, rc| handle(m.badge, req, caps, out, rc));
        let (slots, sent) = give(&buf, &mut reply_caps);
        let mut words = if WIPE { pack_wiped(&buf, &reply[..n]) } else { pack(&buf, &reply[..n]) };
        if WIPE {
            let _ = sys::reply(info(n, sent), words);
            given(&buf, slots, sent);
            // Wipe the IPC buffer, stack reply, and register copy immediately
            // before blocking in `recv`, so plaintext secrets never sit in
            // memory while the provider is idle.
            wipe_message_words_from(&buf, 0);
            reply[..n].fill(0);
            words = [0; 4];
            core::hint::black_box((&reply, &words));
            refill_accept(&buf);
            next = sys::recv(endpoint, Wait::Forever);
        } else {
            refill_accept(&buf);
            next = sys::reply_recv(endpoint, info(n, sent), words);
            given(&buf, slots, sent);
        }
    }
}

/// [`pack`], wiping its copy of the message's first words once they are in
/// the returned registers ([`serve_secret`]).
fn pack_wiped(buf: &IpcBuffer, bytes: &[u8]) -> [u64; 4] {
    let mut head = [0u8; 32];
    let n = bytes.len().min(32);
    head[..n].copy_from_slice(&bytes[..n]);
    if bytes.len() > 32 {
        if !bytes.len().is_multiple_of(8) {
            buf.set_word(bytes.len() / 8, 0);
        }
        buf.copy_in(32, &bytes[32..]);
    }
    let words = core::array::from_fn(|i| u64::from_le_bytes(head[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8])));
    head.fill(0);
    core::hint::black_box(&head);
    words
}

/// Zero the IPC buffer's message words from word `from` (and never the
/// four the registers carry) to the end of the message area; the
/// capability areas after it are left alone.
fn wipe_message_words_from(buf: &IpcBuffer, from: usize) {
    for i in from.max(4)..MAX_MESSAGE / 8 {
        buf.set_word(i, 0);
    }
}

/// Zero this thread's IPC buffer's message words: what a call's reply left
/// there (a secret a provider was answered with: a randomness device's
/// bytes) is not kept until a later message happens to overwrite it. Call
/// between calls, with no message of this thread's in flight.
pub fn wipe_message_words() {
    wipe_message_words_from(&buffer(), 0);
}

/// What a provider that also hears signals does with each: the two halves
/// of the loop [`serve_events`] runs.
pub trait Events {
    /// A request arrived through a capability with `badge`: write the reply
    /// and return its length, as for [`serve`] (normally a call to a
    /// generated `dispatch`).
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize;
    /// The notification was signalled: `signals` are the badges of the
    /// capabilities it was signalled through, ORed together (an interrupt's
    /// line, a client's wake-up).
    fn signals(&mut self, signals: u64);
    /// The monotonic time (nanoseconds, `silica_rt::clock`) at which
    /// [`Events::timer`] is to be called if nothing else happens first;
    /// `None` (the default): no timer. Asked before every wait.
    fn deadline(&self) -> Option<u64> {
        None
    }
    /// The deadline passed with nothing else to do.
    fn timer(&mut self) {}
    /// A notification to signal as the loop next waits (`None`, the
    /// default: none): the wake-up of a peer the handler has just given
    /// work, which [`serve_events`] gives in the same system call as its
    /// wait, so a peer on this processor runs at once. Asked after every
    /// call, batch of signals and timer.
    fn take_wake(&mut self) -> Option<Cap> {
        None
    }
}

/// Provide a protocol on `endpoint` and listen on `notification`, for ever,
/// in one thread and one wait: each request goes to [`Events::call`] and is
/// answered, each batch of signals to [`Events::signals`]. This is the loop
/// of a driver (its clients' calls, its device's interrupts, its clients'
/// wake-ups) and of any server with something to hear besides calls.
///
/// Between them, a handler with a [`Events::deadline`] has its
/// [`Events::timer`] called when the deadline passes: the timeouts of a
/// driver's requests, a device's watchdog.
///
/// As for [`serve`], a caller that has gone is not an error, and the loop
/// ends (the program exits with status -3) only when the endpoint or the
/// notification is taken away.
pub fn serve_events(endpoint: Cap, notification: Cap, handler: &mut impl Events) -> ! {
    serve_events_until(endpoint, notification, handler, |_| false);
    crate::exit(-3)
}

/// Like [`serve_events`], but returns cleanly when `done(handler)` becomes
/// `true` after handling a call, signal batch, or timer. Used by services that
/// serve lightweight endpoints while waiting for a device or transition (such
/// as `netd` answering `inspect`/`get_config`/`set_config` before a NIC arrives).
pub fn serve_events_until<H: Events>(endpoint: Cap, notification: Cap, handler: &mut H, mut done: impl FnMut(&H) -> bool) {
    let buf = buffer();
    let mut request = [0u8; MAX_MESSAGE];
    let wait = |d: Option<u64>| d.map_or(Wait::Forever, Wait::Until);
    crate::serving();
    let wake_and_wait = |handler: &mut dyn FnMut() -> (Option<Cap>, Option<u64>)| {
        refill_accept(&buf);
        let (wake, deadline) = handler();
        match wake {
            None => sys::recv_listening(endpoint, notification, wait(deadline)),
            Some(w) => match sys::signal_recv(w, endpoint, notification, wait(deadline)) {
                Err(e) if e != Error::Timeout && sys::signal(w).is_err() => sys::recv_listening(endpoint, notification, wait(deadline)),
                r => r,
            },
        }
    };
    if done(handler) {
        return;
    }
    refill_accept(&buf);
    let mut next = sys::recv_listening(endpoint, notification, wait(handler.deadline()));
    loop {
        let m = match next {
            Ok(m) => m,
            Err(Error::Timeout) => {
                handler.timer();
                if done(handler) {
                    return;
                }
                next = wake_and_wait(&mut || (handler.take_wake(), handler.deadline()));
                continue;
            }
            Err(_) => crate::exit(-3),
        };
        if let Some(signals) = m.signals() {
            handler.signals(signals);
            if done(handler) {
                return;
            }
            next = wake_and_wait(&mut || (handler.take_wake(), handler.deadline()));
            continue;
        }
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, &m, &mut request, &mut InPlace(buf), &mut reply_caps, |req, caps, out, rc| {
            handler.call(m.badge, req, caps, out, rc)
        });
        let words = in_place(&buf, n);
        if let Some(w) = handler.take_wake() {
            let _ = sys::signal(w);
        }
        let (slots, sent) = give(&buf, &mut reply_caps);
        if done(handler) {
            let _ = sys::reply(info(n, sent), words);
            given(&buf, slots, sent);
            return;
        }
        refill_accept(&buf);
        next = match handler.deadline() {
            None => sys::reply_recv_listening(endpoint, notification, info(n, sent), words),
            Some(t) => {
                let _ = sys::reply(info(n, sent), words);
                sys::recv_listening(endpoint, notification, Wait::Until(t))
            }
        };
        given(&buf, slots, sent);
    }
}

/// Receiving for a program whose endpoint carries more than one kind of
/// message: IDL requests beside something else (a supervisor hears its
/// children's exits and faults on the endpoint it also serves a protocol
/// on). It receives plain kernel messages and answers the ones the program
/// says are requests.
pub struct Listener {
    endpoint: Cap,
    request: [u8; MAX_MESSAGE],
    reply: [u8; MAX_MESSAGE],
}

impl Listener {
    /// A listener on `endpoint`.
    pub fn new(endpoint: Cap) -> Listener {
        Listener { endpoint, request: [0; MAX_MESSAGE], reply: [0; MAX_MESSAGE] }
    }

    /// The next message, whatever it is.
    pub fn recv(&mut self, wait: Wait) -> Result<sys::Message, Error> {
        crate::serving();
        refill_accept(&buffer());
        sys::recv(self.endpoint, wait)
    }

    /// The next message, or `notification`'s signals if they come first
    /// (`sys::Message::signals` says which).
    pub fn recv_listening(&mut self, notification: Cap, wait: Wait) -> Result<sys::Message, Error> {
        crate::serving();
        refill_accept(&buffer());
        sys::recv_listening(self.endpoint, notification, wait)
    }

    /// Receive the next message or `notification` signals, parking any arriving
    /// call on a reusable parking notification so the caller may keep it parked
    /// and answer later via [`Parked::answer`] without blocking the event loop.
    pub fn recv_listening_parked(&mut self, notification: Cap, wait: Wait) -> Result<(sys::Message, Option<Parked>), Error> {
        crate::serving();
        let buf = buffer();
        refill_accept(&buf);
        let park = take_park();
        let park_cap = park.map_or(Cap::NONE, |(_, c)| c);
        let m = match sys::recv_with(self.endpoint, notification, wait, park_cap) {
            Ok(m) => m,
            Err(e) => {
                if let Some((i, _)) = park {
                    free_park(i);
                }
                return Err(e);
            }
        };
        if m.signals().is_some() {
            if let Some((i, _)) = park {
                free_park(i);
            }
            return Ok((m, None));
        }
        let parked = park.filter(|(_, c)| sys::recv(*c, Wait::Poll) == Err(Error::InUse));
        if let (Some((i, _)), None) = (park, parked) {
            free_park(i);
        }
        Ok((m, parked.map(|(index, note)| Parked { index, note })))
    }

    /// `m`, just received, is an IDL request (a call): hand it to `handle`
    /// as [`serve`] would and send the reply.
    pub fn answer(&mut self, m: &sys::Message, handle: impl FnOnce(&[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize) {
        let buf = buffer();
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, m, &mut self.request, &mut self.reply[..], &mut reply_caps, handle);
        let (slots, sent) = give(&buf, &mut reply_caps);
        let words = pack(&buf, &self.reply[..n]);
        // A caller that has gone is nobody to answer.
        let _ = sys::reply(info(n, sent), words);
        given(&buf, slots, sent);
    }

    /// Like [`Self::answer`], but hands `parked` to `handle`: if `handle` takes
    /// `parked` out (`parked.take()`), no reply is sent now and `handle` will
    /// later answer via [`Parked::answer`].
    pub fn answer_or_park(
        &mut self,
        m: &sys::Message,
        mut parked: Option<Parked>,
        handle: impl FnOnce(&[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>, &mut Option<Parked>) -> usize,
    ) {
        let buf = buffer();
        let was_parked = parked.is_some();
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, m, &mut self.request, &mut self.reply[..], &mut reply_caps, |req, caps, out, rc| {
            handle(req, caps, out, rc, &mut parked)
        });
        match (was_parked, parked) {
            // Kept for later async reply.
            (true, None) => {}
            // Answered immediately through the parking notification.
            (true, Some(t)) => t.answer(&self.reply[..n], reply_caps),
            // Not parked: reply directly on this thread.
            (false, _) => {
                let (slots, sent) = give(&buf, &mut reply_caps);
                let words = pack(&buf, &self.reply[..n]);
                let _ = sys::reply(info(n, sent), words);
                given(&buf, slots, sent);
            }
        }
    }
}

/// Notifications calls are parked on, made as they are needed and kept
/// (`serve_parked`): one bit each, set while it holds a call.
const PARKS: usize = 32;
static PARK_SLOTS: [AtomicU64; PARKS] = [const { AtomicU64::new(0) }; PARKS];
static PARK_BUSY: AtomicU64 = AtomicU64::new(0);

/// A free parking notification and its index, made the first time it is used.
fn take_park() -> Option<(usize, Cap)> {
    for (i, slot) in PARK_SLOTS.iter().enumerate() {
        let bit = 1u64 << i;
        if PARK_BUSY.fetch_or(bit, Ordering::Acquire) & bit != 0 {
            continue;
        }
        let mut cap = slot.load(Ordering::Relaxed);
        if cap == 0 {
            match crate::mem::Object::new(sys::ObjectType::Notification, 0) {
                // It lives as long as the program (an Object is never
                // destroyed unless asked).
                Ok(o) => {
                    cap = o.cap().0;
                    slot.store(cap, Ordering::Relaxed);
                }
                Err(_) => {
                    PARK_BUSY.fetch_and(!bit, Ordering::Release);
                    return None;
                }
            }
        }
        return Some((i, Cap(cap)));
    }
    None
}

fn free_park(i: usize) {
    PARK_BUSY.fetch_and(!(1u64 << i), Ordering::Release);
}

/// A call kept waiting (`serve_parked`): its caller waits until it is
/// answered, which any thread of the program may do, at any later time.
/// Dropping it unanswered fails the caller's call (`peer_gone`).
#[derive(Debug)]
pub struct Parked {
    index: usize,
    note: Cap,
}

impl Parked {
    /// Whether its caller still waits for the answer: `false` once the
    /// caller has ended (or its call was cancelled), when answering it
    /// reaches nobody.
    pub fn waiting(&self) -> bool {
        sys::parked(self.note).unwrap_or(false)
    }

    /// Respond to a parked page fault using the kernel’s FAULT_MAP reply.
    /// A failed mapping leaves the call pending, so Drop still cancels it.
    pub fn fault_map(self, aspace: Cap, frame: Cap, at: usize, rights: sys::Rights) -> Result<(), Error> {
        let address = (at as u64 & !0xfff) | u64::from(rights.0);
        sys::answer(self.note, MsgInfo::new(0, 4), [sys::FAULT_MAP, aspace.0, frame.0, address])?;
        free_park(self.index);
        core::mem::forget(self);
        Ok(())
    }

    /// Answer with the reply message `reply` (as a generated reply type's
    /// `encode_message` writes it) and its capabilities.
    pub fn answer(self, reply: &[u8], mut caps: CapList<Handle>) {
        let buf = buffer();
        let (slots, sent) = give(&buf, &mut caps);
        let words = pack(&buf, reply);
        let _ = sys::answer(self.note, info(reply.len(), sent), words);
        given(&buf, slots, sent);
        free_park(self.index);
        core::mem::forget(self);
    }
}

impl Drop for Parked {
    fn drop(&mut self) {
        // Answered with nothing: the caller decodes no reply and fails.
        let _ = sys::answer(self.note, MsgInfo::new(0, 0), [0; 4]);
        free_park(self.index);
    }
}

/// What a provider whose calls may wait does with each call and signal: the
/// two halves of the loop [`serve_parked`] runs.
pub trait Waiting {
    /// A request arrived through a capability with `badge`. Write the reply
    /// and return its length to answer now; or take the call out of
    /// `parked` (`parked.take()`) to answer it later with
    /// [`Parked::answer`]: a long-poll method, one that waits for something
    /// to happen (the reply written now is then not sent). `parked` is
    /// `None` when this call could not be parked: it must be answered now.
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
        parked: &mut Option<Parked>,
    ) -> usize;
    /// The notification was signalled with `signals` (see [`Events::signals`]):
    /// often what a kept call was waiting for.
    fn signals(&mut self, signals: u64);
}

/// Provide a protocol on `endpoint` whose calls may wait, and listen on
/// `notification` (as [`serve_events`] does). Every call arrives parked on a
/// notification of the program's own, so the provider can keep any number
/// of callers waiting (up to 32) while it takes further calls and signals.
/// Costs a system call more per call than [`serve_events`]; for protocols
/// with long-poll methods.
pub fn serve_parked(endpoint: Cap, notification: Cap, handler: &mut impl Waiting) -> ! {
    let buf = buffer();
    let mut request = [0u8; MAX_MESSAGE];
    let mut reply = [0u8; MAX_MESSAGE];
    crate::serving();
    loop {
        refill_accept(&buf);
        let park = take_park();
        let park_cap = park.map_or(Cap::NONE, |(_, c)| c);
        let m = match sys::recv_with(endpoint, notification, Wait::Forever, park_cap) {
            Ok(m) => m,
            Err(_) => crate::exit(-3),
        };
        if let Some(signals) = m.signals() {
            if let Some((i, _)) = park {
                free_park(i);
            }
            handler.signals(signals);
            continue;
        }
        // The call is parked when the kernel could park it (it can on the
        // receiving processor, which is where this thread's notifications
        // are); otherwise it waits on this thread and is answered now.
        let parked = park.filter(|(_, c)| sys::recv(*c, Wait::Poll) == Err(Error::InUse));
        if let (Some((i, _)), None) = (park, parked) {
            free_park(i);
        }
        let mut token = parked.map(|(index, note)| Parked { index, note });
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, &m, &mut request, &mut reply, &mut reply_caps, |req, caps, out, rc| {
            handler.call(m.badge, req, caps, out, rc, &mut token)
        });
        match (parked, token) {
            // Kept for later.
            (Some(_), None) => {}
            // Answered now, through the notification it is parked on.
            (Some(_), Some(t)) => t.answer(&reply[..n], reply_caps),
            // Not parked: it waits on this thread.
            (None, _) => {
                let (slots, sent) = give(&buf, &mut reply_caps);
                let words = pack(&buf, &reply[..n]);
                let _ = sys::reply(info(n, sent), words);
                given(&buf, slots, sent);
            }
        }
    }
}

/// Serve a Silica IDL protocol on `endpoint` until `stop_note` is signaled or
/// `endpoint` is gone.
pub fn serve_until(
    endpoint: Cap,
    stop_note: Cap,
    mut handle: impl FnMut(u64, &[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize,
) -> Result<(), Error> {
    let mut listener = Listener::new(endpoint);
    crate::serving();
    loop {
        let msg = if stop_note != Cap::NONE {
            listener.recv_listening(stop_note, sys::Wait::Forever)?
        } else {
            listener.recv(sys::Wait::Forever)?
        };
        if msg.signals().is_some() {
            return Ok(());
        }
        let badge = msg.badge;
        listener.answer(&msg, |req, caps, rep, rep_caps| handle(badge, req, caps, rep, rep_caps));
    }
}

/// Send a raw kernel message carrying up to [`MAX_CAPS`] capabilities.
pub fn raw_send_caps(ep: Cap, label: u64, words: [u64; 4], word_count: usize, mut caps: CapList<Handle>) -> Result<(), Error> {
    let buf = buffer();
    let (slots, sent) = give(&buf, &mut caps);
    let r = sys::send(ep, MsgInfo::with_caps(label, word_count.min(4), sent), words);
    given(&buf, slots, sent);
    r
}

/// Perform a raw kernel Call carrying up to [`MAX_CAPS`] request and reply capabilities.
pub fn raw_call_caps(
    ep: Cap,
    label: u64,
    words: [u64; 4],
    word_count: usize,
    mut caps: CapList<Handle>,
    limit_ns: u64,
    reply_caps: &mut CapList<Handle>,
) -> Result<sys::Message, Error> {
    let buf = buffer();
    refill_accept(&buf);
    let (slots, sent) = give(&buf, &mut caps);
    let mi = MsgInfo::with_caps(label, word_count.min(4), sent);
    let r = if limit_ns == 0 { sys::call(ep, mi, words) } else { sys::call_within(ep, mi, words, limit_ns) };
    given(&buf, slots, sent);
    let m = r?;
    collect(&buf, m.info.caps(), reply_caps);
    Ok(m)
}

/// Receive a raw kernel message, collecting any transferred capabilities (up to [`MAX_CAPS`]).
pub fn raw_recv_caps(ep: Cap, wait: sys::Wait, recv_caps: &mut CapList<Handle>) -> Result<sys::Message, Error> {
    let buf = buffer();
    refill_accept(&buf);
    let m = sys::recv(ep, wait)?;
    collect(&buf, m.info.caps(), recv_caps);
    Ok(m)
}

/// Reply to a raw kernel Call carrying up to [`MAX_CAPS`] capabilities.
pub fn raw_reply_caps(label: u64, words: [u64; 4], word_count: usize, mut caps: CapList<Handle>) -> Result<(), Error> {
    let buf = buffer();
    let (slots, sent) = give(&buf, &mut caps);
    let r = sys::reply(MsgInfo::with_caps(label, word_count.min(4), sent), words);
    given(&buf, slots, sent);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::sync::Mutex;

    /// Held by a test that takes or gives back slots: the program has one
    /// set of them, and tests run beside each other.
    static SLOTS: Mutex<()> = Mutex::new(());

    /// A slot given back is the last to be taken again, and every free slot
    /// is found wherever the turn stands.
    #[test]
    fn free_slots_are_taken_in_turn() {
        let _slots = SLOTS.lock().unwrap();
        let kept: std::vec::Vec<u64> = core::iter::from_fn(take_free_slot).collect();
        let last = MANAGED as u64 - 1;
        let mine = [3, 5, 64, 200, last];
        for start in [0, 4, 64, 201, last] {
            NEXT.store(start as usize, Ordering::Relaxed);
            mine.into_iter().for_each(release_slot);
            let mut taken = std::vec::Vec::new();
            for _ in 0..mine.len() {
                let slot = take_free_slot().unwrap();
                release_slot(slot);
                taken.push(slot);
            }
            let first = mine.iter().position(|&s| s >= start).unwrap();
            assert_eq!(taken, [&mine[first..], &mine[..first]].concat());
            assert_eq!(core::iter::from_fn(take_free_slot).count(), mine.len());
        }
        kept.into_iter().for_each(release_slot);
    }

    #[test]
    fn inconsistent_receive_extent_leaves_destination_untouched() {
        let _slots = SLOTS.lock().unwrap();
        let mut page = [0u64; 1024];
        // SAFETY: the aligned test page is exclusive and outlives the buffer.
        #[allow(unsafe_code)]
        let buf = unsafe { IpcBuffer::new(page.as_mut_ptr() as usize) };
        for (bytes, words) in [(33, 4), (8, 2), (8001, 1000), (72, 9)] {
            let msg = sys::Message { badge: 0, info: MsgInfo::new(bytes, words), words: [0; 4] };
            let mut out = [0x55; 64];
            assert_eq!(unpack(&buf, &msg, &mut out), None);
            assert_eq!(out, [0x55; 64]);
            let mut reply = [0; silica_idl_rt::HEADER_LEN];
            let n =
                dispatch(&buf, &msg, &mut out, &mut reply, &mut CapList::new(), |_, _, _, _| panic!("invalid request reached the service"));
            assert_eq!(silica_idl_rt::Header::decode(&reply[..n]).unwrap().status, silica_idl_rt::Status::MalformedRequest);
        }
    }

    #[test]
    fn outgoing_words_contain_only_message_bytes_and_zero_padding() {
        let mut page = [u64::MAX; 1024];
        // SAFETY: this test owns the aligned page for the life of the buffer.
        #[allow(unsafe_code)]
        let buf = unsafe { IpcBuffer::new(page.as_mut_ptr() as usize) };
        let message = [0x51; MAX_MESSAGE];
        for len in 1..=MAX_MESSAGE {
            let last = (len - 1) / 8;
            buf.set_word(last, u64::MAX);
            let head = pack(&buf, &message[..len]);
            let word = if last < head.len() { head[last] } else { buf.word(last) };
            let used = len - last * 8;
            assert_eq!(&word.to_le_bytes()[..used], &message[..used]);
            assert!(word.to_le_bytes()[used..].iter().all(|&b| b == 0), "length {len}");
            let msg = sys::Message { info: info(len, 0), words: head, badge: 0 };
            let mut out = [0; MAX_MESSAGE];
            assert_eq!(unpack(&buf, &msg, &mut out), Some(len));
            assert_eq!(out[..len], message[..len]);
        }
    }

    #[test]
    fn collect_refills_zeroed_slots_after_transient_exhaustion() {
        let _slots = SLOTS.lock().unwrap();
        let mut page = [0u64; 1024];
        // SAFETY: this test owns the aligned page for the life of the buffer.
        #[allow(unsafe_code)]
        let buf = unsafe { IpcBuffer::new(page.as_mut_ptr() as usize) };
        while free_slot().is_some() {}
        for i in 0..MAX_CAPS {
            buf.accept(i, 100 + i as u64);
        }
        let mut caps = CapList::new();
        collect(&buf, 2, &mut caps);
        assert_eq!(caps.len(), 2);
        // Avoid calling `sys::cap_delete` in host tests when releasing test Handles.
        for i in 0..2 {
            let _ = caps.take(i).unwrap().into_cap();
        }
        assert_eq!(buf.accepted(0), 0);
        assert_eq!(buf.accepted(1), 0);
        assert_eq!(buf.accepted(2), 102);
        assert!(MISSING_RECV_SLOTS.load(Ordering::Acquire) >= 2);

        release_slot(200);
        release_slot(201);
        refill_accept(&buf);
        let got = [buf.accepted(0), buf.accepted(1)];
        assert!(got.contains(&200) && got.contains(&201), "zeroed slots were refilled: {got:?}");
        assert_eq!(MISSING_RECV_SLOTS.load(Ordering::Acquire), 0);
        while free_slot().is_some() {}
    }
}
