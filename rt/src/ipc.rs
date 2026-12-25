use crate::lock::Lock;
use crate::slots;
use crate::sys::{self, Cap, Error, IpcBuffer, MsgInfo, Pass, Wait};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use silica_idl_rt::{CapList, Capability, MAX_CAPS, MAX_MESSAGE, ReplyBuf, Transport, TransportError};

const MANAGED: usize = 32768;
static FREE: [AtomicU64; MANAGED / 64] = [const { AtomicU64::new(0) }; MANAGED / 64];
static NEXT: AtomicUsize = AtomicUsize::new(0);
static CAPSPACE_LIMIT: AtomicU64 = AtomicU64::new(0);
static GROWING: AtomicBool = AtomicBool::new(false);
static GROW_SCRATCH_UT: AtomicU64 = AtomicU64::new(0);
static GROW_SCRATCH_FR: AtomicU64 = AtomicU64::new(0);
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

pub(crate) fn take_free_slot() -> Option<u64> {
    let from = NEXT.load(Ordering::Relaxed);
    let (first, below) = (from / 64, (1u64 << (from % 64)) - 1);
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
    if let Some(a) = take_free_slot() {
        GROW_SCRATCH_UT.store(a, Ordering::Release);
    }
    if let Some(b) = take_free_slot() {
        GROW_SCRATCH_FR.store(b, Ordering::Release);
    }
    grown
}

pub fn free_slot() -> Option<u64> {
    if let Some(s) = take_free_slot() {
        return Some(s);
    }
    if try_grow_cspace(false) {
        return take_free_slot();
    }
    None
}

pub fn release_slot(slot: u64) {
    if let Some(word) = FREE.get(slot as usize / 64) {
        word.fetch_or(1 << (slot % 64), Ordering::Relaxed);
    }
}

pub struct Message(Option<alloc::boxed::Box<[u8; MAX_MESSAGE]>>);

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

#[derive(Debug)]
pub struct Handle(Cap, Option<sys::ObjectType>, Option<(sys::Rights, u64)>);

impl Handle {
    pub fn new(cap: Cap) -> Handle {
        Handle(cap, None, None)
    }
    fn with_type(cap: Cap, ty: Option<sys::ObjectType>) -> Handle {
        Handle(cap, ty, None)
    }
    pub fn mint(from: Cap, rights: sys::Rights, badge: u64) -> Handle {
        Handle(from, None, Some((rights, badge)))
    }
    pub fn cap(&self) -> Cap {
        self.0
    }
    pub fn revoke(&self) -> Result<(), Error> {
        if self.2.is_some() {
            return Err(Error::BadCap);
        }
        let ty = sys::inspect_slot(crate::slots::SPACE, self.0.0)?.ok_or(Error::BadCap)?.ty;
        if !matches!(ty, sys::ObjectType::Endpoint | sys::ObjectType::Notification) {
            return Err(Error::WrongType);
        }
        #[allow(unsafe_code)]
        unsafe {
            sys::cap_revoke(self.0)
        }
    }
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
        #[allow(unsafe_code)]
        unsafe {
            let _ = sys::cap_delete(self.0);
        }
        release_slot(self.0.0);
    }
}

impl Capability for Handle {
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

struct InPlace(IpcBuffer);

impl ReplyBuf for InPlace {
    fn buf(&mut self) -> &mut [u8] {
        #[allow(unsafe_code)]
        unsafe {
            &mut self.0.message_bytes()[..MAX_MESSAGE]
        }
    }
}

fn in_place(buf: &IpcBuffer, n: usize) -> [u64; 4] {
    let n = n.min(MAX_MESSAGE);
    if !n.is_multiple_of(8) {
        let last = n / 8;
        let keep = (n % 8) * 8;
        buf.set_word(last, buf.word(last) & ((1u64 << keep) - 1));
    }
    core::array::from_fn(|i| if i * 8 < n { buf.word(i) } else { 0 })
}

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

fn given(buf: &IpcBuffer, slots: [u64; MAX_CAPS], n: usize) {
    for (i, s) in slots.iter().enumerate().take(n).filter(|(_, s)| **s != 0) {
        if buf.kept(i) {
            drop(Handle::new(Cap(*s)));
        } else {
            release_slot(*s);
        }
    }
}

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

pub struct Channel {
    endpoint: Endpoint,
    limit: u64,
}

impl Channel {
    pub fn new(endpoint: Cap) -> Channel {
        Channel { endpoint: Endpoint::Borrowed(endpoint), limit: 0 }
    }

    pub fn within(endpoint: Cap, limit_ns: u64) -> Channel {
        Channel { endpoint: Endpoint::Borrowed(endpoint), limit: limit_ns }
    }

    pub fn owned(endpoint: Handle) -> Channel {
        Channel { endpoint: Endpoint::Owned(endpoint), limit: 0 }
    }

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
            Error::Gone if matches!(sys::inspect_slot(slots::SPACE, ep.0), Ok(None)) => TransportError::Revoked,
            Error::Gone => TransportError::PeerGone,
            Error::Timeout => TransportError::Cancelled,
            _ => TransportError::Revoked,
        })?;
        collect(&buf, m.info.caps(), reply_caps);
        unpack(&buf, &m, message).ok_or_else(|| {
            reply_caps.clear();
            TransportError::MalformedReply
        })
    }
}

pub fn serve(endpoint: Cap, handle: impl FnMut(u64, &[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize) -> ! {
    serve_loop::<false>(endpoint, handle)
}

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
            Err(_) => crate::exit(-3),
        };
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, &m, &mut request, &mut reply, &mut reply_caps, |req, caps, out, rc| handle(m.badge, req, caps, out, rc));
        let (slots, sent) = give(&buf, &mut reply_caps);
        let mut words = if WIPE { pack_wiped(&buf, &reply[..n]) } else { pack(&buf, &reply[..n]) };
        if WIPE {
            let _ = sys::reply(info(n, sent), words);
            given(&buf, slots, sent);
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

fn wipe_message_words_from(buf: &IpcBuffer, from: usize) {
    for i in from.max(4)..MAX_MESSAGE / 8 {
        buf.set_word(i, 0);
    }
}

pub fn wipe_message_words() {
    wipe_message_words_from(&buffer(), 0);
}

pub trait Events {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize;
    fn signals(&mut self, signals: u64);
    fn deadline(&self) -> Option<u64> {
        None
    }
    fn timer(&mut self) {}
    fn take_wake(&mut self) -> Option<Cap> {
        None
    }
}

pub fn serve_events(endpoint: Cap, notification: Cap, handler: &mut impl Events) -> ! {
    serve_events_until(endpoint, notification, handler, |_| false);
    crate::exit(-3)
}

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

pub struct Listener {
    endpoint: Cap,
    request: [u8; MAX_MESSAGE],
    reply: [u8; MAX_MESSAGE],
}

impl Listener {
    pub fn new(endpoint: Cap) -> Listener {
        Listener { endpoint, request: [0; MAX_MESSAGE], reply: [0; MAX_MESSAGE] }
    }

    pub fn recv(&mut self, wait: Wait) -> Result<sys::Message, Error> {
        crate::serving();
        refill_accept(&buffer());
        sys::recv(self.endpoint, wait)
    }

    pub fn recv_listening(&mut self, notification: Cap, wait: Wait) -> Result<sys::Message, Error> {
        crate::serving();
        refill_accept(&buffer());
        sys::recv_listening(self.endpoint, notification, wait)
    }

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

    pub fn answer(&mut self, m: &sys::Message, handle: impl FnOnce(&[u8], CapList<Handle>, &mut [u8], &mut CapList<Handle>) -> usize) {
        let buf = buffer();
        let mut reply_caps = CapList::new();
        let n = dispatch(&buf, m, &mut self.request, &mut self.reply[..], &mut reply_caps, handle);
        let (slots, sent) = give(&buf, &mut reply_caps);
        let words = pack(&buf, &self.reply[..n]);
        let _ = sys::reply(info(n, sent), words);
        given(&buf, slots, sent);
    }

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
            (true, None) => {}
            (true, Some(t)) => t.answer(&self.reply[..n], reply_caps),
            (false, _) => {
                let (slots, sent) = give(&buf, &mut reply_caps);
                let words = pack(&buf, &self.reply[..n]);
                let _ = sys::reply(info(n, sent), words);
                given(&buf, slots, sent);
            }
        }
    }
}

const PARKS: usize = 32;
static PARK_SLOTS: [AtomicU64; PARKS] = [const { AtomicU64::new(0) }; PARKS];
static PARK_BUSY: AtomicU64 = AtomicU64::new(0);

fn take_park() -> Option<(usize, Cap)> {
    for (i, slot) in PARK_SLOTS.iter().enumerate() {
        let bit = 1u64 << i;
        if PARK_BUSY.fetch_or(bit, Ordering::Acquire) & bit != 0 {
            continue;
        }
        let mut cap = slot.load(Ordering::Relaxed);
        if cap == 0 {
            match crate::mem::Object::new(sys::ObjectType::Notification, 0) {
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

#[derive(Debug)]
pub struct Parked {
    index: usize,
    note: Cap,
}

impl Parked {
    pub fn waiting(&self) -> bool {
        sys::parked(self.note).unwrap_or(false)
    }

    pub fn fault_map(self, aspace: Cap, frame: Cap, at: usize, rights: sys::Rights) -> Result<(), Error> {
        let address = (at as u64 & !0xfff) | u64::from(rights.0);
        sys::answer(self.note, MsgInfo::new(0, 4), [sys::FAULT_MAP, aspace.0, frame.0, address])?;
        free_park(self.index);
        core::mem::forget(self);
        Ok(())
    }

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
        let _ = sys::answer(self.note, MsgInfo::new(0, 0), [0; 4]);
        free_park(self.index);
    }
}

pub trait Waiting {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
        parked: &mut Option<Parked>,
    ) -> usize;
    fn signals(&mut self, signals: u64);
}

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
            (Some(_), None) => {}
            (Some(_), Some(t)) => t.answer(&reply[..n], reply_caps),
            (None, _) => {
                let (slots, sent) = give(&buf, &mut reply_caps);
                let words = pack(&buf, &reply[..n]);
                let _ = sys::reply(info(n, sent), words);
                given(&buf, slots, sent);
            }
        }
    }
}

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

pub fn raw_send_caps(ep: Cap, label: u64, words: [u64; 4], word_count: usize, mut caps: CapList<Handle>) -> Result<(), Error> {
    let buf = buffer();
    let (slots, sent) = give(&buf, &mut caps);
    let r = sys::send(ep, MsgInfo::with_caps(label, word_count.min(4), sent), words);
    given(&buf, slots, sent);
    r
}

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

pub fn raw_recv_caps(ep: Cap, wait: sys::Wait, recv_caps: &mut CapList<Handle>) -> Result<sys::Message, Error> {
    let buf = buffer();
    refill_accept(&buf);
    let m = sys::recv(ep, wait)?;
    collect(&buf, m.info.caps(), recv_caps);
    Ok(m)
}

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

    static SLOTS: Mutex<()> = Mutex::new(());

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
        #[allow(unsafe_code)]
        let buf = unsafe { IpcBuffer::new(page.as_mut_ptr() as usize) };
        while free_slot().is_some() {}
        for i in 0..MAX_CAPS {
            buf.accept(i, 100 + i as u64);
        }
        let mut caps = CapList::new();
        collect(&buf, 2, &mut caps);
        assert_eq!(caps.len(), 2);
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
