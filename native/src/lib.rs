#[cfg(target_os = "silica")]
use silica_idl_rt::MAX_CAPS;
use silica_idl_rt::{CapList, Capability, Inline, MAX_MESSAGE, Transport, TransportError};
pub use silica_shm::mmio::Mmio;
pub use silica_shm::ring;
pub use silica_shm::seqlock;

pub mod rights {
    pub const READ: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const EXEC: u32 = 1 << 2;
    pub const GRANT: u32 = 1 << 3;
    pub const CALL: u32 = READ | WRITE | GRANT;
    pub const ALL: u32 = READ | WRITE | EXEC | GRANT;
}

pub mod slots {
    pub const EVENTS: u64 = 10;
}

pub const END: u64 = 1 << 31;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectType {
    Untyped = 1,
    CapSpace = 2,
    Thread = 3,
    AddressSpace = 4,
    Frame = 5,
    Endpoint = 6,
    Notification = 7,
    SchedContext = 8,
    Hw = 9,
    Vcpu = 10,
}

impl ObjectType {
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            1 => Self::Untyped,
            2 => Self::CapSpace,
            3 => Self::Thread,
            4 => Self::AddressSpace,
            5 => Self::Frame,
            6 => Self::Endpoint,
            7 => Self::Notification,
            8 => Self::SchedContext,
            9 => Self::Hw,
            10 => Self::Vcpu,
            _ => return None,
        })
    }

    pub const fn idl_name(self) -> &'static str {
        match self {
            Self::Untyped => "Untyped",
            Self::CapSpace => "CapSpace",
            Self::Thread => "Thread",
            Self::AddressSpace => "AddressSpace",
            Self::Frame => "Frame",
            Self::Endpoint => "Endpoint",
            Self::Notification => "Notification",
            Self::SchedContext => "SchedContext",
            Self::Hw => "Hw",
            Self::Vcpu => "Vcpu",
        }
    }
}

pub const FAULT_BADGE: u64 = 1 << 62;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeGrant {
    pub cap: u64,
    pub rights: u32,
    pub give: u32,
    pub badge: u64,
}

impl NativeGrant {
    pub const fn none() -> Self {
        Self { cap: 0, rights: 0, give: 0, badge: 0 }
    }

    pub const fn lend(cap: u64, rights: u32) -> Self {
        Self { cap, rights, give: 0, badge: 0 }
    }

    pub const fn badged(cap: u64, rights: u32, badge: u64) -> Self {
        Self { cap, rights, give: 0, badge }
    }

    pub const fn give(cap: u64) -> Self {
        Self { cap, rights: rights::ALL, give: 1, badge: 0 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitMode {
    Poll,
    Forever,
    TimeoutNs(u64),
}

impl WaitMode {
    #[cfg_attr(not(target_os = "silica"), allow(dead_code))]
    fn raw(self) -> (u32, u64) {
        match self {
            Self::Poll => (0, 0),
            Self::Forever => (1, 0),
            Self::TimeoutNs(ns) => (2, ns),
        }
    }
}

#[cfg(target_os = "silica")]
mod ffi {
    use super::NativeGrant;
    use core::ffi::c_void;

    pub type ServeCallback = unsafe extern "C" fn(
        ctx: *mut c_void,
        badge: u64,
        req_ptr: *const u8,
        req_len: usize,
        req_caps: *const u64,
        req_cap_count: usize,
        rep_ptr: *mut u8,
        rep_cap: usize,
        rep_caps_out: *mut u64,
        rep_cap_count_out: *mut usize,
    ) -> usize;

    #[repr(C)]
    pub struct NativeSpawnEx {
        pub image_ptr: *const u8,
        pub image_len: usize,
        pub prepared_handle: u64,
        pub interp_ptr: *const u8,
        pub interp_len: usize,
        pub mem_bits: u8,
        pub aspace_bits: u8,
        pub space_bits: u8,
        pub stack_bits: u8,
        pub isolated: u32,
        pub id: u64,
        pub exit_ep: u64,
        pub fault_ep: u64,
        pub sched_cap: u64,
        pub sched_extra_ptr: *const u64,
        pub sched_extra_count: usize,
        pub grants_ptr: *const NativeGrant,
        pub grant_count: usize,
        pub args_ptr: *const u64,
        pub opts_ptr: *const u8,
        pub opts_len: usize,
    }

    unsafe extern "C" {
        pub fn __silica_sys_native_first_grant() -> u64;
        pub fn __silica_sys_native_arg(idx: usize) -> u64;
        pub fn __silica_sys_native_option(key_ptr: *const u8, key_len: usize, out_ptr: *mut u8, out_cap: usize) -> isize;
        pub fn __silica_sys_native_name_cap(
            slot: u64,
            name_ptr: *const u8,
            name_len: usize,
            is_dir: bool,
            out_ptr: *mut u8,
            out_cap: usize,
        ) -> isize;
        pub fn __silica_sys_native_cap_inspect(slot: u64, ty_out: *mut u32, size_bits_out: *mut u8) -> i32;
        pub fn __silica_sys_native_cap_free_slot() -> u64;
        pub fn __silica_sys_native_cap_release_slot(slot: u64);
        pub fn __silica_sys_native_cap_derive(dst_slot: u64, src_slot: u64, rights: u32, badge: u64) -> i32;
        pub fn __silica_sys_native_cap_delete(slot: u64) -> i32;
        pub fn __silica_sys_native_cap_revoke(slot: u64) -> i32;
        pub fn __silica_sys_native_cap_notice(watched_slot: u64, note_cap: u64, notice_slot: u64, bits: u64) -> i32;
        pub fn __silica_sys_native_sched_count() -> usize;
        pub fn __silica_sys_native_sched_cap(idx: usize) -> u64;
        pub fn __silica_sys_native_obj_new(ty: u32, bits: u8, slot_out: *mut u64) -> u64;
        pub fn __silica_sys_native_obj_destroy(handle_id: u64) -> i32;
        pub fn __silica_sys_native_watch_low(mark: u64, cap: u64);
        pub fn __silica_sys_native_trim() -> u64;
        pub safe fn __silica_sys_mem_available() -> u64;
        pub fn __silica_sys_native_notify_signal(cap: u64) -> i32;
        pub fn __silica_sys_native_notify_wait(cap: u64, wait_mode: u32, wait_ns: u64, badge_out: *mut u64) -> i32;
        pub fn __silica_sys_native_mem_alloc(bits: u8, cap_out: *mut u64, addr_out: *mut usize) -> u64;
        pub fn __silica_sys_native_mem_free(handle_id: u64) -> i32;
        pub fn __silica_sys_native_peer_map(frame_cap: u64, bits: u8, writable: i32, addr_out: *mut usize) -> u64;
        pub fn __silica_sys_native_peer_unmap(handle_id: u64) -> i32;
        pub fn __silica_sys_native_ipc_call(
            endpoint: u64,
            req_ptr: *const u8,
            req_len: usize,
            req_caps: *const u64,
            req_cap_count: usize,
            rep_ptr: *mut u8,
            rep_cap: usize,
            rep_len_out: *mut usize,
            rep_caps_out: *mut u64,
            rep_cap_count_out: *mut usize,
            limit_ns: u64,
        ) -> i32;
        pub fn __silica_sys_native_ipc_serve(endpoint: u64, ctx: *mut c_void, cb: ServeCallback) -> !;
        pub fn __silica_sys_native_ipc_serve_until(endpoint: u64, stop_note: u64, ctx: *mut c_void, cb: ServeCallback) -> i32;
        pub fn __silica_sys_native_raw_send(
            ep: u64,
            label: u64,
            words_ptr: *const u64,
            word_count: usize,
            caps_ptr: *const u64,
            cap_count: usize,
        ) -> i32;
        pub fn __silica_sys_native_raw_call(
            ep: u64,
            label: u64,
            words_ptr: *const u64,
            word_count: usize,
            caps_ptr: *const u64,
            cap_count: usize,
            limit_ns: u64,
            rep_label_out: *mut u64,
            rep_words_out: *mut u64,
            rep_caps_out: *mut u64,
            rep_cap_count_out: *mut usize,
        ) -> i32;
        pub fn __silica_sys_native_raw_recv_caps(
            ep: u64,
            wait_mode: u32,
            wait_ns: u64,
            badge_out: *mut u64,
            label_out: *mut u64,
            words_out: *mut u64,
            caps_out: *mut u64,
            cap_count_out: *mut usize,
        ) -> i32;
        pub fn __silica_sys_native_raw_reply_caps(
            label: u64,
            words_ptr: *const u64,
            word_count: usize,
            caps_ptr: *const u64,
            cap_count: usize,
        ) -> i32;
        pub fn __silica_sys_native_raw_recv(
            ep: u64,
            wait_mode: u32,
            wait_ns: u64,
            badge_out: *mut u64,
            label_out: *mut u64,
            words_out: *mut u64,
        ) -> i32;
        pub fn __silica_sys_native_proc_load(image_ptr: *const u8, image_len: usize, prepared_out: *mut u64) -> i32;
        pub fn __silica_sys_native_proc_prepare_free(prep_handle: u64) -> i32;
        pub fn __silica_sys_native_proc_spawn_ex(spec_ptr: *const NativeSpawnEx, child_out: *mut u64) -> i32;
        pub fn __silica_sys_native_proc_destroy(child_handle: u64) -> i32;
        pub fn __silica_sys_native_proc_answer_peer_fault(child_handle: u64, label: u64, w0: u64, w1: u64, w2: u64, w3: u64) -> i32;
    }
}

pub fn first_grant() -> u64 {
    #[cfg(target_os = "silica")]
    {
        unsafe { ffi::__silica_sys_native_first_grant() }
    }
    #[cfg(not(target_os = "silica"))]
    {
        0
    }
}

pub fn grant_slot(offset: u64) -> u64 {
    first_grant() + offset
}

pub fn process_arg(idx: usize) -> u64 {
    #[cfg(target_os = "silica")]
    {
        unsafe { ffi::__silica_sys_native_arg(idx) }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = idx;
        0
    }
}

pub fn process_option(key: &str) -> Option<String> {
    #[cfg(target_os = "silica")]
    {
        let mut buf = [0u8; 256];
        let len = unsafe { ffi::__silica_sys_native_option(key.as_ptr(), key.len(), buf.as_mut_ptr(), buf.len()) };
        if len < 0 {
            return None;
        }
        let n = len as usize;
        if n <= buf.len() {
            return core::str::from_utf8(&buf[..n]).ok().map(String::from);
        }
        let mut full = vec![0u8; n];
        let len2 = unsafe { ffi::__silica_sys_native_option(key.as_ptr(), key.len(), full.as_mut_ptr(), full.len()) };
        if len2 < 0 {
            return None;
        }
        full.truncate((len2 as usize).min(full.len()));
        String::from_utf8(full).ok()
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = key;
        None
    }
}

pub fn name_file(cap: CapHandle, name: &str, is_dir: bool) -> Result<String, i32> {
    #[cfg(target_os = "silica")]
    {
        let mut path = vec![0u8; name.len() + 32];
        let len =
            unsafe { ffi::__silica_sys_native_name_cap(cap.slot(), name.as_ptr(), name.len(), is_dir, path.as_mut_ptr(), path.len()) };
        if len < 0 {
            return Err(-len as i32);
        }
        let _ = cap.into_raw();
        path.truncate(len as usize);
        Ok(String::from_utf8_lossy(&path).into_owned())
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (cap, name, is_dir);
        Err(0)
    }
}

pub fn sched_count() -> usize {
    #[cfg(target_os = "silica")]
    {
        unsafe { ffi::__silica_sys_native_sched_count() }
    }
    #[cfg(not(target_os = "silica"))]
    {
        1
    }
}

pub fn sched_cap(idx: usize) -> Option<u64> {
    #[cfg(target_os = "silica")]
    {
        let c = unsafe { ffi::__silica_sys_native_sched_cap(idx) };
        (c != 0).then_some(c)
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = idx;
        None
    }
}

pub fn cap_notice(watched_slot: u64, note_cap: u64, bits: u64) -> Option<CapHandle> {
    #[cfg(target_os = "silica")]
    {
        let notice_slot = unsafe { ffi::__silica_sys_native_cap_free_slot() };
        if notice_slot == 0 {
            return None;
        }
        if unsafe { ffi::__silica_sys_native_cap_notice(watched_slot, note_cap, notice_slot, bits) } == 0 {
            Some(CapHandle::from_raw(notice_slot))
        } else {
            unsafe { ffi::__silica_sys_native_cap_release_slot(notice_slot) };
            None
        }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (watched_slot, note_cap, bits);
        None
    }
}

pub fn inspect_slot(slot: u64) -> Option<(ObjectType, u8)> {
    #[cfg(target_os = "silica")]
    {
        let mut ty = 0u32;
        let mut bits = 0u8;
        if unsafe { ffi::__silica_sys_native_cap_inspect(slot, &mut ty, &mut bits) } == 0 {
            ObjectType::from_u32(ty).map(|t| (t, bits))
        } else {
            None
        }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = slot;
        None
    }
}

pub fn cap_derive_into(dst_slot: u64, src_slot: u64, cap_rights: u32, badge: u64) -> bool {
    #[cfg(target_os = "silica")]
    {
        unsafe { ffi::__silica_sys_native_cap_derive(dst_slot, src_slot, cap_rights, badge) == 0 }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (dst_slot, src_slot, cap_rights, badge);
        false
    }
}

#[derive(Debug)]
pub struct CapHandle {
    slot: u64,
}

impl CapHandle {
    pub fn from_raw(slot: u64) -> Self {
        Self { slot }
    }

    pub fn derive(src_slot: u64, rights: u32, badge: u64) -> Option<Self> {
        #[cfg(target_os = "silica")]
        {
            let dst = unsafe { ffi::__silica_sys_native_cap_free_slot() };
            if dst == 0 {
                return None;
            }
            if unsafe { ffi::__silica_sys_native_cap_derive(dst, src_slot, rights, badge) } == 0 {
                Some(Self { slot: dst })
            } else {
                unsafe { ffi::__silica_sys_native_cap_release_slot(dst) };
                None
            }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = (src_slot, rights, badge);
            None
        }
    }

    pub fn slot(&self) -> u64 {
        self.slot
    }

    pub fn into_raw(self) -> u64 {
        let s = self.slot;
        core::mem::forget(self);
        s
    }

    pub fn inspect(&self) -> Option<(ObjectType, u8)> {
        inspect_slot(self.slot)
    }

    pub fn revoke(&self) -> bool {
        #[cfg(target_os = "silica")]
        {
            unsafe { ffi::__silica_sys_native_cap_revoke(self.slot) == 0 }
        }
        #[cfg(not(target_os = "silica"))]
        {
            false
        }
    }
}

impl Drop for CapHandle {
    fn drop(&mut self) {
        if self.slot != 0 {
            #[cfg(target_os = "silica")]
            unsafe {
                let _ = ffi::__silica_sys_native_cap_delete(self.slot);
                ffi::__silica_sys_native_cap_release_slot(self.slot);
            }
            self.slot = 0;
        }
    }
}

impl Capability for CapHandle {
    fn object_type(&self) -> Option<&str> {
        inspect_slot(self.slot).map(|(t, _)| t.idl_name())
    }
}

#[derive(Debug)]
pub struct OwnedObject {
    id: u64,
    slot: u64,
}

impl OwnedObject {
    pub fn new(ty: ObjectType, bits: u8) -> Option<Self> {
        #[cfg(target_os = "silica")]
        {
            let mut slot = 0u64;
            let id = unsafe { ffi::__silica_sys_native_obj_new(ty as u32, bits, &mut slot) };
            if id != 0 { Some(Self { id, slot }) } else { None }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = (ty, bits);
            None
        }
    }

    pub fn slot(&self) -> u64 {
        self.slot
    }

    pub fn derive(&self, rights: u32, badge: u64) -> Option<CapHandle> {
        CapHandle::derive(self.slot, rights, badge)
    }
}

impl Drop for OwnedObject {
    fn drop(&mut self) {
        if self.id != 0 {
            #[cfg(target_os = "silica")]
            unsafe {
                let _ = ffi::__silica_sys_native_obj_destroy(self.id);
            }
            self.id = 0;
        }
    }
}

pub fn memory_available() -> u64 {
    #[cfg(target_os = "silica")]
    return ffi::__silica_sys_mem_available();
    #[cfg(not(target_os = "silica"))]
    0
}

#[cfg(target_os = "silica")]
pub struct MemoryWatch {
    _note: CapHandle,
}

#[cfg(target_os = "silica")]
impl MemoryWatch {
    pub fn new(mark: u64, badge: u64) -> Option<Self> {
        let note = CapHandle::derive(slots::EVENTS, rights::WRITE, badge)?;
        unsafe { ffi::__silica_sys_native_watch_low(mark, note.slot()) }
        Some(Self { _note: note })
    }

    pub fn trim(&self) -> u64 {
        unsafe { ffi::__silica_sys_native_trim() }
    }
}

#[cfg(target_os = "silica")]
impl Drop for MemoryWatch {
    fn drop(&mut self) {
        unsafe { ffi::__silica_sys_native_watch_low(0, 0) }
    }
}

pub fn signal_notification(cap: u64) -> bool {
    #[cfg(target_os = "silica")]
    {
        unsafe { ffi::__silica_sys_native_notify_signal(cap) == 0 }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = cap;
        false
    }
}

pub fn wait_notification(cap: u64, wait: WaitMode) -> Option<u64> {
    #[cfg(target_os = "silica")]
    {
        let (mode, ns) = wait.raw();
        let mut badge = 0u64;
        if unsafe { ffi::__silica_sys_native_notify_wait(cap, mode, ns, &mut badge) } == 0 { Some(badge) } else { None }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (cap, wait);
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawMessage {
    pub badge: u64,
    pub label: u64,
    pub words: [u64; 4],
}

pub fn raw_recv(endpoint: u64, wait: WaitMode) -> Option<RawMessage> {
    #[cfg(target_os = "silica")]
    {
        let (mode, ns) = wait.raw();
        let mut badge = 0u64;
        let mut label = 0u64;
        let mut words = [0u64; 4];
        if unsafe { ffi::__silica_sys_native_raw_recv(endpoint, mode, ns, &mut badge, &mut label, words.as_mut_ptr()) } == 0 {
            Some(RawMessage { badge, label, words })
        } else {
            None
        }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (endpoint, wait);
        None
    }
}

#[derive(Debug)]
pub struct OwnedMem {
    id: u64,
    cap: u64,
    addr: usize,
    len: usize,
}

impl OwnedMem {
    pub fn new(bits: u8) -> Option<Self> {
        #[cfg(target_os = "silica")]
        {
            let mut cap = 0u64;
            let mut addr = 0usize;
            let id = unsafe { ffi::__silica_sys_native_mem_alloc(bits, &mut cap, &mut addr) };
            if id != 0 { Some(Self { id, cap, addr, len: 1usize << bits }) } else { None }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = bits;
            None
        }
    }

    pub fn frame_cap(&self) -> u64 {
        self.cap
    }

    pub fn derive_frame(&self, writable: bool) -> Option<CapHandle> {
        let r = if writable { rights::READ | rights::WRITE } else { rights::READ };
        CapHandle::derive(self.cap, r, 0)
    }

    pub fn addr(&self) -> usize {
        self.addr
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.addr as *const u8
    }

    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.addr as *mut u8
    }

    pub fn region(&self) -> Mmio {
        unsafe { Mmio::new(self.addr, self.len) }
    }
}

#[derive(Debug)]
pub struct ReadLentMem(OwnedMem);

impl ReadLentMem {
    pub fn new(bits: u8) -> Option<Self> {
        OwnedMem::new(bits).map(Self)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn lend(&self) -> Option<CapHandle> {
        CapHandle::derive(self.0.cap, rights::READ, 0)
    }

    pub fn words_mut(&mut self) -> &mut [u32] {
        if self.0.addr == 0 {
            return &mut [];
        }
        unsafe { core::slice::from_raw_parts_mut(self.0.addr as *mut u32, self.0.len / 4) }
    }
}

impl Drop for OwnedMem {
    fn drop(&mut self) {
        if self.id != 0 {
            #[cfg(target_os = "silica")]
            unsafe {
                let _ = ffi::__silica_sys_native_mem_free(self.id);
            }
            self.id = 0;
        }
    }
}

#[derive(Debug)]
pub struct PeerMem {
    id: u64,
    _cap: CapHandle,
    addr: usize,
    len: usize,
}

impl PeerMem {
    pub fn map(frame: CapHandle, writable: bool) -> Option<Self> {
        let (ty, bits) = frame.inspect()?;
        if ty != ObjectType::Frame || !(12..=30).contains(&bits) {
            return None;
        }
        #[cfg(target_os = "silica")]
        {
            let mut addr = 0usize;
            let id = unsafe { ffi::__silica_sys_native_peer_map(frame.slot(), bits, i32::from(writable), &mut addr) };
            if id != 0 { Some(Self { id, _cap: frame, addr, len: 1usize << bits }) } else { None }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = (frame, writable);
            None
        }
    }

    pub fn addr(&self) -> usize {
        self.addr
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.addr as *const u8
    }

    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.addr as *mut u8
    }

    pub fn region(&self) -> Mmio {
        unsafe { Mmio::new(self.addr, self.len) }
    }
}

impl Drop for PeerMem {
    fn drop(&mut self) {
        if self.id != 0 {
            #[cfg(target_os = "silica")]
            unsafe {
                let _ = ffi::__silica_sys_native_peer_unmap(self.id);
            }
            self.id = 0;
        }
    }
}

pub struct NativeChannel {
    endpoint: u64,
    _owned: Option<CapHandle>,
    #[cfg_attr(not(target_os = "silica"), allow(dead_code))]
    limit_ns: u64,
}

impl NativeChannel {
    pub fn new(endpoint: u64) -> Self {
        Self { endpoint, _owned: None, limit_ns: 0 }
    }

    pub fn within(endpoint: u64, limit_ns: u64) -> Self {
        Self { endpoint, _owned: None, limit_ns }
    }

    pub fn owned(handle: CapHandle) -> Self {
        let endpoint = handle.slot();
        Self { endpoint, _owned: Some(handle), limit_ns: 0 }
    }

    pub fn owned_within(handle: CapHandle, limit_ns: u64) -> Self {
        let endpoint = handle.slot();
        Self { endpoint, _owned: Some(handle), limit_ns }
    }

    pub fn endpoint(&self) -> u64 {
        self.endpoint
    }
}

#[cfg_attr(not(target_os = "silica"), allow(dead_code))]
fn code_to_transport_err(code: i32) -> TransportError {
    match code {
        -1 => TransportError::TooLarge,
        -2 => TransportError::PeerGone,
        -3 => TransportError::Revoked,
        -4 => TransportError::PermissionDenied,
        -5 => TransportError::Cancelled,
        -6 => TransportError::MalformedReply,
        -7 => TransportError::ReplyTooLarge,
        -8 => TransportError::UnknownMethod,
        -9 => TransportError::MalformedRequest,
        -10 => TransportError::UnknownField,
        -11 => TransportError::MalformedRequest,
        _ => TransportError::PeerGone,
    }
}

impl Transport<CapHandle> for NativeChannel {
    type Message = Inline;

    fn message() -> Self::Message {
        Inline([0u8; MAX_MESSAGE])
    }

    fn call(
        &mut self,
        message: &mut [u8],
        len: usize,
        mut caps: CapList<CapHandle>,
        reply_caps: &mut CapList<CapHandle>,
    ) -> Result<usize, TransportError> {
        #[cfg(target_os = "silica")]
        {
            let mut req_caps = [0u64; MAX_CAPS];
            let mut req_cap_n = 0usize;
            for i in 0..caps.len() {
                if let Some(h) = caps.take(i) {
                    req_caps[req_cap_n] = h.into_raw();
                    req_cap_n += 1;
                }
            }
            let mut rep_len = 0usize;
            let mut rep_caps = [0u64; MAX_CAPS];
            let mut rep_cap_n = 0usize;
            let rc = unsafe {
                ffi::__silica_sys_native_ipc_call(
                    self.endpoint,
                    message.as_ptr(),
                    len,
                    req_caps.as_ptr(),
                    req_cap_n,
                    message.as_mut_ptr(),
                    message.len(),
                    &mut rep_len,
                    rep_caps.as_mut_ptr(),
                    &mut rep_cap_n,
                    self.limit_ns,
                )
            };
            if rc != 0 {
                return Err(code_to_transport_err(rc));
            }
            for &slot in rep_caps.iter().take(rep_cap_n.min(MAX_CAPS)) {
                if slot != 0 {
                    let _ = reply_caps.push(CapHandle::from_raw(slot));
                }
            }
            Ok(rep_len)
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = (message, len, &mut caps, reply_caps, &self._owned);
            Err(TransportError::PeerGone)
        }
    }
}

#[cfg(target_os = "silica")]
pub fn serve<F>(endpoint: u64, mut handler: F) -> !
where
    F: FnMut(u64, &[u8], CapList<CapHandle>, &mut [u8], &mut CapList<CapHandle>) -> usize,
{
    unsafe extern "C" fn trampoline<F>(
        ctx: *mut core::ffi::c_void,
        badge: u64,
        req_ptr: *const u8,
        req_len: usize,
        req_caps: *const u64,
        req_cap_count: usize,
        rep_ptr: *mut u8,
        rep_cap: usize,
        rep_caps_out: *mut u64,
        rep_cap_count_out: *mut usize,
    ) -> usize
    where
        F: FnMut(u64, &[u8], CapList<CapHandle>, &mut [u8], &mut CapList<CapHandle>) -> usize,
    {
        let handler = unsafe { &mut *(ctx as *mut F) };
        let req = if req_len == 0 { &[] } else { unsafe { core::slice::from_raw_parts(req_ptr, req_len) } };
        let mut in_caps = CapList::<CapHandle>::new();
        for i in 0..req_cap_count.min(MAX_CAPS) {
            let slot = unsafe { *req_caps.add(i) };
            if slot != 0 {
                let _ = in_caps.push(CapHandle::from_raw(slot));
            }
        }
        let rep = if rep_cap == 0 { &mut [] } else { unsafe { core::slice::from_raw_parts_mut(rep_ptr, rep_cap) } };
        let mut out_caps = CapList::<CapHandle>::new();
        let n = handler(badge, req, in_caps, rep, &mut out_caps);
        let mut out_n = 0usize;
        for i in 0..out_caps.len() {
            if let Some(h) = out_caps.take(i) {
                unsafe { rep_caps_out.add(out_n).write(h.into_raw()) };
                out_n += 1;
            }
        }
        unsafe { rep_cap_count_out.write(out_n) };
        n
    }

    let ctx = &mut handler as *mut F as *mut core::ffi::c_void;
    unsafe { ffi::__silica_sys_native_ipc_serve(endpoint, ctx, trampoline::<F>) }
}

#[cfg(target_os = "silica")]
pub fn serve_until<F>(endpoint: u64, stop_note: u64, mut handler: F) -> bool
where
    F: FnMut(u64, &[u8], CapList<CapHandle>, &mut [u8], &mut CapList<CapHandle>) -> usize,
{
    unsafe extern "C" fn trampoline<F>(
        ctx: *mut core::ffi::c_void,
        badge: u64,
        req_ptr: *const u8,
        req_len: usize,
        req_caps: *const u64,
        req_cap_count: usize,
        rep_ptr: *mut u8,
        rep_cap: usize,
        rep_caps_out: *mut u64,
        rep_cap_count_out: *mut usize,
    ) -> usize
    where
        F: FnMut(u64, &[u8], CapList<CapHandle>, &mut [u8], &mut CapList<CapHandle>) -> usize,
    {
        let handler = unsafe { &mut *(ctx as *mut F) };
        let req = if req_len == 0 { &[] } else { unsafe { core::slice::from_raw_parts(req_ptr, req_len) } };
        let mut in_caps = CapList::<CapHandle>::new();
        for i in 0..req_cap_count.min(MAX_CAPS) {
            let slot = unsafe { *req_caps.add(i) };
            if slot != 0 {
                let _ = in_caps.push(CapHandle::from_raw(slot));
            }
        }
        let rep = if rep_cap == 0 { &mut [] } else { unsafe { core::slice::from_raw_parts_mut(rep_ptr, rep_cap) } };
        let mut out_caps = CapList::<CapHandle>::new();
        let n = handler(badge, req, in_caps, rep, &mut out_caps);
        let mut out_n = 0usize;
        for i in 0..out_caps.len() {
            if let Some(h) = out_caps.take(i) {
                unsafe { rep_caps_out.add(out_n).write(h.into_raw()) };
                out_n += 1;
            }
        }
        unsafe { rep_cap_count_out.write(out_n) };
        n
    }

    let ctx = &mut handler as *mut F as *mut core::ffi::c_void;
    unsafe { ffi::__silica_sys_native_ipc_serve_until(endpoint, stop_note, ctx, trampoline::<F>) == 0 }
}

#[derive(Debug)]
pub struct RawMessageCaps {
    pub badge: u64,
    pub label: u64,
    pub words: [u64; 4],
    pub caps: Vec<CapHandle>,
}

pub fn raw_send_caps(endpoint: u64, label: u64, words: &[u64], caps: Vec<CapHandle>) -> bool {
    #[cfg(target_os = "silica")]
    {
        let raw_caps: Vec<u64> = caps.into_iter().map(CapHandle::into_raw).collect();
        unsafe {
            ffi::__silica_sys_native_raw_send(
                endpoint,
                label,
                words.as_ptr(),
                words.len().min(4),
                raw_caps.as_ptr(),
                raw_caps.len().min(MAX_CAPS),
            ) == 0
        }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (endpoint, label, words, caps);
        false
    }
}

pub fn raw_call_caps(endpoint: u64, label: u64, words: &[u64], caps: Vec<CapHandle>, limit_ns: u64) -> Option<RawMessageCaps> {
    #[cfg(target_os = "silica")]
    {
        let raw_caps: Vec<u64> = caps.into_iter().map(CapHandle::into_raw).collect();
        let mut rep_label = 0u64;
        let mut rep_words = [0u64; 4];
        let mut rep_caps = [0u64; MAX_CAPS];
        let mut rep_cap_n = 0usize;
        let rc = unsafe {
            ffi::__silica_sys_native_raw_call(
                endpoint,
                label,
                words.as_ptr(),
                words.len().min(4),
                raw_caps.as_ptr(),
                raw_caps.len().min(MAX_CAPS),
                limit_ns,
                &mut rep_label,
                rep_words.as_mut_ptr(),
                rep_caps.as_mut_ptr(),
                &mut rep_cap_n,
            )
        };
        if rc != 0 {
            return None;
        }
        let mut out_caps = Vec::with_capacity(rep_cap_n.min(MAX_CAPS));
        for &slot in rep_caps.iter().take(rep_cap_n.min(MAX_CAPS)) {
            if slot != 0 {
                out_caps.push(CapHandle::from_raw(slot));
            }
        }
        Some(RawMessageCaps { badge: 0, label: rep_label, words: rep_words, caps: out_caps })
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (endpoint, label, words, caps, limit_ns);
        None
    }
}

pub fn raw_recv_caps(endpoint: u64, wait: WaitMode) -> Option<RawMessageCaps> {
    #[cfg(target_os = "silica")]
    {
        let (mode, ns) = wait.raw();
        let mut badge = 0u64;
        let mut label = 0u64;
        let mut words = [0u64; 4];
        let mut caps = [0u64; MAX_CAPS];
        let mut cap_n = 0usize;
        let rc = unsafe {
            ffi::__silica_sys_native_raw_recv_caps(
                endpoint,
                mode,
                ns,
                &mut badge,
                &mut label,
                words.as_mut_ptr(),
                caps.as_mut_ptr(),
                &mut cap_n,
            )
        };
        if rc != 0 {
            return None;
        }
        let mut out_caps = Vec::with_capacity(cap_n.min(MAX_CAPS));
        for &slot in caps.iter().take(cap_n.min(MAX_CAPS)) {
            if slot != 0 {
                out_caps.push(CapHandle::from_raw(slot));
            }
        }
        Some(RawMessageCaps { badge, label, words, caps: out_caps })
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (endpoint, wait);
        None
    }
}

pub fn raw_reply_caps(label: u64, words: &[u64], caps: Vec<CapHandle>) -> bool {
    #[cfg(target_os = "silica")]
    {
        let raw_caps: Vec<u64> = caps.into_iter().map(CapHandle::into_raw).collect();
        unsafe {
            ffi::__silica_sys_native_raw_reply_caps(
                label,
                words.as_ptr(),
                words.len().min(4),
                raw_caps.as_ptr(),
                raw_caps.len().min(MAX_CAPS),
            ) == 0
        }
    }
    #[cfg(not(target_os = "silica"))]
    {
        let _ = (label, words, caps);
        false
    }
}

#[derive(Debug)]
pub struct PreparedImage {
    id: u64,
}

impl PreparedImage {
    pub fn new(image: &[u8]) -> Option<Self> {
        #[cfg(target_os = "silica")]
        {
            let mut id = 0;
            let loaded = unsafe { ffi::__silica_sys_native_proc_load(image.as_ptr(), image.len(), &mut id) };
            (loaded == 0).then_some(Self { id })
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = image;
            None
        }
    }

    pub fn raw_handle(&self) -> u64 {
        self.id
    }
}

impl Drop for PreparedImage {
    fn drop(&mut self) {
        if self.id != 0 {
            #[cfg(target_os = "silica")]
            unsafe {
                let _ = ffi::__silica_sys_native_proc_prepare_free(self.id);
            }
            self.id = 0;
        }
    }
}

pub struct ChildSpecEx<'a> {
    pub image: &'a [u8],
    pub prepared: Option<&'a PreparedImage>,
    pub interp: &'a [u8],
    pub mem_bits: u8,
    pub aspace_bits: u8,
    pub space_bits: u8,
    pub stack_bits: u8,
    pub isolated: bool,
    pub id: u64,
    pub exit_ep: u64,
    pub fault_ep: u64,
    pub sched_cap: u64,
    pub sched_extra: &'a [u64],
    pub grants: &'a [NativeGrant],
    pub args: [u64; 8],
    pub options: &'a [u8],
}

pub struct ChildSpec<'a> {
    pub image: &'a [u8],
    pub mem_bits: u8,
    pub aspace_bits: u8,
    pub space_bits: u8,
    pub stack_bits: u8,
    pub id: u64,
    pub exit_ep: u64,
    pub fault_ep: u64,
    pub grants: &'a [NativeGrant],
    pub args: [u64; 8],
    pub options: &'a [u8],
}

#[derive(Debug)]
pub struct ChildProc {
    id: u64,
}

impl ChildProc {
    pub fn spawn_ex(spec: &ChildSpecEx<'_>) -> std::io::Result<Self> {
        #[cfg(target_os = "silica")]
        {
            let raw = ffi::NativeSpawnEx {
                image_ptr: spec.image.as_ptr(),
                image_len: spec.image.len(),
                prepared_handle: spec.prepared.map_or(0, PreparedImage::raw_handle),
                interp_ptr: spec.interp.as_ptr(),
                interp_len: spec.interp.len(),
                mem_bits: spec.mem_bits,
                aspace_bits: spec.aspace_bits,
                space_bits: spec.space_bits,
                stack_bits: spec.stack_bits,
                isolated: u32::from(spec.isolated),
                id: spec.id,
                exit_ep: spec.exit_ep,
                fault_ep: spec.fault_ep,
                sched_cap: spec.sched_cap,
                sched_extra_ptr: spec.sched_extra.as_ptr(),
                sched_extra_count: spec.sched_extra.len(),
                grants_ptr: spec.grants.as_ptr(),
                grant_count: spec.grants.len(),
                args_ptr: spec.args.as_ptr(),
                opts_ptr: spec.options.as_ptr(),
                opts_len: spec.options.len(),
            };
            let mut id = 0u64;
            match unsafe { ffi::__silica_sys_native_proc_spawn_ex(&raw, &mut id) } {
                0 => Ok(Self { id }),
                e => Err(std::io::Error::from_raw_os_error(e)),
            }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = spec;
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    pub fn spawn(spec: &ChildSpec<'_>) -> std::io::Result<Self> {
        Self::spawn_ex(&ChildSpecEx {
            image: spec.image,
            prepared: None,
            interp: &[],
            mem_bits: spec.mem_bits,
            aspace_bits: spec.aspace_bits,
            space_bits: spec.space_bits,
            stack_bits: spec.stack_bits,
            isolated: false,
            id: spec.id,
            exit_ep: spec.exit_ep,
            fault_ep: spec.fault_ep,
            sched_cap: 0,
            sched_extra: &[],
            grants: spec.grants,
            args: spec.args,
            options: spec.options,
        })
    }

    pub fn answer_peer_fault(&mut self, msg: &RawMessage) -> bool {
        #[cfg(target_os = "silica")]
        {
            unsafe {
                ffi::__silica_sys_native_proc_answer_peer_fault(self.id, msg.label, msg.words[0], msg.words[1], msg.words[2], msg.words[3])
                    != 0
            }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = msg;
            false
        }
    }

    pub fn destroy(mut self) -> bool {
        self.destroy_inner()
    }

    fn destroy_inner(&mut self) -> bool {
        if self.id == 0 {
            return true;
        }
        let id = self.id;
        self.id = 0;
        #[cfg(target_os = "silica")]
        {
            unsafe { ffi::__silica_sys_native_proc_destroy(id) == 0 }
        }
        #[cfg(not(target_os = "silica"))]
        {
            let _ = id;
            true
        }
    }
}

impl Drop for ChildProc {
    fn drop(&mut self) {
        let _ = self.destroy_inner();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildEnd {
    Exited(i64),
    Faulted(u64),
}

#[derive(Debug)]
pub struct ChildWatch {
    endpoint: u64,
    stop: CapHandle,
}

impl ChildWatch {
    const STOP: u64 = 1 << 63;

    pub fn new(ended: impl FnOnce(ChildEnd) + Send + 'static) -> std::io::Result<Self> {
        let object = OwnedObject::new(ObjectType::Endpoint, 0).ok_or(std::io::ErrorKind::OutOfMemory)?;
        let stop = object.derive(rights::WRITE, Self::STOP).ok_or(std::io::ErrorKind::OutOfMemory)?;
        let endpoint = object.slot();
        std::thread::Builder::new().name("child-watch".into()).stack_size(256 * 1024).spawn(move || {
            let Some(message) = raw_recv(object.slot(), WaitMode::Forever) else { return };
            if message.badge & Self::STOP != 0 {
                return;
            }
            ended(if message.badge & FAULT_BADGE != 0 {
                ChildEnd::Faulted(message.words[1])
            } else {
                ChildEnd::Exited(message.words[0] as i64)
            });
        })?;
        Ok(Self { endpoint, stop })
    }

    pub fn endpoint(&self) -> u64 {
        self.endpoint
    }
}

impl Drop for ChildWatch {
    fn drop(&mut self) {
        let _ = raw_send_caps(self.stop.slot(), 0, &[], Vec::new());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn start_up_slots_match_the_native_runtime() {
        assert_eq!(super::slots::EVENTS, silica_rt::slots::EVENTS.0);
        assert_eq!(super::END, silica_rt::END);
        assert_eq!(super::first_grant(), 0, "host stub");
    }
}
