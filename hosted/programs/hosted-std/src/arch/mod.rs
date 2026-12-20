//! Architecture-specific JIT & raw POSIX VMA / Silica native FFI tests for `hosted-std`.

mod children;
mod faults;

use std::os::fd::RawFd;

// What Silica's `sys/mman.h` has: protections are the kernel's rights.
const PROT_NONE: i32 = 0;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_SHARED: i32 = 2;
const MAP_PRIVATE: i32 = 1;
const MAP_FIXED: i32 = 4;
const MAP_ANONYMOUS: i32 = 8;
const MADV_DONTNEED: i32 = 5;
const MAP_FAILED: *mut core::ffi::c_void = !0usize as *mut core::ffi::c_void;

unsafe extern "C" {
    fn mmap(addr: *mut core::ffi::c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut core::ffi::c_void;
    fn munmap(addr: *mut core::ffi::c_void, len: usize) -> i32;
    fn mprotect(addr: *mut core::ffi::c_void, len: usize, prot: i32) -> i32;
    fn madvise(addr: *mut core::ffi::c_void, len: usize, advice: i32) -> i32;
    fn __silica_sys_native_sched_count() -> usize;
    fn __silica_sys_native_obj_new(ty: u32, bits: u8, slot_out: *mut u64) -> u64;
    fn __silica_sys_native_obj_destroy(id: u64) -> i32;
    fn __silica_sys_native_cap_free_slot() -> u64;
    fn __silica_sys_native_cap_release_slot(slot: u64);
    fn __silica_sys_native_cap_derive(dst: u64, src: u64, rights: u32, badge: u64) -> i32;
    fn __silica_sys_native_cap_revoke(slot: u64) -> i32;
    fn __silica_sys_native_cap_delete(slot: u64) -> i32;
    fn __silica_sys_native_cap_notice(watched: u64, note: u64, notice: u64, bits: u64) -> i32;
    fn __silica_sys_native_notify_wait(cap: u64, mode: u32, ns: u64, badge_out: *mut u64) -> i32;
    fn __silica_sys_native_peer_map(frame: u64, bits: u8, writable: i32, addr_out: *mut usize) -> u64;
    fn __silica_sys_native_peer_unmap(id: u64) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout_ms: i32) -> i32;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    safe fn __silica_sys_mem_available() -> u64;
}

/// Bytes of its memory the program has not used.
pub fn memory_available() -> u64 {
    __silica_sys_mem_available()
}

#[repr(C)]
struct IoVec {
    base: *mut core::ffi::c_void,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut core::ffi::c_void,
    iov: *mut IoVec,
    control: *mut core::ffi::c_void,
    name_len: u32,
    control_len: u32,
    iov_len: i32,
    flags: i32,
}

/// Receive one datagram into two buffers: its length as received, and whether
/// the rest of it was cut off.
pub fn receive_datagram(fd: i32, first: &mut [u8], second: &mut [u8]) -> (isize, bool) {
    const MSG_TRUNC: i32 = 0x10;
    let mut iov =
        [IoVec { base: first.as_mut_ptr().cast(), len: first.len() }, IoVec { base: second.as_mut_ptr().cast(), len: second.len() }];
    let mut msg = MsgHdr {
        name: core::ptr::null_mut(),
        iov: iov.as_mut_ptr(),
        control: core::ptr::null_mut(),
        name_len: 0,
        control_len: 0,
        iov_len: 2,
        flags: 0,
    };
    // SAFETY: both buffers are the caller's and live through the call.
    let n = unsafe { recvmsg(fd, &mut msg, 0) };
    (n, msg.flags & MSG_TRUNC != 0)
}

/// `ioctl(FIONBIO)`: whether the socket's reads return at once.
pub fn return_at_once(fd: i32, on: bool) -> bool {
    const FIONBIO: u64 = 1;
    let mut on = i32::from(on);
    // SAFETY: `FIONBIO` reads one `int`.
    unsafe { ioctl(fd, FIONBIO, &mut on as *mut i32) == 0 }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

pub const POLLIN: i16 = 1;
pub const POLLOUT: i16 = 2;

pub fn posix_poll(fds: &mut [PollFd], timeout_ms: i32) -> i32 {
    // SAFETY: `fds` points to `fds.len()` valid `PollFd` entries (or empty slice with nfds=0).
    unsafe { poll(if fds.is_empty() { core::ptr::null_mut() } else { fds.as_mut_ptr() }, fds.len(), timeout_ms) }
}

#[cfg(target_arch = "x86_64")]
const JIT_RETURN_42: &[u8] = &[0xB8, 42, 0, 0, 0, 0xC3]; // mov eax, 42; ret

#[cfg(target_arch = "aarch64")]
const JIT_RETURN_42: &[u8] = &[0x40, 0x05, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6]; // mov w0, #42; ret

pub fn run_vma_jit_and_native_checks(check: fn(&str, bool), rw_file_fd: RawFd) {
    // 1. W^X attack test: mmap(RWX) and mprotect(RWX) must both be refused.
    // SAFETY: POSIX mmap call with null hint and MAP_ANONYMOUS.
    let rwx = unsafe { mmap(core::ptr::null_mut(), 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    check("W^X attack: mmap(PROT_READ|PROT_WRITE|PROT_EXEC) is refused", rwx == MAP_FAILED);

    // 2. Real JIT RW -> RX transition & execution (also verifies kernel Hal::sync_icache).
    // SAFETY: Allocates one RW anonymous page, writes architecture-specific return-42 code,
    // transitions RW -> RX via mprotect, executes it as a C function, and unmaps it.
    let jit = unsafe { mmap(core::ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    check("mmap(RW) allocates a page-aligned JIT buffer", jit != MAP_FAILED && (jit as usize) % 4096 == 0);
    check("W^X attack: mprotect(RWX) on existing RW page is refused", unsafe {
        mprotect(jit, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0
    });
    unsafe {
        core::ptr::copy_nonoverlapping(JIT_RETURN_42.as_ptr(), jit as *mut u8, JIT_RETURN_42.len());
    }
    check("mprotect(RW -> RX) succeeds cleanly", unsafe { mprotect(jit, 4096, PROT_READ | PROT_EXEC) == 0 });
    let jit_fn: extern "C" fn() -> u32 = unsafe { core::mem::transmute(jit) };
    check("JIT-emitted code executes and returns 42 after RW->RX", jit_fn() == 42);
    check("munmap frees JIT page cleanly", unsafe { munmap(jit, 4096) == 0 });

    // 3. PROT_NONE reservation + interior mprotect + MAP_FIXED + MADV_DONTNEED + partial munmap.
    // SAFETY: Reserves 16 pages PROT_NONE, commits interior 8 pages RW, validates MAP_FIXED
    // replacement, MADV_DONTNEED zeroing, and partial/full munmap within the owned 16-page span.
    let base = unsafe { mmap(core::ptr::null_mut(), 16 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    check("mmap(PROT_NONE, 64 KiB) reserves virtual address range", base != MAP_FAILED);
    let mid = unsafe { (base as *mut u8).add(4 * 4096) };
    check("mprotect commits interior 8 pages RW", unsafe { mprotect(mid as *mut _, 8 * 4096, PROT_READ | PROT_WRITE) == 0 });
    unsafe {
        core::ptr::write_bytes(mid, 0xA5, 8 * 4096);
    }
    let fixed_addr = unsafe { mid.add(2 * 4096) };
    let fixed = unsafe { mmap(fixed_addr as *mut _, 2 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) };
    check("MAP_FIXED replaces interior pages cleanly", fixed == fixed_addr as *mut _);
    let fixed_zero = unsafe { core::slice::from_raw_parts(fixed_addr, 2 * 4096).iter().all(|&b| b == 0) };
    let neighbor_intact = unsafe { *mid == 0xA5 && *mid.add(6 * 4096) == 0xA5 };
    check("MAP_FIXED yields fresh zeros while neighbors retain 0xA5", fixed_zero && neighbor_intact);
    unsafe { core::ptr::write_bytes(fixed_addr, 0x5A, 4096) };
    check("madvise(MADV_DONTNEED) succeeds", unsafe { madvise(fixed_addr as *mut _, 4096, MADV_DONTNEED) == 0 });
    check("MADV_DONTNEED clears page contents back to zero", unsafe { *fixed_addr == 0 });
    check("partial munmap succeeds", unsafe { munmap(mid.add(2 * 4096) as *mut _, 4 * 4096) == 0 });
    check("outer pages survive partial munmap", unsafe { *mid == 0xA5 && *mid.add(7 * 4096) == 0xA5 });
    check("full munmap releases remaining VMA fragments", unsafe { munmap(base, 16 * 4096) == 0 });

    // 3b. What pages hold under PROT_NONE is theirs still when part of them is
    // opened again: the frames behind them are split, never refilled.
    // 2 MiB, the largest frame there is, so that opening one page splits it.
    const SPAN: usize = 2 << 20;
    // SAFETY: maps 2 MiB of its own RW, changes its protection, reads it, unmaps it.
    let held = unsafe { mmap(core::ptr::null_mut(), SPAN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    check("mmap(RW, 2 MiB) for PROT_NONE contents", held != MAP_FAILED);
    let held = held as *mut u8;
    let pattern = |i: usize| (i % 251) as u8 ^ 0x3C;
    unsafe {
        for i in 0..SPAN {
            *held.add(i) = pattern(i);
        }
    }
    check("mprotect(PROT_NONE) of all of it, then READ of all of it", unsafe {
        mprotect(held as *mut _, SPAN, PROT_NONE) == 0 && mprotect(held as *mut _, SPAN, PROT_READ | PROT_WRITE) == 0
    });
    check("pages under PROT_NONE keep their contents when opened again", unsafe { (0..SPAN).all(|i| *held.add(i) == pattern(i)) });
    check("mprotect(PROT_NONE) of all of it, then READ of its first page and of the rest", unsafe {
        mprotect(held as *mut _, SPAN, PROT_NONE) == 0
            && mprotect(held as *mut _, 4096, PROT_READ) == 0
            && mprotect(held.add(4096) as *mut _, SPAN - 4096, PROT_READ) == 0
    });
    let changed = |i: usize| unsafe { *held.add(i) != pattern(i) };
    let lost = (0..SPAN).filter(|&i| changed(i)).count();
    if let (Some(first), Some(last)) = ((0..SPAN).find(|&i| changed(i)), (0..SPAN).rfind(|&i| changed(i))) {
        println!("hosted-std: {lost} bytes under PROT_NONE changed, from {first:#x} to {last:#x}");
    }
    check("pages under PROT_NONE keep their contents when part of them is opened again", lost == 0);
    check("munmap of the PROT_NONE test pages", unsafe { munmap(held as *mut _, SPAN) == 0 });

    // 4. VA recycling: 128 consecutive 64 KiB mmap/munmap cycles reuse VA addresses cleanly.
    let mut first_va = 0usize;
    let mut reused_va = false;
    for i in 0..128 {
        // SAFETY: Allocates and immediately unmaps 64 KiB anonymous RW pages.
        let p = unsafe { mmap(core::ptr::null_mut(), 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        check("mmap/munmap churn allocates cleanly", p != MAP_FAILED);
        if i == 0 {
            first_va = p as usize;
        } else if p as usize == first_va {
            reused_va = true;
        }
        check("mmap/munmap churn unmaps cleanly", unsafe { munmap(p, 64 * 4096) == 0 });
    }
    check("VMA recycles unmapped virtual addresses", reused_va);

    // 5. Honest MAP_SHARED: writable file-backed MAP_SHARED is refused with ENOTSUP/EOPNOTSUPP.
    // SAFETY: rw_file_fd is an open writable file descriptor owned by the caller.
    let sh = unsafe { mmap(core::ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rw_file_fd, 0) };
    check("writable file-backed MAP_SHARED fails honestly instead of faking", sh == MAP_FAILED);

    // 6. Multi-CPU SchedContext pool visibility + live CapNotice revocation.
    // SAFETY: Silica native runtime symbols provided by libc.
    let sched_n = unsafe { __silica_sys_native_sched_count() };
    check("process exposes >= 1 SchedContext in its pool", sched_n >= 1);
    let mut ep_slot = 0u64;
    let mut note_slot = 0u64;
    let ep_id = unsafe { __silica_sys_native_obj_new(6, 0, &mut ep_slot) }; // Endpoint = 6
    let note_id = unsafe { __silica_sys_native_obj_new(7, 0, &mut note_slot) }; // Notification = 7
    check("silica-native allocates Endpoint and Notification via generational slab", ep_id != 0 && note_id != 0);
    let derived_slot = unsafe { __silica_sys_native_cap_free_slot() };
    let notice_slot = unsafe { __silica_sys_native_cap_free_slot() };
    check("derive watched Endpoint and install CapNotice", unsafe {
        __silica_sys_native_cap_derive(derived_slot, ep_slot, 0xF, 0) == 0
            && __silica_sys_native_cap_notice(derived_slot, note_slot, notice_slot, 0x42) == 0
    });
    check("revoking parent Endpoint triggers CapNotice badge 0x42", unsafe {
        let mut badge = 0u64;
        __silica_sys_native_cap_revoke(ep_slot) == 0 && __silica_sys_native_notify_wait(note_slot, 0, 0, &mut badge) == 0 && badge == 0x42
    });
    unsafe {
        let _ = __silica_sys_native_cap_delete(notice_slot);
        __silica_sys_native_cap_release_slot(notice_slot);
        __silica_sys_native_cap_release_slot(derived_slot);
        let _ = __silica_sys_native_obj_destroy(ep_id);
        let _ = __silica_sys_native_obj_destroy(note_id);
    }
}

/// The program's faults: those it expects, and one that is whoever started
/// it's to answer although the thread has a handler.
pub fn run_fault_checks(check: fn(&str, bool)) {
    let expected = faults::expected();
    check(expected.err().unwrap_or("a fault a thread expects has it go on elsewhere, with its registers"), expected.is_ok());

    const FRAME: u32 = 5;
    let (mut frame, mut lent) = (0u64, 0usize);
    // SAFETY: integers and the places the answers go to; the frame is this
    // program's own, and is mapped as lent memory is.
    unsafe {
        let id = __silica_sys_native_obj_new(FRAME, 12, &mut frame);
        let derived = __silica_sys_native_cap_free_slot();
        let derives = id != 0 && __silica_sys_native_cap_derive(derived, frame, 0xF, 0) == 0;
        let mapped = __silica_sys_native_peer_map(derived, 12, 1, &mut lent);
        check("memory is mapped as if another program lent it", derives && mapped != 0);
        (lent as *mut u8).write_volatile(7);
        check("it is taken back", __silica_sys_native_cap_revoke(frame) == 0);
        check("lent memory taken back reads as zeros in a thread with a handler", faults::lent_memory_taken_back(lent));
        __silica_sys_native_peer_unmap(mapped);
        __silica_sys_native_cap_release_slot(derived);
        __silica_sys_native_obj_destroy(id);
    }
    check("a thread gives its handler up", faults::none());
}

/// Programs it starts itself.
pub fn run_child_checks(check: fn(&str, bool)) {
    children::run_checks(check);
}

/// Take a fault nothing recovers, for whoever started the program to see.
pub fn unexpected_fault(mode: &str) {
    faults::unexpected(mode);
}

/// Set (`Some`) or remove (`None`) a variable of the environment, while no
/// other thread runs.
pub fn set_var(name: &str, value: Option<&str>) {
    // SAFETY: called from the first thread before it starts another, so
    // nothing reads the environment meanwhile.
    unsafe {
        match value {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub fn check_features(check: fn(&str, bool)) {
    check("Rust sees the x86-64-v3 baseline", std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("bmi2"));
}

#[cfg(target_arch = "aarch64")]
pub fn check_features(check: fn(&str, bool)) {
    unsafe extern "C" {
        fn __silica_cpu_features(out: *mut u64);
    }
    let mut regs = [0u64; 4];
    // SAFETY: silica/cpu.h writes exactly four words into the caller's buffer.
    unsafe { __silica_cpu_features(regs.as_mut_ptr()) };
    let lse = (regs[0] >> 20) & 15 >= 2;
    let crc = (regs[0] >> 16) & 15 >= 1;
    println!("hosted-std: kernel LSE={lse} CRC={crc}");
    check("Rust LSE matches ProcessInfo", std::arch::is_aarch64_feature_detected!("lse") == lse);
    check("Rust CRC matches ProcessInfo", std::arch::is_aarch64_feature_detected!("crc") == crc);
}
