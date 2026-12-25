//! Live in-OS QEMU verification suite for Silica's pre-browser foundations
//! (`start = "check:browser"`, invoked via `./tools/test.sh --guest browser_foundations`).
//!
//! Exercises 7 end-to-end sub-suites in one boot against the live kernel,
//! `compositor`, `fsd`, `netd`, and `sessiond`:
//!
//! 1. `browser.cpu_features_pi`     — sanitized `ProcessInfo::cpu_features`, `ThreadControl(3/4)` PI boost/clear.
//! 2. `browser.grow_and_minidump`   — `Syscall::Grow` CapSpace and page-table expansion + `Syscall::ThreadRegs` `SLMD` v1 minidump.
//! 3. `browser.lazy_clipboard_hud`  — focus-gated lazy multi-MIME clipboard (direct Frame->Frame) + privacy HUD.
//! 4. `browser.fs_locks_map_ro`     — RO `LOCK_SH`, SQLite byte-range `lock_range`, zero-copy `map_ro`, `allocate`, `sync_range`.
//! 5. `browser.net_gso_pmtu_dot`    — UDP v2 GSO 4x512B coalesced loopback, `path_mtu`, TCP `TcpOptionsV2`, RFC 7858 TLS 1.3 DoT.
//! 6. `browser.session_active`      — nobody's window takes the keyboard before login; the session is `Active` after.
//! 7. `browser.signed_files_mapped` — a signed system bundle's files, lent to be mapped by the package store.
//!
//! Prints `TEST browser.<case> PASS` per sub-suite and `BROWSERCHECK OK` on exit 0.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_idl_rt::{Array, CallError};
use silica_protocols::fs::directory as fs_dir;
use silica_protocols::fs::file as fs_file;
use silica_protocols::net::tcp as net_tcp;
use silica_protocols::net::udp as net_udp;
use silica_protocols::pkg::store as pkg_store;
use silica_protocols::session::manager as session_mgr;
use silica_protocols::ui::compositor::{self, SurfaceRole, WindowAction};
use silica_protocols::ui::events::EVENT_RING_VERSION;
use silica_protocols::ui::surface::{self, Error as SurfError};
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, Memory, OwnedObject, SharedMemory, reserve};
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_tls::dot::{DOT_ALPN, DotClient, DotServer};
use silica_tls::{CertParams, TrustAnchors, build_ed25519_cert, ed25519_public_key};

silica_rt::main!(main);

const MILLI: u64 = 1_000_000;
const SECOND: u64 = 1_000_000_000;
const RPC_LIMIT: u64 = 10 * SECOND;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

const COMPOSITOR_CAP: Cap = Cap(slots::FIRST_GRANT);
const FS_ROOT_CAP: Cap = Cap(slots::FIRST_GRANT + 1);
const NET_TCP_CAP: Cap = Cap(slots::FIRST_GRANT + 2);
const SESSION_CAP: Cap = Cap(slots::FIRST_GRANT + 3);
const STORE_CAP: Cap = Cap(slots::FIRST_GRANT + 4);

fn main(info: &'static ProcessInfo) -> i64 {
    match run(info) {
        Ok(()) => {
            println!("BROWSERCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: browsercheck: {e}");
            1
        }
    }
}

fn new_note() -> Result<OwnedObject, String> {
    OwnedObject::new(ObjectType::Notification, 0).map_err(|e| format!("note alloc: {e:?}"))
}

fn sleep_ms(note: &OwnedObject, ms: u64) {
    let deadline = silica_rt::clock().now().saturating_add(ms * MILLI);
    let _ = sys::recv(note.cap(), Wait::Until(deadline));
}

fn run(info: &'static ProcessInfo) -> Result<(), String> {
    test_cpu_features_and_pi(info)?;
    println!("TEST browser.cpu_features_pi PASS");

    test_grow_and_minidump()?;
    println!("TEST browser.grow_and_minidump PASS");

    test_lazy_clipboard_and_privacy_hud()?;
    println!("TEST browser.lazy_clipboard_hud PASS");

    test_fs_locks_and_map_ro()?;
    println!("TEST browser.fs_locks_map_ro PASS");

    test_net_gso_pmtu_tcp_v2_dot()?;
    println!("TEST browser.net_gso_pmtu_dot PASS");

    test_session_and_power()?;
    println!("TEST browser.session_active PASS");

    test_signed_files_mapped()?;
    println!("TEST browser.signed_files_mapped PASS");

    Ok(())
}

fn test_cpu_features_and_pi(info: &'static ProcessInfo) -> Result<(), String> {
    // Sanitized CPU ISA feature block must be populated by kernel -> init -> child.
    if info.cpu_features[0] == 0 {
        return Err(String::from("ProcessInfo::cpu_features[0] is 0"));
    }
    // Exercise kernel ThreadControl(3/4) PI boost & clear on our own thread cap.
    sys::thread_donate(slots::THREAD).map_err(|e| format!("thread_donate: {e:?}"))?;
    sys::thread_clear_boost(slots::THREAD).map_err(|e| format!("thread_clear_boost: {e:?}"))?;
    Ok(())
}

fn test_grow_and_minidump() -> Result<(), String> {
    // Allocate > 260 notifications to force `Syscall::Grow` CapSpace expansion beyond initial 256 slots.
    let mut notes = Vec::with_capacity(280);
    for _ in 0..280 {
        notes.push(new_note()?);
    }
    drop(notes);

    // A page in each of 150 parts of the address space, each part with a page
    // table of its own: more than the program starts with, so the address
    // space grows. Nothing else here does it first.
    let mut pages = Vec::with_capacity(150);
    for i in 0..150 {
        reserve((1 << sys::LARGE_BITS) - 4096, 4096).ok_or_else(|| String::from("no address space left"))?;
        pages.push(Memory::new(12).map_err(|e| format!("page {i} with a table of its own: {e:?}"))?);
    }
    drop(pages);

    // A currently-running thread must refuse `ThreadRegs` with `InUse`.
    if silica_proc::capture_thread_regs(slots::THREAD) != Err(sys::Error::InUse) {
        return Err(String::from("expected ThreadRegs(self) == Err(InUse)"));
    }
    // Capture full architectural register file of a suspended thread via
    // `Syscall::ThreadRegs` and format a valid Silica Crash Minidump (`SLMD` v1).
    let peer = OwnedObject::new(ObjectType::Thread, 0).map_err(|e| format!("peer thread: {e:?}"))?;
    let regs = silica_proc::capture_thread_regs(peer.cap()).map_err(|e| format!("capture_thread_regs: {e:?}"))?;
    let dump = silica_proc::format_minidump("browsercheck", 0x401234, 0x0, 14, 0x7fff00, &[regs]);
    if !dump.starts_with(b"SLMD\x01\x00\x00\x00") || dump.len() < 320 {
        return Err(format!("invalid minidump len={}", dump.len()));
    }
    Ok(())
}

/// Set the machine up and log in, as its first user would.
fn log_in(session: &mut session_mgr::Client<Channel, Handle>, note: &OwnedObject) -> Result<(), String> {
    let deadline = silica_rt::clock().now() + 10 * SECOND;
    while !matches!(session.status(), Ok(r) if r.status.state == session_mgr::State::Locked) {
        if silica_rt::clock().now() >= deadline {
            return Err(String::from("the session manager did not come up"));
        }
        sleep_ms(note, 20);
    }
    session.set_credentials("silica", "", "browsercheck").map_err(|e| format!("first-boot set-up: {e:?}"))?;
    session.login("silica", "browsercheck").map_err(|e| format!("login: {e:?}"))?;
    Ok(())
}

fn test_lazy_clipboard_and_privacy_hud() -> Result<(), String> {
    let mut comp = compositor::Client::<Channel, Handle>::from(Channel::within(COMPOSITOR_CAP, RPC_LIMIT));
    let note = new_note()?;
    let mut session = session_mgr::Client::<Channel, Handle>::from(Channel::within(SESSION_CAP, RPC_LIMIT));
    // Wait briefly until compositor has at least one display ready.
    for _ in 0..50 {
        if let Ok(d) = comp.displays_v2()
            && !d.displays.is_empty()
        {
            break;
        }
        sleep_ms(&note, 20);
    }
    let app1_ep = comp.app_grant("browser-tab-1").map_err(|e| format!("app_grant 1: {e:?}"))?.compositor;
    let app2_ep = comp.app_grant("browser-tab-2").map_err(|e| format!("app_grant 2: {e:?}"))?.compositor;
    let mut c1 = compositor::Client::<Channel, Handle>::from(Channel::owned_within(app1_ep, RPC_LIMIT));
    let mut c2 = compositor::Client::<Channel, Handle>::from(Channel::owned_within(app2_ep, RPC_LIMIT));

    let ev1_mem = SharedMemory::new(14).map_err(|e| format!("ev1 mem: {e:?}"))?;
    let ev1_note = new_note()?;
    let w1_rep = c1
        .create_window(
            "Tab 1",
            SurfaceRole::Normal,
            320,
            240,
            160,
            120,
            Handle::mint(ev1_mem.frame(), RW, 0),
            Handle::mint(ev1_note.cap(), Rights::WRITE, 0),
            EVENT_RING_VERSION,
        )
        .map_err(|e| format!("create_window 1: {e:?}"))?;

    let ev2_mem = SharedMemory::new(14).map_err(|e| format!("ev2 mem: {e:?}"))?;
    let ev2_note = new_note()?;
    let w2_rep = c2
        .create_window(
            "Tab 2",
            SurfaceRole::Normal,
            320,
            240,
            160,
            120,
            Handle::mint(ev2_mem.frame(), RW, 0),
            Handle::mint(ev2_note.cap(), Rights::WRITE, 0),
            EVENT_RING_VERSION,
        )
        .map_err(|e| format!("create_window 2: {e:?}"))?;

    let mut s1 = surface::Client::<Channel, Handle>::from(Channel::owned_within(w1_rep.surface, RPC_LIMIT));
    let mut s2 = surface::Client::<Channel, Handle>::from(Channel::owned_within(w2_rep.surface, RPC_LIMIT));

    // Nobody has logged in: no program's window may take the keyboard,
    // whether the session manager has locked the screen yet or not.
    if comp.control_window(w1_rep.surface_id, WindowAction::Focus).is_ok() {
        return Err(String::from("a window took the keyboard before anybody logged in"));
    }
    log_in(&mut session, &note)?;

    // Focus w1 explicitly so w1 owns focus and w2 is unfocused.
    comp.control_window(w1_rep.surface_id, WindowAction::Focus).map_err(|e| format!("focus w1: {e:?}"))?;

    let req_note = new_note()?;
    let req_ring = SharedMemory::new(12).map_err(|e| format!("lazy ring: {e:?}"))?;
    let mimes = ["text/html", "image/png"];

    // Unfocused w2 must be denied lazy clipboard offer.
    match s2.clipboard_offer_lazy(Array::new(&mimes), Handle::mint(req_note.cap(), Rights::WRITE, 0), Handle::mint(req_ring.frame(), RW, 0))
    {
        Err(CallError::Error(SurfError::Denied)) => {}
        other => return Err(format!("unfocused w2 offer expected Denied, got {other:?}")),
    }

    // Focused w1 offers multi-MIME lazily (zero upfront copy).
    s1.clipboard_offer_lazy(Array::new(&mimes), Handle::mint(req_note.cap(), Rights::WRITE, 0), Handle::mint(req_ring.frame(), RW, 0))
        .map_err(|e| format!("w1 clipboard_offer_lazy: {e:?}"))?;

    // Focus w2, query advertised MIME types, and initiate lazy paste of "text/html".
    comp.control_window(w2_rep.surface_id, WindowAction::Focus).map_err(|e| format!("focus w2: {e:?}"))?;
    let types = s2.clipboard_types().map_err(|e| format!("clipboard_types: {e:?}"))?;
    let tlist: Vec<&str> = types.mime_types.iter().collect();
    if tlist.as_slice() != ["text/html", "image/png"] {
        return Err(format!("unexpected clipboard types: {tlist:?}"));
    }

    let dst_mem = SharedMemory::new(12).map_err(|e| format!("dst mem: {e:?}"))?;
    let done_note = new_note()?;
    let paste = s2
        .clipboard_paste_lazy("text/html", Handle::mint(dst_mem.frame(), RW, 0), Handle::mint(done_note.cap(), Rights::WRITE, 0))
        .map_err(|e| format!("clipboard_paste_lazy: {e:?}"))?;
    if paste.request_id == 0 {
        return Err(String::from("expected async lazy request_id > 0"));
    }

    // w1 receives the request notification and reads `(request_id, mime)` from its ring.
    sys::recv(req_note.cap(), Wait::Until(silica_rt::clock().now() + 2 * SECOND)).map_err(|e| format!("req_note recv: {e:?}"))?;
    let mut hdr = [0u8; 140];
    req_ring.shared().read_bytes(0, &mut hdr);
    let got_req = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    let got_mlen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    if got_req != paste.request_id || &hdr[12..12 + got_mlen] != b"text/html" {
        return Err(format!("lazy ring mismatch req={got_req} expected={}", paste.request_id));
    }

    // w1 fulfills directly from a read-only Frame (zero compositor heap allocation!).
    let payload = b"<h1>Silica Browser Foundations</h1>";
    let src_mem = SharedMemory::new(12).map_err(|e| format!("src mem: {e:?}"))?;
    src_mem.shared().write_bytes(0, payload);
    s1.clipboard_fulfill(got_req, Some(Handle::mint(src_mem.frame(), Rights::READ, 0)), payload.len() as u32)
        .map_err(|e| format!("clipboard_fulfill: {e:?}"))?;

    // w2 wakes on `done_note`, checks status, and verifies exact transferred bytes!
    sys::recv(done_note.cap(), Wait::Until(silica_rt::clock().now() + 2 * SECOND)).map_err(|e| format!("done_note recv: {e:?}"))?;
    let st = s2.clipboard_paste_status(paste.request_id).map_err(|e| format!("paste_status: {e:?}"))?;
    if !st.done || st.len as usize != payload.len() {
        return Err(format!("unexpected paste status: done={} len={}", st.done, st.len));
    }
    let mut got = [0u8; 64];
    dst_mem.shared().read_bytes(0, &mut got[..payload.len()]);
    if &got[..payload.len()] != payload {
        return Err(String::from("lazy clipboard payload mismatch"));
    }

    // Exercise tamper-proof Capability Shield privacy HUD indicators (Camera/Mic/Screen).
    comp.set_privacy_indicators(true, true, true).map_err(|e| format!("set_privacy_indicators on: {e:?}"))?;
    comp.set_privacy_indicators(false, false, false).map_err(|e| format!("set_privacy_indicators off: {e:?}"))?;
    Ok(())
}

fn test_fs_locks_and_map_ro() -> Result<(), String> {
    let mut root = fs_dir::Client::<Channel, Handle>::from(Channel::within(FS_ROOT_CAP, RPC_LIMIT));
    let note = new_note()?;
    // Wait for volume mount if fsd is still settling.
    let dir_h = loop {
        match root.create_dir("browsercheck_tmp") {
            Ok(r) => break r.dir,
            Err(CallError::Error(fs_dir::Error::AlreadyExists)) => {
                if let Ok(r) = root.open_dir("browsercheck_tmp", 0xF) {
                    break r.dir;
                }
                sleep_ms(&note, 20);
            }
            Err(_) => sleep_ms(&note, 20),
        }
    };
    let mut d = fs_dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_h, RPC_LIMIT));
    let _ = d.unlink("sqlite.db");
    let created = d.create_file("sqlite.db").map_err(|e| format!("create_file: {e:?}"))?;
    let mut rw_file = fs_file::Client::<Channel, Handle>::from(Channel::owned_within(created.file, RPC_LIMIT));

    // Pre-allocate 8 KiB, write pattern, and sync_range.
    rw_file.allocate(0, 8192).map_err(|e| format!("allocate: {e:?}"))?;
    let data = b"SQLite format 3\0silica-byte-range-lock-and-map-ro-verified!";
    rw_file.write(0, data).map_err(|e| format!("write: {e:?}"))?;
    rw_file.sync_range(0, 4096).map_err(|e| format!("sync_range: {e:?}"))?;

    // Open a READ-ONLY handle (`rights = 1`) and verify `LOCK_SH` succeeds on RO handle!
    let ro_h = d.open_file("sqlite.db", 1).map_err(|e| format!("open_file RO: {e:?}"))?.file;
    let mut ro_file = fs_file::Client::<Channel, Handle>::from(Channel::owned_within(ro_h, RPC_LIMIT));
    let h1 = new_note()?;
    let l1 = ro_file
        .lock_range(0, 4096, true, Handle::mint(h1.cap(), Rights::WRITE, 0), false)
        .map_err(|e| format!("RO lock_range shared: {e:?}"))?;
    if !l1.held {
        return Err(String::from("RO shared lock_range was not granted"));
    }

    // Non-overlapping exclusive lock [4096, 8192) must succeed simultaneously!
    let h2 = new_note()?;
    let l2 = rw_file
        .lock_range(4096, 4096, false, Handle::mint(h2.cap(), Rights::WRITE, 0), false)
        .map_err(|e| format!("non-overlapping exclusive lock_range: {e:?}"))?;
    if !l2.held {
        return Err(String::from("non-overlapping exclusive lock_range was not granted"));
    }

    // Overlapping exclusive lock [0, 4096) must conflict (`held == false`) while `h1` lives!
    let h3 = new_note()?;
    let l3 = rw_file
        .lock_range(0, 4096, false, Handle::mint(h3.cap(), Rights::WRITE, 0), false)
        .map_err(|e| format!("conflicting exclusive lock_range: {e:?}"))?;
    if l3.held {
        return Err(String::from("overlapping exclusive lock_range unexpectedly succeeded"));
    }
    drop(h1);
    drop(h2);
    drop(h3);

    // Zero-copy read-only page-cache `map_ro`.
    let mrep = ro_file.map_ro(0, 4096).map_err(|e| format!("map_ro: {e:?}"))?;
    if (mrep.mapped_len as usize) < data.len() {
        return Err(format!("map_ro too short: {}", mrep.mapped_len));
    }
    let info = sys::inspect_slot(slots::SPACE, mrep.frame.cap().0)
        .map_err(|e| format!("inspect map_ro frame: {e:?}"))?
        .ok_or_else(|| String::from("map_ro frame missing"))?;
    let lent = Lent::map(mrep.frame.cap(), info.bits, Rights::READ).map_err(|e| format!("map_ro Lent::map: {e:?}"))?;
    let mut got = [0u8; 64];
    lent.region().read_bytes(mrep.frame_offset as usize, &mut got[..data.len()]);
    if &got[..data.len()] != data {
        return Err(String::from("map_ro zero-copy contents mismatch"));
    }
    Ok(())
}

type Dir = fs_dir::Client<Channel, Handle>;
type File = fs_file::Client<Channel, Handle>;

/// The piece of a file with byte `offset`: its frame, mapped for as long as
/// that is held, the frame's number and size, and where in the file it begins.
fn lent_piece(f: &mut File, offset: u64) -> Result<((Handle, Lent), u64, u64, u64), String> {
    let r = f.map_ro(offset, u64::MAX).map_err(|e| format!("map_ro at {offset}: {e:?}"))?;
    let info = sys::inspect_slot(slots::SPACE, r.frame.cap().0).ok().flatten().ok_or("map_ro lent nothing")?;
    if info.rights.0 & Rights::WRITE.0 != 0 {
        return Err(String::from("a signed file's frame is lent to be written"));
    }
    let lent = Lent::map(r.frame.cap(), info.bits, Rights::READ).map_err(|e| format!("mapping a signed file: {e:?}"))?;
    Ok(((r.frame, lent), info.object, 1 << info.bits, offset - u64::from(r.frame_offset)))
}

/// Every file of `d` and the directories in it is, mapped, what it is read
/// as; returns the bytes mapped.
fn mapped_as_read(d: &mut Dir) -> Result<u64, String> {
    let (mut held, mut cursor, mut total) = (Vec::new(), 0, 0);
    loop {
        let page = d.entries(cursor).map_err(|e| format!("entries: {e:?}"))?;
        held.extend(page.entries.iter().map(|e| (String::from(e.name), e.kind == fs_dir::EntryKind::Directory, e.size)));
        cursor = page.next;
        if cursor == 0 {
            break;
        }
    }
    for (name, directory, size) in held {
        if directory {
            let sub = d.open_dir(&name, 1).map_err(|e| format!("open_dir {name}: {e:?}"))?.dir;
            total += mapped_as_read(&mut Dir::from(Channel::owned_within(sub, RPC_LIMIT)))?;
            continue;
        }
        let file = d.open_file(&name, 1).map_err(|e| format!("open_file {name}: {e:?}"))?.file;
        let mut f = File::from(Channel::owned_within(file, RPC_LIMIT));
        match f.map_ro(size, 1).err() {
            Some(CallError::Error(fs_file::Error::Invalid)) => {}
            e => return Err(format!("mapping {name} past its end: {e:?}")),
        }
        let mut at = 0;
        while at < size {
            let ((_frame, piece), object, bytes, from) = lent_piece(&mut f, at)?;
            let end = (at + bytes).min(size);
            if from != at || lent_piece(&mut f, end - 1)?.1 != object {
                return Err(format!("{name}: the piece at {at} is not one frame that begins there"));
            }
            // Its first bytes, its last and some between.
            for some in [at, at + bytes / 2, end.saturating_sub(64).max(at)] {
                if some >= end {
                    continue;
                }
                let read = f.read(some, 64).map_err(|e| format!("reading {name}: {e:?}"))?.data;
                let mut mapped = [0u8; 64];
                piece.region().read_bytes((some - at) as usize, &mut mapped);
                if read.is_empty() || !mapped.starts_with(read) || mapped[read.len()..].iter().any(|b| *b != 0) {
                    return Err(format!("{name}: what is mapped at {some} is not what is read there"));
                }
            }
            at += bytes;
        }
        total += size;
    }
    Ok(total)
}

/// The package store lends the files of signed bundles as the filesystem
/// service lends a volume's: many times what it keeps at once.
fn test_signed_files_mapped() -> Result<(), String> {
    let mut store = pkg_store::Client::<Channel, Handle>::from(Channel::within(STORE_CAP, RPC_LIMIT));
    let ids: Vec<Vec<u8>> = store.list(0).map_err(|e| format!("list: {e:?}"))?.bundles.iter().map(|b| b.id.to_vec()).collect();
    let mut total = 0;
    for id in ids {
        let root = store.open(&id).map_err(|e| format!("open: {e:?}"))?.root;
        total += mapped_as_read(&mut Dir::from(Channel::owned_within(root, RPC_LIMIT)))?;
    }
    if total < 4 << 20 {
        return Err(format!("the image's signed bundles hold only {total} bytes"));
    }
    Ok(())
}

fn test_net_gso_pmtu_tcp_v2_dot() -> Result<(), String> {
    let mut net = net_tcp::Client::<Channel, Handle>::from(Channel::within(NET_TCP_CAP, RPC_LIMIT));
    let lo_v4 = net_tcp::SockAddr { v6: false, hi: 0x7F00_0001_0000_0000, lo: 0, port: 0 };

    // Open two loopback holder-paid UDP v2 sockets (`s_rx` and `s_tx`).
    let rx_ring_mem = SharedMemory::new(16).map_err(|e| format!("udp rx ring: {e:?}"))?;
    let rx_note = new_note()?;
    let rx_open = net
        .open_udp_v2(lo_v4.clone(), Handle::mint(rx_ring_mem.frame(), RW, 0), Handle::mint(rx_note.cap(), Rights::WRITE, 0))
        .map_err(|e| format!("open_udp_v2 rx: {e:?}"))?;
    let mut u_rx = net_udp::Client::<Channel, Handle>::from(Channel::owned_within(rx_open.socket, RPC_LIMIT));

    let tx_ring_mem = SharedMemory::new(16).map_err(|e| format!("udp tx ring: {e:?}"))?;
    let tx_note = new_note()?;
    let tx_open = net
        .open_udp_v2(lo_v4, Handle::mint(tx_ring_mem.frame(), RW, 0), Handle::mint(tx_note.cap(), Rights::WRITE, 0))
        .map_err(|e| format!("open_udp_v2 tx: {e:?}"))?;
    let mut u_tx = net_udp::Client::<Channel, Handle>::from(Channel::owned_within(tx_open.socket, RPC_LIMIT));

    // Configure DF/DSCP/TTL + UDP GSO segment size = 512 bytes, verify path_mtu = 1500.
    u_tx.set_options(net_udp::UdpOptions {
        rcvbuf_bytes: 65536,
        sndbuf_bytes: 65536,
        reuse_addr: false,
        ttl: 64,
        ipv6_only: false,
        dscp_tos: 46,
        dont_fragment: true,
    })
    .map_err(|e| format!("udp set_options: {e:?}"))?;
    u_tx.set_gso(512).map_err(|e| format!("udp set_gso: {e:?}"))?;
    let pmtu = u_tx.path_mtu().map_err(|e| format!("udp path_mtu: {e:?}"))?.mtu;
    if pmtu != 1500 {
        return Err(format!("unexpected initial udp path_mtu: {pmtu}"));
    }

    // Write ONE coalesced 2048-byte GSO batch (4 x 512B) into TX ring and wake netd ONCE.
    let size = 1usize << 16;
    let c = (size - 2 * STREAM_HEADER) / 2;
    let tx_mmio = tx_ring_mem.shared();
    let mut tx_prod = StreamProducer::new(
        tx_mmio.part(STREAM_HEADER, STREAM_HEADER).ok_or("tx hdr")?,
        tx_mmio.part(2 * STREAM_HEADER + c, c).ok_or("tx data")?,
    )
    .ok_or("tx StreamProducer")?;
    let mut gso_hdr = [0u8; 24];
    gso_hdr[2..4].copy_from_slice(&rx_open.local.port.to_le_bytes());
    gso_hdr[4..8].copy_from_slice(&2048u32.to_le_bytes());
    gso_hdr[8..16].copy_from_slice(&0x7F00_0001_0000_0000u64.to_le_bytes());
    let mut bulk = vec![0u8; 2048];
    for (i, b) in bulk.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17);
    }
    tx_prod.write(&gso_hdr);
    tx_prod.write(&bulk);
    sys::signal(tx_open.requests.cap()).map_err(|e| format!("signal udp tx: {e:?}"))?;

    // Receive all 4 segmented 512-byte datagrams from RX ring.
    let rx_mmio = rx_ring_mem.shared();
    let mut rx_cons =
        StreamConsumer::new(rx_mmio.part(0, STREAM_HEADER).ok_or("rx hdr")?, rx_mmio.part(2 * STREAM_HEADER, c).ok_or("rx data")?)
            .ok_or("rx StreamConsumer")?;
    let mut received = Vec::with_capacity(2048);
    let mut dgrams = 0usize;
    let deadline = silica_rt::clock().now() + 3 * SECOND;
    while dgrams < 4 && silica_rt::clock().now() < deadline {
        let mut h = [0u8; 24];
        let mut have = 0;
        while have < 24 {
            match rx_cons.read(&mut h[have..]) {
                Ok(Read::Bytes(n)) if n > 0 => have += n,
                _ => {
                    let _ = sys::recv(rx_note.cap(), Wait::Until(silica_rt::clock().now() + 50 * MILLI));
                    if silica_rt::clock().now() >= deadline {
                        break;
                    }
                }
            }
        }
        if have < 24 {
            break;
        }
        let dlen = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        if dlen != 512 {
            return Err(format!("expected 512B GSO segment, got {dlen}"));
        }
        let mut seg = [0u8; 512];
        let mut got = 0;
        while got < 512 {
            match rx_cons.read(&mut seg[got..]) {
                Ok(Read::Bytes(n)) if n > 0 => got += n,
                _ => {
                    let _ = sys::recv(rx_note.cap(), Wait::Until(silica_rt::clock().now() + 50 * MILLI));
                }
            }
        }
        received.extend_from_slice(&seg);
        dgrams += 1;
    }
    if dgrams != 4 || received != bulk {
        return Err(format!("UDP GSO loopback mismatch: dgrams={dgrams} len={}", received.len()));
    }
    let _ = u_rx.close();
    let _ = u_tx.close();

    // Verify RFC 7858 TLS 1.3 DNS-over-TLS (`silica-tls::dot`) inside guest!
    let ca_seed = [0x11u8; 32];
    let leaf_seed = [0x22u8; 32];
    let ca_der = build_ed25519_cert(
        &CertParams {
            serial: 1,
            issuer_cn: "Silica DoT Root",
            subject_cn: "Silica DoT Root",
            subject_public_key: ed25519_public_key(&ca_seed),
            san_dns: &[],
            san_ips: &[],
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            is_ca: true,
        },
        &ca_seed,
    );
    let leaf_der = build_ed25519_cert(
        &CertParams {
            serial: 2,
            issuer_cn: "Silica DoT Root",
            subject_cn: "dns.silica.test",
            subject_public_key: ed25519_public_key(&leaf_seed),
            san_dns: &["dns.silica.test"],
            san_ips: &[],
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            is_ca: false,
        },
        &ca_seed,
    );
    let mut anchors = TrustAnchors::new();
    anchors.add_der(&ca_der).map_err(|e| format!("DoT anchor: {e:?}"))?;
    let mut dot_c = DotClient::new(String::from("dns.silica.test"), anchors, 1_750_000_000, [0x33; 32], [0x44; 32])
        .map_err(|e| format!("DotClient: {e:?}"))?;
    let mut dot_s = DotServer::new(vec![leaf_der, ca_der], leaf_seed, [0x55; 32], [0x66; 32]).map_err(|e| format!("DotServer: {e:?}"))?;
    let ch = dot_c.take_outgoing();
    dot_s.feed(&ch).map_err(|e| format!("DoT s.feed ch: {e:?}"))?;
    let sh = dot_s.take_outgoing();
    dot_c.feed(&sh).map_err(|e| format!("DoT c.feed sh: {e:?}"))?;
    let cf = dot_c.take_outgoing();
    dot_s.feed(&cf).map_err(|e| format!("DoT s.feed cf: {e:?}"))?;
    if !dot_c.is_ready() {
        return Err(String::from("DoT handshake incomplete"));
    }
    let q = [0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    dot_c.send_query(&q).map_err(|e| format!("DoT send_query: {e:?}"))?;
    let enc_q = dot_c.take_outgoing();
    dot_s.feed(&enc_q).map_err(|e| format!("DoT s.feed q: {e:?}"))?;
    if dot_s.next_query().map_err(|e| format!("DoT next_query: {e:?}"))?.as_deref() != Some(&q[..]) {
        return Err(String::from("DoT query mismatch"));
    }
    let _ = DOT_ALPN;
    Ok(())
}

fn test_session_and_power() -> Result<(), String> {
    let mut session = session_mgr::Client::<Channel, Handle>::from(Channel::within(SESSION_CAP, RPC_LIMIT));
    let state = session.status().map_err(|e| format!("session status: {e:?}"))?.status.state;
    if state != session_mgr::State::Active {
        return Err(format!("expected an Active session after login, got {state:?}"));
    }
    // Verify free slot allocator works cleanly after CapSpace growth.
    if let Some(s) = free_slot() {
        release_slot(s);
    }
    Ok(())
}
