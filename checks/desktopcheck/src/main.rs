//! Live in-OS QEMU verification suite for the Silica OS M6 desktop stack
//! (`start = "check:desktop"`).
//!
//! Runs 8 sequential end-to-end sub-suites in one boot against the live
//! `sessiond`, `compositor`, `audiod`, desktop apps (`terminal`, `files`,
//! `settings`), display driver (`fbdisplay` / `virtio-gpu`), and audio driver
//! (`hda` / `virtio-sound`):
//!
//! 1. `desktop.login`         — wait for `Locked` session + display, authenticate.
//! 2. `desktop.apps`          — launch `terminal`, `files`, `settings`; verify surfaces.
//! 3. `desktop.theme_capture` — capture light and dark frames; with the login screen they are
//!    golden shots, each taken once the compositor reports the desktop settled
//!    (`watch_settled`), sent to the host on the console port (`show_golden`).
//! 4. `desktop.a11y`          — paginate root desktop A11y tree; validate Dock, Telemetry, Shield, windows & bounds.
//! 5. `desktop.audio`         — list outputs, set master volume, stream PCM periods with 0 underruns.
//! 6. `desktop.revoke`        — O(1) revoke `"files"` `"Home Vault (RW)"` grant; verify `"files"` stays alive.
//! 7. `desktop.quiet`         — wait until settled, sleep 3 s, assert strictly 0 idle wakeups in compositor & audiod.
//! 8. `desktop.faults`        — restart `compositor` via `silica.system.Manager`; verify session & apps reconnect.
//!
//! Prints `TEST desktop.<case> PASS` per sub-suite and `DESKTOPCHECK OK` on exit 0.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_audio::{OFF_CAPACITY, OFF_READ_POS, OFF_WAKE_FLAGS, OFF_WRITE_POS, frame_spans, free_frames};
use silica_idl_rt::{Array, CallError};
use silica_protocols::audio::mixer;
use silica_protocols::device::manager as device_mgr;
use silica_protocols::session::manager::{self as session_mgr, Error as SessionError, State as SessionState};
use silica_protocols::system::manager as sys_mgr;
use silica_protocols::ui::a11y::{self, Role};
use silica_protocols::ui::compositor::{self, Theme};
use silica_protocols::ui::events::{self as surface_events, EVENT_RING_VERSION, RECORD_SIZE};
use silica_protocols::ui::notifications as notif_proto;
use silica_protocols::ui::surface::{self, Error as SurfError, Rect as SurfRect, Tile};
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{OwnedObject, SharedMemory};
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_ui::gamma::Rect;

silica_rt::main!(main);

const MILLI: u64 = 1_000_000;
const SECOND: u64 = 1_000_000_000;
const RPC_LIMIT: u64 = 10 * SECOND;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

/// Audio playback test ring size (`2^16 = 64 KiB`, >= 16 periods @ 48 kHz stereo s16).
const AUDIO_RING_BITS: u8 = 16;

/// Capability grants matching `needs` order in `Cargo.toml`.
const SESSION_CAP: Cap = Cap(slots::FIRST_GRANT);
const COMPOSITOR_CAP: Cap = Cap(slots::FIRST_GRANT + 1);
const MIXER_CAP: Cap = Cap(slots::FIRST_GRANT + 2);
const SYSTEM_CAP: Cap = Cap(slots::FIRST_GRANT + 3);
const DEVICE_CAP: Cap = Cap(slots::FIRST_GRANT + 4);

type SessionClient = session_mgr::Client<Channel, Handle>;
type CompositorClient = compositor::Client<Channel, Handle>;
type MixerClient = mixer::Client<Channel, Handle>;
type SystemClient = sys_mgr::Client<Channel, Handle>;
type DeviceClient = device_mgr::Client<Channel, Handle>;
type PortClient = silica_protocols::console::port::Client<Channel, Handle>;
type A11yClient = a11y::Client<Channel, Handle>;
type SurfaceClient = surface::Client<Channel, Handle>;

fn main(_info: &'static ProcessInfo) -> i64 {
    if silica_rt::option("app_id") == Some("leasecheck") {
        return match check_lease().and_then(|()| {
            println!("TEST desktop.lease PASS");
            check_app_network()
        }) {
            Ok(()) => {
                println!("TEST desktop.app_network PASS");
                0
            }
            Err(e) => {
                println!("ERROR: leasecheck: {e}");
                1
            }
        };
    }
    match run() {
        Ok(()) => {
            println!("DESKTOPCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: desktopcheck: {e}");
            1
        }
    }
}

fn new_note() -> Result<OwnedObject, String> {
    OwnedObject::new(ObjectType::Notification, 0).map_err(|e| format!("notification alloc: {e:?}"))
}

fn sleep_ns(note: &OwnedObject, ns: u64) {
    let deadline = silica_rt::clock().now().saturating_add(ns);
    let _ = sys::recv(note.cap(), Wait::Until(deadline));
}

/// Wait for the compositor to report the desktop settled (`watch_settled`):
/// every window shows a frame drawn for its latest state and no animation
/// runs. The fact from the party that has it, not a guessed pause; the bound
/// only turns a compositor that never settles into a failure.
fn wait_settled(comp: &mut CompositorClient, what: &str) -> Result<(), String> {
    let note = new_note()?;
    comp.watch_settled(lend(note.cap(), Rights::WRITE, 0)?).map_err(|e| format!("watch_settled ({what}): {e:?}"))?;
    let deadline = silica_rt::clock().now().saturating_add(5 * SECOND);
    if sys::recv(note.cap(), Wait::Until(deadline)).is_ok_and(|m| m.badge != 0) {
        return Ok(());
    }
    let unsettled = comp.settled().map(|r| r.unsettled);
    Err(format!("the desktop did not settle within 5 s of {what} (unsettled={unsettled:?})"))
}

/// The compositor's theme, which `silica.session.Manager.set_theme` sets before it returns.
fn expect_theme(comp: &mut CompositorClient, want: Theme) -> Result<(), String> {
    let got = comp.stats().map_err(|e| format!("compositor.stats: {e:?}"))?.stats.theme;
    if got == want { Ok(()) } else { Err(format!("theme {got:?} after set_theme({want:?})")) }
}

fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, String> {
    let slot = silica_rt::ipc::free_slot().ok_or_else(|| String::from("no free cap slot"))?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, badge) {
        silica_rt::ipc::release_slot(slot);
        return Err(format!("cap_derive: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

fn scanout_bits(width: u32, height: u32) -> Result<u8, String> {
    let bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or_else(|| format!("capture frame size overflow for {width}x{height}"))?;
    let pow2 = bytes.max(4096).next_power_of_two();
    Ok(pow2.trailing_zeros() as u8)
}

#[derive(Clone, Copy)]
struct DisplayGeom {
    id: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    primary: bool,
}

fn fetch_displays(comp: &mut CompositorClient) -> Result<Vec<DisplayGeom>, String> {
    let rep = comp.displays().map_err(|e| format!("compositor.displays: {e:?}"))?;
    Ok(rep
        .displays
        .iter()
        .map(|d| DisplayGeom { id: d.id, x: d.x, y: d.y, width: d.width, height: d.height, primary: d.primary })
        .collect())
}

fn primary_display(displays: &[DisplayGeom]) -> Result<DisplayGeom, String> {
    displays
        .iter()
        .copied()
        .find(|d| d.primary)
        .or_else(|| displays.first().copied())
        .ok_or_else(|| String::from("compositor reported 0 displays"))
}

fn desktop_bounds(displays: &[DisplayGeom]) -> Rect {
    let mut bounds = Rect::EMPTY;
    for d in displays {
        bounds = bounds.union(Rect::new(d.x, d.y, d.width, d.height));
    }
    bounds
}

/// Capture `output_id` into `frame`, returning `(fnv1a_hash, distinct_pixel_colors)`.
fn capture_and_hash(comp: &mut CompositorClient, output_id: u32, frame: &SharedMemory) -> Result<(u64, usize), String> {
    let rep = comp
        .capture_frame(output_id, lend(frame.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0)?)
        .map_err(|e| format!("compositor.capture_frame({output_id}): {e:?}"))?;
    if rep.width == 0 || rep.height == 0 || rep.stride < rep.width {
        return Err(format!("capture_frame returned invalid geometry {}x{} stride={}", rep.width, rep.height, rep.stride));
    }

    let mem = frame.shared();
    let total_px = (rep.width as usize).checked_mul(rep.height as usize).ok_or_else(|| String::from("capture pixel count overflow"))?;
    let total_bytes = total_px.checked_mul(4).ok_or_else(|| String::from("capture byte count overflow"))?;
    if total_bytes > mem.len() {
        return Err(format!("capture bytes {total_bytes} exceed shared frame len {}", mem.len()));
    }

    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    const CHUNK_PX: usize = 512;

    let mut hash = FNV_OFFSET;
    let mut raw = [0u8; CHUNK_PX * 4];
    let mut first_px: Option<u32> = None;
    let mut distinct = 0usize;
    let mut done = 0usize;

    while done < total_px {
        let n = (total_px - done).min(CHUNK_PX);
        let byte_len = n * 4;
        mem.read_bytes(done * 4, &mut raw[..byte_len]);
        for i in 0..n {
            let b = i * 4;
            let px = u32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]]);
            hash ^= u64::from(px);
            hash = hash.wrapping_mul(FNV_PRIME);
            match first_px {
                None => {
                    first_px = Some(px);
                    distinct = 1;
                }
                Some(first) if distinct < 2 && px != first => {
                    distinct = 2;
                }
                _ => {}
            }
        }
        done += n;
    }

    Ok((hash, distinct))
}

struct OwnedA11yNode {
    id: u32,
    role: Role,
    name: String,
    value: String,
    state_flags: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

fn collect_a11y_tree(comp: &mut CompositorClient) -> Result<(Vec<OwnedA11yNode>, u32), String> {
    let ep = comp.open_a11y().map_err(|e| format!("compositor.open_a11y: {e:?}"))?.a11y;
    let mut client = A11yClient::from(Channel::owned_within(ep, RPC_LIMIT));
    let mut nodes = Vec::new();
    let mut start = 0u32;

    let total = loop {
        let rep = client.snapshot(start).map_err(|e| format!("a11y.snapshot({start}): {e:?}"))?;
        let total = rep.total;
        let mut count = 0u32;
        for n in rep.nodes.iter() {
            nodes.push(OwnedA11yNode {
                id: n.id,
                role: n.role,
                name: String::from(n.name),
                value: String::from(n.value),
                state_flags: n.state_flags,
                x: n.x,
                y: n.y,
                width: n.width,
                height: n.height,
            });
            count += 1;
        }
        if count == 0 || start.saturating_add(count) >= total {
            break total;
        }
        start = start.saturating_add(count);
    };

    Ok((nodes, total))
}

fn write_pcm_ramp(mem: &Mmio, mut off: usize, mut len: usize, phase: &mut u32) {
    let mut buf = [0u8; 256];
    while len > 0 {
        let chunk = len.min(buf.len()) & !3;
        if chunk == 0 {
            break;
        }
        let frames = chunk / 4;
        for f in 0..frames {
            // Smooth triangle-wave stereo s16le test tone (~375 Hz @ 48 kHz, low amplitude).
            let p = *phase & 127;
            let tri: i32 = if p < 64 { (p as i32) - 32 } else { 96 - (p as i32) };
            let sample_l = (tri * 120) as i16;
            let sample_r = (-tri * 120) as i16;
            let lb = sample_l.to_le_bytes();
            let rb = sample_r.to_le_bytes();
            let o = f * 4;
            buf[o] = lb[0];
            buf[o + 1] = lb[1];
            buf[o + 2] = rb[0];
            buf[o + 3] = rb[1];
            *phase = phase.wrapping_add(1);
        }
        mem.write_bytes(off, &buf[..chunk]);
        off += chunk;
        len -= chunk;
    }
}

fn push_audio_frames(mem: &Mmio, wp: &mut u32, cap_frames: u32, fb: usize, want_frames: u32, phase: &mut u32) -> u32 {
    let rp = mem.load_acquire32(OFF_READ_POS);
    let free = free_frames(*wp, rp, cap_frames);
    let count = free.min(want_frames);
    if count == 0 {
        return 0;
    }
    if let Some((o1, l1, o2, l2)) = frame_spans(*wp, count, cap_frames, fb) {
        if l1 > 0 {
            write_pcm_ramp(mem, o1, l1, phase);
        }
        if l2 > 0 {
            write_pcm_ramp(mem, o2, l2, phase);
        }
        *wp = wp.wrapping_add(count);
        mem.store_release32(OFF_WRITE_POS, *wp);
        count
    } else {
        0
    }
}

/// The network and the resolver an application is given are one client of the
/// network's own, never the session's, which every other application would be
/// too: each could then poll and cancel the others' lookups, and use up what
/// one client may ask for.
fn check_app_network() -> Result<(), String> {
    const DELEGATED: u64 = 1 << 39;
    let client = |cap: Option<Cap>| {
        let info = cap.and_then(|c| sys::inspect_slot(slots::SPACE, c.0).ok().flatten()).ok_or("a network grant is missing")?;
        Ok::<_, &'static str>(info.badge & ((1 << silica_protocols::scope::SHIFT) - 1))
    };
    let grants = silica_sdk::Grants::current();
    let (network, resolver) = (client(grants.tcp())?, client(grants.dns())?);
    if network & DELEGATED == 0 || resolver != network {
        return Err(format!("the application's network is client {network:#x} and its resolver client {resolver:#x}"));
    }
    Ok(())
}

fn check_lease() -> Result<(), String> {
    use silica_protocols::system::pressure;
    let mut broker = silica_sdk::Grants::current().pressure_client().ok_or("missing pressure grant")?;
    let note = new_note()?;
    let request = || Handle::mint(note.cap(), Rights::WRITE, 0);
    if !matches!(broker.acquire_lease(15, request()), Err(CallError::Error(pressure::Error::Invalid))) {
        return Err(String::from("invalid size was not rejected"));
    }
    // More releases than the per-caller limit. Reuse must include slot
    // reclamation and revocation of objects made from the received Untyped.
    for _ in 0..16 {
        let grant = broker.acquire_lease(16, request()).map_err(|e| format!("lease: {e:?}"))?;
        let cap = grant.untyped.cap();
        let slot = silica_rt::ipc::free_slot().ok_or("missing child slot")?;
        sys::retype(cap, ObjectType::Frame, 12, slots::SPACE, slot, 1).map_err(|e| format!("retype: {e:?}"))?;
        let frame = Handle::new(Cap(slot));
        let mapping = silica_rt::mem::Lent::map(frame.cap(), 12, Rights(Rights::READ.0 | Rights::WRITE.0))
            .map_err(|e| format!("lease map: {e:?}"))?;
        mapping.region().write_bytes(0, b"live");
        broker.release_lease(grant.lease_id).map_err(|e| format!("release: {e:?}"))?;
        // Force a real peer fault on an already mapped, revoked frame.
        let mut bytes = [0xff; 4];
        mapping.region().read_bytes(0, &mut bytes);
        if bytes != [0; 4] {
            return Err(String::from("revoked mapping exposed stale data"));
        }
        for index in [cap.0, frame.cap().0] {
            if !matches!(sys::inspect_slot(slots::SPACE, index), Ok(None)) {
                return Err(String::from("lease descendant survived release"));
            }
        }
        if !matches!(broker.release_lease(grant.lease_id), Err(CallError::Error(pressure::Error::Invalid))) {
            return Err(String::from("duplicate release accepted"));
        }
    }
    for _ in 0..16 {
        let reclaim = new_note()?;
        let signal = lend(reclaim.cap(), Rights::WRITE, 1)?;
        let mut cache = silica_sdk::lease::Cache::acquire_with_note(&mut broker, 16, reclaim).map_err(|e| format!("cache: {e:?}"))?;
        let mut buf = [0; 4];
        cache.write(65532, b"loan").map_err(|e| format!("write: {e:?}"))?;
        cache.read(65532, &mut buf).map_err(|e| format!("read: {e:?}"))?;
        if &buf != b"loan" || !matches!(cache.write(usize::MAX, b"x"), Err(silica_sdk::lease::Error::Bounds)) {
            return Err(String::from("cache data or bounds"));
        }
        sys::signal(signal.cap()).map_err(|e| format!("signal: {e:?}"))?;
        if !matches!(cache.read(65532, &mut buf), Err(silica_sdk::lease::Error::Reclaimed)) || buf != [0; 4] || cache.retained() {
            return Err(String::from("cache survived reclaim"));
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let mut session = SessionClient::from(Channel::within(SESSION_CAP, RPC_LIMIT));
    let mut comp = CompositorClient::from(Channel::within(COMPOSITOR_CAP, RPC_LIMIT));
    let mut mixer = MixerClient::from(Channel::within(MIXER_CAP, RPC_LIMIT));
    let mut system = SystemClient::from(Channel::within(SYSTEM_CAP, RPC_LIMIT));
    let timer = new_note()?;
    let mut port = GoldenPort::open()?;

    // -----------------------------------------------------------------------
    // Sub-suite 1: desktop.login
    // -----------------------------------------------------------------------
    let displays = check_login(&mut session, &mut comp, &mut port, &timer)?;
    println!("TEST desktop.login PASS");
    if session.apps().is_ok_and(|r| r.apps.iter().any(|a| a.app_id == "leasecheck")) {
        session.launch("leasecheck").map_err(|e| format!("session.launch(leasecheck): {e:?}"))?;
    }

    // Optional GPU Vulkan + OpenGL ES 3.0+ E2E app harness (only present when
    // `SILICA_EXTRA_SYSPKGS` ships `silica-gpu` + `gpu-e2e` in a dedicated test image).
    if session.apps().is_ok_and(|r| r.apps.iter().any(|a| a.app_id == "gpu-e2e")) {
        // Subscribe before launching. Launch returns after sessiond has
        // recorded the running child, and status is authoritative even if
        // the launch and exit notifications coalesce. The external VM
        // watchdog bounds a hung app without racing a busy renderer here.
        let changed = new_note()?;
        session.watch_preferences(lend(changed.cap(), Rights::WRITE, 1)?).map_err(|e| format!("watch GPU app: {e:?}"))?;
        session.launch("gpu-e2e").map_err(|e| format!("session.launch(gpu-e2e): {e:?}"))?;
        loop {
            let report = session.status().map_err(|e| format!("GPU app status: {e:?}"))?;
            let app = report.status.apps.iter().find(|a| a.app_id == "gpu-e2e").ok_or("GPU app disappeared")?;
            if app.restarts != 0 {
                return Err(format!("GPU app crashed (restarts={})", app.restarts));
            }
            if !app.running {
                break;
            }
            sys::recv(changed.cap(), Wait::Forever).map_err(|e| format!("wait for GPU app: {e:?}"))?;
        }
        println!("TEST desktop.gpu_e2e PASS");
        return Ok(());
    }

    // -----------------------------------------------------------------------
    // Sub-suite 2: desktop.apps
    // -----------------------------------------------------------------------
    check_apps(&mut session, &mut comp, &timer)?;
    println!("TEST desktop.apps PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 3: desktop.theme_capture
    // -----------------------------------------------------------------------
    let primary = primary_display(&displays)?;
    check_theme_capture(&mut session, &mut comp, &mut port, primary)?;
    println!("TEST desktop.theme_capture PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 4: desktop.a11y
    // -----------------------------------------------------------------------
    let bounds = desktop_bounds(&displays);
    check_a11y(&mut comp, bounds, &timer)?;
    check_prism(&mut comp, &timer)?;
    println!("TEST desktop.a11y PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 4b: desktop.double_buffer
    // -----------------------------------------------------------------------
    let mut app = app_compositor(&mut comp)?;
    check_double_buffer(&mut comp, &mut app, primary)?;
    check_buffer_let_go(&mut comp, &mut app, primary)?;
    check_window_goes_with_client(&mut comp, &mut app, &timer)?;
    println!("TEST desktop.double_buffer PASS");

    check_identity(&mut comp, &mut app)?;
    println!("TEST desktop.identity PASS");

    check_shell_protocols(&mut session, &mut comp, &mut app)?;
    if comp.variable_mode(primary.id).map_err(|e| format!("variable_mode: {e:?}"))?.supported {
        if app.select_mode(primary.id, 800, 600).is_ok() {
            return Err("surface-only client changed the display".into());
        }
        for (w, h) in [(1024, 768), (1600, 900), (800, 600), (1920, 1080), (primary.width, primary.height)] {
            session.select_mode(primary.id, w, h).map_err(|e| format!("session mode {w}x{h}: {e:?}"))?;
            wait_settled(&mut comp, "live display change")?;
            let current = primary_display(&fetch_displays(&mut comp)?)?;
            if (current.width, current.height) != (w, h) {
                return Err("stale display geometry".into());
            }
            if (w, h) == (1920, 1080) {
                check_prism(&mut comp, &timer)?;
                check_maximize(&mut comp, &timer, w, h)?;
            }
        }
        println!("desktopcheck: live mode selection and restoration verified");
    }
    println!("TEST desktop.shell_protocols PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 5: desktop.audio
    // -----------------------------------------------------------------------
    check_audio(&mut mixer, &timer)?;
    println!("TEST desktop.audio PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 6: desktop.revoke
    // -----------------------------------------------------------------------
    check_revoke(&mut session, &timer)?;
    println!("TEST desktop.revoke PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 7: desktop.quiet
    // -----------------------------------------------------------------------
    check_quiet(&mut session, &mut comp, &mut mixer, &timer)?;
    println!("TEST desktop.quiet PASS");

    // -----------------------------------------------------------------------
    // Sub-suite 8: desktop.faults
    // -----------------------------------------------------------------------
    check_faults(&mut session, &mut comp, &mut system, &timer)?;
    println!("TEST desktop.faults PASS");

    Ok(())
}

fn check_login(
    session: &mut SessionClient,
    comp: &mut CompositorClient,
    port: &mut GoldenPort,
    timer: &OwnedObject,
) -> Result<Vec<DisplayGeom>, String> {
    let deadline = silica_rt::clock().now().saturating_add(10 * SECOND);
    let displays = loop {
        let sess_ready = matches!(session.status(), Ok(r) if r.status.state == SessionState::Locked);
        let disp_list = fetch_displays(comp).unwrap_or_default();
        if sess_ready && !disp_list.is_empty() {
            break disp_list;
        }
        if silica_rt::clock().now() >= deadline {
            let st = session.status().map(|r| r.status.state).ok();
            return Err(format!("timed out waiting for Locked session + display (state={st:?}, displays={})", disp_list.len()));
        }
        sleep_ns(timer, 100 * MILLI);
    };

    // Wait for `shelld` to present the full-screen Login surface before capturing the first-boot golden.
    {
        let login_deadline = silica_rt::clock().now().saturating_add(10 * SECOND);
        loop {
            if let Ok((nodes, _)) = collect_a11y_tree(comp)
                && nodes.iter().any(|n| n.name == "Continue setup" || n.name == "Set Passphrase & Unlock" || n.name == "Unlock Session")
            {
                break;
            }
            if silica_rt::clock().now() >= login_deadline {
                return Err(String::from("timed out waiting for shelld Login surface in A11y tree"));
            }
            sleep_ns(timer, 100 * MILLI);
        }
        let primary = primary_display(&displays)?;
        let bits = scanout_bits(primary.width, primary.height)?;
        let frame = SharedMemory::new(bits).map_err(|e| format!("capture frame alloc(bits={bits}): {e:?}"))?;
        wait_settled(comp, "the login screen")?;
        show_golden(comp, port, primary.id, &frame, "login-first-boot")?;
    }

    // Verify fresh unconfigured boot fails closed against hardcoded "silica"/"silica".
    let cred_before = session.credential_status().map_err(|e| format!("session.credential_status: {e:?}"))?;
    if !cred_before.configured {
        match session.login("silica", "silica") {
            Err(CallError::Error(SessionError::BadCredentials)) => {}
            other => return Err(format!("unconfigured session must refuse hardcoded silica/silica, got {other:?}")),
        }
        // Provision real sealed operator credential (first-boot setup).
        session
            .set_credentials("silica", "", "silica-desktop-verify-pass")
            .map_err(|e| format!("session.set_credentials (first boot): {e:?}"))?;
        let cred_after = session.credential_status().map_err(|e| format!("session.credential_status after setup: {e:?}"))?;
        if !cred_after.configured || cred_after.user != "silica" {
            return Err(format!(
                "expected configured credential for 'silica', got configured={} user={:?}",
                cred_after.configured, cred_after.user
            ));
        }
        // Attack: attempting to hijack credentials with empty or wrong current_passphrase must fail closed.
        match session.set_credentials("mallory", "", "hijacked") {
            Err(CallError::Error(SessionError::BadCredentials)) => {}
            other => return Err(format!("overwrite with empty current_passphrase must fail, got {other:?}")),
        }
        match session.set_credentials("silica", "wrong-pass", "hijacked") {
            Err(CallError::Error(SessionError::BadCredentials)) => {}
            other => return Err(format!("overwrite with wrong current_passphrase must fail, got {other:?}")),
        }
    }

    session.login("silica", "silica-desktop-verify-pass").map_err(|e| format!("session.login: {e:?}"))?;
    let after = session.status().map_err(|e| format!("session.status after login: {e:?}"))?.status.state;
    if after != SessionState::Active {
        return Err(format!("expected SessionState::Active after login, got {after:?}"));
    }
    println!("desktopcheck: sealed credentials verified and logged in (displays={})", displays.len());
    Ok(displays)
}

fn check_apps(session: &mut SessionClient, comp: &mut CompositorClient, timer: &OwnedObject) -> Result<(), String> {
    // Wait for `shelld` to transition from Login to the bottom Dock panel after unlock.
    let dock_deadline = silica_rt::clock().now().saturating_add(10 * SECOND);
    loop {
        if let Ok((nodes, _)) = collect_a11y_tree(comp)
            && nodes.iter().any(|n| n.role == Role::Dock || n.name == "Telemetry Rail")
        {
            break;
        }
        if silica_rt::clock().now() >= dock_deadline {
            return Err(String::from("timed out waiting for shelld Dock panel after unlock"));
        }
        sleep_ns(timer, 50 * MILLI);
    }

    const REQUIRED: [&str; 3] = ["terminal", "files", "settings"];
    // Launch each app and wait for its window to appear in `compositor.windows()` so
    // cascade placement and Z-order are deterministic even under slow TCG emulation.
    for &app_id in &REQUIRED {
        session.launch(app_id).map_err(|e| format!("session.launch({app_id}): {e:?}"))?;
        let deadline = silica_rt::clock().now().saturating_add(10 * SECOND);
        loop {
            let running = session.status().is_ok_and(|rep| rep.status.apps.iter().any(|a| a.app_id == app_id && a.running));
            let has_window = comp.windows().is_ok_and(|rep| rep.windows.iter().any(|w| w.app_id == app_id));
            if running && has_window {
                break;
            }
            if silica_rt::clock().now() >= deadline {
                let open_surfaces = comp.stats().map(|r| r.stats.open_surfaces).unwrap_or(0);
                return Err(format!(
                    "timed out waiting for '{app_id}' window (running={running}, has_window={has_window}, open_surfaces={open_surfaces})"
                ));
            }
            sleep_ns(timer, 50 * MILLI);
        }
    }
    // Wait for `shelld`'s Dock to reflect all 3 apps' active grants and focused Settings window
    // before capturing desktop goldens (Move #2: wait on real A11y state, never race).
    let dock_sync_deadline = silica_rt::clock().now().saturating_add(5 * SECOND);
    loop {
        if let Ok((nodes, _)) = collect_a11y_tree(comp) {
            let has_grants = nodes.iter().any(|n| n.name == "Active Capabilities" && !n.value.starts_with('0'));
            let settings_sel = nodes.iter().any(|n| n.name == "Settings" && (n.state_flags & silica_ui::a11y::STATE_SELECTED) != 0);
            if has_grants && settings_sel {
                break;
            }
        }
        if silica_rt::clock().now() >= dock_sync_deadline {
            return Err(String::from("timed out waiting for shelld Dock to reflect active grants & focused Settings"));
        }
        sleep_ns(timer, 50 * MILLI);
    }

    let open_surfaces = comp.stats().map(|r| r.stats.open_surfaces).unwrap_or(0);
    println!("desktopcheck: all 3 desktop apps running (open_surfaces={open_surfaces})");
    Ok(())
}

fn check_theme_capture(
    session: &mut SessionClient,
    comp: &mut CompositorClient,
    port: &mut GoldenPort,
    primary: DisplayGeom,
) -> Result<(), String> {
    // Ensure we start in DaylightQuartz so the light vs dark transition is deterministic.
    session.set_theme(false).map_err(|e| format!("session.set_theme(false): {e:?}"))?;
    expect_theme(comp, Theme::DaylightQuartz)?;
    wait_settled(comp, "the light theme")?;

    let bits = scanout_bits(primary.width, primary.height)?;
    let frame = SharedMemory::new(bits).map_err(|e| format!("capture frame alloc(bits={bits}): {e:?}"))?;

    let (h_light, distinct_light) = capture_and_hash(comp, primary.id, &frame)?;
    show_golden(comp, port, primary.id, &frame, "desktop-apps-light")?;
    if distinct_light < 2 {
        return Err(format!("DaylightQuartz capture was blank (distinct_colors={distinct_light})"));
    }

    session.set_theme(true).map_err(|e| format!("session.set_theme(true): {e:?}"))?;
    expect_theme(comp, Theme::DarkPrism)?;
    wait_settled(comp, "the dark theme")?;

    let (h_dark, distinct_dark) = capture_and_hash(comp, primary.id, &frame)?;
    show_golden(comp, port, primary.id, &frame, "desktop-apps-dark")?;
    if distinct_dark < 2 {
        return Err(format!("DarkPrism capture was blank (distinct_colors={distinct_dark})"));
    }
    if h_dark == h_light {
        return Err(format!("DarkPrism frame hash matched DaylightQuartz ({h_light:#018x})"));
    }
    println!("desktopcheck: captured {}x{} light={h_light:#018x} dark={h_dark:#018x}", primary.width, primary.height);
    Ok(())
}

fn click_node(comp: &mut CompositorClient, button: &OwnedA11yNode) -> Result<(), String> {
    let x = button.x + button.width as i32 / 2;
    let y = button.y + button.height as i32 / 2;
    for (kind, code, a, b) in [(2, 0, x, y), (3, 1, 1, 0), (3, 1, 0, 0)] {
        comp.inject_input(kind, code, a, b).map_err(|e| format!("{} click: {e:?}", button.name))?;
    }
    Ok(())
}

// Check drawn bounds published from the attached buffer, not just the layout
// target. A stale floating buffer at (0, 0) also reports a maximized tile.
fn check_maximize(comp: &mut CompositorClient, timer: &OwnedObject, width: u32, height: u32) -> Result<(), String> {
    for app in ["terminal", "files", "settings"] {
        let windows = comp.windows().map_err(|e| format!("windows: {e:?}"))?;
        let win = windows.windows.iter().find(|w| w.app_id == app).ok_or_else(|| format!("missing {app}"))?;
        let (id, original) = (win.surface_id, (win.x, win.y, win.width, win.height));
        comp.control_window(id, compositor::WindowAction::Focus).map_err(|e| format!("focus {app}: {e:?}"))?;
        wait_settled(comp, "focus app")?;
        for (name, maximize) in [("Expand Window", true), ("Restore Window", false)] {
            let nodes = collect_a11y_tree(comp)?.0;
            let button =
                nodes.iter().rev().find(|n| n.name == name && n.role == Role::Button).ok_or_else(|| format!("{app}: missing {name}"))?;
            click_node(comp, button)?;
            let deadline = silica_rt::clock().now() + 3 * SECOND;
            loop {
                let tree = collect_a11y_tree(comp)?.0;
                let drawn = tree.iter().find(|n| n.role == Role::Window && n.value == app).map(|n| (n.x, n.y, n.width, n.height));
                if if maximize {
                    drawn.is_some_and(|(x, y, w, h)| x == 0 && y == 0 && w == width && h >= height.saturating_sub(128))
                } else {
                    drawn == Some(original)
                } {
                    break;
                }
                if silica_rt::clock().now() > deadline {
                    return Err(format!("{app}: {name} at {},{} from {original:?} drew {drawn:?}", button.x, button.y));
                }
                sleep_ns(timer, 25 * MILLI);
            }
            wait_settled(comp, name)?;
        }
        println!("desktopcheck: {app} maximize and restore verified at {width}x{height}");
    }
    Ok(())
}

fn check_prism(comp: &mut CompositorClient, timer: &OwnedObject) -> Result<(), String> {
    let nodes = collect_a11y_tree(comp)?.0;
    let button = nodes.iter().find(|n| n.name == "Command Prism" && n.role == Role::Button).ok_or("missing Dock Prism")?;
    click_node(comp, button)?;
    for open in [true, false] {
        let deadline = silica_rt::clock().now() + 3 * SECOND;
        loop {
            let tree = collect_a11y_tree(comp)?.0;
            let escape = tree.iter().find(|n| n.name == "Esc" && n.role == Role::Button);
            if escape.is_some() == open {
                if let Some(escape) = escape {
                    click_node(comp, escape)?;
                }
                break;
            }
            if silica_rt::clock().now() > deadline {
                return Err(format!("Dock Prism at {},{} failed to change visibility to {open}", button.x, button.y));
            }
            sleep_ns(timer, 25 * MILLI);
        }
    }
    println!("desktopcheck: Command Prism click and Escape verified");
    Ok(())
}

fn check_a11y(comp: &mut CompositorClient, bounds: Rect, timer: &OwnedObject) -> Result<(), String> {
    let deadline = silica_rt::clock().now().saturating_add(4 * SECOND);
    let (nodes, total) = loop {
        let (nodes, total) = collect_a11y_tree(comp)?;
        let win_count = nodes.iter().filter(|n| n.role == Role::Window).count();
        if total > 0 && win_count >= 1 {
            break (nodes, total);
        }
        if silica_rt::clock().now() >= deadline {
            return Err(format!("A11y tree missing windows after 4 s (total={total}, collected={})", nodes.len()));
        }
        sleep_ns(timer, 100 * MILLI);
    };

    if nodes.is_empty() || total == 0 {
        return Err(format!("A11y snapshot returned empty tree (total={total})"));
    }

    let has_dock = nodes.iter().any(|n| n.role == Role::Dock || n.name == "Telemetry Rail");
    let has_shield = nodes.iter().any(|n| n.name == "Active Capabilities");
    let has_clock = nodes.iter().any(|n| n.name == "Clock");
    let has_window = nodes.iter().any(|n| n.role == Role::Window);
    if !has_dock {
        return Err(String::from("A11y tree missing Dock / Telemetry Rail node"));
    }
    if !has_shield {
        return Err(String::from("A11y tree missing Capability Shield ('Active Capabilities') node"));
    }
    if !has_clock {
        return Err(String::from("A11y tree missing Telemetry 'Clock' node"));
    }
    if !has_window {
        return Err(String::from("A11y tree missing application Window nodes"));
    }

    // Verify `compositor.windows()` reports all open app windows with real identities.
    let win_list = comp.windows().map_err(|e| format!("comp.windows: {e:?}"))?;
    if win_list.windows.len() < 3 {
        return Err(format!("expected >= 3 open app windows in compositor.windows(), got {}", win_list.windows.len()));
    }

    let min_x = bounds.x;
    let min_y = bounds.y;
    let max_x = bounds.right();
    let max_y = bounds.bottom();

    for n in &nodes {
        if n.width == 0 || n.height == 0 {
            return Err(format!("A11y node id={} '{}' has zero size {}x{}", n.id, n.name, n.width, n.height));
        }
        let right = n.x.saturating_add(n.width as i32);
        let bottom = n.y.saturating_add(n.height as i32);
        if n.x < min_x || n.y < min_y || right > max_x || bottom > max_y {
            return Err(format!(
                "A11y node id={} '{}' ('{}') bounds ({},{}) {}x{} outside display ({},{})..({},{})",
                n.id, n.name, n.value, n.x, n.y, n.width, n.height, min_x, min_y, max_x, max_y
            ));
        }
    }

    println!("desktopcheck: a11y verified {total} nodes within {}x{} display bounds", bounds.w, bounds.h);
    Ok(())
}

/// Opaque BGRA8888 test colours (`0xAARRGGBB` little-endian words).
const RED: u32 = 0xFFFF_0000;
const BLUE: u32 = 0xFF00_00FF;
const GREEN: u32 = 0xFF00_FF00;
/// Side of the square test surface (at least the compositor's smallest floating size).
const DBUF_SIDE: u32 = 320;

/// Fill a lent pixel frame with one colour.
fn fill_frame(mem: &SharedMemory, px: u32) {
    let shared = mem.shared();
    let row: Vec<u8> = core::iter::repeat_n(px.to_le_bytes(), DBUF_SIDE as usize).flatten().collect();
    for y in 0..DBUF_SIDE as usize {
        shared.write_bytes(y * row.len(), &row);
    }
}

/// How many pixels of the captured primary output are exactly `px`.
fn count_px(comp: &mut CompositorClient, output_id: u32, frame: &SharedMemory, px: u32) -> Result<usize, String> {
    let rep =
        comp.capture_frame(output_id, lend(frame.frame(), RW, 0)?).map_err(|e| format!("compositor.capture_frame({output_id}): {e:?}"))?;
    let mem = frame.shared();
    let mut row: Vec<u8> = core::iter::repeat_n(0u8, rep.width as usize * 4).collect();
    let mut n = 0;
    for y in 0..rep.height as usize {
        mem.read_bytes(y * rep.stride as usize * 4, &mut row);
        n += row.as_chunks::<4>().0.iter().filter(|b| u32::from_le_bytes(**b) == px).count();
    }
    Ok(n)
}

/// `silica.ui.Surface` v3 double buffering, end to end: once a present names a
/// buffer, the compositor shows only that buffer, so what the client draws
/// into the other one never reaches the screen, even when the compositor
/// recomposites the window meanwhile. Hostile buffer indices, configure
/// serials and ring formats are refused.
/// `present` composites before it returns and `capture_frame` flushes pending
/// damage first, so call order alone orders what is captured: no sleeps.
fn check_double_buffer(comp: &mut CompositorClient, app: &mut CompositorClient, primary: DisplayGeom) -> Result<(), String> {
    // Only ring format 3 is spoken: a client that cannot read configure serials
    // cannot say what its frames were drawn for.
    let ring_mem = SharedMemory::new(12).map_err(|e| format!("ring alloc: {e:?}"))?;
    let note = new_note()?;
    for old in [1, 2] {
        let (ring_cap, note_cap) = (lend(ring_mem.frame(), RW, 0)?, lend(note.cap(), Rights::WRITE, 0)?);
        if !matches!(
            app.create_window("Old ring", compositor::SurfaceRole::Normal, DBUF_SIDE, DBUF_SIDE, 0, 0, ring_cap, note_cap, old),
            Err(CallError::Error(compositor::Error::Unsupported))
        ) {
            return Err(format!("create_window with ring format {old} was not refused with unsupported"));
        }
    }
    let mut win = open_window(app, "Double buffer check")?;
    let serial = win.serial;
    let surf = &mut win.surf;
    let bits = scanout_bits(DBUF_SIDE, DBUF_SIDE)?;
    let front = SharedMemory::new(bits).map_err(|e| format!("front alloc: {e:?}"))?;
    let back = SharedMemory::new(bits).map_err(|e| format!("back alloc: {e:?}"))?;
    let tiny = SharedMemory::new(12).map_err(|e| format!("tiny alloc: {e:?}"))?;
    let all = [SurfRect { x: 0, y: 0, width: DBUF_SIDE, height: DBUF_SIDE }];

    // Hostile orders and indices.
    if !matches!(surf.attach_back(lend(back.frame(), Rights::READ, 0)?), Err(CallError::Error(SurfError::NotAttached))) {
        return Err(String::from("attach_back before attach was not refused with not_attached"));
    }
    fill_frame(&front, RED);
    // The compositor decides the size: one it never configured is refused, and
    // a refusal leaves nothing attached (attach_back still has no front).
    let wrong = DBUF_SIDE - 16;
    if !matches!(surf.attach(lend(front.frame(), Rights::READ, 0)?, wrong, wrong, wrong), Err(CallError::Error(SurfError::InvalidSize))) {
        return Err(String::from("attach at a size never configured was not refused with invalid_size"));
    }
    if !matches!(surf.attach_back(lend(back.frame(), Rights::READ, 0)?), Err(CallError::Error(SurfError::NotAttached))) {
        return Err(String::from("a refused attach left a buffer attached"));
    }
    surf.ack_configure(serial).map_err(|e| format!("ack_configure: {e:?}"))?;
    surf.attach(lend(front.frame(), Rights::READ, 0)?, DBUF_SIDE, DBUF_SIDE, DBUF_SIDE).map_err(|e| format!("attach: {e:?}"))?;
    if !matches!(surf.present(Array::new(&all), None, 1, serial), Err(CallError::Error(SurfError::NotAttached))) {
        return Err(String::from("present(buffer=1) without a back buffer was not refused with not_attached"));
    }
    if !matches!(surf.present(Array::new(&all), None, 2, serial), Err(CallError::Error(SurfError::Outside))) {
        return Err(String::from("present(buffer=2) was not refused with outside"));
    }
    // A frame must name a configure this surface was sent.
    for hostile in [0, serial + 1_000] {
        if !matches!(surf.present(Array::new(&all), None, 0, hostile), Err(CallError::Error(SurfError::Outside))) {
            return Err(format!("present(drawn_for={hostile}) was not refused with outside"));
        }
    }
    if !matches!(surf.attach_back(lend(tiny.frame(), Rights::READ, 0)?), Err(CallError::Error(SurfError::BadMemory))) {
        return Err(String::from("attach_back with a frame too small was not refused with bad_memory"));
    }
    surf.present(Array::new(&all), None, 0, serial).map_err(|e| format!("present(0): {e:?}"))?;

    // Buffer 1 shown.
    fill_frame(&back, BLUE);
    surf.attach_back(lend(back.frame(), Rights::READ, 0)?).map_err(|e| format!("attach_back: {e:?}"))?;
    surf.present(Array::new(&all), None, 1, serial).map_err(|e| format!("present(1): {e:?}"))?;
    let cap_bits = scanout_bits(primary.width, primary.height)?;
    let capture = SharedMemory::new(cap_bits).map_err(|e| format!("capture alloc: {e:?}"))?;
    let blue = count_px(comp, primary.id, &capture, BLUE)?;
    let red = count_px(comp, primary.id, &capture, RED)?;
    if blue < (DBUF_SIDE * DBUF_SIDE / 2) as usize || red != 0 {
        return Err(format!("after present(1): blue={blue} red={red}; the back buffer is not the one shown"));
    }

    // Draw into the front buffer (not shown) and make the compositor
    // recomposite the window: nothing of it may appear.
    fill_frame(&front, GREEN);
    surf.set_regions(Array::new(&[]), Array::new(&[]), Array::new(&[])).map_err(|e| format!("set_regions: {e:?}"))?;
    let green = count_px(comp, primary.id, &capture, GREEN)?;
    if green != 0 {
        return Err(format!("{green} pixels of the buffer being drawn reached the screen"));
    }

    // Presenting the front buffer shows it.
    surf.present(Array::new(&all), None, 0, serial).map_err(|e| format!("present(0) after drawing: {e:?}"))?;
    let green = count_px(comp, primary.id, &capture, GREEN)?;
    if green < (DBUF_SIDE * DBUF_SIDE / 2) as usize {
        return Err(format!("after present(0): green={green}; the front buffer is not shown again"));
    }
    let _ = surf.request_action(Tile::Floating, true);
    println!("desktopcheck: double buffering blue={blue} green={green}");
    Ok(())
}

/// Maximize and resize, end to end, as the SDK does them: the client lets go
/// of the buffer it draws into to lend a larger size. The compositor keeps
/// the window, still showing the other buffer, and takes the new size once
/// acknowledged. It removed the whole window (2026-12-11: a window
/// maximized or resized vanished for good, its client told `closed`).
fn check_buffer_let_go(comp: &mut CompositorClient, app: &mut CompositorClient, primary: DisplayGeom) -> Result<(), String> {
    let mut win = open_window(app, "Resize check")?;
    if (win.width, win.height) != (DBUF_SIDE, DBUF_SIDE) {
        return Err(format!("configured {}x{}, not the {DBUF_SIDE}x{DBUF_SIDE} asked for", win.width, win.height));
    }
    let serial0 = win.serial;
    let (surf, events) = (&mut win.surf, &mut win.events);
    surf.ack_configure(serial0).map_err(|e| format!("ack_configure: {e:?}"))?;
    let bits = scanout_bits(DBUF_SIDE, DBUF_SIDE)?;
    let front = SharedMemory::new(bits).map_err(|e| format!("front alloc: {e:?}"))?;
    let back = SharedMemory::new(bits).map_err(|e| format!("back alloc: {e:?}"))?;
    let all = [SurfRect { x: 0, y: 0, width: DBUF_SIDE, height: DBUF_SIDE }];
    fill_frame(&front, RED);
    surf.attach(lend(front.frame(), Rights::READ, 0)?, DBUF_SIDE, DBUF_SIDE, DBUF_SIDE).map_err(|e| format!("attach: {e:?}"))?;
    surf.present(Array::new(&all), None, 0, serial0).map_err(|e| format!("present(0): {e:?}"))?;
    fill_frame(&back, BLUE);
    surf.attach_back(lend(back.frame(), Rights::READ, 0)?).map_err(|e| format!("attach_back: {e:?}"))?;
    surf.present(Array::new(&all), None, 1, serial0).map_err(|e| format!("present(1): {e:?}"))?;

    // Let go of buffer 0, the one being drawn into: the window stays, blue.
    drop(front);
    let cap_bits = scanout_bits(primary.width, primary.height)?;
    let capture = SharedMemory::new(cap_bits).map_err(|e| format!("capture alloc: {e:?}"))?;
    let blue = count_px(comp, primary.id, &capture, BLUE)?;
    if blue < (DBUF_SIDE * DBUF_SIDE / 2) as usize {
        return Err(format!("after its client let go of the buffer it draws into, the window shows blue={blue}"));
    }

    // Maximized: the new size is acknowledged and attached on the same surface.
    surf.request_action(Tile::Maximized, false).map_err(|e| format!("request_action(maximize): {e:?}"))?;
    let mut configured = None;
    while let Ok(Some(raw)) = events.pop() {
        if let Some(surface_events::UiEvent::Configure { width, height, serial, .. }) = surface_events::UiEvent::decode(&raw) {
            configured = Some((width, height, serial));
        }
    }
    let (w, h, serial) = configured.ok_or("no configure after maximize")?;
    if w <= DBUF_SIDE || h <= DBUF_SIDE {
        return Err(format!("maximized to {w}x{h}"));
    }
    drop(back);
    let big = SharedMemory::new(scanout_bits(w, h)?).map_err(|e| format!("maximized alloc: {e:?}"))?;
    surf.ack_configure(u64::from(serial)).map_err(|e| format!("ack_configure(maximized): {e:?} (the window was removed)"))?;
    surf.attach(lend(big.frame(), Rights::READ, 0)?, w, h, w).map_err(|e| format!("attach(maximized): {e:?}"))?;
    surf.present(Array::new(&[SurfRect { x: 0, y: 0, width: w, height: h }]), None, 0, u64::from(serial))
        .map_err(|e| format!("present(maximized): {e:?}"))?;
    let _ = surf.request_action(Tile::Floating, true);
    println!("desktopcheck: a window whose client let go of a buffer stays (blue={blue}) and is maximized to {w}x{h}");
    Ok(())
}

/// A window goes when its client does, at once: the compositor is told by
/// the kernel that the client's event ring went (`cap_notice`), with
/// nothing else on the desktop to make it look. Before, it looked only when
/// it next drew a frame or was called, so a crashed app's window stayed on
/// a still desktop beside the one its restart opened (Servo, 2026-12-11).
/// The window below it then has the keyboard, and is told so at once: it had
/// to be clicked to be typed in (the Workbench, 2026-12-25).
fn check_window_goes_with_client(comp: &mut CompositorClient, app: &mut CompositorClient, timer: &OwnedObject) -> Result<(), String> {
    const TITLE: &str = "Gone check";
    let mut below = show_window(open_window(app, "Below it")?, BLUE)?;
    let window = show_window(open_window(app, TITLE)?, RED)?;
    let mut has_keyboard = |mut known: bool| {
        while let Ok(Some(raw)) = below.window.events.pop() {
            if let Some(surface_events::UiEvent::Configure { flags, .. }) = surface_events::UiEvent::decode(&raw) {
                known = flags & surface_events::CONFIGURE_FOCUSED != 0;
            }
        }
        known
    };
    let shown = |comp: &mut CompositorClient| -> Result<bool, String> {
        Ok(collect_a11y_tree(comp)?.0.iter().any(|n| n.role == Role::Window && n.name == TITLE))
    };
    if !shown(comp)? {
        return Err(format!("the window '{TITLE}' is not in the a11y tree"));
    }
    if has_keyboard(true) {
        return Err(String::from("the window below the newest one still has the keyboard"));
    }
    // The client ends: what it lent goes with it.
    drop(window);
    let t0 = silica_rt::clock().now();
    let deadline = t0.saturating_add(2 * SECOND);
    // Nothing is asked of the compositor here that would make it look.
    while !has_keyboard(false) {
        if silica_rt::clock().now() >= deadline {
            return Err(String::from("the window below one that went was not given the keyboard in 2 s"));
        }
        sleep_ns(timer, 20 * MILLI);
    }
    loop {
        if !shown(comp)? {
            println!("desktopcheck: a window went with its client in {} ms", (silica_rt::clock().now() - t0) / MILLI);
            return Ok(());
        }
        if silica_rt::clock().now() >= deadline {
            return Err(format!("the window '{TITLE}' stayed 2 s after its client went"));
        }
        sleep_ns(timer, 20 * MILLI);
    }
}

fn check_audio(mixer: &mut MixerClient, timer: &OwnedObject) -> Result<(), String> {
    let out_count = mixer.list_outputs().map_err(|e| format!("mixer.list_outputs: {e:?}"))?.outputs.len();
    mixer.set_master_volume(75, false).map_err(|e| format!("mixer.set_master_volume: {e:?}"))?;

    if out_count >= 1 {
        let ring = SharedMemory::new(AUDIO_RING_BITS).map_err(|e| format!("audio ring alloc: {e:?}"))?;
        let ev = new_note()?;
        let opened = mixer
            .open_playback("desktopcheck", lend(ring.frame(), RW, 0)?, lend(ev.cap(), Rights::WRITE, 1)?)
            .map_err(|e| format!("mixer.open_playback: {e:?}"))?;

        let mem = ring.shared();
        let cap_frames = mem.load_acquire32(OFF_CAPACITY);
        if cap_frames == 0 {
            let _ = mixer.close_stream(opened.stream_id);
            return Err(String::from("mixer.open_playback left ring capacity == 0"));
        }
        mem.store_release32(OFF_WAKE_FLAGS, 1);

        let fb = (opened.channels as usize).max(2) * 2;
        let period = opened.period_frames.max(256);
        let mut wp = mem.load_acquire32(OFF_READ_POS);
        let mut phase = 0u32;

        // Pre-fill 4 periods so hardware DMA starts without underrun while consuming 2+ periods.
        push_audio_frames(&mem, &mut wp, cap_frames, fb, period.saturating_mul(4), &mut phase);

        let deadline = silica_rt::clock().now().saturating_add(5 * SECOND);
        let mut mixed = 0u64;
        let mut underruns = 0u64;
        while silica_rt::clock().now() < deadline {
            let _ = sys::recv(ev.cap(), Wait::Until(silica_rt::clock().now().saturating_add(100 * MILLI)));
            push_audio_frames(&mem, &mut wp, cap_frames, fb, period.saturating_mul(2), &mut phase);
            let st = mixer.stats().map_err(|e| format!("mixer.stats(streaming): {e:?}"))?.stats;
            mixed = st.frames_mixed;
            underruns = st.underruns;
            if mixed >= u64::from(period.saturating_mul(2)) {
                break;
            }
        }

        mixer.close_stream(opened.stream_id).map_err(|e| format!("mixer.close_stream: {e:?}"))?;
        sleep_ns(timer, 80 * MILLI);

        if mixed == 0 {
            return Err(format!("mixer mixed 0 frames across {out_count} output(s)"));
        }
        if underruns != 0 {
            return Err(format!("mixer reported {underruns} underruns during playback"));
        }

        // Phase 5: verify open_playback_v2 resampling (44.1 kHz mono), stream_clock,
        // >20 ms idle-pause resume via `wake` notification, list_inputs, and live CapRevoke.
        let in_count = mixer.list_inputs().map_err(|e| format!("mixer.list_inputs: {e:?}"))?.inputs.len();
        mixer.set_input_mute(true).map_err(|e| format!("mixer.set_input_mute(true): {e:?}"))?;
        mixer.set_input_mute(false).map_err(|e| format!("mixer.set_input_mute(false): {e:?}"))?;

        {
            let ring2 = SharedMemory::new(AUDIO_RING_BITS).map_err(|e| format!("audio v2 ring alloc: {e:?}"))?;
            let ev2 = new_note()?;
            let v2 = mixer
                .open_playback_v2(
                    "desktopcheck-v2",
                    44_100,
                    1,
                    mixer::SampleFormat::S16le,
                    lend(ring2.frame(), RW, 0)?,
                    lend(ev2.cap(), Rights::WRITE, 1)?,
                )
                .map_err(|e| format!("mixer.open_playback_v2: {e:?}"))?;
            let mem2 = ring2.shared();
            let cap2 = mem2.load_acquire32(OFF_CAPACITY);
            let mut wp2 = mem2.load_acquire32(OFF_READ_POS);
            let mut ph2 = 0u32;
            push_audio_frames(&mem2, &mut wp2, cap2, 2, 1600, &mut ph2);
            let _ = sys::signal(v2.wake.cap());
            sleep_ns(timer, 60 * MILLI);
            let clk = mixer.stream_clock(v2.stream_id).map_err(|e| format!("mixer.stream_clock: {e:?}"))?.clock;
            if clk.frames_processed == 0 || clk.sample_rate_hz != 44_100 {
                return Err(format!("unexpected stream_clock for 44.1kHz mono v2 stream: {clk:?}"));
            }
            // Wait >60 ms with empty ring so audiod stops HW DMA (idle silence).
            sleep_ns(timer, 80 * MILLI);
            let paused_mixed = mixer.stats().map_err(|e| format!("mixer.stats(paused): {e:?}"))?.stats.frames_mixed;
            // Push new PCM frames and signal `wake` -> HW DMA MUST resume cleanly!
            push_audio_frames(&mem2, &mut wp2, cap2, 2, 1600, &mut ph2);
            let _ = sys::signal(v2.wake.cap());
            sleep_ns(timer, 60 * MILLI);
            let resumed_mixed = mixer.stats().map_err(|e| format!("mixer.stats(resumed): {e:?}"))?.stats.frames_mixed;
            mixer.close_stream(v2.stream_id).map_err(|e| format!("mixer.close_stream(v2): {e:?}"))?;
            if resumed_mixed <= paused_mixed {
                return Err(format!("audiod failed to resume playback after >20ms pause ({paused_mixed} -> {resumed_mixed})"));
            }
        }

        // Phase 5 security check: live CapRevoke via Mixer::delegate tears down active playback & capture immediately.
        {
            let watch_root = new_note()?;
            let watch_gate = lend(watch_root.cap(), Rights::READ, 0)?;
            let watch_child = lend(watch_gate.cap(), Rights::READ, 0)?;
            let scopes = silica_protocols::scope::MIXER_PLAY | silica_protocols::scope::MIXER_CAPTURE;
            let del = mixer.delegate(scopes, watch_child).map_err(|e| format!("mixer.delegate: {e:?}"))?;
            let mut del_client = MixerClient::from(Channel::owned_within(del.mixer, RPC_LIMIT));

            let del_ring = SharedMemory::new(AUDIO_RING_BITS).map_err(|e| format!("del ring alloc: {e:?}"))?;
            let del_ev = new_note()?;
            let del_play = del_client
                .open_playback_v2(
                    "delegated-play",
                    48_000,
                    2,
                    mixer::SampleFormat::S16le,
                    lend(del_ring.frame(), RW, 0)?,
                    lend(del_ev.cap(), Rights::WRITE, 1)?,
                )
                .map_err(|e| format!("delegated open_playback_v2: {e:?}"))?;
            let _del_cap = if in_count >= 1 {
                let cap_ring = SharedMemory::new(AUDIO_RING_BITS).map_err(|e| format!("cap ring alloc: {e:?}"))?;
                let cap_ev = new_note()?;
                let c = del_client
                    .open_capture(
                        "delegated-mic",
                        16_000,
                        1,
                        mixer::SampleFormat::S16le,
                        lend(cap_ring.frame(), RW, 0)?,
                        lend(cap_ev.cap(), Rights::WRITE, 1)?,
                    )
                    .map_err(|e| format!("delegated open_capture: {e:?}"))?;
                Some((cap_ring, cap_ev, c))
            } else {
                None
            };

            // Revoke the delegation watch token -> audiod MUST tear down all delegated streams immediately!
            let _ = watch_gate.revoke();
            drop(watch_gate);
            sleep_ns(timer, 50 * MILLI);

            let after_st = mixer.stats().map_err(|e| format!("mixer.stats(after revoke): {e:?}"))?.stats;
            if after_st.active_streams != 0 {
                return Err(format!("audiod failed to tear down delegated streams on CapRevoke (active={})", after_st.active_streams));
            }
            if del_client.stream_clock(del_play.stream_id).is_ok() {
                return Err(String::from("revoked delegated mixer endpoint still accepted stream_clock RPC"));
            }
        }

        // Allow hardware DMA stop & ring cleanup to settle before quiet-idle check.
        sleep_ns(timer, 150 * MILLI);
        println!(
            "desktopcheck: audio mixed {mixed} frames across {out_count} output(s), {in_count} input(s) (v2 resample + pause-resume + live CapRevoke PASS)"
        );
    } else {
        println!("desktopcheck: no hardware audio outputs present; verified mixer control path");
    }

    let st = mixer.stats().map_err(|e| format!("mixer.stats: {e:?}"))?.stats;
    if st.master_volume_pct != 75 || st.muted {
        return Err(format!("unexpected mixer volume state after set_master_volume(75, false): {st:?}"));
    }
    Ok(())
}

fn check_revoke(session: &mut SessionClient, timer: &OwnedObject) -> Result<(), String> {
    let (grant_id, volumes_grant_id) = {
        let rep = session.list_grants().map_err(|e| format!("session.list_grants: {e:?}"))?;
        let home_id = rep
            .grants
            .iter()
            .find(|g| g.app_id == "files" && g.scope_label == "Your files" && g.active)
            .map(|g| g.grant_id)
            .ok_or_else(|| String::from("no active 'files' Your files (/home/<user>) grant found"))?;
        let vol_id = rep
            .grants
            .iter()
            .find(|g| g.app_id == "files" && g.scope_label == "External drives" && g.active)
            .map(|g| g.grant_id)
            .ok_or_else(|| String::from("no active 'files' External drives grant found"))?;
        (home_id, Some(vol_id))
    };

    session.revoke_grant(grant_id).map_err(|e| format!("session.revoke_grant({grant_id}): {e:?}"))?;

    let (still_active, vol_still_active) = {
        let rep = session.list_grants().map_err(|e| format!("session.list_grants after revoke: {e:?}"))?;
        (
            rep.grants.iter().any(|g| g.grant_id == grant_id && g.active),
            volumes_grant_id.is_none_or(|vid| rep.grants.iter().any(|g| g.grant_id == vid && g.active)),
        )
    };
    if still_active {
        return Err(format!("grant {grant_id} remained active after revoke_grant"));
    }
    if !vol_still_active {
        return Err(String::from("revoking 'Your files' unexpectedly revoked 'External drives' (caps must be separate)"));
    }

    sleep_ns(timer, 300 * MILLI);

    let files_alive = {
        let rep = session.status().map_err(|e| format!("session.status after revoke: {e:?}"))?;
        rep.status.apps.iter().any(|a| a.app_id == "files" && a.running)
    };
    if !files_alive {
        return Err(String::from("'files' exited or crashed after capability revocation"));
    }
    println!("desktopcheck: revoked grant {grant_id}; 'files' remained alive");
    Ok(())
}

fn check_quiet(
    session: &mut SessionClient,
    comp: &mut CompositorClient,
    mixer: &mut MixerClient,
    timer: &OwnedObject,
) -> Result<(), String> {
    session.set_theme(false).map_err(|e| format!("session.set_theme(false) before quiet: {e:?}"))?;
    expect_theme(comp, Theme::DaylightQuartz)?;
    wait_settled(comp, "the light theme before the quiet window")?;

    let c0 = comp.stats().map_err(|e| format!("compositor.stats(c0): {e:?}"))?.stats.idle_wakeups;
    let a0 = mixer.stats().map_err(|e| format!("mixer.stats(a0): {e:?}"))?.stats.idle_wakeups;

    sleep_ns(timer, 3 * SECOND);

    let c1 = comp.stats().map_err(|e| format!("compositor.stats(c1): {e:?}"))?.stats.idle_wakeups;
    let a1 = mixer.stats().map_err(|e| format!("mixer.stats(a1): {e:?}"))?.stats.idle_wakeups;

    if c1 != c0 {
        return Err(format!("compositor idle_wakeups increased over 3 s idle window ({c0} -> {c1})"));
    }
    if a1 != a0 {
        return Err(format!("audiod idle_wakeups increased over 3 s idle window ({a0} -> {a1})"));
    }
    println!("desktopcheck: 3 s idle quiet check passed (compositor={c1}, audiod={a1} idle wakeups)");
    Ok(())
}

fn check_faults(
    session: &mut SessionClient,
    comp: &mut CompositorClient,
    system: &mut SystemClient,
    timer: &OwnedObject,
) -> Result<(), String> {
    // 1. Kill & restart `shelld` while apps are running: Dock + A11y must recover
    // cleanly with ZERO disruption to running app windows.
    let windows_before = comp.windows().map_err(|e| format!("comp.windows before shelld restart: {e:?}"))?.windows.len();
    let t_shell = silica_rt::clock().now();
    system.restart("shelld").map_err(|e| format!("system.restart(shelld): {e:?}"))?;
    let shell_deadline = silica_rt::clock().now().saturating_add(8 * SECOND);
    loop {
        if let Ok((nodes, _)) = collect_a11y_tree(comp)
            && nodes.iter().any(|n| n.role == Role::Dock || n.name == "Telemetry Rail")
            && nodes.iter().any(|n| n.name == "Clock")
        {
            break;
        }
        if silica_rt::clock().now() >= shell_deadline {
            return Err(String::from("timed out waiting for shelld Dock recovery after restart"));
        }
        sleep_ns(timer, 100 * MILLI);
    }
    let windows_after = comp.windows().map_err(|e| format!("comp.windows after shelld restart: {e:?}"))?.windows.len();
    if windows_after < windows_before {
        return Err(format!("shelld restart disrupted app windows ({windows_before} -> {windows_after})"));
    }
    let shell_ms = (silica_rt::clock().now() - t_shell) / MILLI;
    println!("desktopcheck: shelld restarted & recovered Dock in {shell_ms} ms ({windows_after} app windows preserved)");

    // 2. Kill & restart `compositor`: session, shelld, and apps must reconnect.
    let restarts_before = session.status().map_err(|e| format!("session.status before restart: {e:?}"))?.status.compositor_restarts;

    let t0 = silica_rt::clock().now();
    system.restart("compositor").map_err(|e| format!("system.restart(compositor): {e:?}"))?;

    let deadline = silica_rt::clock().now().saturating_add(8 * SECOND);
    loop {
        let disp_ok = match comp.displays() {
            Ok(r) => !r.displays.is_empty(),
            Err(CallError::Transport(_)) | Err(CallError::Error(_)) => false,
        };
        let (active_ok, restarts_now) = match session.status() {
            Ok(r) => (r.status.state == SessionState::Active, r.status.compositor_restarts),
            Err(_) => (false, restarts_before),
        };
        let surfaces_now = comp.stats().map(|r| r.stats.open_surfaces).unwrap_or(0);

        if disp_ok && active_ok && restarts_now >= restarts_before.saturating_add(1) && surfaces_now >= 2 {
            let elapsed_ms = (silica_rt::clock().now() - t0) / MILLI;
            println!(
                "desktopcheck: compositor restarted & recovered in {elapsed_ms} ms (restarts={restarts_now}, open_surfaces={surfaces_now})"
            );
            return Ok(());
        }
        if silica_rt::clock().now() >= deadline {
            return Err(format!(
                "timed out waiting for compositor restart recovery (disp_ok={disp_ok}, active={active_ok}, restarts={restarts_now} vs {restarts_before}, open_surfaces={surfaces_now})"
            ));
        }
        sleep_ns(timer, 100 * MILLI);
    }
}

/// The console port golden shots travel through to the host (qemu.sh
/// --console-port): a port write is answered once the device has taken the
/// bytes, so nothing is lost on the way, unlike a log, which never waits.
struct GoldenPort {
    port: PortClient,
}

impl GoldenPort {
    /// The first console port, waiting (on the device manager's notice, not a
    /// clock) for its driver to start if it has not yet.
    fn open() -> Result<Self, String> {
        let mut devices = DeviceClient::from(Channel::within(DEVICE_CAP, RPC_LIMIT));
        let changed = new_note()?;
        devices.watch(device_mgr::Class::Port, lend(changed.cap(), Rights::WRITE, 0)?).map_err(|e| format!("device.watch(port): {e:?}"))?;
        let deadline = silica_rt::clock().now().saturating_add(RPC_LIMIT);
        let id = loop {
            let listed = devices.list(device_mgr::Class::Port, 0).map_err(|e| format!("device.list(port): {e:?}"))?;
            if let Some(d) = listed.devices.iter().next() {
                break d.id;
            }
            if silica_rt::clock().now() >= deadline {
                return Err(String::from("no console port: golden shots travel to the host through one (qemu.sh --console-port)"));
            }
            let _ = sys::recv(changed.cap(), Wait::Until(deadline));
        };
        let driver = devices.open(id, None).map_err(|e| format!("device.open(console port {id}): {e:?}"))?.driver;
        Ok(GoldenPort { port: PortClient::from(Channel::owned_within(driver, RPC_LIMIT)) })
    }

    fn send(&mut self, data: &[u8]) -> Result<(), String> {
        for chunk in data.chunks(2048) {
            self.port.write(chunk).map_err(|e| format!("console port write: {e:?}"))?;
        }
        Ok(())
    }
}

/// Show output `output_id`'s current frame to the host as golden shot `name`
/// (checked by os/host-tools `screen golden` against
/// `checks/desktopcheck/goldens/<name>.png`). On the port: a line
/// `GOLDEN <name> <width> <height> <live> <bytes> <crc32>` and then the PNG,
/// where `<live>` lists the rectangles (`x,y,w,h;...`, or `-`) of values that
/// change on their own (a clock): the accessibility tree marks them, and the
/// comparison skips them.
fn show_golden(comp: &mut CompositorClient, port: &mut GoldenPort, output_id: u32, frame: &SharedMemory, name: &str) -> Result<(), String> {
    let rep = comp
        .capture_frame(output_id, lend(frame.frame(), RW, 0)?)
        .map_err(|e| format!("compositor.capture_frame({output_id}) for golden {name}: {e:?}"))?;
    let (w, h, stride) = (rep.width as usize, rep.height as usize, rep.stride as usize);
    let mem = frame.shared();
    if w == 0 || h == 0 || stride < w || stride.saturating_mul(h).saturating_mul(4) > mem.len() {
        return Err(format!("capture for golden {name}: {w}x{h} stride {stride} does not fit the {} byte frame", mem.len()));
    }
    let mut pixels = Vec::with_capacity(w * h);
    let mut row = silica_rt::alloc::vec![0u8; w * 4];
    for y in 0..h {
        mem.read_bytes(y * stride * 4, &mut row);
        // The scanout's fourth byte is padding: the screen is opaque.
        pixels.extend(row.as_chunks::<4>().0.iter().map(|p| u32::from_le_bytes(*p) | 0xFF00_0000));
    }
    let (nodes, _) = collect_a11y_tree(comp)?;
    let mut live = String::new();
    for n in nodes.iter().filter(|n| n.state_flags & silica_ui::a11y::STATE_LIVE != 0) {
        let (x0, y0) = (n.x.clamp(0, w as i32) as u32, n.y.clamp(0, h as i32) as u32);
        let x1 = (i64::from(n.x) + i64::from(n.width)).clamp(0, w as i64) as u32;
        let y1 = (i64::from(n.y) + i64::from(n.height)).clamp(0, h as i64) as u32;
        if x1 > x0 && y1 > y0 {
            if !live.is_empty() {
                live.push(';');
            }
            live.push_str(&format!("{x0},{y0},{},{}", x1 - x0, y1 - y0));
        }
    }
    if live.is_empty() {
        live.push('-');
    }
    let png = silica_ui::png::encode_bgra_png(w as u32, h as u32, &pixels);
    drop(pixels);
    let header = format!("GOLDEN {name} {w} {h} {live} {} {:08x}\n", png.len(), silica_ui::png::crc32(&png));
    port.send(header.as_bytes())?;
    port.send(&png)?;
    println!("desktopcheck: golden shot {name} shown ({} bytes, live regions {live})", png.len());
    Ok(())
}

/// The `Compositor` capability desktopcheck's windows are created through:
/// minted for the application `desktopcheck`, as `sessiond` mints one for
/// every application it starts.
fn app_compositor(comp: &mut CompositorClient) -> Result<CompositorClient, String> {
    let granted = comp.app_grant("desktopcheck").map_err(|e| format!("compositor.app_grant: {e:?}"))?;
    Ok(CompositorClient::from(Channel::owned_within(granted.compositor, RPC_LIMIT)))
}

/// A window created through an application's capability, with the event
/// ring lent at creation and its first `Configure` read from it. Dropping it
/// is its client letting go: the window goes.
struct Window {
    surf: SurfaceClient,
    events: silica_rt::ring::Consumer<RECORD_SIZE>,
    serial: u64,
    width: u32,
    height: u32,
    _ring: SharedMemory,
    _note: OwnedObject,
}

fn open_window(app: &mut CompositorClient, title: &str) -> Result<Window, String> {
    let ring = SharedMemory::new(12).map_err(|e| format!("ring alloc: {e:?}"))?;
    let note = new_note()?;
    let (ring_cap, note_cap) = (lend(ring.frame(), RW, 0)?, lend(note.cap(), Rights::WRITE, 0)?);
    let created = app
        .create_window(
            title,
            compositor::SurfaceRole::Normal,
            DBUF_SIDE,
            DBUF_SIDE,
            DBUF_SIDE,
            DBUF_SIDE,
            ring_cap,
            note_cap,
            EVENT_RING_VERSION,
        )
        .map_err(|e| format!("create_window({title}): {e:?}"))?;
    let mut events = silica_rt::ring::Consumer::<RECORD_SIZE>::new(ring.shared(), 128).ok_or("event ring")?;
    let first = events.pop().ok().flatten().and_then(|raw| surface_events::UiEvent::decode(&raw));
    let Some(surface_events::UiEvent::Configure { width, height, serial, .. }) = first else {
        return Err(format!("the first record in the ring of '{title}' is not its Configure"));
    };
    let surf = SurfaceClient::from(Channel::owned_within(created.surface, RPC_LIMIT));
    Ok(Window { surf, events, serial: u64::from(serial), width, height, _ring: ring, _note: note })
}

/// A shown window: the client side a test holds until it lets the window go.
struct ShownWindow {
    window: Window,
    _frame: SharedMemory,
}

/// Attach one filled buffer to `w` and present it, so the window is mapped
/// (shown, in the a11y tree) as an application's would be.
fn show_window(mut w: Window, px: u32) -> Result<ShownWindow, String> {
    w.surf.ack_configure(w.serial).map_err(|e| format!("ack_configure: {e:?}"))?;
    let frame = SharedMemory::new(scanout_bits(w.width, w.height)?).map_err(|e| format!("frame alloc: {e:?}"))?;
    fill_frame(&frame, px);
    w.surf.attach(lend(frame.frame(), Rights::READ, 0)?, w.width, w.height, w.width).map_err(|e| format!("attach: {e:?}"))?;
    let all = [SurfRect { x: 0, y: 0, width: w.width, height: w.height }];
    w.surf.present(Array::new(&all), None, 0, w.serial).map_err(|e| format!("present: {e:?}"))?;
    Ok(ShownWindow { window: w, _frame: frame })
}

/// A window's application is the one the capability it was created through
/// was minted for, never one it names: before version 6 a client asking for
/// a window as "files" was given Files' identity (its Dock slot, its running
/// indicator, its windows' a11y identity).
/// - A window created through `app` is `desktopcheck`'s, whatever its title.
/// - A capability that names no application creates no application window.
/// - An application's capability mints no identity, its own or another's.
fn check_identity(comp: &mut CompositorClient, app: &mut CompositorClient) -> Result<(), String> {
    // Named like the app it is not; the real Files window is titled "Files".
    const TITLE: &str = "Files (impostor)";
    let shown = show_window(open_window(app, TITLE)?, BLUE)?;
    let window = collect_a11y_tree(comp)?.0.into_iter().find(|n| n.role == Role::Window && n.name == TITLE);
    drop(shown);
    match window {
        None => return Err(format!("the window '{TITLE}' is not in the a11y tree")),
        Some(w) if w.value != "desktopcheck" => {
            return Err(format!("a window created through desktopcheck's capability is identified as '{}'", w.value));
        }
        Some(_) => {}
    }
    let ring = SharedMemory::new(12).map_err(|e| format!("ring alloc: {e:?}"))?;
    let note = new_note()?;
    let refused = comp.create_window(
        TITLE,
        compositor::SurfaceRole::Normal,
        DBUF_SIDE,
        DBUF_SIDE,
        0,
        0,
        lend(ring.frame(), RW, 0)?,
        lend(note.cap(), Rights::WRITE, 0)?,
        EVENT_RING_VERSION,
    );
    if !matches!(refused, Err(CallError::Error(compositor::Error::NoIdentity))) {
        return Err(String::from("a capability naming no application created an application window"));
    }
    if app.app_grant("files").is_ok() || app.app_grant("desktopcheck").is_ok() {
        return Err(String::from("an application's capability minted an application identity"));
    }
    println!("desktopcheck: windows belong to the application their capability names");
    Ok(())
}

/// Verify Phase 5 shell & session protocols end-to-end:
/// - `SessionManager` v3 `apps`, `get_preferences`, `watch_preferences`, `set_preferences`
/// - `Notifications` v1 `open_notifications` -> `post` -> `list` -> `set_dnd` -> `dismiss`
/// - `Compositor` v8 `set_keyboard_layout`, `set_reduce_transparency`
/// - `Surface` v8 typed focus-gated clipboard (`clipboard_offer` / `clipboard_types` / `clipboard_read`)
fn check_shell_protocols(session: &mut SessionClient, comp: &mut CompositorClient, app: &mut CompositorClient) -> Result<(), String> {
    // 1. SessionManager::apps v3 catalog metadata.
    let app_list = session.apps().map_err(|e| format!("session.apps: {e:?}"))?;
    if app_list.apps.len() < 3 {
        return Err(format!("session.apps returned only {} entries (expected >= 3)", app_list.apps.len()));
    }

    // 2. Preferences + zero-poll watch_preferences signal.
    let note = new_note()?;
    session.watch_preferences(lend(note.cap(), Rights::WRITE, 1)?).map_err(|e| format!("session.watch_preferences: {e:?}"))?;
    let (
        dark_theme,
        orig_accent,
        wp,
        pin_strs,
        dock_size,
        dock_magnify,
        dock_autohide,
        scale_pct,
        tz,
        loc,
        kb,
        key_repeat_delay_ms,
        key_repeat_rate_hz,
        pointer_speed,
        natural_scroll,
        reduce_transparency,
        reduce_motion,
        increase_contrast,
        text_scale_pct,
        dnd,
    ) = {
        let cur = session.get_preferences().map_err(|e| format!("session.get_preferences: {e:?}"))?.prefs;
        (
            cur.dark_theme,
            cur.accent,
            String::from(cur.wallpaper),
            cur.dock_pins.iter().map(String::from).collect::<Vec<String>>(),
            cur.dock_size,
            cur.dock_magnify,
            cur.dock_autohide,
            cur.scale_pct,
            String::from(cur.timezone),
            String::from(cur.locale),
            String::from(cur.keyboard_layout),
            cur.key_repeat_delay_ms,
            cur.key_repeat_rate_hz,
            cur.pointer_speed,
            cur.natural_scroll,
            cur.reduce_transparency,
            cur.reduce_motion,
            cur.increase_contrast,
            cur.text_scale_pct,
            cur.dnd,
        )
    };
    let pin_refs: Vec<&str> = pin_strs.iter().map(String::as_str).collect();
    let updated = session_mgr::Preferences {
        dark_theme,
        accent: (orig_accent + 1) % 8,
        wallpaper: wp.as_str(),
        dock_pins: Array::new(&pin_refs),
        dock_size,
        dock_magnify,
        dock_autohide,
        scale_pct,
        timezone: tz.as_str(),
        locale: loc.as_str(),
        keyboard_layout: kb.as_str(),
        key_repeat_delay_ms,
        key_repeat_rate_hz,
        pointer_speed,
        natural_scroll,
        reduce_transparency,
        reduce_motion,
        increase_contrast,
        text_scale_pct,
        dnd,
    };
    session.set_preferences(updated).map_err(|e| format!("session.set_preferences: {e:?}"))?;
    let deadline = silica_rt::clock().now().saturating_add(2 * SECOND);
    if !sys::recv(note.cap(), Wait::Until(deadline)).is_ok_and(|m| m.badge != 0) {
        return Err(String::from("watch_preferences did not fire after set_preferences"));
    }
    // Restore original accent.
    let restored = session_mgr::Preferences {
        dark_theme,
        accent: orig_accent,
        wallpaper: wp.as_str(),
        dock_pins: Array::new(&pin_refs),
        dock_size,
        dock_magnify,
        dock_autohide,
        scale_pct,
        timezone: tz.as_str(),
        locale: loc.as_str(),
        keyboard_layout: kb.as_str(),
        key_repeat_delay_ms,
        key_repeat_rate_hz,
        pointer_speed,
        natural_scroll,
        reduce_transparency,
        reduce_motion,
        increase_contrast,
        text_scale_pct,
        dnd,
    };
    session.set_preferences(restored).map_err(|e| format!("session.set_preferences(restore): {e:?}"))?;

    // 3. Notifications v1 (open_notifications -> post -> list -> set_dnd -> dismiss).
    let nep = session.open_notifications().map_err(|e| format!("session.open_notifications: {e:?}"))?.notifications;
    let mut notifs = notif_proto::Client::from(Channel::owned_within(nep, RPC_LIMIT));
    let acts = ["Inspect"];
    let nid = notifs
        .post("Phase 5 Check", "Notification delivery verified.", Array::new(&acts), "bell")
        .map_err(|e| format!("notifications.post: {e:?}"))?
        .id;
    notifs.set_dnd(true).map_err(|e| format!("notifications.set_dnd(true): {e:?}"))?;
    let listed = notifs.list().map_err(|e| format!("notifications.list: {e:?}"))?;
    if !listed.dnd || !listed.items.iter().any(|n| n.id == nid && n.title == "Phase 5 Check") {
        return Err(format!("notifications.list missing posted id={nid} or dnd={}", listed.dnd));
    }
    notifs.dismiss(nid).map_err(|e| format!("notifications.dismiss: {e:?}"))?;
    notifs.set_dnd(false).map_err(|e| format!("notifications.set_dnd(false): {e:?}"))?;

    // 4. Compositor v8 keyboard layout & reduce_transparency toggles.
    comp.set_keyboard_layout("de").map_err(|e| format!("comp.set_keyboard_layout(de): {e:?}"))?;
    comp.set_keyboard_layout("us").map_err(|e| format!("comp.set_keyboard_layout(us): {e:?}"))?;
    comp.set_reduce_transparency(true).map_err(|e| format!("comp.set_reduce_transparency(true): {e:?}"))?;
    comp.set_reduce_transparency(false).map_err(|e| format!("comp.set_reduce_transparency(false): {e:?}"))?;

    // 5. Surface v8 focus-gated typed clipboard (holder-lent frame, Move #3).
    // Both windows must be mapped (`show_window`); `w2` maps last and holds keyboard focus.
    let mut w1 = show_window(open_window(app, "Clipboard Owner")?, RED)?;
    let mut w2 = show_window(open_window(app, "Clipboard Focused")?, BLUE)?;
    // A composed sequence may span several records. Verify exact UTF-8
    // ordering and focus isolation on the same rings real toolkits consume.
    for window in [&mut w1, &mut w2] {
        window.window.surf.set_text_input(true, 12, 24, 18, "café").map_err(|e| format!("set_text_input: {e:?}"))?;
    }
    let composed = "e\u{301} 日本語 👩\u{200d}💻";
    for ch in composed.chars() {
        comp.inject_input(6, ch as u32, 0, 0).map_err(|e| format!("IME commit: {e:?}"))?;
    }
    for (window, expected) in [(&mut w1, ""), (&mut w2, composed)] {
        let mut text = String::new();
        while let Some(raw) = window.window.events.pop().map_err(|_| "IME event ring")? {
            let ev = surface_events::UiEvent::decode(&raw).ok_or("invalid IME record")?;
            if let Some(chunk) = ev.text_str() {
                text.push_str(chunk);
            }
        }
        if text != expected {
            return Err(format!("IME commit {text:?}, expected {expected:?}"));
        }
        window.window.surf.set_text_input(false, 0, 0, 0, "").map_err(|e| format!("disable IME: {e:?}"))?;
    }
    println!("desktopcheck: focused IME composition verified");
    let payload = b"<b>Silica</b>";
    let src_frame = SharedMemory::new(12).map_err(|e| format!("clip src frame: {e:?}"))?;
    src_frame.shared().write_bytes(0, payload);
    let dst_frame = SharedMemory::new(12).map_err(|e| format!("clip dst frame: {e:?}"))?;
    let mimes = ["text/plain", "text/html"];
    // w2 is now focused; offering & reading on w2 succeeds, while unfocused w1 must be refused.
    w2.window
        .surf
        .clipboard_offer(Array::new(&mimes), lend(src_frame.frame(), Rights::READ, 0)?, payload.len() as u32)
        .map_err(|e| format!("w2.clipboard_offer: {e:?}"))?;
    let types = w2.window.surf.clipboard_types().map_err(|e| format!("w2.clipboard_types: {e:?}"))?;
    if !types.mime_types.iter().any(|m| m == "text/html") {
        return Err(String::from("clipboard_types missing offered text/html MIME"));
    }
    let read_ok =
        w2.window.surf.clipboard_read("text/html", lend(dst_frame.frame(), RW, 0)?).map_err(|e| format!("w2.clipboard_read: {e:?}"))?;
    let mut got = [0u8; 13];
    dst_frame.shared().read_bytes(0, &mut got);
    if read_ok.len as usize != payload.len() || &got != payload {
        return Err(format!("clipboard_read payload mismatch (len={})", read_ok.len));
    }
    if w1.window.surf.clipboard_read("text/html", lend(dst_frame.frame(), RW, 0)?).is_ok() {
        return Err(String::from("unfocused surface read clipboard (must be focus-gated)"));
    }
    drop(w2);
    drop(w1);

    println!("desktopcheck: Phase 5 shell, preferences, notifications, and typed clipboard verified");
    Ok(())
}
